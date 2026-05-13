# SVRR/core/engine.py

"""
Orquestador principal del análisis (engine).

Este módulo coordina el flujo completo:
- normalizar el input (IP/dominio/URL),
- resolver dominios a IPs (A/AAAA),
- ejecutar prechecks (clasificación local y bogon Team Cymru),
- lanzar consultas a fuentes OSINT de forma concurrente,
- consolidar Findings y aplicar scoring,
- devolver un Result listo para reporte.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.exception
import dns.resolver

from .config_loader import LoadedConfig, SourceConfig, load_config
from .input_handler import NormalizedInput, normalize_input
from .models import Finding, FindingStatus, FindingType, Result, Target, TargetType
from .resolver import resolve_domain
from .scoring import apply_score
from .utils import now_utc, ip_version, _reverse_ipv4, _reverse_ipv6_nibbles, classify_ip

from ..sources.base_source import BaseSource, SourceContext

from ..sources.dnsbl_spamcop_scbl import SpamCopSCBLSource
from ..sources.dnsbl_blocklistde import DNSBLBlocklistDe
from ..sources.dnsbl_dronebl import DroneBLDNSBLSource
from ..sources.api_threatfox import ThreatFoxAPISource
from ..sources.api_urlhaus_host import URLhausHostAPISource
from ..sources.api_hunting_fplist import HuntingFPlistAPISource
from ..sources.feed_feodo_tracker_ioc_json import FeodoTrackerIOCFeedSource


class EngineError(RuntimeError):
    """Error de orquestación (engine)."""


_SOURCE_REGISTRY: dict[str, type[BaseSource]] = {
    "dnsbl_spamcop_scbl": SpamCopSCBLSource,
    "dnsbl_blocklistde": DNSBLBlocklistDe,
    "dnsbl_dronebl": DroneBLDNSBLSource,
    "api_threatfox": ThreatFoxAPISource,
    "api_urlhaus_host": URLhausHostAPISource,
    "api_hunting_fplist": HuntingFPlistAPISource,
    "feed_feodo_tracker_ioc_json": FeodoTrackerIOCFeedSource,
}


class NotImplementedSource(BaseSource):
    """
    Placeholder: si una fuente está en YAML pero aún no se ha creado su .py,
    el engine no falla: devuelve SKIPPED.
    """

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        return self.make_finding(
            ip=ip,
            status=FindingStatus.SKIPPED,
            observations="Fuente habilitada en YAML pero aún no está implementada en código.",
            raw={"source_id": self.source_id, "kind": self.cfg.kind},
            ctx=ctx,
        )

    def _check_domain_impl(self, domain: str, ctx: SourceContext) -> Finding:
        return self.make_finding(
            ip=domain,
            status=FindingStatus.SKIPPED,
            observations="Fuente habilitada en YAML pero aún no está implementada en código.",
            raw={"source_id": self.source_id, "kind": self.cfg.kind},
            ctx=ctx,
        )


def build_sources(cfg: LoadedConfig) -> list[BaseSource]:
    """
    Instancia y devuelve la lista de fuentes activas a partir de la configuración y el
    registro interno.
    """

    out: list[BaseSource] = []
    for sc in cfg.sources:
        cls = _SOURCE_REGISTRY.get(sc.source_id)
        if cls is None:
            out.append(NotImplementedSource(sc))
        else:
            out.append(cls(sc))
    return out


def _source_requires_auth(sc: SourceConfig) -> bool:
    """
    True si la fuente requiere API key según YAML.
    Criterio:
      - kind=api
      - auth existe
      - auth.enabled != false
    """
    if sc.kind != "api":
        return False
    if sc.auth is None:
        return False
    if hasattr(sc.auth, "enabled") and sc.auth.enabled is False:
        return False
    return True


def _auth_key_for_source(sc: SourceConfig, *, runtime_auth_key: str | None) -> str | None:
    """
    Devuelve la Auth-Key efectiva para una fuente.

    Prioridad:
      1) runtime_auth_key (si el usuario la introdujo en main.py)
      2) variable de entorno indicada en YAML (auth.env)

    Si auth.enabled=false o no hay bloque auth -> None.
    """
    if not _source_requires_auth(sc):
        return None
    if runtime_auth_key:
        return runtime_auth_key
    env_name = sc.auth.env if sc.auth is not None else None
    return os.environ.get(env_name) if env_name else None


def _bogon_qname(ip: str, zone_v4: str, zone_v6: str) -> str:
    """
    Construye el nombre DNS de consulta para el precheck de bogons (formato reverse + zona).
    """

    v = ip_version(ip)
    if v == 4:
        return f"{_reverse_ipv4(ip)}.{zone_v4}".rstrip(".")
    return f"{_reverse_ipv6_nibbles(ip)}.{zone_v6}".rstrip(".")


def run_bogon_precheck(cfg: LoadedConfig, ip: str) -> Finding | None:
    """
    Team Cymru bogons:
      - Devuelve Finding si:
          * la IP aparece listada (=> UNSUPPORTED + BOGON)
          * hay error/timeout (=> ERROR/TIMEOUT)
      - Devuelve None si NO está listada (para no “ensuciar” findings).
    """
    pc = cfg.precheck_bogon_dns
    if pc is None or not pc.enabled:
        return None

    qname = _bogon_qname(ip, pc.zones_ipv4, pc.zones_ipv6)

    r = dns.resolver.Resolver(configure=True)
    r.timeout = pc.timeout_s
    r.lifetime = pc.timeout_s

    try:
        ans = r.resolve(qname, "A")
        a_values = [rr.address for rr in ans]  
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.Timeout as e:
        return Finding(
            source_id=pc.check_id,
            source_name=pc.name,
            ip=ip,
            status=FindingStatus.TIMEOUT,
            finding_type=pc.finding_type,
            observations=f"Precheck bogon TIMEOUT: {e}",
            checked_at=now_utc(),
            raw={"qname": qname},
        )
    except Exception as e:
        return Finding(
            source_id=pc.check_id,
            source_name=pc.name,
            ip=ip,
            status=FindingStatus.ERROR,
            finding_type=pc.finding_type,
            observations=f"Precheck bogon ERROR: {type(e).__name__}: {e}",
            checked_at=now_utc(),
            raw={"qname": qname},
        )

    listed_set = set(pc.listed_a_values or ())
    is_listed = any(a in listed_set for a in a_values) if listed_set else bool(a_values)
    if not is_listed:
        return None

    txt_values: list[str] = []
    if pc.query_txt:
        try:
            txt_ans = r.resolve(qname, "TXT")
            for rr in txt_ans:
                chunks = getattr(rr, "strings", None)
                if chunks:
                    txt_values.append(" ".join(c.decode("utf-8", errors="replace") for c in chunks))
                else:
                    txt_values.append(str(rr).strip().strip('"'))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass
        except Exception as e:
            txt_values.append(f"TXT error: {type(e).__name__}: {e}")

    raw = {"qname": qname, "a": a_values, "txt": txt_values}

    return Finding(
        source_id=pc.check_id,
        source_name=pc.name,
        ip=ip,
        status=FindingStatus.UNSUPPORTED,
        finding_type=pc.finding_type,
        evidence=", ".join(a_values) if a_values else None,
        observations="; ".join(txt_values) if txt_values else "Catalogada como bogon (Team Cymru).",
        checked_at=now_utc(),
        raw=raw,
    )



def build_target(raw_input: str, cfg: LoadedConfig) -> Target:
    """
    Normaliza la entrada y construye Target final (con IPs resueltas si era dominio).
    """
    ni: NormalizedInput = normalize_input(raw_input, allow_private_ips=cfg.globals_cfg.allow_private_ips)

    if ni.target_type == TargetType.IP:
        return Target(
            original=ni.original,
            target_type=ni.target_type,
            normalized=ni.value,
            ips=[ni.value],
            notes=ni.notes,
        )

    try:
        rr = resolve_domain(
            ni.value,
            timeout=cfg.globals_cfg.dns.timeout_s,
            ipv4=cfg.globals_cfg.enable_ipv4,
            ipv6=cfg.globals_cfg.enable_ipv6,
            allow_private_ips=True,
        )
        ips = rr.ips
        extra_notes = rr.notes
    except Exception as e:
        ips = []
        extra_notes = (f"Resolver: {e}",)

    return Target(
        original=ni.original,
        target_type=ni.target_type,
        normalized=ni.value,
        ips=ips,
        notes=ni.notes + extra_notes,
    )



LOCAL_PRECHECK_ID = "local_precheck_ipaddress"
LOCAL_PRECHECK_NAME = "Precheck local (ipaddress)"


def analyze(
    raw_input: str,
    *,
    config_path: str | None = None,
    runtime_auth_key: str | None = None,
    public_only: bool = False,
) -> Result:
    """
    Ejecuta el análisis completo:
      - carga YAML
      - normaliza input
      - resuelve dominio a IPs (A/AAAA)
      - (si DOMAIN) consulta fuentes supports.domain=true vía check_domain()
      - precheck local (ipaddress) => UNSUPPORTED+BOGON para no-global
      - precheck Team Cymru (opcional) sobre IPs globales => UNSUPPORTED+BOGON si listada
      - ejecuta fuentes concurrentemente solo para IPs globales no-listadas
        * y SOLO para fuentes que soporten esa IP (evita findings UNSUPPORTED por v4/v6)

    Parámetros:
      - runtime_auth_key: si se proporciona, se usa como Auth-Key para APIs que lo requieran.
      - public_only: si True, se omiten por completo las fuentes que requieran API key (según YAML).
    """
    cfg = load_config(config_path)
    target = build_target(raw_input, cfg)
    res = Result(target=target)

    sources = build_sources(cfg)

    if public_only:
        omitted = [s.cfg.source_id for s in sources if _source_requires_auth(s.cfg)]
        sources = [s for s in sources if not _source_requires_auth(s.cfg)]
        if omitted:
            res.notes.append(
                "Modo público: se omitieron fuentes que requieren API key: " + ", ".join(sorted(omitted))
            )

    domain_value: str | None = target.normalized if target.target_type == TargetType.DOMAIN else None

    analysis_ips: list[str] = []
    if target.ips:
        for ip in target.ips:
            try:
                is_public, reason = classify_ip(ip)
            except ValueError:
                res.findings.append(
                    Finding(
                        source_id=LOCAL_PRECHECK_ID,
                        source_name=LOCAL_PRECHECK_NAME,
                        ip=ip,
                        status=FindingStatus.ERROR,
                        finding_type=FindingType.UNKNOWN,
                        observations="IP inválida (no parseable).",
                        checked_at=now_utc(),
                        raw={"reason": "invalid_ip"},
                    )
                )
                continue

            if not is_public:
                res.findings.append(
                    Finding(
                        source_id=LOCAL_PRECHECK_ID,
                        source_name=LOCAL_PRECHECK_NAME,
                        ip=ip,
                        status=FindingStatus.UNSUPPORTED,
                        finding_type=FindingType.BOGON,
                        observations=reason,
                        checked_at=now_utc(),
                        raw={"reason": "non_global"},
                    )
                )
            else:
                analysis_ips.append(ip)

    pc = cfg.precheck_bogon_dns
    if analysis_ips and pc is not None and pc.enabled:
        kept: list[str] = []
        for ip in analysis_ips:
            f = run_bogon_precheck(cfg, ip)
            if f is not None:
                res.findings.append(f)

                if f.status == FindingStatus.UNSUPPORTED and pc.stop_on_hit:
                    continue

            kept.append(ip)

        analysis_ips = kept

    futures = []
    with ThreadPoolExecutor(max_workers=cfg.globals_cfg.concurrency.max_workers) as ex:
        for src in sources:
            auth_key = _auth_key_for_source(src.cfg, runtime_auth_key=runtime_auth_key)
            ctx = SourceContext(timeout_s=src.timeout_s, auth_key=auth_key)

            if domain_value is not None and src.supports_domain_value(domain_value):
                futures.append(ex.submit(src.check_domain, domain_value, ctx))

            for ip in analysis_ips:
                if not src.supports_ip(ip):
                    continue
                futures.append(ex.submit(src.check_ip, ip, ctx))

        for fut in as_completed(futures):
            try:
                res.findings.append(fut.result())
            except Exception as e:
                res.notes.append(f"Error inesperado recogiendo resultado de una fuente: {type(e).__name__}: {e}")

    if not target.ips:
        res.notes.append("No hay IPs para analizar (solo se consultaron fuentes por dominio si aplicaba).")
    elif not analysis_ips:
        res.notes.append(
            "No hay IPs globales/públicas para consultar en fuentes OSINT (solo se consultaron fuentes por dominio si aplicaba)."
        )

    apply_score(res, cfg, add_note=False)
    res.finalize()
    return res
