# SVRR/core/config_loader.py

"""
Carga y validación de configuración (sources.yml).

Este módulo define las dataclasses de configuración y proporciona funciones de parsing
robusto de YAML. Su objetivo es convertir el archivo sources.yml en estructuras tipadas
que el motor pueda consumir con seguridad.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import yaml

from .models import FindingType


class ConfigError(ValueError):
    """Error de configuración (YAML inválido o incompleto)."""


@dataclass(frozen=True)
class ConcurrencyConfig:
    """
    Define parámetros de concurrencia del motor (número máximo de workers).
    """

    max_workers: int = 12


@dataclass(frozen=True)
class DNSGlobalConfig:
    """
    Define parámetros globales de DNS (timeout y consulta TXT por defecto).
    """

    timeout_s: float = 2.0
    query_txt_by_default: bool = True


@dataclass(frozen=True)
class HTTPGlobalConfig:
    """
    Define parámetros globales de HTTP (timeout para llamadas a APIs/feeds).
    """

    timeout_s: float = 8.0


@dataclass(frozen=True)
class CacheGlobalConfig:
    """
    Define parámetros globales de caché (habilitar y TTL).
    """

    enabled: bool = True
    ttl_s: int = 3600


@dataclass(frozen=True)
class GlobalsConfig:
    """
    Agrupa configuración global del sistema (IPv4/IPv6, concurrencia, DNS/HTTP y caché).
    """

    allow_private_ips: bool = False
    enable_ipv4: bool = True
    enable_ipv6: bool = True
    concurrency: ConcurrencyConfig = ConcurrencyConfig()
    dns: DNSGlobalConfig = DNSGlobalConfig()
    http: HTTPGlobalConfig = HTTPGlobalConfig()
    cache: CacheGlobalConfig = CacheGlobalConfig()


@dataclass(frozen=True)
class BogonDNSPrecheckConfig:
    """
    Configura el precheck de bogons vía DNS (Team Cymru): zonas, timeouts y política
    stop_on_hit.
    """

    enabled: bool
    check_id: str
    name: str
    zones_ipv4: str
    zones_ipv6: str
    listed_a_values: tuple[str, ...] = ("127.0.0.2",)
    query_txt: bool = True
    timeout_s: float = 1.5
    stop_on_hit: bool = True
    weight: float = 20.0
    finding_type: FindingType = FindingType.BOGON


@dataclass(frozen=True)
class DNSBLQueryConfig:
    """
    Configura la consulta DNSBL (tipo de registro, TXT y criterios de HIT por valores A).
    """

    record: str = "A"
    query_txt: bool = True
    hit_if_any_a: bool = True
    hit_a_values: tuple[str, ...] = ()  


@dataclass(frozen=True)
class SupportsConfig:
    """
    Indica qué tipos de target soporta una fuente (ipv4/ipv6/dominio).
    """

    ipv4: bool = True
    ipv6: bool = True
    domain: bool = False


@dataclass(frozen=True)
class RateLimitConfig:
    """
    Configura límites de peticiones para una fuente (requests/min).
    """

    max_requests_per_minute: int = 60


@dataclass(frozen=True)
class APIAuthConfig:
    """
    Configura autenticación de una API (cabecera, env var y habilitación).
    """

    enabled: bool = True
    header: str = "Auth-Key"
    env: str = "ABUSECH_AUTH_KEY"


@dataclass(frozen=True)
class APIRequestConfig:
    """
    Configura el formato de request HTTP (modo, plantilla de body, form_field y headers).
    """

    mode: str  
    body_template: Mapping[str, Any] | None = None
    form_field: str | None = None
    headers: Mapping[str, str] | None = None


@dataclass(frozen=True)
class ParseConfig:
    """
    Configura reglas de parsing para feeds/listas (paths y campos relevantes).
    """

    mode: str
    list_path: str | None = None
    ip_field: str | None = None
    evidence_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceConfig:
    """
    Describe una fuente individual cargada desde YAML (tipo, soporte, pesos y parámetros
    específicos).
    """

    source_id: str
    kind: str  
    enabled: bool
    name: str
    timeout_s: float
    weight: float
    supports: SupportsConfig
    finding_type: FindingType

    zone: str | None = None
    query: DNSBLQueryConfig | None = None

    base_url: str | None = None
    endpoint: str | None = None
    method: str | None = None
    auth: APIAuthConfig | None = None
    rate_limit: RateLimitConfig | None = None
    request: APIRequestConfig | None = None
    role: str | None = None

    url: str | None = None
    feed_format: str | None = None
    refresh_interval_s: int | None = None
    parse: ParseConfig | None = None


@dataclass(frozen=True)
class LoadedConfig:
    """
    Contenedor final de configuración cargada: versión, globals, prechecks y lista de
    fuentes.
    """

    version: int
    globals_cfg: GlobalsConfig
    precheck_bogon_dns: BogonDNSPrecheckConfig | None
    sources: tuple[SourceConfig, ...]


def _as_mapping(x: Any, *, where: str) -> Mapping[str, Any]:
    """
    Valida que un nodo YAML sea un mapping/dict y lo devuelve tipado; si no, lanza
    ConfigError.
    """

    if not isinstance(x, Mapping):
        raise ConfigError(f"{where} debe ser un mapa/dict en YAML.")
    return x


def _get_str(m: Mapping[str, Any], key: str, *, where: str, required: bool = False) -> str | None:
    """
    Obtiene un valor string de un mapping YAML, con validación de tipo y opción required.
    """

    v = m.get(key)
    if v is None:
        if required:
            raise ConfigError(f"Falta '{key}' en {where}.")
        return None
    if not isinstance(v, str):
        raise ConfigError(f"'{key}' en {where} debe ser string.")
    return v


def _get_bool(m: Mapping[str, Any], key: str, *, where: str, default: bool | None = None) -> bool:
    """
    Obtiene un valor boolean de un mapping YAML, aplicando default o lanzando error si
    falta.
    """

    if key not in m:
        if default is None:
            raise ConfigError(f"Falta '{key}' en {where}.")
        return default
    v = m.get(key)
    if not isinstance(v, bool):
        raise ConfigError(f"'{key}' en {where} debe ser boolean (true/false).")
    return v


def _get_int(m: Mapping[str, Any], key: str, *, where: str, default: int | None = None) -> int:
    """
    Obtiene un valor entero de un mapping YAML, aplicando default o lanzando error si falta.
    """

    if key not in m:
        if default is None:
            raise ConfigError(f"Falta '{key}' en {where}.")
        return default
    v = m.get(key)
    if not isinstance(v, int):
        raise ConfigError(f"'{key}' en {where} debe ser int.")
    return v


def _get_float(m: Mapping[str, Any], key: str, *, where: str, default: float | None = None) -> float:
    """
    Obtiene un valor numérico (int/float) y lo convierte a float, aplicando default si
    procede.
    """

    if key not in m:
        if default is None:
            raise ConfigError(f"Falta '{key}' en {where}.")
        return default
    v = m.get(key)
    if not isinstance(v, (int, float)):
        raise ConfigError(f"'{key}' en {where} debe ser número (int/float).")
    return float(v)


def _to_tuple_str_list(x: Any, *, where: str) -> tuple[str, ...]:
    """
    Convierte una lista YAML de strings en una tupla inmutable de strings.
    """

    if x is None:
        return ()
    if not isinstance(x, list) or not all(isinstance(i, str) for i in x):
        raise ConfigError(f"{where} debe ser una lista de strings.")
    return tuple(x)


def _parse_finding_type(value: Any, *, where: str) -> FindingType:
    """
    Convierte el string YAML finding_type en el Enum FindingType, validando valores
    soportados.
    """

    if not isinstance(value, str):
        raise ConfigError(f"finding_type en {where} debe ser string.")
    for ft in FindingType:
        if ft.value == value:
            return ft
    allowed = [ft.value for ft in FindingType]
    raise ConfigError(f"finding_type='{value}' en {where} no es válido. Valores permitidos: {allowed}")


def default_sources_path() -> Path:
    """
    Devuelve la ruta por defecto a SVRR/config/sources.yml
    (relativa al archivo actual: SVRR/core/config_loader.py).
    """
    return Path(__file__).resolve().parents[1] / "config" / "sources.yml"


def load_config(path: str | Path | None = None) -> LoadedConfig:
    """
    Carga y valida sources.yml y devuelve una config lista para usar por engine.
    """
    cfg_path = Path(path) if path else default_sources_path()
    if not cfg_path.exists():
        raise ConfigError(f"No existe el archivo YAML: {cfg_path}")

    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except Exception as e:
        raise ConfigError(f"No se pudo leer/parsear YAML ({cfg_path}): {e}") from e

    root = _as_mapping(raw, where="raíz del YAML")

    version = _get_int(root, "version", where="raíz del YAML", default=1)
    if version != 1:
        raise ConfigError(f"Versión de config no soportada: version={version} (solo 1).")

    g_raw = _as_mapping(root.get("globals", {}), where="globals")
    allow_private_ips = _get_bool(g_raw, "allow_private_ips", where="globals", default=False)
    enable_ipv4 = _get_bool(g_raw, "enable_ipv4", where="globals", default=True)
    enable_ipv6 = _get_bool(g_raw, "enable_ipv6", where="globals", default=True)

    c_raw = _as_mapping(g_raw.get("concurrency", {}), where="globals.concurrency")
    max_workers = _get_int(c_raw, "max_workers", where="globals.concurrency", default=12)

    dns_raw = _as_mapping(g_raw.get("dns", {}), where="globals.dns")
    dns_timeout = _get_float(dns_raw, "timeout_s", where="globals.dns", default=2.0)
    query_txt_by_default = _get_bool(dns_raw, "query_txt_by_default", where="globals.dns", default=True)

    http_raw = _as_mapping(g_raw.get("http", {}), where="globals.http")
    http_timeout = _get_float(http_raw, "timeout_s", where="globals.http", default=8.0)

    cache_raw = _as_mapping(g_raw.get("cache", {}), where="globals.cache")
    cache_enabled = _get_bool(cache_raw, "enabled", where="globals.cache", default=True)
    cache_ttl = _get_int(cache_raw, "ttl_s", where="globals.cache", default=3600)

    globals_cfg = GlobalsConfig(
        allow_private_ips=allow_private_ips,
        enable_ipv4=enable_ipv4,
        enable_ipv6=enable_ipv6,
        concurrency=ConcurrencyConfig(max_workers=max_workers),
        dns=DNSGlobalConfig(timeout_s=dns_timeout, query_txt_by_default=query_txt_by_default),
        http=HTTPGlobalConfig(timeout_s=http_timeout),
        cache=CacheGlobalConfig(enabled=cache_enabled, ttl_s=cache_ttl),
    )

    precheck_cfg: BogonDNSPrecheckConfig | None = None
    pre_raw = root.get("precheck")
    if pre_raw is not None:
        pre = _as_mapping(pre_raw, where="precheck")
        bog_raw = pre.get("bogon_dns")
        if bog_raw is not None:
            b = _as_mapping(bog_raw, where="precheck.bogon_dns")
            enabled = _get_bool(b, "enabled", where="precheck.bogon_dns", default=True)
            if enabled:
                zones = _as_mapping(b.get("zones", {}), where="precheck.bogon_dns.zones")
                z4 = _get_str(zones, "ipv4", where="precheck.bogon_dns.zones", required=True)
                z6 = _get_str(zones, "ipv6", where="precheck.bogon_dns.zones", required=True)

                precheck_cfg = BogonDNSPrecheckConfig(
                    enabled=True,
                    check_id=_get_str(b, "check_id", where="precheck.bogon_dns", required=True),
                    name=_get_str(b, "name", where="precheck.bogon_dns", required=True),
                    zones_ipv4=z4,
                    zones_ipv6=z6,
                    listed_a_values=_to_tuple_str_list(b.get("listed_a_values"), where="precheck.bogon_dns.listed_a_values") or ("127.0.0.2",),
                    query_txt=_get_bool(b, "query_txt", where="precheck.bogon_dns", default=True),
                    timeout_s=_get_float(b, "timeout_s", where="precheck.bogon_dns", default=1.5),
                    stop_on_hit=_get_bool(b, "stop_on_hit", where="precheck.bogon_dns", default=True),
                    weight=_get_float(b, "weight", where="precheck.bogon_dns", default=20.0),
                    finding_type=_parse_finding_type(b.get("finding_type", "bogon"), where="precheck.bogon_dns"),
                )

    sources_raw = _as_mapping(root.get("sources", {}), where="sources")
    out_sources: list[SourceConfig] = []

    for source_id, cfg_any in sources_raw.items():
        where = f"sources.{source_id}"
        cfg = _as_mapping(cfg_any, where=where)

        enabled = _get_bool(cfg, "enabled", where=where, default=True)
        kind = _get_str(cfg, "kind", where=where, required=True)
        name = _get_str(cfg, "name", where=where, required=True)
        weight = _get_float(cfg, "weight", where=where, default=1.0)
        if kind == "dnsbl":
            timeout_s = _get_float(cfg, "timeout_s", where=where, default=globals_cfg.dns.timeout_s)
        elif kind == "api":
            timeout_s = _get_float(cfg, "timeout_s", where=where, default=globals_cfg.http.timeout_s)
        elif kind == "feed":
            timeout_s = _get_float(cfg, "timeout_s", where=where, default=globals_cfg.http.timeout_s + 2.0)
        else:
            raise ConfigError(f"{where}.kind inválido: '{kind}' (esperado: dnsbl/api/feed)")

        supports_raw = _as_mapping(cfg.get("supports", {}), where=f"{where}.supports")
        supports = SupportsConfig(
            ipv4=_get_bool(supports_raw, "ipv4", where=f"{where}.supports", default=True),
            ipv6=_get_bool(supports_raw, "ipv6", where=f"{where}.supports", default=True),
            domain=_get_bool(supports_raw, "domain", where=f"{where}.supports", default=False),
        )

        finding_type = _parse_finding_type(cfg.get("finding_type", FindingType.UNKNOWN.value), where=where)
        role = _get_str(cfg, "role", where=where, required=False)

        sc = SourceConfig(
            source_id=str(source_id),
            kind=kind,
            enabled=enabled,
            name=name or str(source_id),
            timeout_s=timeout_s,
            weight=weight,
            supports=supports,
            finding_type=finding_type,
            role=role,
        )

        if kind == "dnsbl":
            zone = _get_str(cfg, "zone", where=where, required=True)
            q_raw = _as_mapping(cfg.get("query", {}), where=f"{where}.query")

            query_txt = _get_bool(q_raw, "query_txt", where=f"{where}.query", default=globals_cfg.dns.query_txt_by_default)
            hit_if_any_a = _get_bool(q_raw, "hit_if_any_a", where=f"{where}.query", default=True)
            hit_a_values = _to_tuple_str_list(q_raw.get("hit_a_values"), where=f"{where}.query.hit_a_values")

            query = DNSBLQueryConfig(
                record=_get_str(q_raw, "record", where=f"{where}.query", required=False) or "A",
                query_txt=query_txt,
                hit_if_any_a=hit_if_any_a,
                hit_a_values=hit_a_values,
            )

            sc = SourceConfig(**{**sc.__dict__, "zone": zone, "query": query})

        elif kind == "api":
            base_url = _get_str(cfg, "base_url", where=where, required=True)
            endpoint = _get_str(cfg, "endpoint", where=where, required=True)
            method = (_get_str(cfg, "method", where=where, required=False) or "POST").upper()

            auth: APIAuthConfig | None = None
            if "auth" in cfg and cfg.get("auth") is not None:
                auth_raw = _as_mapping(cfg.get("auth"), where=f"{where}.auth")
                auth = APIAuthConfig(
                    enabled=_get_bool(auth_raw, "enabled", where=f"{where}.auth", default=True),
                    header=_get_str(auth_raw, "header", where=f"{where}.auth", required=False) or "Auth-Key",
                    env=_get_str(auth_raw, "env", where=f"{where}.auth", required=False) or "ABUSECH_AUTH_KEY",
                )

            rl_raw = _as_mapping(cfg.get("rate_limit", {}), where=f"{where}.rate_limit")
            rate_limit = RateLimitConfig(
                max_requests_per_minute=_get_int(rl_raw, "max_requests_per_minute", where=f"{where}.rate_limit", default=60)
            )

            req_raw = _as_mapping(cfg.get("request", {}), where=f"{where}.request")
            mode = _get_str(req_raw, "mode", where=f"{where}.request", required=True)
            if mode not in ("json_body", "form"):
                raise ConfigError(f"{where}.request.mode debe ser 'json_body' o 'form'.")

            headers: Mapping[str, str] | None = None
            if "headers" in req_raw and req_raw.get("headers") is not None:
                hdr_any = _as_mapping(req_raw.get("headers"), where=f"{where}.request.headers")
                headers = {str(k): str(v) for k, v in hdr_any.items() if v is not None}

            body_template = None
            form_field = None
            if mode == "json_body":
                bt = req_raw.get("body_template")
                body_template = _as_mapping(bt, where=f"{where}.request.body_template") if bt is not None else None
            else:
                form_field = _get_str(req_raw, "form_field", where=f"{where}.request", required=True)

            request_cfg = APIRequestConfig(mode=mode, body_template=body_template, form_field=form_field, headers=headers)

            sc = SourceConfig(
                **{
                    **sc.__dict__,
                    "base_url": base_url,
                    "endpoint": endpoint,
                    "method": method,
                    "auth": auth,
                    "rate_limit": rate_limit,
                    "request": request_cfg,
                }
            )

        elif kind == "feed":
            url = _get_str(cfg, "url", where=where, required=True)
            fmt = _get_str(cfg, "feed_format", where=where, required=True)
            refresh = _get_int(cfg, "refresh_interval_s", where=where, default=86400)

            parse_raw = _as_mapping(cfg.get("parse", {}), where=f"{where}.parse")
            parse_mode = _get_str(parse_raw, "mode", where=f"{where}.parse", required=True)

            parse_cfg = ParseConfig(
                mode=parse_mode,
                list_path=_get_str(parse_raw, "list_path", where=f"{where}.parse", required=False),
                ip_field=_get_str(parse_raw, "ip_field", where=f"{where}.parse", required=False),
                evidence_fields=_to_tuple_str_list(parse_raw.get("evidence_fields"), where=f"{where}.parse.evidence_fields"),
            )

            sc = SourceConfig(
                **{
                    **sc.__dict__,
                    "url": url,
                    "feed_format": fmt,
                    "refresh_interval_s": refresh,
                    "parse": parse_cfg,
                }
            )

        if enabled:
            out_sources.append(sc)

    return LoadedConfig(
        version=version,
        globals_cfg=globals_cfg,
        precheck_bogon_dns=precheck_cfg,
        sources=tuple(out_sources),
    )


if __name__ == "__main__":
    cfg = load_config()
    print("Version:", cfg.version)
    print("Globals:", cfg.globals_cfg)
    print("Precheck bogon:", cfg.precheck_bogon_dns)
    print("Sources enabled:", [s.source_id for s in cfg.sources])