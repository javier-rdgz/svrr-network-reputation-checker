# SVRR/sources/api_threatfox.py

"""
Fuente API: abuse.ch ThreatFox.

Consulta la API de ThreatFox para IP/host, usando Auth-Key si está configurada.
Normaliza la respuesta y genera Findings con contexto (threat_type, confidence, fechas y enlace).
"""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass
from typing import Any
from urllib import error as urlerror
from urllib import parse as urlparse
from urllib import request as urlrequest

from SVRR.core.config_loader import SourceConfig
from SVRR.core.models import Finding, FindingStatus
from SVRR.core.utils import truncate
from SVRR.sources.base_source import BaseSource, SourceContext


@dataclass(frozen=True)
class _ThreatFoxItem:
    """Subset normalizado de un IOC de ThreatFox."""
    ioc_id: str | None
    ioc: str | None
    ioc_type: str | None
    threat_type: str | None
    threat_type_desc: str | None
    malware: str | None
    malware_printable: str | None
    malware_alias: str | None
    confidence_level: int | None
    first_seen: str | None
    last_seen: str | None
    reporter: str | None
    reference: str | None
    tags: list[str]


def _render_template(obj: Any, *, ip: str) -> Any:
    """Sustituye placeholders del tipo '{ip}' en plantillas dict/list/str."""
    if obj is None:
        return None
    if isinstance(obj, str):
        try:
            return obj.format(ip=ip)
        except Exception:
            return obj
    if isinstance(obj, dict):
        return {k: _render_template(v, ip=ip) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_render_template(v, ip=ip) for v in obj]
    return obj


def _safe_int(x: Any) -> int | None:
    """
    Convierte un valor a int de forma segura; si falla, devuelve None o default.
    """

    try:
        if x is None:
            return None
        return int(x)
    except Exception:
        return None


def _coerce_list(x: Any) -> list[str]:
    """
    Asegura que un campo sea lista (si viene como escalar, lo envuelve; si es None, devuelve
    []).
    """

    if not x:
        return []
    if isinstance(x, list):
        return [str(v) for v in x if v is not None]
    return [str(x)]


def _normalize_items(data: Any) -> list[_ThreatFoxItem]:
    """
    Normaliza la lista de items devueltos por ThreatFox a una estructura consistente.
    """

    if not isinstance(data, list):
        return []

    out: list[_ThreatFoxItem] = []
    for it in data:
        if not isinstance(it, dict):
            continue
        out.append(
            _ThreatFoxItem(
                ioc_id=str(it.get("id")) if it.get("id") is not None else None,
                ioc=str(it.get("ioc")) if it.get("ioc") is not None else None,
                ioc_type=str(it.get("ioc_type")) if it.get("ioc_type") is not None else None,
                threat_type=str(it.get("threat_type")) if it.get("threat_type") is not None else None,
                threat_type_desc=str(it.get("threat_type_desc")) if it.get("threat_type_desc") is not None else None,
                malware=str(it.get("malware")) if it.get("malware") is not None else None,
                malware_printable=str(it.get("malware_printable")) if it.get("malware_printable") is not None else None,
                malware_alias=str(it.get("malware_alias")) if it.get("malware_alias") is not None else None,
                confidence_level=_safe_int(it.get("confidence_level")),
                first_seen=str(it.get("first_seen")) if it.get("first_seen") is not None else None,
                last_seen=str(it.get("last_seen")) if it.get("last_seen") is not None else None,
                reporter=str(it.get("reporter")) if it.get("reporter") is not None else None,
                reference=str(it.get("reference")) if it.get("reference") is not None else None,
                tags=_coerce_list(it.get("tags")),
            )
        )
    return out


def _build_observations(ip: str, items: list[_ThreatFoxItem]) -> str:
    """
    Construye un string de observaciones (campos relevantes + enlace) para el Finding.
    """

    malware = sorted({i.malware_printable or i.malware for i in items if (i.malware_printable or i.malware)})
    threat_types = sorted({i.threat_type for i in items if i.threat_type})
    confs = [i.confidence_level for i in items if i.confidence_level is not None]
    conf_part = f"Confianza: {min(confs)}–{max(confs)}" if confs else None

    example = items[0].ioc if items and items[0].ioc else None
    first_seen = items[0].first_seen if items and items[0].first_seen else None
    ref = items[0].reference if items and items[0].reference else None

    parts: list[str] = []
    if malware:
        parts.append("Malware: " + ", ".join(malware[:5]) + ("…" if len(malware) > 5 else ""))
    if threat_types:
        parts.append("Threat types: " + ", ".join(threat_types[:5]) + ("…" if len(threat_types) > 5 else ""))
    if conf_part:
        parts.append(conf_part)
    if first_seen:
        parts.append(f"First seen: {first_seen}")
    if example:
        parts.append(f"Ejemplo IOC: {example}")
    if ref:
        parts.append(f"Referencia: {ref}")

    ui = f"https://threatfox.abuse.ch/browse.php?search={urlparse.quote('ioc:' + ip)}"
    parts.append(f"Ver en ThreatFox: {ui}")
    return "; ".join(parts)


class ThreatFoxAPISource(BaseSource):
    """ThreatFox (abuse.ch) — lookup de IOC por IP usando la API v1."""

    def __init__(self, cfg: SourceConfig):
        super().__init__(cfg)

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:

        if self.cfg.auth and getattr(self.cfg.auth, "enabled", True):
            if not ctx.auth_key:
                env = self.cfg.auth.env or "ABUSECH_AUTH_KEY"
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.SKIPPED,
                    observations=f"Falta la variable de entorno {env} (Auth-Key).",
                )

        base_url = (self.cfg.base_url or "").rstrip("/")
        endpoint = (self.cfg.endpoint or "").lstrip("/")
        if not base_url:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations="Config inválida: falta base_url para la API.",
            )
        url = f"{base_url}/{endpoint}" if endpoint else base_url

        req_cfg = self.cfg.request
        mode = (req_cfg.mode if req_cfg else "json_body")
        body_tpl = (req_cfg.body_template if req_cfg else None)
        headers_cfg = (req_cfg.headers if req_cfg else None) or {}

        if mode not in {"json_body", "form"}:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations=f"Config inválida: request.mode '{mode}' no soportado.",
            )

        payload = _render_template(body_tpl, ip=ip) if body_tpl is not None else {}

        if mode == "json_body":
            data_bytes = json.dumps(payload).encode("utf-8")
            content_type = "application/json"
        else:
            if not isinstance(payload, dict):
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.ERROR,
                    observations="Config inválida: body_template debe ser dict cuando mode=form.",
                )
            data_bytes = urlparse.urlencode(payload).encode("utf-8")
            content_type = "application/x-www-form-urlencoded"

        req_headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": content_type,
            "User-Agent": "SVRR/0.1",
        }
        for k, v in headers_cfg.items():
            if v is None:
                continue
            req_headers[str(k)] = str(v)

        if self.cfg.auth and self.cfg.auth.enabled and ctx.auth_key:
            hdr = self.cfg.auth.header or "Auth-Key"
            req_headers[hdr] = ctx.auth_key

        method = (self.cfg.method or "POST").upper()
        req = urlrequest.Request(url, data=data_bytes, headers=req_headers, method=method)

        timeout = float(ctx.timeout_s)

        try:
            with urlrequest.urlopen(req, timeout=timeout) as resp:
                raw_bytes = resp.read()
                text = raw_bytes.decode("utf-8", "replace")

            try:
                j = json.loads(text)
            except Exception:
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.ERROR,
                    observations="Respuesta no-JSON desde ThreatFox.",
                    raw={"http_body": truncate(text, 3000)},
                )

            qstatus = str(j.get("query_status")) if j.get("query_status") is not None else None
            if qstatus in {"no_results", "no_result", "no_data"}:
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.CLEAN,
                    observations=f"ThreatFox: {qstatus}",
                    raw={"query_status": qstatus},
                )

            if qstatus != "ok":
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.ERROR,
                    observations=f"ThreatFox devolvió query_status='{qstatus}'.",
                    raw={"query_status": qstatus, "response": j},
                )

            items = _normalize_items(j.get("data"))
            if not items:
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.CLEAN,
                    observations="ThreatFox: ok pero sin coincidencias.",
                    raw={"query_status": qstatus},
                )

            obs = _build_observations(ip, items)
            evidence = f"{len(items)} IOC(s)"

            raw_items = [items[i].__dict__ for i in range(min(3, len(items)))]
            raw = {"query_status": qstatus, "count": len(items), "items": raw_items}

            return self.make_finding(
                ip=ip,
                status=FindingStatus.HIT,
                evidence=evidence,
                observations=obs,
                raw=raw,
            )

        except urlerror.HTTPError as e:
            body = None
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = None
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations=f"HTTPError {e.code} desde ThreatFox.",
                raw={"http_status": e.code, "body": truncate(body, 2000)},
            )
        except urlerror.URLError as e:
            if isinstance(getattr(e, "reason", None), socket.timeout):
                raise TimeoutError(f"Timeout tras {timeout:.2f}s")
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations=f"URLError consultando ThreatFox: {e}",
            )
        except socket.timeout:
            raise TimeoutError(f"Timeout tras {timeout:.2f}s")