# SVRR/sources/api_hunting_fplist.py

"""
Fuente API: abuse.ch Hunting FPLIST (whitelist inteligente).

Consulta la FPLIST para detectar falsos positivos conocidos (dominio, URL o IP).
Un HIT en esta fuente significa 'whitelist' y se usa posteriormente para reducir/neutralizar score.
Incluye parsing robusto ante respuestas con banner no-JSON.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .base_source import BaseSource, SourceConfigError, SourceRuntimeError, SourceContext
from ..core.config_loader import SourceConfig
from ..core.models import Finding, FindingStatus
from ..core.utils import truncate


def _join_url(base_url: str, endpoint: str) -> str:
    """
    Compone base_url y endpoint en una URL final evitando dobles barras.
    """

    return f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"


def _make_ssl_context() -> ssl.SSLContext:
    """
    Crea un SSLContext con un CA bundle fiable.
    Prioridad:
      1) SVRR_CA_BUNDLE (ruta a .pem) si existe
      2) certifi (bundle actualizado)
      3) contexto por defecto
    """
    ca_path = os.environ.get("SVRR_CA_BUNDLE")
    if ca_path and Path(ca_path).exists():
        return ssl.create_default_context(cafile=ca_path)

    try:
        import certifi  

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()




_KEY_NORM_RE = re.compile(r"[^a-z0-9]+")


def _norm_key(k: str) -> str:
    """
    Normaliza claves tipo:
      "Entry Value" -> "entry_value"
      "Removal date (UTC)" -> "removal_date_utc"
    """
    s = (k or "").strip().lower()
    s = _KEY_NORM_RE.sub("_", s).strip("_")
    return s


def _norm_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """
    Normaliza un entry (dict) devuelto por la API para homogeneizar claves y tipos.
    """

    out: dict[str, Any] = {}
    for k, v in entry.items():
        out[_norm_key(str(k))] = v
    return out


def _get_any(entry: Mapping[str, Any], *keys: str) -> Any:
    """
    Obtiene un campo buscando:
      1) clave literal
      2) clave normalizada (Entry Value -> entry_value)
    """
    for k in keys:
        if k in entry:
            return entry.get(k)
    ne = _norm_entry(entry)
    for k in keys:
        nk = _norm_key(k)
        if nk in ne:
            return ne.get(nk)
    return None




def _strip_comment_banner(text: str) -> str:
    """
    Quita líneas iniciales vacías o que empiecen por '#'.
    (El dump de abuse.ch suele venir con cabecera comentada).
    """
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("#"):
            i += 1
            continue
        break
    return "\n".join(lines[i:])


def _parse_csv_dump(text: str) -> list[Mapping[str, Any]]:
    """
    Parsea un dump CSV de FPLIST y devuelve una lista de entries normalizados.
    """

    clean = _strip_comment_banner(text)
    f = io.StringIO(clean)
    reader = csv.DictReader(f)
    out: list[Mapping[str, Any]] = []
    for row in reader:
        if not row:
            continue

        if not any((str(v).strip() if v is not None else "") for v in row.values()):
            continue
        out.append(dict(row))
    return out


def _extract_entries_from_json_obj(obj: Any) -> list[Mapping[str, Any]]:
    """
    Algunos endpoints devuelven:
      - lista directa de dicts
      - {"query_status": "...", "data": [ ... ]}
      - {"data": "...dump como string..."}   <-- lo trata aparte
    """
    if obj is None:
        return []

    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, Mapping)]

    if isinstance(obj, dict):

        for key in ("data", "fplist", "false_positives", "entries", "results"):
            v = obj.get(key)
            if isinstance(v, list):
                return [x for x in v if isinstance(x, Mapping)]


        for v in obj.values():
            if isinstance(v, list) and v and all(isinstance(x, Mapping) for x in v):
                return list(v) 


        kset = {_norm_key(str(k)) for k in obj.keys()}
        if {"entry_value", "entry_type"}.intersection(kset) or "platform" in kset:
            return [obj]
    
        if obj and all(isinstance(v, Mapping) for v in obj.values()):
            values = []
            for entry_id, v in obj.items():
                if not isinstance(v, Mapping):
                    continue
                d = dict(v)

                d.setdefault("entry_id", str(entry_id))
                values.append(d)


            if values:
                sample_keys = {_norm_key(str(k)) for k in values[0].keys()}
                if {"entry_value", "entry_type", "platform"}.intersection(sample_keys):
                    return values

    return []


def _parse_json_dump(text: str) -> list[Mapping[str, Any]]:
    """
    Parsea un dump JSON de FPLIST y devuelve una lista de entries normalizados.
    """

    clean = _strip_comment_banner(text)
    obj = json.loads(clean)


    if isinstance(obj, dict):
        qs = obj.get("query_status")
        if qs is not None and str(qs) != "ok":

            msg = obj.get("message") or obj.get("status") or ""
            raise SourceRuntimeError(f"FPLIST: query_status={qs} {truncate(str(msg), 120)}".strip())


        data = obj.get("data")
        if isinstance(data, str) and data.strip():

            inner = data.strip()
            inner_clean = _strip_comment_banner(inner)
            if inner_clean.lstrip().startswith(("{", "[")):
                return _parse_json_dump(inner_clean)
            return _parse_csv_dump(inner)

    return _extract_entries_from_json_obj(obj)


def _parse_fplist_response(text: str, expected_format: str) -> list[Mapping[str, Any]]:
    """
    Parsea la respuesta HTTP de FPLIST, tolerando banners/texto no-JSON antes del payload.
    """

    fmt = (expected_format or "json").strip().lower()


    if fmt == "csv":
        try:
            return _parse_csv_dump(text)
        except Exception:
            # fallback: JSON
            return _parse_json_dump(text)


    try:
        return _parse_json_dump(text)
    except Exception:

        return _parse_csv_dump(text)



_DEOBF_REPLACEMENTS = (
    ("hxxps://", "https://"),
    ("hxxp://", "http://"),
    ("http[:]//", "http://"),
    ("https[:]//", "https://"),
    ("[:]", ":"),
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
)


def _deobfuscate(s: str) -> str:
    """
    Normaliza indicadores comunes (p.ej. hxxp, [.] ) para facilitar matching.
    """

    out = s.strip()
    low = out.lower()
    for a, b in _DEOBF_REPLACEMENTS:
        if a in low:
            out = re.sub(re.escape(a), b, out, flags=re.IGNORECASE)
            low = out.lower()
    out = out.replace("[://]", "://")
    return out.strip()


def _looks_like_url(s: str) -> bool:
    """
    Determina si un string tiene forma de URL para aplicar extracción de host.
    """

    x = _deobfuscate(s).lower()
    return "://" in x or "/" in x


def _extract_host_from_url(url_s: str) -> str | None:
    """
    Extrae el host de una URL (sin esquema/ruta/query) para comparación con entries de
    dominio.
    """

    s = _deobfuscate(url_s)
    if not s:
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        p = urllib.parse.urlparse(s)
        if p.hostname:
            return _normalize_domain_for_match(p.hostname)
    except Exception:
        return None
    return None


def _normalize_domain_for_match(d: str) -> str:
    """
    Normaliza dominios para matching consistente (casefold y limpieza).
    """

    s = _deobfuscate(d).strip().lower()
    if not s:
        return ""

    if _looks_like_url(s):
        host = _extract_host_from_url(s)
        return host or ""

    if s.startswith("*."):
        s = s[2:]
    if s.endswith("."):
        s = s[:-1]
    if ":" in s and s.count(":") == 1:
        s = s.split(":", 1)[0]

    return s.strip(".")


def _www_variants(domain: str) -> tuple[str, ...]:
    """
    Genera variantes con/sin prefijo www para mejorar el matching de dominios.
    """

    d = _normalize_domain_for_match(domain)
    if not d:
        return (d,)
    if d.startswith("www."):
        return (d, d[4:])
    return (d, "www." + d)


def _match_domain(candidate: str, variant: str) -> bool:
    """
    Compara un dominio con posibles patrones del entry, aplicando normalización y variantes.
    """

    if not candidate or not variant:
        return False
    if candidate == variant:
        return True
    return candidate.endswith("." + variant)


def _entry_ioc_value(entry: Mapping[str, Any]) -> str | None:
    """
    Extrae el valor IOC principal del entry (dominio/url/ip/hash) para evidence.
    """

    v = _get_any(
        entry,
        "entry_value",
        "Entry Value",
        "ioc",
        "indicator",
        "value",
        "ioc_value",
        "ioc_data",
        "entry",
    )
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def _entry_type(entry: Mapping[str, Any]) -> str | None:
    """
    Obtiene el tipo lógico del entry (domain/url/ip/hash/...) para aplicar reglas de
    matching.
    """

    v = _get_any(entry, "entry_type", "Entry Type", "ioc_type", "type", "indicator_type")
    if v is None:
        return None
    s = str(v).strip().lower()
    return s if s else None


def _domain_matches_entry(domain: str, entry: Mapping[str, Any]) -> bool:
    """
    Determina si el dominio objetivo coincide con un entry de FPLIST.
    """

    val = _entry_ioc_value(entry)
    if not val:
        return False

    et = (_entry_type(entry) or "").lower()
    dom_variants = _www_variants(domain)

    if "url" in et or _looks_like_url(val):
        host = _extract_host_from_url(val)
        if not host:
            return False
        return any(_match_domain(host, dv) for dv in dom_variants if dv)

    if (not et) or any(x in et for x in ("domain", "host", "hostname", "fqdn")):
        cand = _normalize_domain_for_match(val)
        if not cand:
            return False
        return any(_match_domain(cand, dv) for dv in dom_variants if dv)

    return False


def _ip_matches_entry(ip: str, entry: Mapping[str, Any]) -> bool:
    """
    Determina si la IP objetivo coincide con un entry de FPLIST.
    """

    val = _entry_ioc_value(entry)
    if not val:
        return False

    v = _deobfuscate(val).strip()
    ip_l = ip.lower()
    v_l = v.lower()

    if v_l == ip_l:
        return True
    if v_l.startswith(ip_l + ":"):
        return True
    if v_l == f"ip:{ip_l}":
        return True

    return False


@dataclass(frozen=True)
class _FPlistCache:
    """
    Caché thread-safe para evitar descargas/parsing repetidos del dump de FPLIST.
    """

    fetched_at: float
    entries: tuple[Mapping[str, Any], ...]


class HuntingFPlistAPISource(BaseSource):
    """abuse.ch Hunting API — False Positive List (get_fplist)."""

    _cache_lock = threading.Lock()
    _cache: _FPlistCache | None = None

    def __init__(self, cfg: SourceConfig):
        super().__init__(cfg)

    def _validate_config(self) -> None:
        super()._validate_config()

        if self.cfg.kind != "api":
            raise SourceConfigError(f"{self.source_id}: kind debe ser 'api'.")

        if not self.cfg.base_url or not self.cfg.endpoint or not self.cfg.method:
            raise SourceConfigError(f"{self.source_id}: faltan base_url/endpoint/method en YAML.")

        if self.cfg.method.upper() != "POST":
            raise SourceConfigError(f"{self.source_id}: method debe ser POST (según Hunting API).")

        if self.cfg.request is None:
            raise SourceConfigError(f"{self.source_id}: falta bloque request en YAML.")

        if self.cfg.request.mode != "json_body":
            raise SourceConfigError(f"{self.source_id}: request.mode debe ser 'json_body'.")

        if self.cfg.request.body_template is None:
            raise SourceConfigError(f"{self.source_id}: request.body_template es obligatorio.")

        q = self.cfg.request.body_template.get("query") if isinstance(self.cfg.request.body_template, Mapping) else None
        if q is not None and str(q) != "get_fplist":
            raise SourceConfigError(f"{self.source_id}: body_template.query debe ser 'get_fplist'.")

    def _cache_ttl_s(self) -> int:

        return 600

    def _fetch_fplist_entries(self, *, ctx: SourceContext) -> tuple[Mapping[str, Any], ...]:
        auth_cfg = self.cfg.auth
        auth_enabled = getattr(auth_cfg, "enabled", True) if auth_cfg is not None else False

        if auth_cfg is not None and auth_enabled and not ctx.auth_key:
            raise SourceRuntimeError("Hunting FPLIST: falta Auth-Key (ENV no configurada o no cargada por el engine).")

        url = _join_url(self.cfg.base_url, self.cfg.endpoint)

        req_cfg = self.cfg.request
        body_tpl = req_cfg.body_template if req_cfg else None
        headers_cfg = (req_cfg.headers if req_cfg else None) or {}

        payload = body_tpl if body_tpl is not None else {"query": "get_fplist", "format": "json"}
        expected_format = str(payload.get("format", "json")).lower() if isinstance(payload, Mapping) else "json"

        data_bytes = json.dumps(payload).encode("utf-8")

        headers: dict[str, str] = {
            "User-Agent": ctx.user_agent,
            "Content-Type": "application/json",

            "Accept": "*/*",
        }
        for k, v in headers_cfg.items():
            if v is None:
                continue
            headers[str(k)] = str(v)

        if auth_cfg is not None and auth_enabled and ctx.auth_key:
            headers[auth_cfg.header] = ctx.auth_key

        req = urllib.request.Request(url=url, data=data_bytes, headers=headers, method="POST")

        try:
            ssl_ctx = _make_ssl_context()
            with urllib.request.urlopen(req, timeout=ctx.timeout_s, context=ssl_ctx) as resp:
                raw_bytes = resp.read()
                text = raw_bytes.decode("utf-8", errors="replace")

        except ssl.SSLCertVerificationError as e:
            raise SourceRuntimeError(
                "Hunting FPLIST: fallo de verificación SSL (CERTIFICATE_VERIFY_FAILED). "
                "Solución típica: instalar/actualizar certifi o configurar SVRR_CA_BUNDLE."
            ) from e

        except urllib.error.HTTPError as e:
            try:
                err_text = e.read().decode("utf-8", errors="replace")
            except Exception:
                err_text = ""
            raise SourceRuntimeError(f"HTTPError {e.code}: {truncate(err_text, 250)}") from e

        except urllib.error.URLError as e:
            msg = str(e.reason) if hasattr(e, "reason") else str(e)
            if "timed out" in msg.lower():
                raise TimeoutError("Hunting FPLIST: timeout en la petición.") from e
            raise SourceRuntimeError(f"URLError: {msg}") from e

        try:
            entries = _parse_fplist_response(text, expected_format=expected_format)
        except Exception as e:
            raise SourceRuntimeError(
                f"FPLIST: no se pudieron extraer entradas. Respuesta: {truncate(text, 250)}"
            ) from e

        if not entries:

            raise SourceRuntimeError(
                f"FPLIST: respuesta parseada pero sin entradas (format={expected_format}). "
                f"Snippet: {truncate(text, 180)}"
            )

        return tuple(entries)

    def _get_cached_entries(self, *, ctx: SourceContext) -> tuple[Mapping[str, Any], ...]:
        now = time.time()
        ttl = self._cache_ttl_s()

        cache = self.__class__._cache
        if cache is not None and (now - cache.fetched_at) <= ttl:
            return cache.entries

        with self.__class__._cache_lock:
            cache = self.__class__._cache
            if cache is not None and (now - cache.fetched_at) <= ttl:
                return cache.entries

            entries = self._fetch_fplist_entries(ctx=ctx)
            self.__class__._cache = _FPlistCache(fetched_at=now, entries=entries)
            return entries

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        auth_cfg = self.cfg.auth
        auth_enabled = getattr(auth_cfg, "enabled", True) if auth_cfg is not None else False
        if auth_cfg is not None and auth_enabled and not ctx.auth_key:
            env = auth_cfg.env or "ABUSECH_AUTH_KEY"
            return self.make_finding(
                ip=ip,
                status=FindingStatus.SKIPPED,
                observations=f"Hunting FPLIST: falta la variable de entorno {env} (Auth-Key).",
                raw={"reason": "missing_auth_key"},
                ctx=ctx,
            )

        entries = self._get_cached_entries(ctx=ctx)
        hits = [e for e in entries if _ip_matches_entry(ip, e)]

        if not hits:
            sample_val = _entry_ioc_value(entries[0]) if entries else None
            return self.make_finding(
                ip=ip,
                status=FindingStatus.CLEAN,
                observations=f"FPLIST: no listado (entradas={len(entries)})",
                raw={"fplist_count": len(entries), "sample_first_value": sample_val},
                ctx=ctx,
            )

        sample = hits[0]
        ioc = _entry_ioc_value(sample) or ip
        et = _entry_type(sample) or "unknown"
        platform = _get_any(sample, "platform", "Platform", "source", "dataset")
        reason = _get_any(sample, "reason", "comment", "description")
        removed = _get_any(sample, "removal_date", "Removal date (UTC)", "removed", "removed_at", "date")

        parts: list[str] = [f"FPLIST: LISTADO (falso positivo) — Tipo: {et}; Valor: {ioc}"]
        if platform:
            parts.append(f"Plataforma: {platform}")
        if removed:
            parts.append(f"Fecha: {removed}")
        if reason:
            parts.append(f"Motivo: {truncate(str(reason), 140)}")

        return self.make_finding(
            ip=ip,
            status=FindingStatus.HIT,
            observations="; ".join(parts),
            raw={"match": sample, "matches_count": len(hits), "fplist_count": len(entries)},
            ctx=ctx,
        )

    def _check_domain_impl(self, domain: str, ctx: SourceContext) -> Finding:
        auth_cfg = self.cfg.auth
        auth_enabled = getattr(auth_cfg, "enabled", True) if auth_cfg is not None else False
        if auth_cfg is not None and auth_enabled and not ctx.auth_key:
            env = auth_cfg.env or "ABUSECH_AUTH_KEY"
            return self.make_finding(
                ip=domain,
                status=FindingStatus.SKIPPED,
                observations=f"Hunting FPLIST: falta la variable de entorno {env} (Auth-Key).",
                raw={"reason": "missing_auth_key"},
                ctx=ctx,
            )

        entries = self._get_cached_entries(ctx=ctx)
        hits = [e for e in entries if _domain_matches_entry(domain, e)]

        if not hits:
            sample_val = _entry_ioc_value(entries[0]) if entries else None
            return self.make_finding(
                ip=domain,
                status=FindingStatus.CLEAN,
                observations=f"FPLIST: no listado (dominio/host) (entradas={len(entries)})",
                raw={"fplist_count": len(entries), "sample_first_value": sample_val},
                ctx=ctx,
            )

        sample = hits[0]
        val = _entry_ioc_value(sample) or domain
        et = _entry_type(sample) or "unknown"
        platform = _get_any(sample, "platform", "Platform", "source", "dataset")
        reason = _get_any(sample, "reason", "comment", "description")
        removed = _get_any(sample, "removal_date", "Removal date (UTC)", "removed", "removed_at", "date")

        parts: list[str] = [f"FPLIST: LISTADO (falso positivo) — Tipo: {et}; Valor: {val}"]
        if platform:
            parts.append(f"Plataforma: {platform}")
        if removed:
            parts.append(f"Fecha: {removed}")
        if reason:
            parts.append(f"Motivo: {truncate(str(reason), 140)}")

        return self.make_finding(
            ip=domain,
            status=FindingStatus.HIT,
            observations="; ".join(parts),
            raw={"match": sample, "matches_count": len(hits), "fplist_count": len(entries)},
            ctx=ctx,
        )