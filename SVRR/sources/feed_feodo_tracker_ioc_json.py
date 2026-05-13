# SVRR/sources/feed_feodo_tracker_ioc_json.py

"""
Fuente Feed: Feodo Tracker (IOC JSON).

Descarga y parsea el feed ipblocklist.json de abuse.ch para detectar infraestructura C2/botnet.
Soporta refresco con caché y convierte los items relevantes en Findings.
"""

from __future__ import annotations

"""
Feodo Tracker feed (abuse.ch).

- Descarga un feed (normalmente JSON) que contiene servidores C2 detectados.
- Construye un índice en memoria (ip -> entry) y lo reutiliza según refresh_interval_s.
- Para una IP consultada:
    * HIT   si la IP existe en el feed.
    * CLEAN si no existe.

Notas de diseño:
- Caching: el engine puede consultar varias IPs en paralelo; descargar el feed por IP sería muy costoso.
  Por eso se mantiene un índice en memoria por source_id y se refresca según cfg.refresh_interval_s.
- No requiere auth.
"""

import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Mapping

try:
    import certifi  

    _CERTIFI_OK = True
except Exception:  
    certifi = None  
    _CERTIFI_OK = False

from .base_source import BaseSource, SourceConfigError, SourceContext, SourceRuntimeError
from ..core.models import Finding, FindingStatus
from ..core.utils import truncate


_CACHE_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, dict[str, Mapping[str, Any]]]] = {}


def _make_ssl_context() -> ssl.SSLContext:
    """SSLContext con CA bundle (certifi) si está disponible."""
    if _CERTIFI_OK and certifi is not None:
        return ssl.create_default_context(cafile=certifi.where())
    return ssl.create_default_context()


def _http_get_text(*, url: str, ctx: SourceContext) -> str:
    """
    Realiza una petición HTTP GET y devuelve el body como texto, con timeout y manejo de
    errores.
    """

    headers = {
        "User-Agent": ctx.user_agent,
        "Accept": "application/json, text/plain, */*",
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(
            req,
            timeout=float(ctx.timeout_s),
            context=_make_ssl_context(),
        ) as resp:
            data = resp.read()
        return data.decode("utf-8", "replace")
    except urllib.error.URLError as e:
        raise SourceRuntimeError(f"URLError: {e}") from e
    except ssl.SSLError as e:
        raise SourceRuntimeError(f"SSLError: {e}") from e


def _extract_items_from_json(data: Any, *, list_path: str | None) -> list[Any]:
    """
    Extrae una lista de items de un JSON.

    Soporta:
      - list_path None o "$": el root.
      - list_path "$.a.b": navega dicts.
    Si el resultado final es un dict, devuelve list(dict.values()).
    """
    node = data

    lp = (list_path or "$").strip()
    if lp not in ("$", ""):
        if not lp.startswith("$."):
            raise SourceRuntimeError(f"parse.list_path no soportado: {lp!r}")
        parts = [p for p in lp[2:].split(".") if p]
        for p in parts:
            if not isinstance(node, Mapping) or p not in node:
                return []
            node = node[p]

    if isinstance(node, list):
        return node
    if isinstance(node, Mapping):
        return list(node.values())
    return []


def _build_ip_index(items: list[Any], *, ip_field: str | None) -> dict[str, Mapping[str, Any]]:
    """Construye un índice ip->entry."""
    out: dict[str, Mapping[str, Any]] = {}
    field = (ip_field or "ip").strip()
    for it in items:
        if not isinstance(it, Mapping):
            continue
        ip_val = it.get(field)
        if isinstance(ip_val, str) and ip_val:
            out[ip_val.strip()] = it
    return out


class FeodoTrackerIOCFeedSource(BaseSource):
    """Fuente FEED para Feodo Tracker."""

    def _validate_config(self) -> None:
        super()._validate_config()

        if self.cfg.kind != "feed":
            raise SourceConfigError(f"{self.source_id}: kind debe ser 'feed'.")

        if not self.cfg.url:
            raise SourceConfigError(f"{self.source_id}: falta url en YAML (feed).")

        fmt = (self.cfg.feed_format or "").strip().lower()
        if fmt not in ("json", "text", "txt"):
            raise SourceConfigError(f"{self.source_id}: feed_format no soportado: {self.cfg.feed_format!r}")

        if not self.cfg.parse:
            raise SourceConfigError(f"{self.source_id}: falta bloque parse en YAML (feed).")

        mode = (self.cfg.parse.mode or "").strip().lower()
        if mode not in ("object_list", "ip_list_auto", "line_list"):
            raise SourceConfigError(f"{self.source_id}: parse.mode no soportado: {self.cfg.parse.mode!r}")


    def _refresh_interval(self) -> float:
        v = self.cfg.refresh_interval_s
        if v is None:
            return 3600.0
        return float(max(1, int(v)))

    def _get_index(self, *, ctx: SourceContext) -> dict[str, Mapping[str, Any]]:
        key = self.source_id
        now = time.time()

        with _CACHE_LOCK:
            cached = _CACHE.get(key)
            if cached is not None:
                loaded_at, index = cached
                if (now - loaded_at) < self._refresh_interval():
                    return index

        index = self._load_index(ctx=ctx)

        with _CACHE_LOCK:
            _CACHE[key] = (time.time(), index)

        return index

    def _load_index(self, *, ctx: SourceContext) -> dict[str, Mapping[str, Any]]:
        assert self.cfg.url is not None
        raw = _http_get_text(url=self.cfg.url, ctx=ctx)

        fmt = (self.cfg.feed_format or "").strip().lower()
        parse = self.cfg.parse
        assert parse is not None

        if fmt in ("text", "txt") or parse.mode.lower() == "line_list":
            ips: list[str] = []
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                ips.append(s)
            return {ip: {"ip": ip} for ip in ips}

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            snippet = truncate(raw, ctx.max_observations_len)
            raise SourceRuntimeError(f"JSON inválido: {e}. Snippet: {snippet}") from e

        items = _extract_items_from_json(data, list_path=parse.list_path)

        if parse.mode.lower() == "ip_list_auto":
            if items and all(isinstance(x, str) for x in items):
                return {str(x).strip(): {"ip": str(x).strip()} for x in items if str(x).strip()}

        return _build_ip_index(items, ip_field=parse.ip_field)


    def _format_observations(self, *, ip: str, entry: Mapping[str, Any], ctx: SourceContext) -> str:
        parse = self.cfg.parse
        fields = parse.evidence_fields if parse else ()
        parts: list[str] = []

        for f in fields:
            v = entry.get(f)
            if v is None or v == "":
                continue
            parts.append(f"{f}={v}")

        detail_url = f"https://feodotracker.abuse.ch/browse/host/{ip}/"

        if parts:
            base = "Feodo Tracker: LISTADO (C2) — " + "; ".join(parts) + f"; Ver: {detail_url}"
        else:
            base = f"Feodo Tracker: LISTADO (C2). Ver: {detail_url}"

        return truncate(base, ctx.max_observations_len)

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        index = self._get_index(ctx=ctx)
        entry = index.get(ip)

        if not entry:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.CLEAN,
                observations=f"Feodo Tracker: no_listado (entradas={len(index)})",
            )

        obs = self._format_observations(ip=ip, entry=entry, ctx=ctx)
        return self.make_finding(ip=ip, status=FindingStatus.HIT, observations=obs, raw=entry)
