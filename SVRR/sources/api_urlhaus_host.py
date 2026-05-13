# SVRR/sources/api_urlhaus_host.py

"""
Fuente API: abuse.ch URLhaus (consulta por host/IP).

Consulta URLhaus para host/IP y genera Findings con recuentos, fechas y ejemplo de URL.
Puede funcionar en modo público según configuración.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .base_source import BaseSource, SourceConfigError, SourceRuntimeError, SourceContext
from ..core.models import Finding, FindingStatus


def _join_url(base_url: str, endpoint: str) -> str:
    """
    Compone base_url y endpoint en una URL final evitando dobles barras.
    """

    return f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"


def _make_ssl_context() -> ssl.SSLContext:
    """
    Crea un SSLContext con un CA bundle fiable.
    Prioridad:
      1) SVRR_CA_BUNDLE (ruta a .pem) si existe (útil en entornos con proxy/antivirus)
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


class URLhausHostAPISource(BaseSource):
    """
    URLhaus (abuse.ch) - Host lookup
    Endpoint: POST https://urlhaus-api.abuse.ch/v1/host/
    Body (form): host=<IPv4|hostname|domain>
    Auth: HTTP header Auth-Key: <key>
    """

    def _validate_config(self) -> None:
        super()._validate_config()

        if self.cfg.kind != "api":
            raise SourceConfigError(f"{self.source_id}: kind debe ser 'api'.")

        if not self.cfg.base_url or not self.cfg.endpoint or not self.cfg.method:
            raise SourceConfigError(f"{self.source_id}: faltan base_url/endpoint/method en YAML.")

        if self.cfg.method.upper() != "POST":
            raise SourceConfigError(f"{self.source_id}: method debe ser POST (según URLhaus host API).")

        if self.cfg.request is None:
            raise SourceConfigError(f"{self.source_id}: falta bloque request en YAML.")

        if self.cfg.request.mode != "form":
            raise SourceConfigError(f"{self.source_id}: request.mode debe ser 'form'.")

        if not self.cfg.request.form_field:
            raise SourceConfigError(f"{self.source_id}: request.form_field es obligatorio (ej: 'host').")



    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        return self._check_host_common(host=ip, ctx=ctx, kind_label="ip")

    def _check_domain_impl(self, domain: str, ctx: SourceContext) -> Finding:
        # domain ya viene normalizado por input_handler (sin esquema/path/etc.)
        return self._check_host_common(host=domain, ctx=ctx, kind_label="dominio")

    def _check_host_common(self, *, host: str, ctx: SourceContext, kind_label: str) -> Finding:
        auth_cfg = self.cfg.auth
        auth_enabled = getattr(auth_cfg, "enabled", True) if auth_cfg is not None else False

        if auth_cfg is not None and auth_enabled and not ctx.auth_key:
            return self.make_finding(
                ip=host,
                status=FindingStatus.SKIPPED,
                observations="URLhaus: falta Auth-Key (ENV no configurada o no cargada por el engine).",
                raw={"reason": "missing_auth_key", "queried": {"type": kind_label, "host": host}},
                ctx=ctx,
            )

        url = _join_url(self.cfg.base_url, self.cfg.endpoint)

        form_field = self.cfg.request.form_field or "host"
        body = urllib.parse.urlencode({form_field: host}).encode("utf-8")

        headers: dict[str, str] = {
            "User-Agent": ctx.user_agent,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }


        extra_headers = getattr(self.cfg.request, "headers", None)
        if isinstance(extra_headers, dict):
            for k, v in extra_headers.items():
                if isinstance(k, str) and isinstance(v, str):
                    headers[k] = v

        if auth_cfg is not None and auth_enabled and ctx.auth_key:
            headers[auth_cfg.header] = ctx.auth_key

        req = urllib.request.Request(
            url=url,
            data=body,
            headers=headers,
            method="POST",
        )

        try:
            ssl_ctx = _make_ssl_context()
            with urllib.request.urlopen(req, timeout=ctx.timeout_s, context=ssl_ctx) as resp:
                raw_bytes = resp.read()
                text = raw_bytes.decode("utf-8", errors="replace")

        except ssl.SSLCertVerificationError as e:
            raise SourceRuntimeError(
                "Fallo de verificación SSL (CERTIFICATE_VERIFY_FAILED). "
                "Solución típica: instalar/actualizar certifi o configurar SVRR_CA_BUNDLE."
            ) from e

        except urllib.error.HTTPError as e:
            try:
                err_text = e.read().decode("utf-8", errors="replace")
            except Exception:
                err_text = ""
            raise SourceRuntimeError(f"HTTPError {e.code}: {err_text[:200]}") from e

        except urllib.error.URLError as e:
            msg = str(e.reason) if hasattr(e, "reason") else str(e)
            if "timed out" in msg.lower():
                raise TimeoutError("URLhaus: timeout en la petición.") from e
            raise SourceRuntimeError(f"URLError: {msg}") from e

        try:
            data: dict[str, Any] = json.loads(text)
        except json.JSONDecodeError as e:
            raise SourceRuntimeError(f"Respuesta no es JSON válido: {text[:200]}") from e


        qs = data.get("query_status") or data.get("query_staus") or "unknown"

        if qs == "no_results":
            return self.make_finding(
                ip=host,
                status=FindingStatus.CLEAN,
                observations="URLhaus: no_results",
                raw={"query_status": qs, "queried": {"type": kind_label, "host": host}},
                ctx=ctx,
            )

        if qs != "ok":

            return self.make_finding(
                ip=host,
                status=FindingStatus.ERROR,
                observations=f"URLhaus: query_status={qs}",
                raw={"query_status": qs, "response": data, "queried": {"type": kind_label, "host": host}},
                ctx=ctx,
            )


        url_count_raw = data.get("url_count")
        try:
            url_count = int(url_count_raw) if url_count_raw is not None else None
        except Exception:
            url_count = None

        firstseen = data.get("firstseen")
        ref = data.get("urlhaus_reference")
        urls = data.get("urls") if isinstance(data.get("urls"), list) else []

        sample_url = None
        sample_tags = None
        if urls:
            first = urls[0] if isinstance(urls[0], dict) else None
            if first:
                sample_url = first.get("url")
                tags = first.get("tags")
                if isinstance(tags, list):
                    sample_tags = ", ".join(str(t) for t in tags[:6])

        parts: list[str] = []

        if kind_label != "ip":
            parts.append(f"Consulta por dominio: {host}")

        if url_count is not None:
            parts.append(f"URLs: {url_count}")
        if firstseen:
            parts.append(f"First seen: {firstseen}")
        if sample_url:
            parts.append(f"Ejemplo URL: {sample_url}")
        if sample_tags:
            parts.append(f"Tags: {sample_tags}")
        if ref:
            parts.append(f"Ver en URLhaus: {ref}")

        obs = "; ".join(parts) if parts else "URLhaus: ok"

        return self.make_finding(
            ip=host,
            status=FindingStatus.HIT,
            observations=obs,
            raw={"query_status": qs, "response": data, "queried": {"type": kind_label, "host": host}},
            ctx=ctx,
        )