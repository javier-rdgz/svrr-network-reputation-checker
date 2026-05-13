# svrr/core/utils.py

"""
Utilidades compartidas de SVRR.

Este módulo agrupa helpers comunes: tiempo en UTC, deduplicación, clasificación de IP
(con explicación del porqué no es global), reverse de IPv4/IPv6 para DNSBL, y llamadas
con timeout controlado (call_with_timeout).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, TypeVar
import concurrent.futures
import ipaddress

T = TypeVar("T")


_V4_DOC = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_V4_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_V4_BENCH = ipaddress.ip_network("198.18.0.0/15")
_V4_RESERVED_240 = ipaddress.ip_network("240.0.0.0/4")

_V6_DOC = ipaddress.ip_network("2001:db8::/32")


def classify_ip(ip: str) -> tuple[bool, str | None]:
    """
    (True, None) si es IP global/pública.
    (False, motivo) si es no-global (bogon/no aplicable para reputación pública).
    Lanza ValueError si no es IP válida.
    """
    addr = ipaddress.ip_address(ip)

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _V4_RESERVED_240:
            return False, "IP reservada (240.0.0.0/4). No aplica a reputación pública."
        if any(addr in net for net in _V4_DOC):
            return False, "IP de documentación (RFC 5737). No aplica a reputación pública."
        if addr in _V4_CGNAT:
            return False, "IP CGNAT (100.64.0.0/10). No aplica a reputación pública."
        if addr in _V4_BENCH:
            return False, "IP de benchmarking (198.18.0.0/15). No aplica a reputación pública."

    if isinstance(addr, ipaddress.IPv6Address):
        if addr in _V6_DOC:
            return False, "IPv6 de documentación (2001:db8::/32). No aplica a reputación pública."

    if addr.is_global:
        return True, None

    if addr.is_unspecified:
        return False, "IP no especificada (0.0.0.0 o ::). No aplica."
    if addr.is_loopback:
        return False, "IP loopback/localhost (127.0.0.0/8 o ::1). No aplica."
    if addr.is_link_local:
        return False, "IP link-local (169.254.0.0/16 o fe80::/10). No aplica."
    if addr.is_multicast:
        return False, "IP multicast. No aplica a reputación pública."

    if addr.is_private:
        return False, "IP privada (RFC1918/ULA). No aplica a reputación pública."

    if getattr(addr, "is_reserved", False):
        return False, "IP reservada/no asignada. No aplica a reputación pública."

    return False, "IP no global/no enrutable (bogon)."


def ip_version(ip: str) -> int:
    """Devuelve 4 o 6 según la IP. Lanza ValueError si no es IP."""
    return ipaddress.ip_address(ip).version


def split_ips_by_version(ips: list[str]) -> tuple[list[str], list[str]]:
    """Separa una lista de IPs en (ipv4_list, ipv6_list)."""
    v4: list[str] = []
    v6: list[str] = []
    for ip in ips:
        if ip_version(ip) == 4:
            v4.append(ip)
        else:
            v6.append(ip)
    return v4, v6
        

def _reverse_ipv4(ip: str) -> str:
    """
    Convierte '1.2.3.4' -> '4.3.2.1' para consultas DNSBL IPv4.
    """
    parts = ip.split(".")
    if len(parts) != 4:
        raise ValueError("No es una IPv4 válida.")
    return ".".join(reversed(parts))


def _reverse_ipv6_nibbles(ip: str) -> str:
    """
    Para Team Cymru (IPv6): formato 'nibbles' invertidos.
    """
    v6 = ipaddress.IPv6Address(ip)
    hex32 = f"{int(v6):032x}" 
    return ".".join(reversed(list(hex32)))


def dedupe_keep_order(items: list[T]) -> list[T]:
    """Elimina duplicados conservando el orden."""
    seen: set[T] = set()
    out: list[T] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def call_with_timeout(func: Callable[..., T], timeout: float, *args: Any, **kwargs: Any) -> T:
    """
    Ejecuta una función bloqueante en un hilo y aplica timeout.
    """
    if timeout is None or timeout <= 0:
        return func(*args, **kwargs)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(func, *args, **kwargs)
        try:
            return fut.result(timeout=timeout)
        except concurrent.futures.TimeoutError as e:
            raise TimeoutError(f"Timeout tras {timeout:.2f}s") from e


def now_utc() -> datetime:
    """Fecha/hora actual en UTC con timezone."""
    return datetime.now(timezone.utc)

def txt_rr_to_str(rr: Any) -> str:
    """
    Convierte un RR de tipo TXT de dnspython a string legible.
    dnspython puede devolver TXT como varios chunks (rr.strings -> lista de bytes).
    """
    try:
        parts = getattr(rr, "strings", None)
        if parts:
            return "".join(p.decode("utf-8", "replace") for p in parts).strip()

        if hasattr(rr, "to_text"):
            return rr.to_text().strip().strip('"')

        if isinstance(rr, bytes):
            return rr.decode("utf-8", "replace").strip()
        if isinstance(rr, str):
            return rr.strip()

    except Exception:
        pass

    return str(rr).strip()


def txt_rdatas_to_list(rdatas: Any) -> list[str]:
    """
    Acepta:
      - Answer de dnspython (iterable)
      - list/tuple de rdata
      - None
    Devuelve SIEMPRE list[str].
    """
    if rdatas is None:
        return []

    out: list[str] = []
    try:
        for rr in rdatas:  
            s = txt_rr_to_str(rr)
            if s:
                out.append(s)
    except TypeError:
        s = txt_rr_to_str(rdatas)
        if s:
            out.append(s)

    return out

def truncate(text: str | None, max_len: int) -> str | None:
    """Recorta textos largos para que el informe no se vuelva inmanejable."""
    if text is None:
        return None
    t = str(text)
    if len(t) <= max_len:
        return t
    return t[: max_len - 1] + "…"


def _should_count_as_hit(a_values: list[str], *, hit_if_any_a: bool, hit_a_values: tuple[str, ...]) -> bool:
    """
    Decide si un Finding debe contabilizarse como HIT, según su status y reglas de scoring.
    """

    if not a_values:
        return False
    if hit_a_values:
        return any(a in hit_a_values for a in a_values)
    return hit_if_any_a