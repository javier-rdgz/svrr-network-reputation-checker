# svrr/core/input_handler.py

"""
Normalización de entrada del usuario.

Este módulo transforma la entrada (IP/dominio/URL) en un formato consistente:
- elimina espacios y puntuación final,
- extrae host de URLs (incluyendo [IPv6]:puerto),
- elimina credenciales user:pass@, puertos y zone-id IPv6,
- devuelve NormalizedInput con notas de normalización.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse
import ipaddress
import re

from .models import TargetType


class InputError(ValueError):
    """Error de validación/normalización de la entrada."""


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


@dataclass(frozen=True)
class NormalizedInput:
    """
    Representa el resultado de normalización del input (tipo, valor normalizado y notas).
    """

    target_type: TargetType
    value: str
    original: str
    notes: tuple[str, ...] = ()


def _strip_outer_wrappers(s: str, notes: list[str]) -> str:
    """
    Elimina envoltorios típicos de copy/paste: comillas, paréntesis, <>…
    Nota: NO elimina [] porque se usan para IPv6 tipo [2001:db8::1]:443.
    """
    before = s
    s = s.strip().strip("\"'(){}<>")
    if s != before:
        notes.append("Se eliminaron comillas/paréntesis/<> de la entrada.")
    return s


def _strip_trailing_punct(s: str, notes: list[str]) -> str:
    """
    Elimina puntuación final típica: comas, puntos, punto y coma, dos puntos…
    """
    before = s
    s = s.strip()
    while s and s[-1] in ",.;:!?":
        s = s[:-1].rstrip()
    if s != before:
        notes.append("Se eliminó puntuación final de la entrada.")
    return s


def _strip_url_path_query_fragment_if_present(s: str, notes: list[str]) -> str:
    """
    Soporta “URL sin esquema” (ej: example.com/path?x=1) recortando en / ? #.
    """
    for sep in ("/", "?", "#"):
        idx = s.find(sep)
        if idx != -1:
            before = s
            s = s[:idx]
            if s != before:
                notes.append("Se eliminó ruta/query/fragment de la entrada (URL sin esquema).")
            break
    return s.strip()


def _strip_cidr_suffix_if_present(s: str, notes: list[str]) -> str:
    """
    Si viene un sufijo CIDR típico (1.2.3.4/32 o 2001:db8::1/128), lo elimina.
    """
    m = re.match(r"^(?P<base>.+)/(?P<prefix>\d{1,3})$", s.strip())
    if not m:
        return s

    base = m.group("base").strip()
    prefix = int(m.group("prefix"))

    if "." not in base and ":" not in base:
        return s

    # Rangos razonables
    if "." in base and not (0 <= prefix <= 32):
        return s
    if ":" in base and not (0 <= prefix <= 128):
        return s

    notes.append("Se eliminó sufijo CIDR (/xx) de la entrada.")
    return base


def _strip_url_if_needed(raw: str) -> tuple[str, tuple[str, ...]]:
    """
    Extrae un 'host' limpio desde:
      - URL con esquema: https://host:puerto/path
      - URL sin esquema: host/path?x=1
      - host:puerto
      - IPv6 con corchetes: [v6]:puerto
      - user:pass@host
      - entradas con comillas, paréntesis, puntuación final...
    """
    notes: list[str] = []
    s = raw.strip()

    s = _strip_outer_wrappers(s, notes)

    s = _strip_trailing_punct(s, notes)

    s = _strip_cidr_suffix_if_present(s, notes)

    if "://" in s:
        parsed = urlparse(s)
        if parsed.netloc:
            s = parsed.netloc
            notes.append("Se extrajo el host desde una URL (se eliminó esquema/ruta).")
        else:
            if parsed.path:
                s = parsed.path
                notes.append("URL sin netloc; se intentó extraer el host desde el path.")
    else:
        # 5) URL sin esquema: host/path?query#frag
        s = _strip_url_path_query_fragment_if_present(s, notes)

    if "@" in s:
        before = s
        s = s.rsplit("@", 1)[1]
        if s != before:
            notes.append("Se eliminaron credenciales de la entrada (user:pass@).")

    s = s.strip()
    s = _strip_trailing_punct(s, notes)

    # 7) IPv6 [..]:puerto
    if s.startswith("[") and "]" in s:
        host = s.split("]", 1)[0].lstrip("[")
        rest = s.split("]", 1)[1]
        if rest.startswith(":"):
            notes.append("Se eliminó el puerto de una dirección IPv6.")
        s = host.strip()
    else:
        if ":" in s and s.count(":") == 1:
            left, right = s.split(":", 1)
            if right.isdigit():
                s = left
                notes.append("Se eliminó el puerto de la entrada.")

    s = s.strip()
    s = _strip_trailing_punct(s, notes)
    return s, tuple(notes)


def _normalize_domain(domain: str) -> str:
    """
    Normaliza un dominio/host para consistencia (casefold, trimming, eliminación de
    sufijos/puntuación).
    """

    d = domain.strip().lower()

    if d.endswith("."):
        d = d[:-1]

    if not d or len(d) > 253:
        raise InputError("Dominio vacío o demasiado largo.")

    if not _DOMAIN_RE.match(d):
        raise InputError("El formato del dominio no es válido.")

    try:
        return d.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise InputError(f"Dominio con caracteres inválidos (IDNA): {e}") from e


def _normalize_ip(ip_str: str, allow_private: bool) -> tuple[str, tuple[str, ...]]:
    """
    Normaliza una IP (v4/v6) y devuelve (ip_normalizada, notes).
    """
    notes: list[str] = []
    s = ip_str.strip()

    if "%" in s and ":" in s:
        before = s
        s = s.split("%", 1)[0]
        if s != before:
            notes.append("Se eliminó el zone-id de la IPv6 (por ejemplo %eth0).")

    try:
        ip_obj = ipaddress.ip_address(s)
    except ValueError as e:
        raise InputError("La IP no es válida (IPv4/IPv6).") from e

    is_reserved = getattr(ip_obj, "is_reserved", False)

    if ip_obj.is_unspecified:
        notes.append("Aviso: IP no especificada (0.0.0.0 / ::).")
    elif ip_obj.is_loopback:
        notes.append("Aviso: IP loopback/localhost (127.0.0.0/8 o ::1).")
    elif ip_obj.is_link_local:
        notes.append("Aviso: IP link-local (169.254.0.0/16 o fe80::/10).")
    elif ip_obj.is_multicast:
        notes.append("Aviso: IP multicast.")
    elif is_reserved:
        notes.append("Aviso: IP reservada/no pública (documentación o uso especial).")
    elif ip_obj.is_private:
        notes.append("Aviso: IP privada (RFC1918/ULA).")
    elif not ip_obj.is_global:
        notes.append("Aviso: IP no global/no enrutable.")

    return str(ip_obj), tuple(notes)


def normalize_input(raw: str, *, allow_private_ips: bool = False) -> NormalizedInput:
    """
    Acepta:
      - IP (v4/v6)
      - dominio
      - URL (con o sin esquema), host:puerto, IPv6 [..]:puerto

    Devuelve NormalizedInput con:
      - target_type (IP o DOMAIN)
      - value (host/IP normalizado listo para resolver/consultar)
      - notes (transformaciones aplicadas)
    """
    if not raw or not raw.strip():
        raise InputError("Entrada vacía.")

    cleaned, url_notes = _strip_url_if_needed(raw)

    ip_probe = cleaned.strip()
    if "%" in ip_probe and ":" in ip_probe:
        ip_probe = ip_probe.split("%", 1)[0]  

    is_ip = False
    try:
        ipaddress.ip_address(ip_probe)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        ip_norm, ip_notes = _normalize_ip(cleaned, allow_private=allow_private_ips)
        return NormalizedInput(
            target_type=TargetType.IP,
            value=ip_norm,
            original=raw,
            notes=url_notes + ip_notes,
        )

    domain_norm = _normalize_domain(cleaned)
    return NormalizedInput(
        target_type=TargetType.DOMAIN,
        value=domain_norm,
        original=raw,
        notes=url_notes,
    )
