# svrr/core/resolver.py

"""
Resolución DNS de dominios/hosts.

Este módulo resuelve registros A y AAAA usando dnspython, con manejo de errores
(NXDOMAIN, timeouts, ausencia de registros) y devuelve una lista deduplicada de IPs
más notas explicativas.
"""

from __future__ import annotations

from dataclasses import dataclass

from .utils import dedupe_keep_order, classify_ip, split_ips_by_version


class ResolveError(RuntimeError):
    "Error al resolver un dominio a IPs (A/AAAA)."


@dataclass(frozen=True)
class ResolveResult:
    """
    Estructura de retorno de la resolución DNS: lista de IPs deduplicadas y notas asociadas.
    """

    ips: list[str]
    ipv4: list[str]
    ipv6: list[str]
    notes: tuple[str, ...]


def resolve_domain(
    domain: str,
    *,
    timeout: float = 2.5,
    ipv4: bool = True,
    ipv6: bool = True,
    allow_private_ips: bool = False,
) -> ResolveResult:
    """
    Resuelve un dominio usando dnspython:
      - A (IPv4) si ipv4=True
      - AAAA (IPv6) si ipv6=True
    Por defecto filtra IPs no públicas (privadas/locales/reservadas) si allow_private_ips=False.
    """
    d = (domain or "").strip()
    if not d:
        raise ResolveError("Dominio vacío para resolver.")
    if not ipv4 and not ipv6:
        raise ResolveError("Configuración inválida: IPv4 e IPv6 desactivados.")

    try:
        import dns.resolver
        import dns.exception
    except ModuleNotFoundError as e:
        raise ResolveError(
            "Falta la dependencia 'dnspython'. Instala con: pip install dnspython"
        ) from e


    notes: list[str] = []
    ips_v4: list[str] = []
    ips_v6: list[str] = []

    r = dns.resolver.Resolver(configure=True)
    r.timeout = timeout
    r.lifetime = timeout

    def _resolve(rdtype: str) -> tuple[list[str], str | None]:
        try:
            ans = r.resolve(d, rdtype)
            out = [rr.address for rr in ans]
            return out, None
        except dns.resolver.NXDOMAIN:
            return [], "NXDOMAIN"
        except dns.resolver.NoAnswer:
            return [], "NOANSWER"
        except dns.resolver.NoNameservers as e:
            return [], f"NONAMESERVERS: {e}"
        except dns.exception.Timeout:
            return [], "TIMEOUT"
        except Exception as e:
            return [], f"ERROR: {type(e).__name__}: {e}"

    nxdomain = False

    if ipv4 and not nxdomain:
        out, err = _resolve("A")
        ips_v4 = out
        if err == "NXDOMAIN":
            nxdomain = True
            notes.append("NXDOMAIN: el dominio no existe.")
        elif err == "TIMEOUT":
            notes.append("Resolución IPv4 (A): tiempo agotado.")
        elif err == "NOANSWER":
            notes.append("Sin A (IPv4).")
        elif err:
            notes.append(f"Resolución IPv4 (A): {err}")

    if ipv6 and not nxdomain:
        out, err = _resolve("AAAA")
        ips_v6 = out
        if err == "NXDOMAIN":
            nxdomain = True
            notes.append("NXDOMAIN: el dominio no existe.")
        elif err == "TIMEOUT":
            notes.append("Resolución IPv6 (AAAA): tiempo agotado.")
        elif err == "NOANSWER":
            notes.append("Sin AAAA (IPv6).")
        elif err:
            notes.append(f"Resolución IPv6 (AAAA): {err}")

    if nxdomain:
        raise ResolveError(f"No se pudo resolver '{d}': NXDOMAIN (dominio inexistente).")

    ips_all = dedupe_keep_order([*ips_v4, *ips_v6])

    if not allow_private_ips and ips_all:
        kept: list[str] = []
        removed = 0
        for ip in ips_all:
            try:
                is_public, _ = classify_ip(ip)
                if is_public:
                    kept.append(ip)
                else:
                    removed += 1
            except ValueError:
                removed += 1

        if removed:
            notes.append(f"Se filtraron {removed} IP(s) no públicas (privadas/locales/reservadas).")
        ips_all = kept

    if not ips_all:
        raise ResolveError(f"No se pudo resolver el dominio '{d}' a ninguna IP.")

    v4, v6 = split_ips_by_version(ips_all)
    return ResolveResult(ips=ips_all, ipv4=v4, ipv6=v6, notes=tuple(notes))


if __name__ == "__main__":
    for dom in ["example.com", "google.com", "nonexistent-domain-xyz-12345.invalid"]:
        try:
            r = resolve_domain(dom, timeout=2.0, ipv4=True, ipv6=True)
            print(dom, "->", r.ips, "| v4:", r.ipv4, "| v6:", r.ipv6, "| notas:", r.notes)
        except Exception as e:
            print(dom, "-> ERROR:", e)
