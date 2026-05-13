# SVRR/source/dnsbl_spamcop_scbl

"""
Fuente DNSBL: SpamCop SCBL.

Implementa una consulta DNSBL (IPv4) para detectar listados en SCBL.
Considera HIT cuando la respuesta A coincide con el valor configurado (típicamente 127.0.0.2).
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from SVRR.core.config_loader import SourceConfig
from SVRR.core.models import FindingStatus, Finding
from SVRR.core.utils import _reverse_ipv4, txt_rdatas_to_list, call_with_timeout
from SVRR.sources.base_source import BaseSource, SourceContext


def _should_count_as_hit(a_values: list[str], *, hit_if_any_a: bool, hit_a_values: tuple[str, ...]) -> bool:
    """
    Decide si la respuesta A de SCBL debe contarse como HIT según los valores configurados.
    """

    if not a_values:
        return False
    if hit_a_values:
        return any(a in hit_a_values for a in a_values)
    return hit_if_any_a


def _dnsbl_codes_from_a(a_values: list[str]) -> list[str]:
    """Extrae el "código" DNSBL a partir de A=127.0.0.X (si aplica)."""
    out: list[str] = []
    for a in a_values:
        if a.startswith("127.0.0."):
            out.append(a.split(".")[-1])
    return out


class SpamCopSCBLSource(BaseSource):
    """SpamCop Blocking List (SCBL) via DNSBL."""

    def __init__(self, cfg: SourceConfig):
        super().__init__(cfg)
        self._resolver = dns.resolver.Resolver(configure=True)

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        if self.ip_version(ip) != 4:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.UNSUPPORTED,
                observations="La fuente no soporta IPv6.",
            )

        zone = self.cfg.zone or "bl.spamcop.net"
        qname = f"{_reverse_ipv4(ip)}.{zone}".strip(".")

        query_cfg = self.cfg.query
        record = (query_cfg.record if query_cfg else "A")
        query_txt = (query_cfg.query_txt if query_cfg else True)
        hit_if_any_a = (query_cfg.hit_if_any_a if query_cfg else True)
        hit_a_values = (query_cfg.hit_a_values if query_cfg else ())

        timeout_s = float(self.cfg.timeout_s)

        try:
            ans_a = call_with_timeout(self._resolver.resolve, timeout_s, qname, record)
            a_values = [r.to_text() for r in ans_a]

            listed = _should_count_as_hit(a_values, hit_if_any_a=hit_if_any_a, hit_a_values=hit_a_values)
            if not listed:
                return self.make_finding(
                    ip=ip,
                    status=FindingStatus.CLEAN,
                    observations="Respuesta A pero no coincide con hit_a_values.",
                    raw={"qname": qname, "a": a_values},
                )

            txt_values: list[str] = []
            if query_txt:
                try:
                    ans_txt = call_with_timeout(self._resolver.resolve, timeout_s, qname, "TXT")
                    txt_values = txt_rdatas_to_list(ans_txt)
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                    txt_values = []
                except (dns.exception.Timeout, TimeoutError):
                    txt_values = ["Timeout consultando TXT."]
                except Exception:
                    txt_values = []

            codes = _dnsbl_codes_from_a(a_values)
            obs_parts: list[str] = []
            if codes:
                obs_parts.append(f"Código DNSBL: {', '.join(codes)}")
            if txt_values:
                obs_parts.append(f"TXT: {' | '.join(txt_values)}")
            obs_parts.append(f"Ver detalle: https://www.spamcop.net/bl.shtml?{ip}")

            return self.make_finding(
                ip=ip,
                status=FindingStatus.HIT,
                evidence=", ".join(a_values) if a_values else None,
                observations="; ".join(obs_parts) if obs_parts else None,
                raw={"qname": qname, "a": a_values, "txt": txt_values},
            )

        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return self.make_finding(
                ip=ip,
                status=FindingStatus.CLEAN,
                observations="NXDOMAIN/NoAnswer (no listado en la DNSBL).",
                raw={"qname": qname},
            )
        except (dns.exception.Timeout, TimeoutError):
            return self.make_finding(
                ip=ip,
                status=FindingStatus.TIMEOUT,
                observations=f"Timeout ({self.timeout_s:.1f}s) consultando DNSBL.",
                raw={"qname": qname},
            )
        except Exception as e:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations=f"Error consultando DNSBL: {e}",
                raw={"qname": qname},
            )
