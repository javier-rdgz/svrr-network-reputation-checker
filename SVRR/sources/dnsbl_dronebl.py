#SVRR/sources/dnsbl_dronebl

"""
Fuente DNSBL: DroneBL.

Implementa una consulta DNSBL (IPv4) contra la zona DroneBL.
Decodifica la clase devuelta (127.0.0.x) para describir el tipo de listing.
"""

from __future__ import annotations

import dns.exception
import dns.resolver

from SVRR.core.config_loader import SourceConfig
from SVRR.core.models import FindingStatus, Finding
from SVRR.core.utils import _reverse_ipv4, txt_rdatas_to_list, _should_count_as_hit, call_with_timeout
from SVRR.sources.base_source import BaseSource, SourceContext


def _dnsbl_codes_from_a(a_values: list[str]) -> list[int]:
    """Extrae los códigos X de A=127.0.0.X."""
    out: list[int] = []
    for a in a_values:
        if a.startswith("127.0.0."):
            try:
                out.append(int(a.split(".")[-1]))
            except ValueError:
                continue
    return out


_DRONEBL_CLASS_MAP: dict[int, str] = {
    2: "Sample",
    3: "IRC Drone",
    5: "Bottler",
    6: "Unknown spambot or drone",
    7: "DDOS Drone",
    8: "SOCKS Proxy",
    9: "HTTP Proxy",
    10: "ProxyChain",
    11: "Web Page Proxy",
    12: "Open DNS Resolver",
    13: "Brute force attackers",
    14: "Open Wingate Proxy",
    15: "Compromised router / gateway",
    16: "Autorooting worms",
    17: "Automatically determined botnet IPs (experimental)",
    18: "DNS/MX type hostname detected on IRC",
    255: "Unknown",
}


def _decode_dronebl_classes(codes: list[int]) -> list[str]:
    """
    Decodifica códigos 127.0.0.x de DroneBL a descripciones de clase para observaciones.
    """

    out: list[str] = []
    for c in codes:
        label = _DRONEBL_CLASS_MAP.get(c, "Unknown")
        out.append(f"{c}={label}")
    return out


class DroneBLDNSBLSource(BaseSource):
    """DroneBL DNSBL."""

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

        zone = self.cfg.zone or "dnsbl.dronebl.org"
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
            decoded = _decode_dronebl_classes(codes)

            obs_parts: list[str] = []
            if decoded:
                obs_parts.append(f"Clases: {', '.join(decoded)}")
            if txt_values:
                obs_parts.append(f"TXT: {' | '.join(txt_values)}")
            obs_parts.append(f"Ver detalle: https://dronebl.org/lookup?ip={ip}")

            return self.make_finding(
                ip=ip,
                status=FindingStatus.HIT,
                evidence=", ".join(a_values) if a_values else None,
                observations="; ".join(obs_parts) if obs_parts else None,
                raw={"qname": qname, "a": a_values, "txt": txt_values, "codes": codes},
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
