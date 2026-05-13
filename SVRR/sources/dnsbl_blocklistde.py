# SVRR/sources/dnsbl_blocklistde.py

"""
Fuente DNSBL: blocklist.de.

Implementa una consulta DNSBL (IPv4) contra la zona configurada en YAML.
Interpreta respuestas A (127.0.0.x) y, opcionalmente, TXT para enriquecer evidence/observations.
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from SVRR.core.config_loader import SourceConfig
from SVRR.core.models import Finding, FindingStatus
from SVRR.core.utils import call_with_timeout, txt_rdatas_to_list, _reverse_ipv4, _should_count_as_hit
from SVRR.sources.base_source import BaseSource, SourceContext



_BLOCKLISTDE_CODE_LABELS: dict[int, str] = {
    2: "amavis",
    3: "apacheddos",
    4: "asterisk",
    5: "badbot",
    6: "ftp",
    7: "imap",
    8: "ircbot",
    9: "mail",
    10: "pop3",
    11: "postfix",
    12: "sasl",
    13: "ssh",
    14: "w00tw00t",
    15: "portflood",
    16: "sql-injection",
    17: "webmin",
    18: "trigger-spam",
    19: "manuallisted",
    20: "ddos",
    21: "bruteforcelogin",
    22: "botsearch",
}


def _dnsbl_codes_from_a(a_values: list[str]) -> list[int]:
    """
    Extrae el último octeto (X) de respuestas tipo 127.0.0.X.
    """
    out: list[int] = []
    for a in a_values:
        parts = a.split(".")
        if len(parts) == 4 and parts[0:3] == ["127", "0", "0"]:
            try:
                out.append(int(parts[3]))
            except ValueError:
                pass
    return out


class DNSBLBlocklistDe(BaseSource):
    """
    Blocklist.de DNSBL
    """

    def __init__(self, cfg: SourceConfig) -> None:
        super().__init__(cfg)
        self._resolver = dns.resolver.Resolver()

    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:

        if self.ip_version(ip) != 4:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.UNSUPPORTED,
                observations="La fuente no soporta IPv6.",
            )

        zone = (self.cfg.zone or "").strip().strip(".")
        if not zone:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations="Config inválida: falta 'zone' para la DNSBL.",
            )

        qname = f"{_reverse_ipv4(ip)}.{zone}"
        timeout_s = float(self.cfg.timeout_s)


        try:
            ans_a = call_with_timeout(self._resolver.resolve, timeout_s, qname, "A")
            a_values = [r.to_text() for r in ans_a]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return self.make_finding(
                ip=ip,
                status=FindingStatus.CLEAN,
                evidence=None,
                observations="NXDOMAIN (no listado en la DNSBL).",
                raw={"qname": qname},
            )
        except (dns.exception.Timeout, TimeoutError):
            return self.make_finding(
                ip=ip,
                status=FindingStatus.TIMEOUT,
                evidence=None,
                observations="Timeout consultando DNSBL.",
                raw={"qname": qname},
            )


        txt_vals: list[str] = []
        if self.cfg.query and bool(self.cfg.query.query_txt):
            try:
                ans_txt = call_with_timeout(self._resolver.resolve, timeout_s, qname, "TXT")
                txt_vals = txt_rdatas_to_list(ans_txt)
            except Exception:
                txt_vals = []


        query_cfg = self.cfg.query
        hit_if_any_a = True
        hit_a_values: tuple[str, ...] = ()
        if query_cfg:
            hit_if_any_a = bool(query_cfg.hit_if_any_a)
            hit_a_values = tuple(query_cfg.hit_a_values or ())

        is_hit = _should_count_as_hit(a_values, hit_if_any_a=hit_if_any_a, hit_a_values=hit_a_values)

        if not is_hit:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.CLEAN,
                evidence=None,
                observations="A-response pero no coincide con criterios de HIT.",
                raw={"qname": qname, "a": a_values, "txt": txt_vals},
            )


        codes = _dnsbl_codes_from_a(a_values)
        labels = [_BLOCKLISTDE_CODE_LABELS.get(c, f"code={c}") for c in codes]
        obs_parts: list[str] = []

        if labels:
            obs_parts.append("Tipos: " + ", ".join(labels))

        if txt_vals:
            obs_parts.append("TXT: " + " | ".join(txt_vals))

        obs_parts.append(f"Ver detalles: http://www.blocklist.de/en/view.html?ip={ip}")

        return self.make_finding(
            ip=ip,
            status=FindingStatus.HIT,
            evidence=a_values[0] if a_values else None,
            observations="; ".join(obs_parts) if obs_parts else None,
            raw={"qname": qname, "a": a_values, "txt": txt_vals},
        )
