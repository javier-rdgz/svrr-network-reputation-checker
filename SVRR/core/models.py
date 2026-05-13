# svrr/core/models.py

"""
Modelos de dominio de SVRR.

Este módulo define:
- Enums (TargetType, FindingStatus, FindingType, RiskLevel),
- dataclasses principales (Target, Finding, Result),
que representan la entrada, los hallazgos de las fuentes y el resultado consolidado.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from .utils import now_utc, dedupe_keep_order, split_ips_by_version


class TargetType(str, Enum):
    """
    Enum que clasifica el target analizado: IP o dominio/host.
    """

    IP = "ip"
    DOMAIN = "dominio"


class FindingStatus(str, Enum):
    """
    Enum del estado de un Finding: marcado/limpio/error/timeout/saltado/sin soporte.
    """

    HIT = "marcado"
    CLEAN = "limpio"
    ERROR = "error"
    SKIPPED = "saltado"
    TIMEOUT = "tiempo agotado"
    UNSUPPORTED = "sin soporte"


class FindingType(str, Enum):
    """
    Enum de categorías de hallazgo (spam/malware/abuse/suspicious/unknown) y BOGON.
    """

    MALWARE = "malware"
    PHISHING = "phishing"
    BOGON = "bogon"
    SPAM = "spam"
    ABUSE = "abuse"
    SUSPICIOUS = "sospechoso"
    UNKNOWN = "desconocido"


class RiskLevel(str, Enum):
    """
    Enum del nivel de riesgo final derivado del scoring (bajo/medio/alto/crítico).
    """

    LOW = "bajo"
    MEDIUM = "medio"
    HIGH = "alto"
    CRITICAL = "critico"


@dataclass
class Target:
    """
    Target final del análisis.

    Convención fuerte:
      - Si target_type == IP => ips será SIEMPRE [normalized]
      - Si target_type == DOMAIN => ips será la lista resuelta (puede ser [])
    """
    original: str
    target_type: TargetType
    normalized: str
    ips: list[str] = field(default_factory=list)
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.target_type == TargetType.IP:
            self.ips = [self.normalized]

        if self.ips:
            self.ips = dedupe_keep_order(self.ips)

    def is_ip(self) -> bool:
        return self.target_type == TargetType.IP

    def is_domain(self) -> bool:
        return self.target_type == TargetType.DOMAIN

    def ip_count(self) -> int:
        return len(self.ips)

    def ips_v4(self) -> list[str]:
        v4, _ = split_ips_by_version(self.ips)
        return v4

    def ips_v6(self) -> list[str]:
        _, v6 = split_ips_by_version(self.ips)
        return v6


@dataclass
class Finding:
    """
    Representa un hallazgo producido por una fuente concreta para una IP o dominio.
    """

    source_id: str
    source_name: str
    ip: str
    status: FindingStatus
    finding_type: FindingType

    evidence: str | None = None
    observations: str | None = None
    checked_at: datetime = field(default_factory=now_utc)
    raw: Any | None = None

    def is_hit(self) -> bool:
        return self.status == FindingStatus.HIT

    def is_check_failed(self) -> bool:
        return self.status in {
            FindingStatus.ERROR,
            FindingStatus.TIMEOUT,
            FindingStatus.UNSUPPORTED,
        }

    def as_table_row(self) -> tuple[str, str, str, str, str]:
        return (
            self.source_name,
            self.status.value,
            self.finding_type.value,
            self.evidence or "",
            self.observations or "",
        )


@dataclass
class Result:
    """
    Agrega Findings y metadatos del análisis; calcula contadores y almacena score/nivel de
    riesgo.
    """

    target: Target
    findings: list[Finding] = field(default_factory=list)

    risk_level: RiskLevel = RiskLevel.LOW
    risk_score: int | None = None

    started_at: datetime = field(default_factory=now_utc)
    finished_at: datetime | None = None  
    notes: list[str] = field(default_factory=list)

    def finalize(self) -> None:
        if self.finished_at is None:
            self.finished_at = now_utc()

    def hits_count(self) -> int:
        return sum(1 for f in self.findings if f.is_hit())

    def failed_checks_count(self) -> int:
        return sum(1 for f in self.findings if f.is_check_failed())

    def sources_consulted(self) -> int:
        return len({f.source_id for f in self.findings})

    def findings_by_ip(self) -> dict[str, list[Finding]]:
        """
        Agrupa findings por IP respetando el orden de target.ips.
        """
        buckets: dict[str, list[Finding]] = {}
        for f in self.findings:
            buckets.setdefault(f.ip, []).append(f)

        ordered: dict[str, list[Finding]] = {}
        for ip in self.target.ips:
            if ip in buckets:
                ordered[ip] = buckets[ip]

        for ip, lst in buckets.items():
            if ip not in ordered:
                ordered[ip] = lst

        return ordered

