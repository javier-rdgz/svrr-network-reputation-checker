# SVRR/report/template.py

"""
Plantilla de datos para el informe.

Este módulo convierte el Result (modelo de ejecución) en un ReportContext
orientado a presentación: agrupa por dominio e IP, ordena findings, y prepara
metadatos para el PDF.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

from ..core.config_loader import LoadedConfig
from ..core.models import Finding, Result, RiskLevel, TargetType
from ..core.utils import truncate


def _fmt_dt(dt: datetime | None) -> str:
    """
    Formatea un datetime a string estable (UTC) para imprimirlo en el informe.
    """

    if dt is None:
        return "-"

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.strftime("%Y-%m-%d %H:%M:%S UTC")


def _safe(s: str | None) -> str:
    """
    Convierte valores potencialmente None a string seguro para el reporte.
    """

    return s if s is not None else ""


def _risk_label(level: RiskLevel) -> str:
    """
    Convierte el RiskLevel interno al label de presentación.
    """

    return level.value


def _target_type_label(tt: TargetType) -> str:
    """
    Convierte el TargetType interno al label de presentación.
    """

    return tt.value


@dataclass(frozen=True)
class ReportFindingRow:
    """
    Fila de hallazgo ya preparada para tabla (strings listos para PDF).
    """

    source_id: str
    source_name: str
    status: str
    finding_type: str
    evidence: str
    observations: str
    checked_at: str


@dataclass(frozen=True)
class ReportBucket:
    """
    Agrupa filas de hallazgos por entidad (dominio/host o IP).
    """

    key: str 
    is_domain_bucket: bool
    findings: tuple[ReportFindingRow, ...]


@dataclass(frozen=True)
class ReportSourcesInfo:
    """
    Representa metadatos de una fuente para la sección 'Fuentes consultadas'.
    """

    source_id: str
    name: str
    kind: str
    weight: float
    finding_type: str
    supports_ipv4: bool
    supports_ipv6: bool
    supports_domain: bool
    role: str | None


@dataclass(frozen=True)
class ReportContext:
    """
    Contexto completo de presentación: portada, buckets, contadores, score y metadatos.
    """

    generated_at: str


    target_original: str
    target_type: str
    target_normalized: str
    resolved_ips: tuple[str, ...]
    target_notes: tuple[str, ...]


    risk_score: int | None
    risk_level: str


    hits_count: int
    failed_checks_count: int
    sources_consulted: int
    result_notes: tuple[str, ...]


    buckets: tuple[ReportBucket, ...]
    sources_info: tuple[ReportSourcesInfo, ...]


def _build_sources_info(cfg: LoadedConfig) -> tuple[ReportSourcesInfo, ...]:
    """
    Construye la lista ReportSourcesInfo a partir de la configuración y lo consultado.
    """

    out: list[ReportSourcesInfo] = []
    for s in cfg.sources:
        out.append(
            ReportSourcesInfo(
                source_id=s.source_id,
                name=s.name,
                kind=s.kind,
                weight=float(s.weight or 0.0),
                finding_type=s.finding_type.value,
                supports_ipv4=bool(s.supports.ipv4),
                supports_ipv6=bool(s.supports.ipv6),
                supports_domain=bool(getattr(s.supports, "domain", False)),
                role=s.role,
            )
        )
    return tuple(out)


def _to_row(f: Finding, *, max_len: int = 900) -> ReportFindingRow:

    """
    Convierte un Finding de ejecución en una fila ReportFindingRow para el PDF.
    """

    ev = truncate(_safe(f.evidence), max_len)
    obs = truncate(_safe(f.observations), max_len)
    return ReportFindingRow(
        source_id=f.source_id,
        source_name=f.source_name,
        status=f.status.value,
        finding_type=f.finding_type.value,
        evidence=ev,
        observations=obs,
        checked_at=_fmt_dt(f.checked_at),
    )


def _ordered_bucket_keys(result: Result, grouped: Mapping[str, list[Finding]]) -> list[str]:
    """
    Orden deseado:
      1) Bucket del dominio/host (si existe y target es dominio)
      2) Buckets de IPs en el orden de result.target.ips
      3) Cualquier bucket extra (estable: orden alfabético)
    """
    keys: list[str] = []
    used: set[str] = set()


    if result.target.target_type == TargetType.DOMAIN:
        dom = result.target.normalized
        if dom in grouped:
            keys.append(dom)
            used.add(dom)


    for ip in result.target.ips:
        if ip in grouped and ip not in used:
            keys.append(ip)
            used.add(ip)


    extras = sorted(k for k in grouped.keys() if k not in used)
    keys.extend(extras)
    return keys


def build_report_context(result: Result, cfg: LoadedConfig) -> ReportContext:
    """
    Convierte Result + config en un contexto “limpio” para report.
    - No genera PDF aquí.
    - Solo prepara datos, textos y agrupaciones consistentes.
    """
    now = datetime.now(timezone.utc)


    hits = result.hits_count()
    failed = result.failed_checks_count()
    sources_consulted = result.sources_consulted()


    grouped = result.findings_by_ip()
    ordered_keys = _ordered_bucket_keys(result, grouped)

    buckets: list[ReportBucket] = []
    target_norm = result.target.normalized

    for key in ordered_keys:
        findings = grouped.get(key, [])
        is_domain_bucket = (
            result.target.target_type == TargetType.DOMAIN and key == target_norm
        )
        rows = tuple(_to_row(f) for f in findings)
        buckets.append(ReportBucket(key=key, is_domain_bucket=is_domain_bucket, findings=rows))


    sources_info = _build_sources_info(cfg)

    return ReportContext(
        generated_at=_fmt_dt(now),

        target_original=result.target.original,
        target_type=_target_type_label(result.target.target_type),
        target_normalized=result.target.normalized,
        resolved_ips=tuple(result.target.ips),
        target_notes=tuple(result.target.notes),

        risk_score=result.risk_score,
        risk_level=_risk_label(result.risk_level),

        hits_count=hits,
        failed_checks_count=failed,
        sources_consulted=sources_consulted,
        result_notes=tuple(result.notes),

        buckets=tuple(buckets),
        sources_info=sources_info,
    )
