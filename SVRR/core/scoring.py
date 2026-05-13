# SVRR/core/scoring.py

"""
Convierte los Findings en:
- risk_score: 0-100
- risk_level: LOW/MEDIUM/HIGH/CRITICAL

1) Solo suman puntos los Findings con status == HIT.
2) El peso que suma cada HIT es el "weight" de la fuente en sources.yml.
3) No suman puntos:
   - FindingType.BOGON (prechecks)
   - fuentes con role == "fplist" (whitelist inteligente)
   - findings CLEAN / SKIPPED / ERROR / TIMEOUT / UNSUPPORTED

4) Si el target es un dominio con varias IPs, el score global es el máximo
   entre las IPs (y, si existe, el bucket del propio dominio/host).
   Motivo: no inflar el riesgo solo por tener muchas IPs.

5) Regla FPLIST (anti falsos positivos):
   Si el dominio/URL está LISTADO en FPLIST y NO hay ningún HIT de malware
   en las IPs resueltas, entonces el score final se "cap" a <= 10
   (riesgo bajo).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .config_loader import LoadedConfig, SourceConfig
from .models import Finding, FindingStatus, FindingType, Result, RiskLevel, TargetType


@dataclass(frozen=True)
class ScoreSummary:
    """Salida del scoring para poder loguear/depurar o usar en reporting."""

    score: int
    level: RiskLevel
    per_key: Mapping[str, int]
    dominant_key: str | None
    notes: tuple[str, ...] = ()


def _risk_level_from_score(score: int) -> RiskLevel:
    # Umbrales MVP (ajustables):
    # 0..19  => LOW
    # 20..39 => MEDIUM
    # 40..69 => HIGH
    # 70..100=> CRITICAL
    """
    Deriva el RiskLevel a partir del score 0-100 siguiendo umbrales configurados en el
    módulo.
    """

    if score >= 70:
        return RiskLevel.CRITICAL
    if score >= 40:
        return RiskLevel.HIGH
    if score >= 20:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def _sources_by_id(cfg: LoadedConfig) -> dict[str, SourceConfig]:
    """
    Indexa las fuentes consultadas por source_id para acceder a pesos y metadatos
    rápidamente.
    """

    return {s.source_id: s for s in cfg.sources}


def _is_fplist_source(sc: SourceConfig | None) -> bool:
    """
    Determina si un SourceConfig corresponde a la fuente whitelist (FPLIST) para aplicar
    reglas especiales.
    """

    return bool(sc and (sc.role or "").strip().lower() == "fplist")


def _iter_hit_findings(findings: Iterable[Finding]) -> Iterable[Finding]:
    """
    Itera Findings que cuentan como HIT para el cálculo del score (excluyendo estados no
    aplicables).
    """

    for f in findings:
        if f.status == FindingStatus.HIT:
            yield f


def _score_bucket(findings: list[Finding], cfg_by_id: Mapping[str, SourceConfig]) -> tuple[int, list[str]]:
    """Score de un bucket (una IP o un dominio/host).

    Devuelve:
      - score (0..100 *sin cap global*, el cap global se aplica fuera)
      - lista de strings de contribuciones (para notas/debug).
    """
    score_f = 0.0
    contrib: list[str] = []
    used_sources: set[str] = set()

    for f in _iter_hit_findings(findings):
        if f.finding_type == FindingType.BOGON:
            continue

        sc = cfg_by_id.get(f.source_id)
        if sc is None:
            continue

        if _is_fplist_source(sc):
            continue

        if f.source_id in used_sources:
            continue

        used_sources.add(f.source_id)
        score_f += float(sc.weight or 0.0)
        contrib.append(f"+{sc.weight:g} ({f.source_id})")

    malware_hit_sources = {
        f.source_id
        for f in findings
        if f.status == FindingStatus.HIT
        and f.finding_type == FindingType.MALWARE
        and not _is_fplist_source(cfg_by_id.get(f.source_id))
    }
    if len(malware_hit_sources) >= 2:
        score_f += 10.0
        contrib.append("+10 (bonus corroboración malware >=2 fuentes)")

    return int(round(score_f)), contrib


def compute_score(result: Result, cfg: LoadedConfig) -> ScoreSummary:
    """Calcula score y nivel sin modificar el Result."""
    cfg_by_id = _sources_by_id(cfg)
    by_key = result.findings_by_ip()

    dominant_key: str | None = None
    per_key_scores: dict[str, int] = {}
    per_key_contrib: dict[str, list[str]] = {}

    domain_key: str | None = None
    if result.target.target_type == TargetType.DOMAIN:
        domain_key = result.target.normalized

    for key, lst in by_key.items():
        s, contrib = _score_bucket(lst, cfg_by_id)
        per_key_scores[key] = s
        per_key_contrib[key] = contrib

    if per_key_scores:
        dominant_key = max(per_key_scores, key=lambda k: per_key_scores[k])
        base_score = per_key_scores[dominant_key]
    else:
        base_score = 0

    notes: list[str] = []

    if domain_key is not None and domain_key in by_key:
        domain_findings = by_key[domain_key]

        fplist_domain_hit = False
        for f in domain_findings:
            if f.status != FindingStatus.HIT:
                continue
            sc = cfg_by_id.get(f.source_id)
            if _is_fplist_source(sc):
                fplist_domain_hit = True
                break

        malware_hit_in_ips = False
        for ip in result.target.ips:
            for f in by_key.get(ip, []):
                if f.status != FindingStatus.HIT:
                    continue
                if f.finding_type != FindingType.MALWARE:
                    continue
                sc = cfg_by_id.get(f.source_id)
                if sc is None or _is_fplist_source(sc):
                    continue
                malware_hit_in_ips = True
                break
            if malware_hit_in_ips:
                break

        if fplist_domain_hit and not malware_hit_in_ips:
            if base_score > 10:
                notes.append(
                    "FPLIST: dominio/URL listado como falso positivo y no hay malware HIT en IPs => score cap a 10."
                )
            base_score = min(base_score, 10)

    final_score = max(0, min(100, int(round(base_score))))
    level = _risk_level_from_score(final_score)

    if dominant_key and per_key_contrib.get(dominant_key):
        notes.append(f"Score dominante '{dominant_key}': " + ", ".join(per_key_contrib[dominant_key]))

    return ScoreSummary(
        score=final_score,
        level=level,
        per_key=per_key_scores,
        dominant_key=dominant_key,
        notes=tuple(notes),
    )


def apply_score(result: Result, cfg: LoadedConfig, *, add_note: bool = False) -> ScoreSummary:
    """Calcula y aplica score dentro del Result.

    Si add_note=True, añade un resumen del scoring a result.notes.
    """
    summary = compute_score(result, cfg)
    result.risk_score = summary.score
    result.risk_level = summary.level
    if add_note:
        msg = f"Scoring: {summary.score}/100 ({summary.level.value})"
        result.notes.append(msg)
    return summary
