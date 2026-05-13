# SVRR/report/pdf_builder.py

"""
Generación del PDF con ReportLab.

Este módulo define estilos y componentes visuales (portada, badge de riesgo, tablas)
y construye el informe a partir de un ReportContext. Incluye protecciones para evitar
LayoutError (p.ej. escalado explícito del logo).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    Image,
)

from .template import ReportContext, ReportFindingRow, ReportSourcesInfo


BRAND_BLUE = colors.HexColor("#1F6FEB")
DARK_TEXT = colors.HexColor("#222222")
MID_TEXT = colors.HexColor("#666666")
LIGHT_LINE = colors.HexColor("#DDDDDD")
LIGHT_GRID = colors.HexColor("#E6E6E6")
COVER_BAND_HEIGHT = 2.2 * cm




_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

def _sanitize_text(s: str) -> str:
    """
    Normaliza texto para PDF: elimina controles, unifica espacios y reemplaza caracteres
    problemáticos.
    """

    if not s:
        return ""
    s = s.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    s = _CTRL.sub("", s)


    s = s.replace("…", "...")
    s = s.replace("–", "-").replace("—", "-")
    s = s.replace("“", '"').replace("”", '"').replace("’", "'")
    return s.strip()

def _esc(s: str) -> str:
    """
    Escapa texto para markup básico de ReportLab (ampersand y ángulos), tras sanitizarlo.
    """

    s = _sanitize_text(s)
    return (
        s.replace("&", "&amp;")
         .replace("<", "&lt;")
         .replace(">", "&gt;")
    )

def _p_rich(text_with_markup: str, style: ParagraphStyle) -> Paragraph:
    """Paragraph con markup controlado."""
    return Paragraph(_sanitize_text(text_with_markup), style)

def _p_plain(text: str, style: ParagraphStyle) -> Paragraph:
    """Paragraph para datos (escapado)."""
    return Paragraph(_esc(text), style)

def _color_to_hex(c: colors.Color) -> str:
    """
    Convierte un objeto Color de ReportLab a string hexadecimal #RRGGBB.
    """

    r = int(max(0, min(255, round(c.red * 255))))
    g = int(max(0, min(255, round(c.green * 255))))
    b = int(max(0, min(255, round(c.blue * 255))))
    return f"#{r:02X}{g:02X}{b:02X}"

def _status_colors(status: str) -> tuple[colors.Color, colors.Color]:
    """
    Devuelve colores de fondo y texto según el FindingStatus para pintar filas de tablas.
    """

    s = (status or "").strip().lower()
    if s == "marcado":
        return colors.HexColor("#FDECEC"), colors.HexColor("#8A1F1F")
    if s == "error" or s == "tiempo agotado":
        return colors.HexColor("#FFF6DB"), colors.HexColor("#6A4B00")
    if s == "saltado" or s == "sin soporte":
        return colors.HexColor("#F2F2F2"), colors.HexColor("#555555")
    return colors.HexColor("#EEF6EE"), colors.HexColor("#1F5E1F")

def _risk_badge(score: int | None, level: str) -> tuple[str, colors.Color]:
    """
    Construye el texto del badge de riesgo y su color según score y risk_level.
    """

    lvl = (level or "").strip().lower()
    if score is None:
        return "SIN SCORE", colors.HexColor("#999999")
    if lvl == "critico":
        return f"{score}/100 - CRÍTICO", colors.HexColor("#B00020")
    if lvl == "alto":
        return f"{score}/100 - ALTO", colors.HexColor("#D35400")
    if lvl == "medio":
        return f"{score}/100 - MEDIO", colors.HexColor("#B7950B")
    return f"{score}/100 - BAJO", colors.HexColor("#1E7E34")




def _styles():
    """
    Define y devuelve los ParagraphStyle usados por el PDF (títulos, tablas, badge, etc.).
    """

    base = getSampleStyleSheet()

    normal = ParagraphStyle(
        "SVRR_Normal",
        parent=base["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=13,
        textColor=DARK_TEXT,
        spaceAfter=4,
    )
    small = ParagraphStyle(
        "SVRR_Small",
        parent=normal,
        fontSize=9,
        leading=11.5,
    )
    tiny = ParagraphStyle(
        "SVRR_Tiny",
        parent=normal,
        fontSize=8,
        leading=10,
        textColor=DARK_TEXT,
    )
    title = ParagraphStyle(
        "SVRR_Title",
        parent=base["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=DARK_TEXT,
        spaceAfter=10,
    )
    h1 = ParagraphStyle(
        "SVRR_H1",
        parent=base["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=DARK_TEXT,
        spaceBefore=10,
        spaceAfter=6,
    )
    h2 = ParagraphStyle(
        "SVRR_H2",
        parent=base["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=DARK_TEXT,
        spaceBefore=8,
        spaceAfter=4,
    )


    badge_big = ParagraphStyle(
        "SVRR_BadgeBig",
        parent=normal,
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=16,
        textColor=colors.white,
        alignment=1,  
        spaceAfter=0,
    )


    band_small = ParagraphStyle(
        "SVRR_BandSmall",
        parent=small,
        fontName="Helvetica",
        fontSize=9,
        leading=11,
        textColor=colors.white,
        alignment=2,  
    )

    return {
        "title": title,
        "h1": h1,
        "h2": h2,
        "normal": normal,
        "small": small,
        "tiny": tiny,
        "badge_big": badge_big,
        "band_small": band_small,
    }




def _cover_band(canvas, doc, *, right_text: str):
    """Banda de color SOLO en portada."""
    w, h = A4
    canvas.saveState()


    canvas.setFillColor(BRAND_BLUE)
    canvas.rect(0, h - COVER_BAND_HEIGHT, w, COVER_BAND_HEIGHT, fill=1, stroke=0)


    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 12)
    canvas.drawString(2 * cm, h - 1.35 * cm, "SVRR - Informe")

    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 2 * cm, h - 1.35 * cm, _sanitize_text(right_text))

    canvas.restoreState()


def _footer(canvas, doc):
    """Footer común a todas las páginas."""
    w, _ = A4
    canvas.saveState()

    canvas.setStrokeColor(LIGHT_LINE)
    canvas.setLineWidth(0.8)
    canvas.line(2 * cm, 1.8 * cm, w - 2 * cm, 1.8 * cm)

    canvas.setFillColor(MID_TEXT)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(2 * cm, 1.2 * cm, "Generado automáticamente con fuentes OSINT. Uso orientativo.")
    canvas.drawRightString(w - 2 * cm, 1.2 * cm, f"Página {doc.page}")

    canvas.restoreState()


def _header_later_pages(canvas, doc, *, header_right: str):
    """Header minimalista para páginas 2+."""
    w, h = A4
    canvas.saveState()

    canvas.setStrokeColor(LIGHT_LINE)
    canvas.setLineWidth(0.8)
    canvas.line(2 * cm, h - 2.1 * cm, w - 2 * cm, h - 2.1 * cm)

    canvas.setFillColor(colors.HexColor("#333333"))
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(2 * cm, h - 1.75 * cm, "SVRR - Informe")

    canvas.setFont("Helvetica", 9)
    canvas.drawRightString(w - 2 * cm, h - 1.75 * cm, _sanitize_text(header_right))

    canvas.restoreState()


def _on_first_page(canvas, doc, *, header_right: str):
    """
    Callback de ReportLab para la portada: dibuja banda superior y footer.
    """

    _cover_band(canvas, doc, right_text=header_right)
    _footer(canvas, doc)


def _on_later_pages(canvas, doc, *, header_right: str):
    """
    Callback de ReportLab para páginas 2+: dibuja header minimalista y footer.
    """

    _header_later_pages(canvas, doc, header_right=header_right)
    _footer(canvas, doc)



def _kv_table(items: list[tuple[str, str]], styles) -> Table:
    """
    Construye una tabla clave/valor para la portada (target, fechas, IPs resueltas).
    """

    data = []
    for k, v in items:
        data.append([_p_rich(f"<b>{_esc(k)}</b>", styles["small"]), _p_plain(v, styles["small"])])

    t = Table(data, colWidths=[4.2 * cm, 11.5 * cm])
    t.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.25, LIGHT_GRID),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return t


def _risk_block(ctx: ReportContext, styles) -> Table:
    """
    Badge grande (más presencia) + barra debajo.
    """
    badge_text, badge_color = _risk_badge(ctx.risk_score, ctx.risk_level)
    score = ctx.risk_score if ctx.risk_score is not None else 0
    score = max(0, min(100, int(score)))


    badge_para = Paragraph(_esc(badge_text), styles["badge_big"])
    badge = Table([[badge_para]], colWidths=[17.0 * cm])
    badge.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), badge_color),
                ("BOX", (0, 0), (-1, -1), 0.0, badge_color),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )


    bar_w = 17.0 * cm
    fill_w = bar_w * (score / 100.0)

    bar = Table([["", ""]], colWidths=[fill_w, bar_w - fill_w], rowHeights=[0.35 * cm])
    bar.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), badge_color),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#EEEEEE")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
            ]
        )
    )

    block = Table([[badge], [bar]], colWidths=[17.0 * cm])
    block.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
    return block


def _sort_rows_hit_first(rows: tuple[ReportFindingRow, ...]) -> tuple[ReportFindingRow, ...]:
    """
    Agrupa HIT arriba dentro de cada bucket.
    Orden: HIT (marcado) -> ERROR/TIMEOUT -> resto (limpio/saltado/sin soporte).
    """
    def rank(r: ReportFindingRow) -> tuple[int, str]:
        st = (r.status or "").strip().lower()
        if st == "marcado":
            return (0, (r.source_name or r.source_id).lower())
        if st in ("error", "tiempo agotado"):
            return (1, (r.source_name or r.source_id).lower())
        return (2, (r.source_name or r.source_id).lower())

    return tuple(sorted(rows, key=rank))


def _finding_table(rows: tuple[ReportFindingRow, ...], styles) -> Table:

    """
    Construye la tabla de Findings para un bucket (dominio o IP), ordenando HIT primero.
    """

    col_w = [4.0 * cm, 1.8 * cm, 2.0 * cm, 7.2 * cm, 2.0 * cm]

    rows = _sort_rows_hit_first(rows)

    data = [[
        _p_rich("<b>Fuente</b>", styles["small"]),
        _p_rich("<b>Estado</b>", styles["small"]),
        _p_rich("<b>Tipo</b>", styles["small"]),
        _p_rich("<b>Detalle</b>", styles["small"]),
        _p_rich("<b>Fecha</b>", styles["small"]),
    ]]

    for r in rows:
        bg, fg = _status_colors(r.status)
        fg_hex = _color_to_hex(fg)

        fuente = (
            f"{_esc(r.source_name)}<br/>"
            f"<font size='8' color='#666666'>{_esc(r.source_id)}</font>"
        )

        detalle_parts = []
        if r.evidence:
            detalle_parts.append(f"<b>Evidence:</b> {_esc(r.evidence)}")
        if r.observations:
            detalle_parts.append(f"<b>Obs:</b> {_esc(r.observations)}")
        detalle = "<br/>".join(detalle_parts) if detalle_parts else "-"

        data.append([
            Paragraph(fuente, styles["tiny"]),
            Paragraph(f"<font color='{fg_hex}'><b>{_esc(r.status)}</b></font>", styles["tiny"]),
            _p_plain(r.finding_type, styles["tiny"]),
            Paragraph(detalle if detalle == "-" else detalle, styles["tiny"]),
            _p_plain(r.checked_at, styles["tiny"]),
        ])

    t = Table(data, colWidths=col_w, repeatRows=1)

    ts = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F2F2")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#333333")),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, LIGHT_LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, LIGHT_GRID),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]

    for i, r in enumerate(rows, start=1):
        bg, _ = _status_colors(r.status)
        ts.append(("BACKGROUND", (0, i), (-1, i), bg))

    t.setStyle(TableStyle(ts))
    return t


def _sources_table(sources: tuple[ReportSourcesInfo, ...], styles) -> Table:
    """
    Construye la tabla de fuentes consultadas con pesos y capacidades.
    """

    data = [[
        _p_rich("<b>Fuente</b>", styles["small"]),
        _p_rich("<b>Tipo</b>", styles["small"]),
        _p_rich("<b>Peso</b>", styles["small"]),
        _p_rich("<b>Soporta</b>", styles["small"]),
        _p_rich("<b>Role</b>", styles["small"]),
    ]]

    for s in sources:
        soporta = []
        if s.supports_ipv4:
            soporta.append("IPv4")
        if s.supports_ipv6:
            soporta.append("IPv6")
        if s.supports_domain:
            soporta.append("DOMAIN")
        soporta_txt = ", ".join(soporta) if soporta else "-"

        fuente = (
            f"{_esc(s.name)}<br/>"
            f"<font size='8' color='#666666'>{_esc(s.source_id)}</font>"
        )

        data.append([
            Paragraph(fuente, styles["tiny"]),
            _p_plain(s.kind, styles["tiny"]),
            _p_plain(f"{s.weight:g}", styles["tiny"]),
            _p_plain(soporta_txt, styles["tiny"]),
            _p_plain(s.role or "-", styles["tiny"]),
        ])

    t = Table(data, colWidths=[7.0 * cm, 2.0 * cm, 1.5 * cm, 3.2 * cm, 2.2 * cm], repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F2F2")),
                ("GRID", (0, 0), (-1, -1), 0.25, LIGHT_GRID),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return t


def _scaled_logo(path: str, *, max_w: float, max_h: float) -> Image:
    """Devuelve un Image escalado para que nunca rompa el layout.

    Nota: ReportLab interpreta el tamaño nativo del PNG en puntos (1px≈1pt).
    Si no escalamos explícitamente, un logo grande puede provocar LayoutError.
    """
    iw, ih = ImageReader(path).getSize()
    if not iw or not ih:
        img = Image(path, width=max_w, height=max_h)
        img.hAlign = "LEFT"
        return img

    scale = min(max_w / float(iw), max_h / float(ih))
    w = float(iw) * scale
    h = float(ih) * scale

    img = Image(path, width=w, height=h)
    img.hAlign = "LEFT"
    return img


def _default_logo_path() -> str | None:

    """
    Calcula una ruta opcional para un logo local.

    El repositorio público no debe incluir logos corporativos de terceros.
    Si se desea personalizar el informe, debe añadirse localmente un archivo
    SVRR/assets/logo.png. Si el archivo no existe, el PDF se genera sin logo.
    """

    p = Path(__file__).resolve().parents[1] / "assets" / "logo.png"
    return str(p) if p.exists() else None



def build_pdf(ctx: ReportContext, output_path: str, *, logo_path: str | None = None) -> str:
    """
    Genera el PDF final a partir de un ReportContext y lo escribe en la ruta indicada.
    """

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    styles = _styles()

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=3.0 * cm,    
        bottomMargin=2.2 * cm
    )

    story = []


    lp = logo_path or _default_logo_path()
    if lp:
        try:
            story.append(_scaled_logo(lp, max_w=6 * cm, max_h=1.4 * cm))
            story.append(Spacer(1, 0.15 * cm))
        except Exception:
            pass

    story.append(_p_rich("Informe SVRR - Reputación de red", styles["title"]))
    story.append(Spacer(1, 0.2 * cm))

    kv = [
        ("Generado", ctx.generated_at),
        ("Target original", ctx.target_original),
        ("Tipo", ctx.target_type),
        ("Normalizado", ctx.target_normalized),
        ("IPs resueltas", ", ".join(ctx.resolved_ips) if ctx.resolved_ips else "-"),
    ]
    story.append(_kv_table(kv, styles))
    story.append(Spacer(1, 0.35 * cm))


    story.append(_risk_block(ctx, styles))
    story.append(Spacer(1, 0.35 * cm))

    story.append(_p_rich(
        f"<b>Resumen:</b> hits={ctx.hits_count} | fallos={ctx.failed_checks_count} | fuentes consultadas={ctx.sources_consulted}",
        styles["normal"],
    ))

    if ctx.target_notes:
        story.append(Spacer(1, 0.15 * cm))
        story.append(_p_rich("<b>Notas de normalización/resolución:</b>", styles["normal"]))
        for n in ctx.target_notes:
            story.append(_p_plain(f"- {n}", styles["small"]))

    if ctx.result_notes:
        story.append(Spacer(1, 0.15 * cm))
        story.append(_p_rich("<b>Notas del análisis:</b>", styles["normal"]))
        for n in ctx.result_notes:
            story.append(_p_plain(f"- {n}", styles["small"]))

    story.append(PageBreak())


    story.append(_p_rich("Resumen ejecutivo", styles["h1"]))

    lvl = (ctx.risk_level or "").strip().lower()
    if ctx.risk_score is None:
        rec = ["No se pudo calcular score. Revisa scoring.py integrado en engine."]
    elif lvl == "critico":
        rec = [
            "Acción inmediata: bloquear IP/host y revisar logs.",
            "Si pertenece a tu organización: aislar el activo y revisar compromiso.",
        ]
    elif lvl == "alto":
        rec = [
            "Recomendado: bloquear o monitorizar activamente; revisar tráfico saliente.",
            "Contrastar con telemetría interna (EDR, proxy, DNS logs).",
        ]
    elif lvl == "medio":
        rec = [
            "Recomendado: monitorizar y verificar contexto (servicio expuesto, puertos, logs).",
            "Si hay actividad anómala, aplicar bloqueo preventivo.",
        ]
    else:
        rec = [
            "Sin indicios relevantes en fuentes consultadas. Vigilancia normal.",
            "Si el caso es sensible, complementar con telemetría interna.",
        ]

    story.append(_p_rich(f"<b>Riesgo:</b> {_esc(ctx.risk_level)} ({ctx.risk_score}/100)", styles["normal"]))
    story.append(Spacer(1, 0.15 * cm))
    story.append(_p_rich("<b>Recomendaciones:</b>", styles["normal"]))
    for r in rec:
        story.append(_p_plain(f"- {r}", styles["small"]))

    story.append(Spacer(1, 0.3 * cm))
    story.append(_p_rich("Hallazgos", styles["h1"]))
    story.append(_p_plain(
        "A continuación se muestran los hallazgos por dominio/host (si aplica) y por cada IP resuelta. "
        "Los HIT aparecen arriba dentro de cada tabla.",
        styles["normal"],
    ))

    for b in ctx.buckets:
        label = f"Dominio/Host: {b.key}" if b.is_domain_bucket else f"IP: {b.key}"
        story.append(Spacer(1, 0.25 * cm))
        story.append(_p_plain(label, styles["h2"]))
        story.append(_finding_table(b.findings, styles))


    story.append(PageBreak())
    story.append(_p_rich("Fuentes consultadas", styles["h1"]))
    story.append(_p_plain("Listado de fuentes habilitadas, con peso y capacidades.", styles["normal"]))
    story.append(Spacer(1, 0.15 * cm))
    story.append(_sources_table(ctx.sources_info, styles))


    story.append(Spacer(1, 0.4 * cm))
    story.append(_p_rich("Notas y limitaciones", styles["h1"]))
    lim = [
        "Los resultados dependen de fuentes OSINT; pueden existir falsos positivos o falsos negativos.",
        "Un estado 'sin soporte' indica que la fuente no cubre ese tipo de input (p. ej. IPv6) y no implica riesgo.",
        "Los 'bogons' (rangos no enroutables/públicos) no se consideran malicia: se reportan como UNSUPPORTED.",
        "En caso de TIMEOUT/ERROR, conviene reintentar o complementar con telemetría interna.",
    ]
    for x in lim:
        story.append(_p_plain(f"- {x}", styles["small"]))

    header_right = f"{ctx.target_normalized} | {ctx.generated_at}"

    doc.build(
        story,
        onFirstPage=lambda c, d: _on_first_page(c, d, header_right=header_right),
        onLaterPages=lambda c, d: _on_later_pages(c, d, header_right=header_right),
    )
    return output_path
