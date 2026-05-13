# SVRR/main.py

"""
Punto de entrada CLI de SVRR.

Este módulo:
- prepara sys.path para facilitar la ejecución,
- gestiona el modo con/sin API key (public_only / runtime_auth_key),
- ejecuta engine.analyze() y construye SIEMPRE el PDF final con ReportLab.
"""

from __future__ import annotations

import re
import os
import sys
from pathlib import Path


ABUSECH_LOGIN_URL = "https://auth.abuse.ch/"


def _ensure_project_root_on_syspath() -> Path:
    """
    Permite ejecutar:
      python SVRR/main.py ...
    desde la raíz del proyecto (o desde cualquier carpeta).

    Añade la carpeta "raíz del proyecto" (padre de SVRR/) a sys.path.
    """
    here = Path(__file__).resolve()
    project_root = here.parent.parent  
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))
    return project_root


def _safe_filename(s: str, *, max_len: int = 80) -> str:
    """
    Normaliza un string para construir un nombre de fichero seguro (solo alfanuméricos,
    guion, punto y guion bajo).
    """

    s = (s or "").strip()
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", s)
    s = s.strip("._-")
    if not s:
        s = "target"
    return s[:max_len]


def _ask_yes_no(prompt: str) -> bool:
    """
    Pregunta y/n de forma robusta.
    Acepta: y/yes/s/si  y  n/no
    """
    while True:
        ans = input(prompt).strip().lower()
        if ans in {"y", "yes", "s", "si"}:
            return True
        if ans in {"n", "no"}:
            return False
        print("Respuesta no válida. Escribe 'y' o 'n'.")


def _clean_api_key(key: str | None) -> str:
    """
    Normaliza una API key introducida por consola.

    Elimina espacios, comillas y caracteres no alfanuméricos para evitar
    que una key copiada desde un archivo, navegador o terminal incluya
    caracteres invisibles que puedan provocar errores HTTP en abuse.ch.
    """

    if not key:
        return ""

    key = key.strip().strip('"').strip("'")
    key = re.sub(r"[^a-zA-Z0-9]", "", key)
    return key


def _ask_api_key(env_name: str) -> str:
    """
    Solicita la API key de abuse.ch por consola y la normaliza.
    """

    while True:
        key = _clean_api_key(
            input(f"Introduce tu API key (se leerá como {env_name}): ")
        )

        if key:
            return key

        print("La API key no puede estar vacía. Pulsa Ctrl+C para salir del sistema.")


def _build_fallback_error_pdf(out_pdf: Path, *, target: str, err: str) -> str:
    """
    Genera un PDF mínimo de error SIEMPRE.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.pdfgen import canvas

        c = canvas.Canvas(str(out_pdf), pagesize=A4)
        w, h = A4

        c.setFont("Helvetica-Bold", 18)
        c.drawString(20 * mm, h - 25 * mm, "SVRR — Informe de error")

        c.setFont("Helvetica", 11)
        c.drawString(20 * mm, h - 40 * mm, f"Target: {target}")

        c.setFont("Helvetica-Bold", 12)
        c.drawString(20 * mm, h - 55 * mm, "Detalles:")

        c.setFont("Helvetica", 10)
        y = h - 65 * mm
        for line in (err or "").splitlines()[:40]:
            c.drawString(20 * mm, y, line[:140])
            y -= 5 * mm
            if y < 20 * mm:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = h - 25 * mm

        c.save()
        return str(out_pdf)
    except Exception:
        return str(out_pdf)


def main(argv: list[str] | None = None) -> int:
    """
    Ejecuta la CLI: procesa argumentos, gestiona el modo de autenticación, lanza análisis y
    genera el PDF.
    """

    project_root = _ensure_project_root_on_syspath()

    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("Uso: python SVRR/main.py <ip|dominio|url>")
        print("Ejemplos:")
        print("  python SVRR/main.py 8.8.8.8")
        print("  python SVRR/main.py example.com")
        print("  python SVRR/main.py http://94.103.84.81/")
        return 2
    
    print("\nPulsa Ctrl+C en cualquier momento para salir del sistema.\n")

    target = argv[0].strip()

    from datetime import datetime, timezone

    reports_dir = project_root / "SVRR" / "data" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_UTC")
    base = _safe_filename(target)
    out_pdf = reports_dir / f"svrr_{base}_{ts}.pdf"

    from SVRR.core.engine import analyze
    from SVRR.core.config_loader import load_config
    from SVRR.report.template import build_report_context
    from SVRR.report.pdf_builder import build_pdf
    from SVRR.core.utils import now_utc

    try:
        cfg = load_config(None)

        requires_key = []
        env_name = "ABUSECH_AUTH_KEY"
        for sc in cfg.sources:
            if not sc.enabled:
                continue
            if sc.kind != "api":
                continue
            if sc.auth is None:
                continue
            if getattr(sc.auth, "enabled", True) is not True:
                continue
            requires_key.append(sc.source_id)
            env_name = sc.auth.env or env_name

        runtime_auth_key: str | None = None
        public_only = False

        if requires_key:
            env_key = _clean_api_key(os.environ.get(env_name))

            if env_key:
                runtime_auth_key = env_key
                print(f"API key detectada en variable de entorno {env_name}.")
                print("Se consultarán también las fuentes API de abuse.ch.\n")
            else:
                print("AVISO: Algunas fuentes API requieren una API key de abuse.ch.")
                print("Si continúas sin key, el SVRR consultará SOLO las fuentes que NO la necesiten.\n")

                if _ask_yes_no("¿Quieres continuar SIN API key y consultar solo fuentes públicas? (y/n): "):
                    public_only = True
                else:
                    if _ask_yes_no("¿Tienes cuenta en abuse.ch? (y/n): "):
                        runtime_auth_key = _ask_api_key(env_name)
                    else:
                        print("\nPara usar las fuentes API necesitas una cuenta en abuse.ch.")
                        print(f"Regístrate / inicia sesión aquí: {ABUSECH_LOGIN_URL}\n")
                        runtime_auth_key = _ask_api_key(env_name)
        res = analyze(target, runtime_auth_key=runtime_auth_key, public_only=public_only)

        ts2 = now_utc().strftime("%Y%m%d_%H%M%S_UTC")
        base2 = _safe_filename(res.target.normalized)
        out_pdf2 = reports_dir / f"svrr_{base2}_{ts2}.pdf"

        cfg2 = load_config(None)
        ctx = build_report_context(res, cfg2)
        pdf_path = build_pdf(ctx, str(out_pdf2))

        rl = res.risk_level.value if res.risk_level else "-"
        rs = res.risk_score if res.risk_score is not None else "-"
        print(f"\nTARGET: {res.target.original} -> normalized={res.target.normalized} | type={res.target.target_type.value}")
        print(
            f"RISK: score={rs} | level={rl} | "
            f"hits={res.hits_count()} | "
            f"fallos={res.failed_checks_count()} | "
            f"fuentes={res.sources_consulted()}"
            )
        print(f"Informe PDF generado en: {pdf_path}")

        return 0
    except KeyboardInterrupt:
        print("\nEjecución cancelada por el usuario.")
        return 130

    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        pdf_path = _build_fallback_error_pdf(out_pdf, target=target, err=err)
        print(f"[ERROR] {err}")
        print(f"PDF de error generado en: {pdf_path}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
