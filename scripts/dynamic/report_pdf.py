"""Exportación PDF de informes markdown (reportlab platypus, pasivo).

Renderiza el subconjunto markdown que usan los informes EVD: encabezados,
tablas pipe, listas, reglas horizontales y párrafos, con inline `codigo` y
**negrita**. Cabecera con identidad del laboratorio y pie con paginación +
sha256 del contenido fuente (integridad evidenciable).

Las fuentes estándar de reportlab usan WinAnsi (cp1252): los caracteres no
cubiertos (flechas, etc.) se transliteran de forma determinista.
"""
from __future__ import annotations

import hashlib
import re
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (HRFlowable, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

# WinAnsi no cubre flechas ni algunos símbolos: transliteración determinista.
TRANSLITERATE = {
    "→": "->", "←": "<-", "↔": "<->", "≤": "<=", "≥": ">=", "×": "x",
    "×": "x", "•": "-", "⇒": "=>",
}


def sanitize(text: str) -> str:
    for char, repl in TRANSLITERATE.items():
        text = text.replace(char, repl)
    return "".join(c if c.encode("cp1252", errors="ignore") else "?" for c in text)


def esc(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def inline(text: str) -> str:
    """Escape XML y aplica formato inline básico sobre el texto ya escapado."""
    out = esc(sanitize(text))
    out = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)
    out = re.sub(r"`([^`]+)`", r'<font face="Courier" size="8">\1</font>', out)
    out = re.sub(r"~~([^~]+)~~", r"<strike>\1</strike>", out)
    return out


STYLES = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=17, leading=21,
                         spaceBefore=10, spaceAfter=8, textColor=colors.HexColor("#1a2e4a")),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=16,
                         spaceBefore=12, spaceAfter=5, textColor=colors.HexColor("#1a2e4a")),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=11, leading=14,
                         spaceBefore=9, spaceAfter=4, textColor=colors.HexColor("#31517e")),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13.5,
                           spaceAfter=5),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9.5, leading=13,
                             leftIndent=14, bulletIndent=4, spaceAfter=2.5),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=7.5, leading=9.5),
    "cellhead": ParagraphStyle("cellhead", fontName="Helvetica-Bold", fontSize=7.5, leading=9.5,
                               textColor=colors.white),
}


def _split_table_row(line: str) -> list[str]:
    cells = line.strip().strip("|").split("|")
    return [c.strip() for c in cells]


def _is_separator(line: str) -> bool:
    return bool(re.fullmatch(r"\|?[\s:|-]+\|", line.strip())) and "-" in line


def parse_md(md: str) -> list:
    """Convierte el markdown de los informes en flowables platypus."""
    flow: list = []
    lines = md.splitlines()
    i = 0
    usable_width = A4[0] - 36 * mm
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and _is_separator(lines[i + 1]):
            header = _split_table_row(stripped)
            rows: list[list] = [[Paragraph(inline(c), STYLES["cellhead"]) for c in header]]
            j = i + 2
            while j < len(lines) and lines[j].strip().startswith("|"):
                cells = _split_table_row(lines[j])
                while len(cells) < len(header):
                    cells.append("")
                rows.append([Paragraph(inline(c), STYLES["cell"]) for c in cells[:len(header)]])
                j += 1
            widths = [usable_width / len(header)] * len(header)
            table = Table(rows, colWidths=widths, repeatRows=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#31517e")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9db3cc")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eef3f9")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]))
            flow += [table, Spacer(1, 5)]
            i = j
            continue
        if stripped.startswith("###"):
            flow.append(Paragraph(inline(stripped.lstrip("#").strip()), STYLES["h3"]))
        elif stripped.startswith("##"):
            flow.append(Paragraph(inline(stripped.lstrip("#").strip()), STYLES["h2"]))
        elif stripped.startswith("#"):
            flow.append(Paragraph(inline(stripped.lstrip("#").strip()), STYLES["h1"]))
        elif stripped == "---":
            flow.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#9db3cc"),
                                   spaceBefore=6, spaceAfter=6))
        elif re.match(r"^[-*] ", stripped):
            flow.append(Paragraph(inline(stripped[2:]), STYLES["bullet"], bulletText="-"))
        else:
            # párrafo: fusionar líneas consecutivas de texto plano
            parts = [stripped]
            while i + 1 < len(lines):
                nxt = lines[i + 1].strip()
                if not nxt or nxt.startswith(("#", "|", "-", "*")) or nxt == "---":
                    break
                parts.append(nxt)
                i += 1
            flow.append(Paragraph(inline(" ".join(parts)), STYLES["body"]))
        i += 1
    return flow


def md_to_pdf_bytes(md: str, title: str = "informe") -> bytes:
    """Renderiza markdown a PDF. El pie incluye sha256 del markdown fuente."""
    digest = hashlib.sha256(md.encode("utf-8")).hexdigest()
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title=sanitize(title),
                            author="laboratorio gminst4ll-forensics",
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm)

    def footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#5a6b82"))
        canvas.drawString(18 * mm, 9 * mm, f"gminst4ll-forensics · sha256 fuente: {digest[:32]}…")
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"página {canvas.getPageNumber()}")
        canvas.restoreState()

    doc.build(parse_md(md), onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
