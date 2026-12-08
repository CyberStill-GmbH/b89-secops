"""Despacho de render por formato. Se ejecuta en un proceso hijo (ver server.py)."""
from __future__ import annotations

from .csv_out import render_csv
from .product_out import product_html
from .spec import Spec

CONTENT_TYPES = {
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "slides": "text/html; charset=utf-8",
}


def render(spec: Spec) -> tuple[str, bytes, int | None]:
    """Devuelve (content_type, bytes, paginas|None)."""
    if spec.format == "pdf":
        from .pdf_out import render_pdf

        data, pages = render_pdf(spec)
        return CONTENT_TYPES["pdf"], data, pages
    if spec.format == "xlsx":
        from .xlsx_out import render_xlsx

        return CONTENT_TYPES["xlsx"], render_xlsx(spec), None
    if spec.format in ("html", "slides"):
        return CONTENT_TYPES[spec.format], product_html(spec).encode("utf-8"), None
    return CONTENT_TYPES["csv"], render_csv(spec), None
