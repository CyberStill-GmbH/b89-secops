"""Contrato semántico por producto compartido entre sus formatos, a través de POST /render."""
import csv
import io
import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from app.spec import PRODUCT_KINDS, validate
from test_server import base_url, call  # noqa: F401 - fixture del servicio HTTP real


PRIVATE = "persona-sintetica@example.invalid"
GOLDEN = json.loads((Path(__file__).parent / "fixtures/product-exports.golden.json")
                    .read_text(encoding="utf-8"))
PROJECTIONS = {
    "daily": [("Cola WARM", "Sin dato de banda"),
              ("Cambios del turno", {"Alertas creadas": "18", "Muestra pendiente": "Sin muestra"}),
              ("Ventana", "Día cerrado en Lima")],
    "weekly": [("Revisiones", "Sin muestra"),
               ("Volumen por regla", {"Regla sintética": "27", "FP con evidencia": "6"}),
               ("Cobertura", "Revisadas sobre autocerradas")],
    "monthly": [("Incidentes de alto impacto", "7"),
                ("Tendencia", {"Incidentes en el mes previo": "9"}),
                ("Duraciones", {"MTTR": "72 minutos"}),
                ("Cobertura", {"Tiempo ahorrado": "Sin estimación"}),
                ("MTTR", "Duración media hasta el cierre")],
    "hot": [("Estado", "Abierto"),
            ("Cronología", {"Reapertura": "2026-11-10 09:30", "Acciones confirmadas": "2"}),
            ("Corte", "Hora de extracción")],
    "ai_quality": [("Adjudicación", "Sin muestra"),
                   ("Calidad por versión", {"Latencia p95": "325 ms", "Costo incierto": "Sin liquidación"}),
                   ("p95", "Percentil de latencia")],
}


def product(kind, fmt):
    first, *details, last = PROJECTIONS[kind]
    tables = [("Conclusión e incertidumbre", dict([first])), *details, ("Glosario", dict([last]))]
    return {
        "version": 1, "kind": kind, "format": fmt, "title": "Informe de prueba local",
        "period": {"from": "2026-10-01T05:00:00Z", "to": "2026-11-01T05:00:00Z"},
        "generatedAt": "2026-11-12T15:00:00Z", "timeZone": "America/Lima",
        "sources": ["Registro sintético local"],
        "sections": [{
            "type": "table", "heading": heading,
            "columns": [{"key": "metric", "kind": "text", "label": "Indicador"},
                        {"key": "value", "kind": "text", "label": "Resultado"}],
            "rows": [{"metric": metric, "value": value, "undeclared": PRIVATE}
                     for metric, value in rows.items()],
        } for heading, rows in tables],
    }


class HtmlRows(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.remote = []
        self.heading = self.metric = self.tag = ""
        self.in_body = False

    def handle_starttag(self, tag, attrs):
        self.tag = tag
        if tag == "tbody":
            self.in_body = True
        self.remote.extend(value for key, value in attrs if key in {"href", "src"}
                           and not value.startswith("#"))

    def handle_endtag(self, tag):
        if tag == "tbody":
            self.in_body = False
        self.tag = ""

    def handle_data(self, data):
        if self.tag == "h2":
            self.heading = data
        if self.in_body and self.tag == "th":
            self.metric = data
        if self.in_body and self.tag == "td":
            self.rows.append([self.heading, self.metric, data])


@pytest.mark.parametrize("kind,fmt", [(kind, fmt) for kind in PRODUCT_KINDS
                                     for fmt in ("pdf", "html", "csv", "xlsx")] + [("monthly", "slides")])
def test_export_golden(base_url, kind, fmt):
    status, headers, body = call(base_url + "/render", product(kind, fmt))
    assert status == 200, body[:180]
    expected = GOLDEN[kind]
    if fmt in ("html", "slides"):
        html = body.decode()
        parser = HtmlRows()
        parser.feed(html)
        assert parser.rows == expected and not parser.remote
        assert "default-src 'none'" in html
        assert PRIVATE not in html
        assert html.count('<th scope="row">') == len(expected)
    elif fmt == "csv":
        lines = list(csv.reader(io.StringIO(body.decode("utf-8-sig"))))
        assert lines == [["Sección", "Indicador", "Resultado"], *expected]
    elif fmt == "xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(body), read_only=True)
        rows = []
        for sheet in wb.worksheets[1:]:
            head, *items = sheet.values
            assert head == ("Indicador", "Resultado")
            rows.extend([sheet.title, *item] for item in items)
        assert rows == expected
        assert PRIVATE not in str(list(wb.worksheets[0].values))
        wb.close()
    else:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(body))
        assert len(reader.pages) == int(headers["X-B89-Report-Pages"])
        words = " ".join(" ".join(p.extract_text().split()) for p in reader.pages)
        assert PRIVATE not in words
        offset = 0
        previous = None
        for heading, metric, value in expected:
            for token in ((heading,) if heading != previous else ()) + (metric, value):
                offset = words.index(token, offset) + len(token)
            previous = heading


def test_projection_contract_and_local_resources(base_url):
    raw = product("monthly", "slides")
    raw["sections"][1]["columns"][1]["key"] = "private"
    assert call(base_url + "/render", raw)[0] == 400
    assert call(base_url + "/render", product("hot", "slides"))[0] == 400
    raw = product("monthly", "html")
    raw["sections"][0]["rows"][0]["value"] = '<img src="https://invalid.test/pixel">'
    status, _, body = call(base_url + "/render", raw)
    assert status == 200 and b"&lt;img" in body and b"<img" not in body


def test_print_slides_one_section_per_page():
    from pypdf import PdfReader
    from weasyprint import HTML
    from app.pdf_out import asset_fetcher
    from app.product_out import product_html

    spec = validate(product("monthly", "slides"))
    rendered = HTML(string=product_html(spec), url_fetcher=asset_fetcher).write_pdf()
    pages = PdfReader(io.BytesIO(rendered)).pages
    assert len(pages) == len(spec.sections) == 5
    for page, section in zip(pages, spec.sections, strict=True):
        assert section.heading in page.extract_text()
        assert page.mediabox.width > page.mediabox.height
