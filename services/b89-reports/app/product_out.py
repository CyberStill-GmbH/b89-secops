"""Documento autónomo para las proyecciones autorizadas de S6. El PDF usa el mismo HTML."""
from __future__ import annotations

from base64 import b64encode
from hashlib import sha256
from html import escape
from pathlib import Path

from .common import fmt_dt, fmt_period
from .spec import Spec, TableSection

ASSET_DIR = Path(__file__).parent


def _table(section: TableSection, index: int) -> str:
    heads = "".join(f'<th scope="col">{escape(c.label)}</th>' for c in section.columns)
    rows = []
    for row in section.rows:
        name = escape(row["metric"] or "—")
        value = escape(row["value"] or "—")
        rows.append(f'<tr><th scope="row">{name}</th><td>{value}</td></tr>')
    return (f'<table aria-labelledby="titulo-{index}"><thead><tr>{heads}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>')


def _links(index: int, count: int) -> str:
    links = []
    if index > 1:
        links.append(f'<a rel="prev" href="#seccion-{index - 1}">Anterior</a>')
    if index < count:
        links.append(f'<a rel="next" href="#seccion-{index + 1}">Siguiente</a>')
    return (f'<nav aria-label="Controles de la diapositiva {index}">'
            f'{"".join(links)}<span>{index} de {count}</span></nav>')


def _hash_permission(asset: str) -> str:
    digest = b64encode(sha256(asset.encode("utf-8")).digest()).decode("ascii")
    return f"'sha256-{digest}'"


def product_html(spec: Spec) -> str:
    slides = spec.format == "slides"
    style = (ASSET_DIR / "product.css").read_text(encoding="utf-8")
    script = (ASSET_DIR / "product-slides.js").read_text(encoding="utf-8") if slides else ""
    policy = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
              f"style-src {_hash_permission(style)}; script-src "
              + (_hash_permission(script) if script else "'none'"))
    title = escape(spec.title)
    meta = (f'{escape(fmt_period(spec.period, spec.tz))} · {escape(spec.time_zone)}'
            f'<br>Corte {escape(fmt_dt(spec.generated_at, spec.tz))} · {escape(spec.classification)}')
    header = f'<header><p class="brand">B89 SOC</p><h1>{title}</h1><p class="meta">{meta}</p></header>'
    parts = []
    for index, section in enumerate(spec.sections, 1):
        heading = f'<h2 id="titulo-{index}">{escape(section.heading)}</h2>'
        top = header if index == 1 else ""
        sources = ""
        if index == len(spec.sections) and spec.sources:
            items = "".join(f"<li>{escape(source)}</li>" for source in spec.sources)
            sources = f'<aside aria-label="Fuentes"><h3>Fuentes</h3><ul>{items}</ul></aside>'
        controls = _links(index, len(spec.sections)) if slides else ""
        parts.append(f'<section id="seccion-{index}" tabindex="-1" aria-labelledby="titulo-{index}">'
                     f'{top}{heading}{_table(section, index)}{sources}{controls}</section>')
    mode = "slides" if slides else "report"
    pages = "".join(parts)
    return (f'<!doctype html><html lang="es-PE"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{title}</title><style>{style}</style></head><body class="{mode}">'
            f'<main>{pages}</main>{f"<script>{script}</script>" if script else ""}</body></html>')
