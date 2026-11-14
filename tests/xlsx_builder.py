"""標準ライブラリだけで、読み込みの試験用の OOXML 部品を組み立てる。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import escape as html_escape
from zipfile import ZIP_DEFLATED, ZipFile


def escape(text: str) -> str:
    return html_escape(text, quote=False)


def quoteattr(text: str) -> str:
    return '"' + html_escape(text, quote=True) + '"'


MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE = "http://schemas.openxmlformats.org/package/2006/relationships"
STRICT_MAIN = "http://purl.oclc.org/ooxml/spreadsheetml/main"
STRICT_REL = "http://purl.oclc.org/ooxml/officeDocument/relationships"


def cell(
    value: str = "",
    ref: str | None = None,
    kind: str = "inlineStr",
    *,
    formula: str | None = None,
    formula_attrs: str = "",
    cached: bool = True,
    rich: str | None = None,
) -> str:
    attrs = f" t={quoteattr(kind)}" + (f" r={quoteattr(ref)}" if ref is not None else "")
    f = f"<f {formula_attrs}>{escape(formula)}</f>" if formula is not None else ""
    if kind == "inlineStr":
        v = f"<is>{rich if rich is not None else '<t>' + escape(value) + '</t>'}</is>"
    else:
        v = f"<v>{escape(value)}</v>" if cached else ""
    return f"<c{attrs}>{f}{v}</c>"


def row(cells, number: int | None = None, *, hidden: bool = False) -> str:
    attrs = (f' r="{number}"' if number is not None else "") + (' hidden="1"' if hidden else "")
    return f"<row{attrs}>{''.join(cells)}</row>"


def rows(values) -> str:
    return "".join(row([cell(str(v)) for v in r], i) for i, r in enumerate(values, 1))


def hyperlink(ref: str, rid: str | None = None, location: str | None = None) -> str:
    attrs = f"ref={quoteattr(ref)}"
    if rid is not None:
        attrs += f" r:id={quoteattr(rid)}"
    if location is not None:
        attrs += f" location={quoteattr(location)}"
    return f"<hyperlink {attrs}/>"


@dataclass
class Sheet:
    body: str = ""
    name: str = "一覧"
    state: str = "visible"
    kind: str = "worksheet"
    links: str = ""
    relations: list[tuple[str, str, str]] = field(default_factory=list)
    internal_relations: list[tuple[str, str, str]] = field(default_factory=list)
    hidden_columns: bool = False
    raw: str | None = None


def relationships(items, rel_uri: str = REL, *, internal_items=()) -> str:
    body = ""
    for relations, mode in ((items, ' TargetMode="External"'), (internal_items, "")):
        body += "".join(
            f"<Relationship Id={quoteattr(rid)} Type={quoteattr(rel_uri + '/' + kind)} "
            f"Target={quoteattr(target)}{mode}/>"
            for rid, kind, target in relations
        )
    return f'<Relationships xmlns="{PACKAGE}">{body}</Relationships>'


def write_book(
    path,
    sheets: list[Sheet] | None = None,
    *,
    strings: list[str] | None = None,
    rich_strings: list[str] | None = None,
    strict: bool = False,
    prefix: bool = False,
    overrides: dict[str, str | bytes | None] | None = None,
    comments: str = "",
    uppercase: bool = False,
):
    sheets = sheets if sheets is not None else [Sheet()]
    ns, rel_uri = (STRICT_MAIN, STRICT_REL) if strict else (MAIN, REL)
    # 既定の xl/ 以下とは異なる部品名と、相対・絶対の Target を使う。
    parts = {
        "_rels/.rels": relationships([("office", "officeDocument", "/data/book.xml")], rel_uri),
        "data/book.xml": f'<workbook xmlns="{ns}" xmlns:r="{rel_uri}"><sheets>'
        + "".join(
            f'<sheet name={quoteattr(s.name)} sheetId="{i}" r:id="s{i}" '
            f"state={quoteattr(s.state)}/>"
            for i, s in enumerate(sheets, 1)
        )
        + "</sheets></workbook>",
        "data/_rels/book.xml.rels": relationships(
            [(f"s{i}", s.kind, f"./sheets/../sheets/s{i}.xml") for i, s in enumerate(sheets, 1)]
            + (
                [("strings", "sharedStrings", "/data/strings.xml")]
                if strings is not None or rich_strings is not None
                else []
            ),
            rel_uri,
        ).replace(' TargetMode="External"', ""),
        "data/comments.xml": comments,
    }
    # パッケージ内の関係は内部の Target。
    parts["_rels/.rels"] = parts["_rels/.rels"].replace(' TargetMode="External"', "")
    if strings is not None or rich_strings is not None:
        parts["data/strings.xml"] = (
            f'<sst xmlns="{ns}">'
            + "".join(f"<si><t>{escape(s)}</t></si>" for s in strings or [])
            + "".join(f"<si>{s}</si>" for s in rich_strings or [])
            + "</sst>"
        )
    for i, sheet in enumerate(sheets, 1):
        cols = '<cols><col min="1" max="5" hidden="1"/></cols>' if sheet.hidden_columns else ""
        links = f"<hyperlinks>{sheet.links}</hyperlinks>" if sheet.links else ""
        parts[f"data/sheets/s{i}.xml"] = (
            sheet.raw
            if sheet.raw is not None
            else (
                f'<worksheet xmlns="{ns}" xmlns:r="{rel_uri}">{cols}'
                f"<sheetData>{sheet.body}</sheetData>{links}</worksheet>"
            )
        )
        if sheet.relations or sheet.internal_relations:
            parts[f"data/sheets/_rels/s{i}.xml.rels"] = relationships(
                sheet.relations, rel_uri, internal_items=sheet.internal_relations
            )
    if prefix:
        for name, xml in parts.items():
            if xml and name != "data/comments.xml":
                root = (
                    "Relationships"
                    if name.endswith(".rels")
                    else (
                        "workbook"
                        if name == "data/book.xml"
                        else "sst"
                        if name == "data/strings.xml"
                        else "worksheet"
                    )
                )
                uri = PACKAGE if root == "Relationships" else ns
                xml = xml.replace(f'xmlns="{uri}"', f'xmlns:p="{uri}"')
                parts[name] = re.sub(r"(<\/?)([A-Za-z][\w]*)(?=[\s/>])", r"\1p:\2", xml)
    parts.update(overrides or {})
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        for name, xml in parts.items():
            if xml is not None:
                archive.writestr(name.upper() if uppercase else name, xml)
    return path
