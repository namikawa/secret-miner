"""Excel の値・場所・表・リンクと、安全な失敗の分類。"""

from __future__ import annotations

import json
from zipfile import ZipFile

import pytest
from fakes import FakeFactory
from test_leak import assert_no_fragments, format_fragments, json_strings
from xlsx_builder import Sheet, cell, escape, hyperlink, row, rows, write_book

from secret_miner import cli
from secret_miner.filters import Policy
from secret_miner.mask import Masker
from secret_miner.report import _location_json, format_location, group_findings
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import (
    RESET,
    Entry,
    FileRecord,
    Location,
    Row,
    ScanSettings,
    Unit,
    collect_files,
    read_units,
)
from secret_miner.stats import LabelStats
from secret_miner.xlsx import address, column_letters, unescape

LABELS = load_labels()
RULES = load_known_rules()


def read(path, settings=None):
    settings = settings or ScanSettings(header_words=LABELS.header_words)
    entry = Entry(str(path), str(path), path.name, "xlsx")
    record = FileRecord(str(path))
    return list(read_units(entry, settings, record)), record


def detect(path, settings=None):
    settings = settings or ScanSettings(header_words=LABELS.header_words)
    record = FileRecord(str(path))
    stats = LabelStats()
    hits, raw = cli.scan_entry(
        Entry(str(path), str(path), path.name, "xlsx"),
        settings,
        record,
        RULES,
        LABELS,
        Policy(),
        stats,
    )
    return hits, raw, record, stats


@pytest.mark.parametrize("suffix", ["xlsx", "xlsm", "XLSX", "XLSM"])
@pytest.mark.parametrize(
    "strict,prefix", [(False, False), (False, True), (True, False), (True, True)]
)
def test_cell_types_hidden_and_namespaces(tmp_path, suffix, strict, prefix):
    f = FakeFactory(701)
    shared, inline, rich, result = [f.github().value for _ in range(4)]
    text = rows([["ID", "メモ"]]) + row(
        [
            cell("0", "B2", "s"),
            cell(inline, "C2"),
            cell("1", "D2", "s"),
            cell(result, "E2", "str", formula='"cached"'),
            cell("45200", "F2", "n"),
            cell("2026-11-14", "G2", "d"),
            cell("1", "H2", "b"),
            cell("#N/A", "I2", "e"),
            cell("", "J2", "n", formula="1+1", cached=False),
        ],
        2,
        hidden=True,
    )
    rich_xml = f"<r><t>{rich[:10]}</t></r><rPh><t>ふりがな</t></rPh><r><t>{rich[10:]}</t></r>"
    path = write_book(
        tmp_path / f"book.{suffix}",
        [
            Sheet(text, hidden_columns=True),
            Sheet(rows([[inline]]), state="hidden"),
            Sheet(kind="chartsheet", raw="<!DOCTYPE chart><chart/>"),
        ],
        strings=[shared],
        rich_strings=[rich_xml],
        strict=strict,
        prefix=prefix,
        uppercase=True,
    )
    items, record = read(path)
    units = [i for i in items if isinstance(i, Unit)]
    assert record.status == "scanned" and record.kind == "xlsx" and not record.warnings
    assert [u.text for u in units] == [
        "ID",
        "メモ",
        shared,
        inline,
        rich,
        result,
        "45200",
        "2026-11-14",
        inline,
    ]
    hits, _, _, _ = detect(path)
    assert {h.value for h in hits} == {shared, inline, rich, result}
    assert {h.unit.sheet_index for h in hits} == {1, 2}


def test_inline_rich_and_single_pass_escapes(tmp_path):
    assert unescape("_x005F_x0041_ _x0041_ _x000D_ _xD800_") == "_x0041_ A \r _xD800_"
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(
                row(
                    [
                        cell(rich="<r><t>前_x000D_</t></r><rPh><t>除く</t></rPh><r><t>後</t></r>"),
                        cell("_x005F_x0041_", kind="str"),
                        cell("_x0041_", kind="n"),
                        cell("_x0041_", kind="d"),
                    ]
                ),
                name="名_x0041__x005F_x0041_",
            )
        ],
        strings=[],
    )
    units = [u for u in read(path)[0] if isinstance(u, Unit)]
    assert [u.text for u in units] == ["前\r後", "_x0041_", "_x0041_", "_x0041_"]
    assert units[0].sheet == "名A_x0041_"


def test_addresses_gaps_omissions_and_order(tmp_path):
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(
                row([cell("first"), cell("next")])
                + row([cell("jump", "C12"), cell("last")], 12)
                + row([cell("after")])
            )
        ],
    )
    units = [u for u in read(path)[0] if isinstance(u, Unit)]
    assert [(u.row, u.column_index) for u in units] == [(1, 1), (1, 2), (12, 3), (12, 4), (13, 1)]
    row12 = [r for r in read(path)[0] if isinstance(r, Row)][1]
    assert row12.cells[:2] == [None, None] and len(row12.cells) == 4
    assert address("XFD1048576") == (1048576, 16384)
    assert column_letters(16384) == "XFD"
    locations = [
        Location("p", "xlsx", row=r, column_index=c, sheet_index=s, part=p, char=n)
        for s, r, c, p, n in [
            (2, 1, 1, "cell", 1),
            (1, 12, 3, "formula", 1),
            (1, 12, 3, "link", 1),
            (1, 12, 3, "cell", 2),
            (1, 12, 3, "cell", 1),
            (1, 12, 2, "formula", 1),
        ]
    ]
    assert sorted(locations, key=lambda loc: loc.sort_key()) == [
        locations[i] for i in [5, 4, 3, 2, 1, 0]
    ]


def test_sheet_name_mask_before_truncate_and_location(tmp_path):
    fake = FakeFactory(702).github()
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(row([cell(fake.text, "C12")], 12), name="あ" * 38 + fake.value + "末尾" * 10)],
    )
    hits, raw, _, _ = detect(path)
    masker = Masker(hits, LABELS.all_words, raw)
    location = hits[0].unit.location(hits[0].start)
    got = _location_json(location, masker)
    assert got["kind"] == "xlsx" and got["cell"] == "C12"
    assert got["sheet"] == ("あ" * 38 + masker.mask_text(fake.value) + "末尾" * 10)[:40] + "…"
    assert got["sheet_index"] == 1 and got["column_index"] == 3
    assert got["part"] == "cell" and got["char"] == 1 and got["row"] == 12
    assert got["column_name"] is None
    assert "・C12 セル・1 文字目" in format_location(location, masker)
    assert fake.value not in json.dumps(got, ensure_ascii=False)


def test_headers_tables_context_and_stats(tmp_path):
    f = FakeFactory(703)
    pw, horizontal = f.mixed(12), f.mixed(12)
    body = row([cell("表題")], 1) + row([cell("ID"), cell("PW"), cell("暗証番号")], 3)
    body += row([cell("alice"), cell(pw), cell("813", kind="n")], 4)
    body += row([cell("項目"), cell("値")], 6)
    body += row([cell("パスワード"), cell(horizontal, "D7")], 7)
    path = write_book(tmp_path / "a.xlsx", [Sheet(body), Sheet(rows([["本文"], [pw]]))])
    hits, raw, record, stats = detect(path)
    assert record.status == "scanned" and not record.warnings
    assert {h.value for h in hits} == {pw, horizontal, "813"}
    assert all(h.unit.sheet_index == 1 for h in hits)
    masker = Masker(hits, LABELS.all_words, raw)
    findings = group_findings(hits, masker)
    contexts = [p.context for finding in findings for p in finding.places]
    assert any("ID:" in c and "PW:" in c and "暗証番号:" in c for c in contexts)
    assert any("D 列:" in c for c in contexts)
    assert stats.summarize(masker).outcomes["table_label"] == 3


@pytest.mark.parametrize("header_row,blank", [(20, False), (21, False), (21, True)])
def test_header_search_uses_excel_row_numbers(tmp_path, header_row, blank):
    # 空白直後の見出しの更新は、20 行の探索範囲の外でも有効。
    body = row([cell("表題")], 1)
    for n in range(2, header_row):
        body += row([cell("   " if blank and n == header_row - 1 else "本文")], n)
    body += row([cell("ID"), cell("PW")], header_row)
    path = write_book(tmp_path / "a.xlsx", [Sheet(body)])
    sheet_rows = [r for r in read(path)[0] if isinstance(r, Row)]
    assert sheet_rows[-1].is_header == (header_row == 20 or blank)


def test_links_formulas_shared_formulas_and_comments(tmp_path):
    f = FakeFactory(704)
    same, userinfo, fragment, formula_value, ignored = [f.mixed(12) for _ in range(5)]
    url = f"https://example.test/?token={same}"
    body = row([cell("ID"), cell("メモ")], 1)
    body += row(
        [
            cell(url, "B2"),
            cell(
                "",
                "C2",
                "str",
                formula=f'HYPERLINK("https://example.test/?token={formula_value}","表示")',
                cached=False,
            ),
            cell(
                "",
                "D2",
                "str",
                formula_attrs='t="shared" si="0"',
                formula=f'HYPERLINK("https://example.test/?token={formula_value}","表示")',
                cached=False,
            ),
            cell("", "E2", "str", formula_attrs='t="shared" si="0"', formula="", cached=False),
        ],
        2,
    )
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(
                body,
                links=(
                    hyperlink("B2:D2 F5", "same")
                    + hyperlink("A5", "user")
                    + hyperlink("C7", "frag", "/login?token=" + fragment)
                    + hyperlink("G2", location=f"Sheet!{ignored}")
                    + hyperlink("H2", "missing")
                ),
                internal_relations=[("comments", "comments", "../comments.xml")],
                relations=[
                    ("same", "hyperlink", url),
                    ("user", "hyperlink", f"https://alice:{userinfo}@example.test/"),
                    ("frag", "hyperlink", "https://example.test/"),
                ],
            )
        ],
        comments=(
            '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<authors><author>著者</author></authors><commentList><comment ref="A1" authorId="0">'
            f"<text><r><t>{escape('PW:' + ignored)}</t></r></text>"
            "</comment></commentList></comments>"
        ),
    )
    with ZipFile(path) as archive:
        rels = archive.read("data/sheets/_rels/s1.xml.rels").decode()
        assert (
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments"'
            in rels
        )
        assert 'Target="../comments.xml"/>' in rels
        assert escape("PW:" + ignored) in archive.read("data/comments.xml").decode()
    items, record = read(path)
    assert record.status == "scanned"
    assert [type(i) for i in items[:6]] == [Unit, Unit, Row, Unit, Row, Unit]
    units = [u for u in items if isinstance(u, Unit)]
    assert [u.part for u in units] == ["cell"] * 3 + ["formula"] * 2 + ["link"] * 3
    hits, raw, _, _ = detect(path)
    assert {h.value for h in hits} == {same, userinfo, fragment, formula_value}
    masker = Masker(hits, LABELS.all_words, raw)
    findings = group_findings(hits, masker)
    twice = next(f for f in findings if len(f.places) == 2 and f.places[0].location.part == "cell")
    assert [p.location.part for p in twice.places] == ["cell", "link"]
    assert {p.location.column_index for p in twice.places} == {2}
    for hit in hits:
        loc = hit.unit.location(hit.start)
        if loc.part != "cell":
            got = _location_json(loc, masker)
            assert got["column_name"] is None
            assert ("リンク先" if loc.part == "link" else "数式") in got["display"]


@pytest.mark.parametrize(
    "name,head,status,kind,reason",
    [
        ("old.xls", b"\xd0\xcf\x11\xe0", "unscanned", "xlsx", "保存し直す"),
        ("encrypted.xlsx", b"\xd0\xcf\x11\xe0", "unscanned", "xlsx", "パスワードを外す"),
        ("binary.xlsb", b"PK\x03\x04bad", "unscanned", "xlsx", "バイナリ形式"),
        ("~$book.xlsx", b"\0temporary", "excluded", "text", "バイナリ"),
        ("bad.xlsx", b"PK\x03\x04bad", "unscanned", "xlsx", "ZIP として開けない"),
    ],
)
def test_format_detection(tmp_path, scan, name, head, status, kind, reason):
    path = tmp_path / name
    path.write_bytes(head)
    (tmp_path / "ok.txt").write_text("検査する本文", encoding="utf-8")
    entries, _ = collect_files([str(path)], str(tmp_path / "out"), ScanSettings())
    assert entries[0].table == "xlsx"
    items, record = read(path)
    assert not items and record.status == status and record.kind == kind
    assert reason in record.reasons[0]
    result = scan(str(path), str(tmp_path / "ok.txt"))
    assert result.code == (0 if status == "excluded" else 2)


@pytest.mark.parametrize("body", ["<html>パスワード：{v}</html>", "メモ\tパスワード：{v}"])
def test_xls_named_text_uses_text_locations(tmp_path, scan, body):
    value = FakeFactory(705).mixed(12)
    path = tmp_path / "text.xls"
    path.write_text(body.format(v=value), encoding="utf-8")
    items, record = read(path)
    assert record.kind == "text" and len(items) == 1 and items[0].kind == "text"
    result = scan(str(path))
    assert result.code == 1
    loc = result.findings["findings"][0]["locations"][0]
    assert loc["kind"] == "text" and loc["line"] == 1 and loc["column"] > 1


@pytest.mark.parametrize(
    "part", ["_rels/.rels", "data/book.xml", "data/_rels/book.xml.rels", "data/strings.xml"]
)
@pytest.mark.parametrize("damage", ["missing", "broken", "dtd", "entity"])
def test_common_part_failures_are_unscanned(tmp_path, scan, part, damage):
    bad = {
        "missing": None,
        "broken": "<broken>",
        "dtd": "<!DOCTYPE x><x/>",
        "entity": '<!DOCTYPE x [<!ENTITY a "expanded">]><x>&a;</x>',
    }[damage]
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(rows([[FakeFactory(706).github().value]]))],
        strings=["shared"],
        overrides={part: bad},
    )
    items, record = read(path)
    assert items == [] and record.status == "unscanned"
    cause = {
        "missing": "見つからない",
        "broken": "壊れている",
        "dtd": "DTD を含む",
        "entity": "DTD を含む",
    }[damage]
    assert record.reasons == [f"Excel のブックの共通の部品を読めない（{cause}）"]
    result = scan(str(path))
    assert result.code == 2 and result.findings["summary"]["findings"] == 0
    assert result.findings["files"][0]["reasons"] == record.reasons


def test_broken_sheet_preserves_complete_rows_and_next_sheet(tmp_path, scan):
    f = FakeFactory(707)
    a, b, c, incomplete = [f.github().value for _ in range(4)]
    broken = (
        "<worksheet><sheetData>"
        + row([cell(b)], 1)
        + '<row r="2">'
        + cell(incomplete)
        + "<broken></row>"
    )
    path = write_book(
        tmp_path / "a.xlsx", [Sheet(rows([[a]])), Sheet(raw=broken), Sheet(rows([[c]]))]
    )
    items, record = read(path)
    assert record.status == "partial" and RESET not in items
    assert [u.text for u in items if isinstance(u, Unit)] == [a, b, c]
    result = scan(str(path))
    assert result.code == 2 and result.findings["summary"]["findings"] == 3
    assert result.findings["files"][0]["reasons"] == [
        "2 枚目のシートを最後まで読めなかった（壊れている）"
    ]


def test_broken_sheet_tail_keeps_links_read_before(tmp_path):
    """リンクの一覧より後ろで壊れたシートでも、読み終えたリンク先を検査する。"""
    value = FakeFactory(711).mixed(12)
    broken = (
        '<worksheet xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheetData>" + row([cell("表示")], 1) + "</sheetData>"
        "<hyperlinks>" + hyperlink("A1", "h") + "</hyperlinks><pageSetup"
    )
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(rows([["first"]])),
            Sheet(
                raw=broken, relations=[("h", "hyperlink", f"https://example.test/?token={value}")]
            ),
            Sheet(rows([["last"]])),
        ],
    )
    items, record = read(path)
    assert record.status == "partial"
    assert record.reasons == ["2 枚目のシートを最後まで読めなかった（壊れている）"]
    units = [u for u in items if isinstance(u, Unit)]
    assert [(u.sheet_index, u.part) for u in units] == [
        (1, "cell"),
        (2, "cell"),
        (2, "link"),
        (3, "cell"),
    ]
    hits, _, _, _ = detect(path)
    assert [(h.value, h.unit.part) for h in hits] == [(value, "link")]


@pytest.mark.parametrize("part", ["data/sheets/s2.xml", "data/sheets/_rels/s2.xml.rels"])
@pytest.mark.parametrize("damage", ["broken", "dtd", "entity"])
def test_sheet_part_failure_continues(tmp_path, part, damage):
    bad = {
        "broken": "<broken>",
        "dtd": "<!DOCTYPE x><x/>",
        "entity": '<!DOCTYPE x [<!ENTITY a "expanded">]><x>&a;</x>',
    }[damage]
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(rows([["first"]])), Sheet(rows([["second"]])), Sheet(rows([["last"]]))],
        overrides={part: bad},
    )
    items, record = read(path)
    assert record.status == "partial"
    cause = "壊れている" if damage == "broken" else "DTD を含む"
    assert record.reasons == [f"2 枚目のシートを最後まで読めなかった（{cause}）"]
    assert [u.text for u in items if isinstance(u, Unit)] == ["first", "last"]


@pytest.mark.parametrize("ref", ["XFE1", "A1048577", "not-a-cell", "A0", "A2", "ZZZZ1"])
def test_invalid_cell_addresses_stop_only_sheet(tmp_path, ref):
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(row([cell("first")], 1) + row([cell("bad", ref)], 1)), Sheet(rows([["last"]]))],
    )
    items, record = read(path)
    assert record.status == "partial"
    cause = (
        "Excel の上限を超える番地がある" if ref in ("XFE1", "A1048577", "ZZZZ1") else "壊れている"
    )
    assert record.reasons == [f"1 枚目のシートを最後まで読めなかった（{cause}）"]
    assert [u.text for u in items if isinstance(u, Unit)] == ["first", "last"]


@pytest.mark.parametrize("index", ["-1", "1", "abc"])
def test_invalid_shared_index_stops_sheet(tmp_path, index):
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(row([cell(index, kind="s")])), Sheet(rows([["next"]]))],
        strings=["valid"],
    )
    items, record = read(path)
    assert record.reasons == ["1 枚目のシートを最後まで読めなかった（壊れている）"]
    assert record.status == "partial" and [u.text for u in items if isinstance(u, Unit)] == ["next"]


@pytest.mark.parametrize(
    "setting,part",
    [
        ("max_xlsx_bytes", None),
        ("max_text_bytes", "_rels/.rels"),
        ("max_text_bytes", "data/_rels/book.xml.rels"),
        ("max_text_bytes", "data/strings.xml"),
    ],
)
def test_common_size_limits_boundaries(tmp_path, setting, part):
    path = write_book(tmp_path / "a.xlsx", strings=["shared"])
    if part is not None:
        with ZipFile(path) as book:
            padded = book.read(part).decode() + " " * 2000
        write_book(path, strings=["shared"], overrides={part: padded})
    with ZipFile(path) as book:
        size = book.getinfo(part).file_size if part else sum(i.file_size for i in book.infolist())
    for limit, status in [(size, "scanned"), (size - 1, "unscanned")]:
        settings = ScanSettings(**{setting: limit})
        items, record = read(path, settings)
        assert record.status == status
        if status == "unscanned":
            assert items == []
            expected = (
                "Excel のブックの展開後の大きさが上限を超えている"
                if part is None
                else "Excel のブックの共通の部品を読めない（テキストの上限を超えている）"
            )
            assert record.reasons == [expected]


def test_sheet_relationship_size_limit(tmp_path):
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(rows([["first"]])),
            Sheet(rows([["second"]]), relations=[("link", "hyperlink", "x" * 2000)]),
            Sheet(rows([["last"]])),
        ],
    )
    with ZipFile(path) as book:
        size = book.getinfo("data/sheets/_rels/s2.xml.rels").file_size
    assert read(path, ScanSettings(max_text_bytes=size))[1].status == "scanned"
    items, record = read(path, ScanSettings(max_text_bytes=size - 1))
    assert record.reasons == [
        "2 枚目のシートを最後まで読めなかった（関係の一覧がテキストの上限を超えている）"
    ]
    assert record.status == "partial" and [u.text for u in items if isinstance(u, Unit)] == [
        "first",
        "last",
    ]


@pytest.mark.parametrize("kind", ["inline", "shared", "formula", "row"])
def test_field_and_row_limits(tmp_path, kind):
    if kind == "row":
        body = row([cell("abcde"), cell("fghij")])
    elif kind == "shared":
        body = row([cell("0", kind="s")])
    elif kind == "formula":
        body = row([cell("", kind="n", formula="https://ab", cached=False)])
    else:
        body = row([cell("abcdefghij")])
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(body), Sheet(rows([["next"]]))],
        strings=["abcdefghij"] if kind == "shared" else None,
    )
    # shared の番号の文字は値の文字数に含めない。
    assert read(path, ScanSettings(max_csv_field_chars=10))[1].status == "scanned"
    items, record = read(path, ScanSettings(max_csv_field_chars=9))
    assert record.reasons == [
        "1 枚目のシートを最後まで読めなかった（欄か 1 行の文字数が上限を超えた）"
    ]
    assert record.status == "partial" and [u.text for u in items if isinstance(u, Unit)] == ["next"]


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf"), True, "1024"])
def test_max_xlsx_config_rejects_invalid(value):
    with pytest.raises(cli.ConfigError):
        cli.parse_config({"scan": {"max_xlsx_mb": value}})


def test_max_xlsx_config_default_and_fraction():
    assert ScanSettings().max_xlsx_bytes == 1 << 30
    assert cli.parse_config({"scan": {"max_xlsx_mb": 0.5}}).scan.max_xlsx_bytes == 1 << 19


@pytest.mark.usefixtures("unmasked_reports")
def test_no_excel_fragments_in_any_output(tmp_path, scan):
    f = FakeFactory(708)
    values = [f.mixed(16) for _ in range(5)]
    cell_value, link_value, formula_value, shared_value, name_value = values
    data = tmp_path / "data"
    data.mkdir()
    write_book(
        data / "a.xlsx",
        [
            Sheet(
                rows([["ID", "メモ"]])
                + row(
                    [
                        cell(f"PW:{cell_value}"),
                        cell("表示"),
                        cell(
                            "",
                            kind="str",
                            formula=f'HYPERLINK("https://example.test/?token={formula_value}","表示")',
                            cached=False,
                        ),
                        cell("0", kind="s"),
                        cell("0", kind="s"),
                        cell(f"PW:{name_value}"),
                    ],
                    2,
                ),
                name="表" + name_value,
                links=hyperlink("B2", "h"),
                relations=[("h", "hyperlink", f"https://example.test/?token={link_value}")],
            )
        ],
        strings=[f"PW:{shared_value}"],
    )
    # 検出されない値を壊れた XML の属性・DTD に置いても理由へ出さない。
    bad_values = [f.mixed(16) for _ in range(2)]
    write_book(
        data / "broken.xlsx",
        [
            Sheet(rows([[f"PW:{cell_value}"]])),
            Sheet(raw=f'<worksheet secret="{bad_values[0]}"><broken></worksheet>'),
            Sheet(rows([[f"PW:{name_value}"]])),
        ],
    )
    write_book(
        data / "unscanned.xlsx",
        overrides={"data/book.xml": f'<!DOCTYPE x [<!ENTITY a "{bad_values[1]}">]><x>&a;</x>'},
    )
    result = scan(str(data))
    assert result.code == 2 and result.findings["summary"]["findings"] == 5
    assert {r["status"] for r in result.findings["files"]} == {"partial", "unscanned"}
    assert_no_fragments(
        [(v, 0) for v in values + bad_values],
        {
            "report": result.report,
            "report.html": result.html,
            "json": "\0".join(json_strings(result.findings)),
            "stdout": result.stdout,
            "stderr": result.stderr,
        },
        format_fragments(),
    )


def test_formula_between_cells_does_not_flush_pending(tmp_path, monkeypatch):
    """読み手の返す順が変わっても、独立した単位は行の pending をまとめない。"""
    from secret_miner import sources

    value = FakeFactory(709).mixed(12)
    first = Unit("PW", "p", "xlsx", row=2, column_index=1, sheet="s", sheet_index=1, part="cell")
    second = Unit(value, "p", "xlsx", row=2, column_index=2, sheet="s", sheet_index=1, part="cell")
    formula = Unit(
        'HYPERLINK("https://example.test/")',
        "p",
        "xlsx",
        row=2,
        column_index=3,
        sheet="s",
        sheet_index=1,
        part="formula",
    )
    items = [first, formula, second, sources.Row([first, second], ["項目", "値"], False)]
    monkeypatch.setattr(cli, "read_units", lambda *args: iter(items))
    hits, _ = cli.scan_entry(
        Entry("p", "p", "p", "xlsx"), ScanSettings(), FileRecord("p"), RULES, LABELS, Policy()
    )
    assert len(hits) == 1 and hits[0].value == value
    assert hits[0].row is items[-1]


def test_ignored_parts_do_not_count_toward_expansion_limit(tmp_path):
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(rows([["value"]])), Sheet(kind="chartsheet")],
        comments="x" * 100_000,
        overrides={"vbaProject.bin": b"x" * 100_000},
    )
    with ZipFile(path) as book:
        total = sum(
            i.file_size
            for i in book.infolist()
            if i.filename not in ("data/comments.xml", "vbaProject.bin", "data/sheets/s2.xml")
        )
    items, record = read(path, ScanSettings(max_xlsx_bytes=total))
    assert record.status == "scanned" and [u.text for u in items if isinstance(u, Unit)] == [
        "value"
    ]


def test_encoding_setting_only_affects_text_fallback(tmp_path):
    path = write_book(tmp_path / "a.xlsx", [Sheet(rows([["日本語"]]))])
    from secret_miner.sources import glob_to_regex

    settings = ScanSettings(encodings=[(glob_to_regex("**"), "ascii")])
    assert read(path, settings)[1].status == "scanned"
    path.write_text("日本語", encoding="utf-8")
    assert read(path, settings)[1].status == "unscanned"


def test_internal_strings_and_missing_parts(tmp_path):
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(row([cell("0", kind="s")])), Sheet(rows([["last"]]))],
        overrides={"data/sheets/s1.xml": None},
    )
    items, record = read(path)
    assert record.status == "partial"
    assert record.reasons == ["1 枚目のシートを最後まで読めなかった（見つからない）"]
    assert [u.text for u in items if isinstance(u, Unit)] == ["last"]
    # sharedStrings の関係が無くても、共有文字列の欄がなければ正常。
    path = write_book(path, [Sheet(rows([["value"]]))])
    assert read(path)[1].status == "scanned"


def test_escaped_links_formulas_are_not_unescaped(tmp_path):
    target = "https://example.test/?token=_x0041_%42"
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(
                row([cell("", kind="n", formula=f'HYPERLINK("{target}")', cached=False)]),
                links=hyperlink("B2", "h"),
                relations=[("h", "hyperlink", target)],
            )
        ],
    )
    units = [u for u in read(path)[0] if isinstance(u, Unit)]
    assert units[0].text == f'HYPERLINK("{target}")'
    assert units[1].text == target


@pytest.mark.parametrize(
    "part",
    [
        "_rels/.rels",
        "data/book.xml",
        "data/_rels/book.xml.rels",
        "data/strings.xml",
        "data/sheets/s1.xml",
        "data/sheets/_rels/s1.xml.rels",
    ],
)
def test_dtd_is_rejected_before_entity_declaration(tmp_path, monkeypatch, part):
    from secret_miner import xlsx

    create_parser = xlsx.expat.ParserCreate
    declarations = []

    def parser(*args, **kwargs):
        result = create_parser(*args, **kwargs)
        result.EntityDeclHandler = lambda *args: declarations.append(args)
        return result

    monkeypatch.setattr(xlsx.expat, "ParserCreate", parser)
    body = '<!DOCTYPE x [<!ENTITY a "small"><!ENTITY b "&a;&a;">]><x>&b;</x>'
    path = write_book(tmp_path / "a.xlsx", strings=["value"], overrides={part: body})
    items, record = read(path)
    assert not declarations and not items
    assert record.status == ("partial" if "/sheets/" in part else "unscanned")
    prefix = (
        "1 枚目のシートを最後まで読めなかった"
        if "/sheets/" in part
        else "Excel のブックの共通の部品を読めない"
    )
    assert record.reasons == [f"{prefix}（DTD を含む）"]


@pytest.mark.parametrize("failure", ["badzip", "zlib", "eof", "runtime", "unsupported", "os"])
@pytest.mark.parametrize(
    "part", ["data/book.xml", "data/sheets/s2.xml", "data/sheets/_rels/s2.xml.rels"]
)
def test_zip_member_read_errors_are_classified(tmp_path, monkeypatch, failure, part):
    import zlib
    from zipfile import BadZipFile

    error = {
        "badzip": BadZipFile,
        "zlib": zlib.error,
        "eof": EOFError,
        "runtime": RuntimeError,
        "unsupported": NotImplementedError,
        "os": OSError,
    }[failure]
    path = write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(rows([["first"]])),
            Sheet(rows([["second"]]), relations=[("h", "hyperlink", "https://example.test/")]),
            Sheet(rows([["last"]])),
        ],
    )
    original = ZipFile.open

    def open_member(self, name, *args, **kwargs):
        if getattr(name, "filename", name) == part:
            raise error("入力からの文字列")
        return original(self, name, *args, **kwargs)

    monkeypatch.setattr(ZipFile, "open", open_member)
    items, record = read(path)
    if "/sheets/" in part:
        assert record.status == "partial"
        assert [u.text for u in items if isinstance(u, Unit)] == ["first", "last"]
    else:
        assert record.status == "unscanned" and items == []
    prefix = (
        "2 枚目のシートを最後まで読めなかった"
        if "/sheets/" in part
        else "Excel のブックの共通の部品を読めない"
    )
    assert record.reasons == [f"{prefix}（壊れている）"]
    assert "入力からの文字列" not in "".join(record.reasons)


def test_unexpected_memory_error_is_not_swallowed(tmp_path, monkeypatch):
    path = write_book(tmp_path / "a.xlsx")

    def fail(*args, **kwargs):
        raise MemoryError()

    monkeypatch.setattr(ZipFile, "open", fail)
    with pytest.raises(MemoryError):
        read(path)


@pytest.mark.parametrize(
    "body",
    [
        row([], 1048577),
        row([cell("v", "A1048576")], 1048576) + row([cell("v")]),
        row([cell("v", "XFD1"), cell("overflow")], 1),
    ],
)
def test_implicit_row_and_column_overflow(tmp_path, body):
    path = write_book(tmp_path / "a.xlsx", [Sheet(body), Sheet(rows([["last"]]))])
    items, record = read(path)
    assert record.status == "partial"
    assert record.reasons == [
        "1 枚目のシートを最後まで読めなかった（Excel の上限を超える番地がある）"
    ]
    assert [u.text for u in items if isinstance(u, Unit)][-1] == "last"


def test_field_limit_stops_while_accumulating(tmp_path, monkeypatch):
    from secret_miner.xlsx import Worksheet

    path = write_book(
        tmp_path / "a.xlsx", [Sheet(row([cell("x" * 200_000)])), Sheet(rows([["next"]]))]
    )
    lengths = []
    original = Worksheet.charge

    def charge(self, count):
        lengths.append(self.cell_size)
        return original(self, count)

    monkeypatch.setattr(Worksheet, "charge", charge)
    items, record = read(path, ScanSettings(max_csv_field_chars=100))
    assert record.status == "partial" and [u.text for u in items if isinstance(u, Unit)] == ["next"]
    assert max(lengths) <= 100
    assert record.reasons == [
        "1 枚目のシートを最後まで読めなかった（欄か 1 行の文字数が上限を超えた）"
    ]


def test_expansion_limit_before_workbook_xml_read(tmp_path, monkeypatch):
    from secret_miner.xlsx import Workbook

    path = write_book(tmp_path / "a.xlsx")
    with ZipFile(path) as archive:
        padded = archive.read("data/book.xml").decode() + " " * 100_000
    write_book(path, overrides={"data/book.xml": padded})
    called = []

    def read_workbook_xml(*args):
        called.append(True)
        pytest.fail("展開後の上限を超えたブックの XML を読み始めた")

    monkeypatch.setattr(Workbook, "read", read_workbook_xml)
    items, record = read(path, ScanSettings(max_xlsx_bytes=10_000))
    assert record.status == "unscanned" and not items and not called
    assert record.reasons == ["Excel のブックの展開後の大きさが上限を超えている"]


@pytest.mark.parametrize("part", ["_rels/.rels", "data/_rels/book.xml.rels"])
def test_missing_required_relationship_is_not_corrupt_xml(tmp_path, part):
    from xlsx_builder import relationships

    path = write_book(tmp_path / "a.xlsx", overrides={part: relationships([])})
    items, record = read(path)
    assert not items and record.status == "unscanned"
    assert record.reasons == ["Excel のブックの共通の部品を読めない（見つからない）"]


@pytest.mark.parametrize(
    "part,xml",
    [
        (
            "_rels/.rels",
            '<Relationships><Relationship Id="r" Type="officeDocument"/></Relationships>',
        ),
        (
            "data/_rels/book.xml.rels",
            '<Relationships><Relationship Target="missing"/></Relationships>',
        ),
        ("data/book.xml", '<workbook><sheets><sheet name="一覧"/></sheets></workbook>'),
        (
            "data/sheets/s1.xml",
            '<worksheet><hyperlinks><hyperlink id="h"/></hyperlinks></worksheet>',
        ),
        ("data/sheets/_rels/s1.xml.rels", '<Relationships><Relationship Id="h"/></Relationships>'),
    ],
)
def test_missing_xml_attribute_is_corrupt_part(tmp_path, part, xml):
    path = write_book(
        tmp_path / "a.xlsx",
        [Sheet(relations=[("h", "hyperlink", "https://example.test/")])],
        overrides={part: xml},
    )
    items, record = read(path)
    sheet = "/sheets/" in part
    assert not items and record.status == ("partial" if sheet else "unscanned")
    prefix = (
        "1 枚目のシートを最後まで読めなかった" if sheet else "Excel のブックの共通の部品を読めない"
    )
    assert record.reasons == [f"{prefix}（壊れている）"]


def test_header_after_omitted_excel_rows(tmp_path):
    body = row([cell("ID"), cell("PW")], 1)
    body += row([cell("alice"), cell("メモ")], 2)
    body += row([cell("ID"), cell("暗証番号")], 25)
    path = write_book(tmp_path / "a.xlsx", [Sheet(body)])
    sheet_rows = [r for r in read(path)[0] if isinstance(r, Row)]
    assert [r.is_header for r in sheet_rows] == [True, False, True]
    assert sheet_rows[-1].header == ["ID", "暗証番号"]


def test_reordered_header_with_omitted_excel_cell(tmp_path, scan):
    f = FakeFactory()
    pw, reference = f.mixed(12), f.mixed(12)
    body = rows([["ID", "PW", "備考"]])
    body += row([cell("備考", "A2"), cell("PW", "C2"), cell("ID", "D2")], 2)
    body += row(
        [cell("試験メモ", "A3"), cell(reference, "B3"), cell(pw, "C3"), cell("試験用", "D3")],
        3,
    )
    write_book(tmp_path / "a.xlsx", [Sheet(body)])
    run = scan("a.xlsx")
    (finding,) = run.findings["findings"]
    assert finding["rule_ids"] == ["table-password"]
    (loc,) = finding["locations"]
    assert (loc["cell"], loc["column_name"]) == ("C3", "PW")
