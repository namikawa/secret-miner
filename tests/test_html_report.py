"""PR 7 の受け入れ基準 1〜8: 構成、集計、HTML の安全、伏せ字、操作と印刷。"""

from __future__ import annotations

import csv
import re
from collections import Counter
from dataclasses import replace
from datetime import datetime
from html.parser import HTMLParser
from importlib import resources

import pytest
from fakes import FakeFactory, fullwidth
from html_helpers import ReportParser, html_text
from test_leak import assert_no_fragments
from xlsx_builder import Sheet, cell, row, write_book

from secret_miner.cli import detect_unit
from secret_miner.detectors import Hit
from secret_miner.filters import merge_hits
from secret_miner.mask import Masker
from secret_miner.report import LIMITATIONS, ScanResult, group_findings, render_html, render_json
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import FileRecord, Unit

LABELS = load_labels()
RULES = load_known_rules()


class Node:
    def __init__(self, tag="", attrs=()):
        self.tag = tag
        self.attrs = dict(attrs)
        self.children = []

    @property
    def text(self):
        return "".join(child.text if isinstance(child, Node) else child for child in self.children)

    def all(self, tag=None, cls=None):
        result = []
        if (tag is None or self.tag == tag) and (
            cls is None or cls in self.attrs.get("class", "").split()
        ):
            result.append(self)
        for child in self.children:
            if isinstance(child, Node):
                result.extend(child.all(tag, cls))
        return result


class TreeParser(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.root = Node()
        self.stack = [self.root]
        self.feed(html)
        assert len(self.stack) == 1

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in {"meta", "input", "br"}:
            self.stack.append(node)

    def handle_endtag(self, tag):
        assert self.stack[-1].tag == tag
        self.stack.pop()

    def handle_data(self, text):
        self.stack[-1].children.append(text)


def tree(html):
    return TreeParser(html).root


def section(root, id):
    return next(node for node in root.all("section") if node.attrs["id"] == id)


def assert_safe(html):
    parser = ReportParser()
    parser.feed(html)
    for tag, attrs in parser.elements:
        assert tag not in {"script", "iframe", "object", "embed", "img", "link", "form", "details"}
        assert "src" not in attrs
        assert not any(key.lower().startswith("on") for key in attrs)
        if "href" in attrs:
            assert attrs["href"].startswith("#")
    metas = [attrs for tag, attrs in parser.elements if tag == "meta"]
    assert {"charset": "utf-8"} in metas
    assert {"name": "referrer", "content": "no-referrer"} in metas
    assert {
        "http-equiv": "Content-Security-Policy",
        "content": "default-src 'none'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'",
    } in metas
    return {(tag, tuple(sorted(attrs))) for tag, attrs in parser.elements}


def write(path, text):
    path.write_text(text, encoding="utf-8")


def test_output_files_stdout_and_json_schema(tmp_path, scan):
    write(tmp_path / "a.txt", FakeFactory().github().value)
    run = scan("a.txt")
    assert {p.name for p in run.run_dir.iterdir()} == {"report.html", "findings.json"}
    assert run.stdout.splitlines()[-1] == f"レポート: {run.run_dir}/report.html"
    assert list(run.findings) == [
        "tool",
        "version",
        "started_at",
        "fail_on",
        "exit_code",
        "summary",
        "findings",
        "files",
        "warnings",
        "label_stats",
        "review",
    ]
    finding = run.findings["findings"][0]
    assert list(finding) == [
        "id",
        "confidence",
        "kind",
        "name",
        "rule_ids",
        "masked_value",
        "length",
        "locations",
    ]
    assert list(finding["locations"][0]) == [
        "path",
        "kind",
        "line",
        "column",
        "display",
        "confidence",
        "rule_ids",
        "context",
    ]


def test_sections_counts_and_breakdowns_match_json(tmp_path, scan):
    factory = FakeFactory()
    common, other = factory.github(), factory.mixed(14)
    write(tmp_path / "a.txt", common.value + "\nPW: password\n")
    with open(tmp_path / "b.csv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["メモ"], [common.value], [common.value], [f"PW: {other}"]])
    write_book(tmp_path / "c.xlsx", [Sheet(row([cell(common.value)], 1))])
    # 上位 10 と同数時のパスの順を確かめる。
    for i in range(12):
        write(tmp_path / f"x{i:02}.txt", common.value)
    run = scan(".")
    root = tree(run.html)
    assert [s.attrs["id"] for s in root.all("section")] == [
        "summary",
        "findings",
        "review",
        "files",
        "stats",
        "limits",
    ]
    assert "見落としの確認" in section(root, "review").text
    summary = section(root, "summary")
    tiles = summary.all(cls="tile")
    doc = run.findings
    assert [int(t.all(cls="big")[0].text.removesuffix("件")) for t in tiles] == [
        doc["summary"]["findings"],
        doc["summary"]["files_inspected"],
        0,
        0,
    ]
    assert "テキスト 13・CSV・TSV 1・Excel 1" in tiles[1].text
    assert f"{doc['summary']['bytes_inspected']:,} バイト" in tiles[1].text
    legend = summary.all(cls="legend")[0].text
    for level, label in [("high", "高"), ("medium", "中"), ("low", "低")]:
        assert f"{label} {doc['summary']['by_confidence'][level]}" in legend
    by_kind, by_file = {}, {}
    for f in doc["findings"]:
        by_kind.setdefault(f["kind"], Counter())[f["confidence"]] += 1
        for path in {loc["path"] for loc in f["locations"]}:
            by_file.setdefault(path, Counter())[f["confidence"]] += 1
    panels = summary.all(cls="panel")[:2]
    for panel, counts, limit in [(panels[0], by_kind, None), (panels[1], by_file, 10)]:
        expected = sorted(counts, key=lambda key: (-counts[key].total(), key))[:limit]
        rows = panel.all("tr")
        assert [r.all("td")[0].text for r in rows] == expected
        maximum = max(c.total() for c in counts.values())
        for r, key in zip(rows, expected, strict=True):
            assert int(r.all("td")[-1].text) == counts[key].total()
            assert [s.attrs["style"] for s in r.all("span") if "style" in s.attrs] == [
                f"width:{100 * counts[key][level] / maximum:.1f}%"
                for level in ("high", "medium", "low")
            ]
    assert [li.text for li in section(root, "limits").all("li")] == LIMITATIONS
    assert len(summary.all(cls="how")[0].all("li")) == 3


@pytest.mark.parametrize("mixed", [False, True], ids=["tsv-only", "mixed-formats"])
def test_inspected_file_breakdown_includes_tsv(tmp_path, scan, mixed):
    write(tmp_path / "a.tsv", "項目\tメモ\n通常\t本文\n")
    if mixed:
        write(tmp_path / "b.txt", "通常の本文\n")
        write(tmp_path / "c.csv", "項目,メモ\n通常,本文\n")
        write_book(tmp_path / "d.xlsx", [Sheet(row([cell("通常の本文")], 1))])
    run = scan(".")
    assert run.code == 0
    inspected = section(tree(run.html), "summary").all(cls="tile")[1]
    counts = (1, 2, 1) if mixed else (0, 1, 0)
    assert f"テキスト {counts[0]}・CSV・TSV {counts[1]}・Excel {counts[2]}" in inspected.text
    assert sum(counts) == int(inspected.all(cls="big")[0].text.removesuffix("件"))
    assert sum(counts) == run.findings["summary"]["files_inspected"]


@pytest.mark.parametrize(
    ("text", "extra", "status"),
    [
        ("PW: password", (), "clean"),
        ("PW: password", ("--fail-on", "low"), "found"),
        ("通常の本文", (), "clean"),
    ],
)
def test_verdict_threshold_and_empty_states(tmp_path, scan, text, extra, status):
    write(tmp_path / "a.txt", text)
    run = scan("a.txt", extra=extra)
    root = tree(run.html)
    assert len(root.all(cls=f"v-{status}")) == 1
    assert not root.all(cls="v-gap")
    if status == "clean":
        assert "以上の検出はありません" in root.all(cls="v-clean")[0].text
    if text == "通常の本文":
        assert "検出はありません。" in section(root, "findings").text
    assert "未検査・一部のみ検査のファイルはありません。" in section(root, "files").text
    assert "警告はありません。" in section(root, "files").text
    assert_safe(run.html)


def test_gap_and_zero_inspected_verdict(tmp_path, scan):
    write(tmp_path / "a.txt", FakeFactory().github().value)
    (tmp_path / "bad.xlsx").write_bytes(b"PK\x03\x04broken")
    run = scan(".")
    root = tree(run.html)
    assert run.code == 2
    assert root.all(cls="v-found") and root.all(cls="v-gap")
    assert "未検査 1 件・一部のみ検査 0 件" in root.all(cls="v-gap")[0].text
    assert root.all(cls="v-gap")[0].all("a")[0].attrs["href"] == "#files"
    (tmp_path / "bin").write_bytes(b"\x00binary")
    empty = scan("bin")
    assert empty.code == 2
    assert "検査したファイルが 0 件です" in tree(empty.html).all(cls="v-gap")[0].text
    assert "ラベルが当たった箇所はありません。" in empty.report


PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "&amp;",
    "\"'",
    "</style>",
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_input_is_text_only_in_all_fields(payload):
    def render(value):
        fake = FakeFactory().github()
        unit = Unit(
            "本文 " + value + "\n" + fake.value,
            value + ".xlsx",
            "xlsx",
            sheet=value,
            sheet_index=1,
            row=2,
            column_index=1,
            column_name=value,
            part="cell",
        )
        hits = detect_unit(unit, RULES, LABELS)
        masker = Masker(hits, LABELS.all_words)
        result = ScanResult(
            group_findings(hits, masker),
            [
                FileRecord(value, "xlsx", status="partial", reasons=[value], warnings=[value]),
            ],
            "medium",
            2,
            datetime(2026, 11, 15),
        )
        return render_html(result, masker)

    html = render(payload)
    assert assert_safe(html) == assert_safe(render("通常の文字"))
    assert payload in html_text(html)  # 少なくともパス・警告には文字として残る。
    root = tree(html)
    assert payload in section(root, "files").text
    assert payload[:40] in root.all(cls="pos")[0].text  # シート名
    # 列名の文字の条件に合わないものは、列番号で出す。
    assert "A2 セル" in root.all(cls="pos")[0].text


@pytest.mark.parametrize("value", ["class", "style", "high", "scanned", "password"])
def test_tool_strings_and_structure_are_preserved(tmp_path, scan, value):
    fake = FakeFactory().github()
    write(tmp_path / f"{value}={value}.txt", f"PW: {value}\n{value} {fake.value}")
    run = scan(f"{value}={value}.txt")
    root = tree(run.html)
    assert_safe(run.html)
    assert "<style>" in run.html and 'class="finding c-' in run.html
    findings = run.findings["findings"]
    weak = next(f for f in findings if f["length"] == len(value))
    assert weak["rule_ids"] == ["label-password"]
    assert weak["name"] == "パスワード（ラベル）"
    assert weak["confidence"] in {"high", "medium", "low"}
    assert f"{value}={value}.txt" not in weak["locations"][0]["path"]
    assert value not in weak["locations"][0]["path"]
    assert root.all(cls="f-title")
    if value != "password":
        assert all(value not in loc["context"] for f in findings for loc in f["locations"])
    assert '<mark class="hit">' in run.html


@pytest.mark.parametrize("form", ["password", "PASSWORD", fullwidth("password")])
def test_label_word_exception_and_metadata(tmp_path, scan, form):
    fake = FakeFactory().github()
    filename = f"{form}={form}"
    write(tmp_path / filename, f"password: {form}\npassword: {fake.value}\n")
    run = scan(filename)
    doc = run.findings
    weak = next(f for f in doc["findings"] if f["length"] == len(form))
    loc = next(loc for loc in weak["locations"] if loc["kind"] == "text")
    assert weak["rule_ids"] == ["label-password"]
    assert "password: •••" in loc["context"]
    assert f": {form}" not in loc["context"]
    assert "password: " in run.report
    assert loc["path"].count("•••") == 2
    assert form not in loc["path"]
    # 列名・シート名・警告と集計の型には例外を当てない。
    with open(tmp_path / "table.csv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([[form], [fake.value]])
    tables = scan(filename, "table.csv")
    loc = next(
        loc for f in tables.findings["findings"] for loc in f["locations"] if loc["kind"] == "csv"
    )
    assert loc["column_name"] is None
    unit = Unit(f"PW: {form}", "x.txt", "text")
    hits = detect_unit(unit, RULES, LABELS)
    masker = Masker(hits, LABELS.all_words)
    assert form not in masker.mask_text(form)
    assert form not in masker.window_pattern(form, 0, len(form), cut_head=False, cut_tail=False)


@pytest.mark.parametrize("policy", ['values = ["^password$"]', 'paths = ["hidden.txt"]'])
def test_allowlisted_word_spans_stay_masked(tmp_path, scan, policy):
    fake = FakeFactory().github()
    write(tmp_path / "hidden.txt", f"password: password\n{fake.value}")
    write(tmp_path / "other.txt", fake.value)
    write(tmp_path / "secret-miner.toml", "[allowlist]\n" + policy + "\n")
    run = scan("hidden.txt", "other.txt")
    for finding in run.findings["findings"]:
        for loc in finding["locations"]:
            assert "password: password" not in loc["context"]
            if loc["path"] == "hidden.txt":
                assert "password: •••" in loc["context"]


def test_reread_csv_disables_word_exception(tmp_path, scan):
    fake = FakeFactory().github()
    # 1 行目のデータだけが表の検出で拾われ、後で引用符の崩れによる RESET が起きる。
    write(tmp_path / "a.csv", f'ID,パスワード\nalice,password\n"abc"def,password: {fake.value}\n')
    run = scan("a.csv")
    assert run.code == 2
    assert run.findings["summary"]["files_partial"] == 1
    for finding in run.findings["findings"]:
        for loc in finding["locations"]:
            assert "password" not in loc["context"]
    assert "label-password" in run.html or "github-token" in run.html


def test_raw_overlapping_and_ignored_spans_use_word_exception():
    fake = FakeFactory().github()
    unit = Unit(f"password: password {fake.value}", "x.txt", "text")
    raw = detect_unit(unit, RULES, LABELS)
    github = next(h for h in raw if h.rule.id == "github-token")
    weak = next(h for h in raw if h.value == "password")
    # 表示から消した区間は raw_hits だけに残る。
    masker = Masker([github], LABELS.all_words, raw)
    assert "password: •••" in masker.context(unit, github)
    # 重なりのまとめで消した値の区間も同様。
    outer = Hit(unit, weak.start, github.end, github.rule, "high", ["github-token"])
    masker = Masker([outer], LABELS.all_words, [*raw, outer])
    assert "password: " in masker.context(unit, outer)
    assert "password: password" not in masker.context(unit, outer)


def test_context_marks_folding_filters_print_and_css(tmp_path, scan):
    fake = FakeFactory().github()
    write(tmp_path / "a.txt", f"ID: alice123\n{fake.value}\n")
    write(tmp_path / "b.txt", fake.value)
    run = scan(".")
    root = tree(run.html)
    finding_section = section(root, "findings")
    article = finding_section.all("article")[0]
    assert article.all("mark", "hit")[0].text == run.findings["findings"][0]["masked_value"]
    assert article.all("span", "m")
    assert article.all(cls="badge")[0].text == "高"
    assert article.all(cls="more")[0].all(cls="path")[0].text == "./b.txt"
    assert article.all("input")[0].attrs == {"type": "checkbox", "class": "toggle", "id": "t1"}
    assert article.all("label")[0].text == "ほかの場所（1 か所）"
    controls = [n for n in finding_section.children if isinstance(n, Node) and n.tag == "input"]
    assert [n.attrs["id"] for n in controls] == ["f-high", "f-med", "f-low", "open-all"]
    css = root.all("style")[0].text
    assert (
        css.strip()
        == resources.files("secret_miner").joinpath("data/report.css").read_text().strip()
    )
    for level in ("high", "med", "low"):
        assert f"#f-{level}:not(:checked) ~ .list .c-{level}" in css
    assert "#open-all:checked ~ .list .more" in css
    assert ".toggle:checked ~ .more" in css
    printed = css.split("@media print")[1]
    assert ".more, .list .finding { display: block !important; }" in printed
    assert ".nav, .flt + label, .flt-label { display: none; }" in printed
    stats = section(root, "stats")
    assert "checked" not in stats.all("input")[0].attrs
    assert_safe(run.html)


def test_context_user_rules_and_json_tool_values():
    fake = FakeFactory().github()
    unit = Unit(fake.value, fake.value, "text")
    hit = detect_unit(unit, RULES, LABELS)[0]
    rule = replace(hit.rule, id=fake.value, kind=fake.value, name=fake.value, user_defined=True)
    custom = replace(hit, rule=rule, rule_ids=[fake.value])
    masker = Masker([custom], LABELS.all_words)
    result = ScanResult(
        group_findings([custom], masker),
        [FileRecord(fake.value)],
        "high",
        1,
        datetime(2026, 11, 15),
    )
    assert_no_fragments(
        [(fake.value, fake.show_prefix)],
        {
            "html": render_html(result, masker),
            "json": render_json(result, masker),
        },
    )


def test_deterministic_html_for_same_result():
    fake = FakeFactory().github()
    unit = Unit(fake.value, "x.txt", "text")
    raw = detect_unit(unit, RULES, LABELS)
    hits = merge_hits(raw)
    masker = Masker(hits, LABELS.all_words, raw)
    result = ScanResult(
        group_findings(hits, masker), [FileRecord("x.txt")], "medium", 1, datetime(2026, 11, 15)
    )
    assert render_html(result, masker) == render_html(result, masker)
    changed = render_html(replace(result, started_at=datetime(2026, 11, 16)), masker)
    assert render_html(result, masker).replace("2026-11-15", "2026-11-16") == changed
    assert re.search(r"<style>.*</style>", changed, re.S)


def test_three_character_html_element_value():
    # 3 文字の値の区間を持つ場合も、HTML の要素名は伏せない。
    unit = Unit("PW: div", "div=div", "text")
    template = detect_unit(Unit("PW: class", "x", "text"), RULES, LABELS)[0]
    hit = replace(template, unit=unit, start=4, end=7)
    masker = Masker([hit], LABELS.all_words)
    result = ScanResult(
        group_findings([hit], masker), [FileRecord("div=div")], "medium", 1, datetime(2026, 11, 15)
    )
    html = render_html(result, masker)
    assert_safe(html)
    assert '<div class="wrap">' in html
    assert "div" not in result.findings[0].places[0].context
    assert "div=div" not in html_text(html)


def test_table_row_context_keeps_words_and_highlights_value(tmp_path, scan):
    with open(tmp_path / "a.csv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(
            [
                ["メモ", "PW"],
                ["password は語", "password"],
            ]
        )
    run = scan("a.csv")
    finding = run.findings["findings"][0]
    assert finding["rule_ids"] == ["table-password"]
    loc = finding["locations"][0]
    assert "password は語" in loc["context"]
    assert "PW: •••" in loc["context"]
    article = tree(run.html).all("article")[0]
    assert article.all("mark", "hit")[0].text == finding["masked_value"]
    assert "password は語" in article.all(cls="ctx")[0].text


def test_user_label_word_and_non_label_value(tmp_path, scan):
    fake = FakeFactory().github()
    write(tmp_path / "rules.toml", '[password]\nwords = ["vaultcode"]\n')
    write(tmp_path / "secret-miner.toml", '[rules]\nfiles = ["rules.toml"]\n')
    write(tmp_path / "a.txt", f"vaultcode: vaultcode\nvaultcode: {fake.value}\n")
    run = scan("a.txt")
    weak = next(f for f in run.findings["findings"] if f["length"] == len("vaultcode"))
    assert "vaultcode: •••" in weak["locations"][0]["context"]
    assert "vaultcode: •••" in run.report
    write(tmp_path / "b.txt", f"PW: admin\n日本語の中のadminと{fake.value}\n")
    admin = scan("b.txt")
    for finding in admin.findings["findings"]:
        assert all("admin" not in loc["context"] for loc in finding["locations"])
    assert "admin" not in admin.report
