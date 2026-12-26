"""変形の試験（12.2）。

ラベルと値の正例（test_label の POSITIVES と、ラベルが続く形の FOLLOWING）、URL の正例と表の正例
（test_url の POSITIVES と、下の TABLE_FORMS）のそれぞれに、次の変形を機械的にかけ、検出（値の
区間・確度・規則の ID）が原形と変わらないことを確かめる。

- 全角化: ASCII の英数字・記号と空白を、すべて全角にする（値も全角になる）
- 直後に「です」: 値の直後に「です」を置く（英数字の値だけ）
- 「」・バッククォート・`**` で包む: 値を包む（URL は URL の全体を包む）
- NBSP: 空白を NBSP にし、空白の無い書き方では値（URL は URL）の直前に NBSP を置く
- CRLF: 前後の行と CRLF でつないだテキストのファイルにする
- CP932: 前後の行と一緒に CP932 で書いたテキストのファイルにする
- CSV の欄の中: CSV の 1 つの欄に入れる
- xlsx の欄の中: Excel のシートの欄に入れる（表は行と列を保つ）

書き方に当てはまらない変形は、理由を付けて外す（表の「当てはまらない」）。書き方と変形の組ごとに、
拾えた割合を表にし、`-s` を付けたときと、試験が落ちたときに表示する。

「合言葉」などに続く日本語の値は、切り出しの境界（行末・句点・閉じ括弧）と長さの境界
（2 文字・20 文字）で別に試す。
"""

from __future__ import annotations

import csv
import io
import random
from collections.abc import Callable
from dataclasses import dataclass

import pytest
from fakes import DIGITS, LOWER, FakeFactory, fullwidth
from test_label import (
    CONTAINERS,
    FOLLOWING,
    FOLLOWING_QUOTED,
    QUOTED_LABELS,
    SPACED_LABEL_POSITIVES,
    STRONG,
    WRAPPED_POSITIVES,
)
from test_label import POSITIVES as LABEL_POSITIVES
from test_url import POSITIVES as URL_POSITIVES
from xlsx_builder import Sheet, write_book
from xlsx_builder import rows as xlsx_rows

from secret_miner.cli import scan_entry
from secret_miner.detectors import Hit
from secret_miner.extract import url_spans
from secret_miner.filters import Policy
from secret_miner.normalize import to_halfwidth
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, ScanSettings

RULES = load_known_rules()
LABELS = load_labels()
NBSP = " "
BEFORE_LINE = "前の行です"
AFTER_LINE = "次の行です"

# 変形の名前（表の列の順）
ORIGINAL = "原形"
FULLWIDTH = "全角化"
DESU = "直後に「です」"
KAGI = "「」で包む"
BACKTICK = "バッククォートで包む"
BOLD = "** で包む"
NBSP_NAME = "NBSP"
CRLF = "CRLF"
CP932 = "CP932"
IN_CSV = "CSV の欄の中"
IN_XLSX = "xlsx の欄の中"
VARIANTS = [
    ORIGINAL,
    FULLWIDTH,
    DESU,
    KAGI,
    BACKTICK,
    BOLD,
    NBSP_NAME,
    CRLF,
    CP932,
    IN_CSV,
    IN_XLSX,
]
WRAPS = {KAGI: ("「", "」"), BACKTICK: ("`", "`"), BOLD: ("**", "**")}
# 値を包む記号の開き（すでに包んである書き方は、もう一度包まない）
_OPENERS = ("「", "『", '"', "'", "`", "**", "(", "（", "【", "[")


class NotApplicable(Exception):
    """書き方に当てはまらない変形。メッセージは表に出す理由。"""


@dataclass(frozen=True)
class Expect:
    value: str
    confidence: str
    rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class Doc:
    """検査するファイル。kind が csv なら rows を、text なら text を書く。"""

    kind: str
    text: str = ""
    rows: tuple[tuple[str, ...], ...] = ()
    encoding: str = "utf-8"
    newline: str = "\n"


def _japanese(value: str) -> bool:
    return any(not c.isascii() for c in value)


def _text_doc(line: str, newline: str = "\n", encoding: str = "utf-8") -> Doc:
    text = newline.join([BEFORE_LINE, line, AFTER_LINE]) + newline
    return Doc("text", text=text, encoding=encoding, newline=newline)


def _csv_doc(line: str) -> Doc:
    return Doc("csv", rows=(("ID", "メモ"), ("alice", line)))


def write_doc(directory, doc: Doc):
    if doc.kind == "xlsx":
        return write_book(directory / "doc.xlsx", [Sheet(xlsx_rows(doc.rows))])
    if doc.kind == "csv":
        path = directory / "doc.csv"
        buffer = io.StringIO(newline="")
        csv.writer(buffer, lineterminator=doc.newline).writerows(doc.rows)
        data = buffer.getvalue().encode(doc.encoding)
    else:
        path = directory / "doc.md"
        data = doc.text.encode(doc.encoding)
    if doc.encoding == "cp932":
        # 試験の前提: UTF-8 としては読めず、CP932 の判定を通る
        with pytest.raises(UnicodeDecodeError):
            data.decode("utf-8")
    path.write_bytes(data)
    return path


def scan_doc(directory, doc: Doc) -> list[Hit]:
    """CLI と同じ流れで 1 つのファイルを検査し、表示に使う検出を返す。"""
    path = write_doc(directory, doc)
    kind = doc.kind if doc.kind in ("csv", "xlsx") else None
    entry = Entry(str(path), str(path), path.name, kind)
    settings = ScanSettings(header_words=LABELS.header_words)
    record = FileRecord(path=str(path))
    found, _raw = scan_entry(entry, settings, record, RULES, LABELS, Policy())
    assert record.status == "scanned"
    return found


def detected(found: list[Hit], expects: list[Expect]) -> bool:
    """検出が期待どおりか（値・確度・規則の ID と、値が単位の中の最初の出現の位置にあること）。"""
    got = sorted(
        (h.value, h.confidence, tuple(h.rule_ids), h.unit.text.find(h.value) == h.start)
        for h in found
    )
    want = sorted((e.value, e.confidence, e.rule_ids, True) for e in expects)
    return got == want


# ---------------------------------------------------------------------------
# 1 行の書き方（ラベルと値、URL）


@dataclass(frozen=True)
class LineCase:
    form: str  # 書き方（表の行の見出し）
    before: str
    value: str
    after: str
    confidence: str
    rule_id: str
    url: bool  # URL の正例か

    @property
    def line(self) -> str:
        return self.before + self.value + self.after


def _line_cases(positives, url: bool) -> list[LineCase]:
    cases = []
    for template, value, conf, rule_id in positives:
        before, after = template.split("{v}")
        cases.append(LineCase(template, before, value, after, conf, rule_id, url))
    return cases


def _url_span(line: str, pos: int) -> tuple[int, int]:
    """pos を含む URL の範囲。"""
    for start, end in url_spans(to_halfwidth(line)):
        if start <= pos < end:
            return start, end
    raise AssertionError("URL が見つからない")


def line_variant(case: LineCase, variant: str) -> tuple[Doc, str]:
    """変形をかけたファイルと、変形の後の値を返す。当てはまらなければ NotApplicable。"""
    before, value, after = case.before, case.value, case.after
    if variant == ORIGINAL:
        return _text_doc(case.line), value
    if variant == FULLWIDTH:
        value = fullwidth(value)
        return _text_doc(fullwidth(before) + value + fullwidth(after)), value
    if variant == DESU:
        if _japanese(value):
            raise NotApplicable("日本語の値")
        if after.startswith("です"):
            raise NotApplicable("すでに「です」が続く")
        if case.url:
            _start, end = _url_span(case.line, len(before))
            if end != len(before) + len(value):
                raise NotApplicable("値の後ろに URL が続く")
        return _text_doc(before + value + "です" + after), value
    if variant in WRAPS:
        opener, closer = WRAPS[variant]
        if case.url:
            start, end = _url_span(case.line, len(before))
            line = case.line
            if start > 0 and line[start - 1] in "(\"'`「<":
                raise NotApplicable("URL がすでに括弧か引用符の中にある")
            return _text_doc(line[:start] + opener + line[start:end] + closer + line[end:]), value
        if before.endswith(_OPENERS):
            raise NotApplicable("値がすでに包んである")
        return _text_doc(before + opener + value + closer + after), value
    if variant == NBSP_NAME:
        line = case.line.replace(" ", NBSP)
        if " " not in case.line:
            if case.url:
                at, _end = _url_span(case.line, len(before))
            else:
                at = len(before)
                for opener in _OPENERS:
                    if before.endswith(opener):
                        at -= len(opener)
                        break
            line = line[:at] + NBSP + line[at:]
        return _text_doc(line), value
    if variant == CRLF:
        return _text_doc(case.line, newline="\r\n"), value
    if variant == CP932:
        return _text_doc(case.line, encoding="cp932"), value
    if variant == IN_CSV:
        return _csv_doc(case.line), value
    if variant == IN_XLSX:
        return Doc("xlsx", rows=_csv_doc(case.line).rows), value
    raise AssertionError(variant)


# ---------------------------------------------------------------------------
# 表の書き方（CSV・TSV と Markdown の表）

F = FakeFactory(seed=97)
T_STRONG = F.mixed(12)
T_WEAK = F.mixed(6, (LOWER, DIGITS))
AWS_ID = F.aws().value
AWS_SECRET = F.chars("base64", 40)
VALUE = "{v}"


@dataclass(frozen=True)
class TableForm:
    form: str
    rows: tuple[tuple[str, ...], ...]
    markdown: bool
    # 値ごとの期待（値、確度、規則の ID）と、ほかに拾う値（値、確度、規則の ID）
    values: tuple[tuple[str, str, str], ...]
    others: tuple[tuple[str, str, str], ...] = ()


TABLE_FORMS = [
    TableForm(
        "CSV の列（PW）",
        (("サービス", "ID", "PW"), ("db", "alice", VALUE)),
        False,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
    TableForm(
        "CSV の列（パスワード（必須））",
        (("ID", "パスワード（必須）"), ("alice", VALUE)),
        False,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
    TableForm(
        "CSV の横の並び",
        (("項目", "値"), ("パスワード", VALUE)),
        False,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
    TableForm(
        "CSV の横の並び（空欄 3 つ）",
        (("項目", "値", "", "", ""), ("PW", "", "", "", VALUE)),
        False,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
    TableForm(
        "AWS の認証情報の CSV",
        (("Access key ID", "Secret access key", "メモ"), (AWS_ID, VALUE, "なし")),
        False,
        ((AWS_SECRET, "medium", "table-secret"),),
        ((AWS_ID, "medium", "aws-access-key-id"),),
    ),
    TableForm(
        "Markdown の表の列",
        (("サービス", "ID", "PW"), ("db", "alice", VALUE)),
        True,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
    TableForm(
        "Markdown の表の横の並び",
        (("項目", "値", "備考"), ("パスワード", "", VALUE)),
        True,
        ((T_STRONG, "medium", "table-password"), (T_WEAK, "low", "table-password")),
    ),
]


def markdown(rows: list[list[str]], sep: str = " ") -> str:
    lines = ["|" + "|".join(f"{sep}{c}{sep}" for c in rows[0]) + "|"]
    lines.append("|" + "---|" * len(rows[0]))
    lines += ["|" + "|".join(f"{sep}{c}{sep}" for c in row) + "|" for row in rows[1:]]
    return "\n".join(lines)


def table_variant(form: TableForm, value: str, variant: str) -> tuple[Doc, str, dict[str, str]]:
    """変形をかけたファイルと、変形の後の値、ほかの値の変形の後の形を返す。"""
    cell_value = value
    convert: Callable[[str], str] = lambda c: c  # noqa: E731
    sep = " "
    newline = "\n"
    encoding = "utf-8"
    if variant == FULLWIDTH:
        convert = fullwidth
        cell_value = fullwidth(value)
    elif variant == DESU:
        cell_value = value + "です"
    elif variant in WRAPS:
        opener, closer = WRAPS[variant]
        cell_value = opener + value + closer
    elif variant == NBSP_NAME:
        cell_value = NBSP + value
        sep = NBSP
    elif variant == CRLF:
        newline = "\r\n"
    elif variant == CP932:
        encoding = "cp932"
    elif variant == IN_CSV and not form.markdown:
        raise NotApplicable("CSV の表そのもの")
    rows = [[cell_value if c == VALUE else convert(c) for c in row] for row in form.rows]
    shown = fullwidth(value) if variant == FULLWIDTH else value
    others = {v: (fullwidth(v) if variant == FULLWIDTH else v) for v, _c, _r in form.others}
    if form.markdown:
        text = markdown(rows, sep)
        if variant in (IN_CSV, IN_XLSX):
            body = f"アカウントです\n\n{text}\n\n以上"
            return (
                Doc(
                    "xlsx" if variant == IN_XLSX else "csv", rows=(("user", "text"), ("bot", body))
                ),
                shown,
                others,
            )
        body = newline.join([BEFORE_LINE, "", *text.split("\n"), "", AFTER_LINE]) + newline
        return Doc("text", text=body, encoding=encoding, newline=newline), shown, others
    doc = Doc(
        "xlsx" if variant == IN_XLSX else "csv",
        rows=tuple(tuple(r) for r in rows),
        encoding=encoding,
        newline=newline,
    )
    return doc, shown, others


# ---------------------------------------------------------------------------
# 割合の表


Results = dict[str, dict[str, "list[bool] | str"]]


def ratio_table(title: str, results: Results) -> str:
    """書き方と変形の組ごとの、拾えた割合の表（Markdown の形）。"""
    lines = [f"## {title}", "", "| 書き方 | " + " | ".join(VARIANTS) + " |"]
    lines.append("|---" * (len(VARIANTS) + 1) + "|")
    for form, row in results.items():
        cells = []
        for variant in VARIANTS:
            cell = row.get(variant)
            if isinstance(cell, str):
                cells.append(f"当てはまらない（{cell}）")
            elif not cell:
                cells.append("-")
            else:
                cells.append(f"{100 * sum(cell) // len(cell)}%（{sum(cell)}/{len(cell)}）")
        name = form.replace("|", "\\|").replace("\n", "⏎")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def check_all(title: str, results: Results) -> None:
    table = ratio_table(title, results)
    print("\n" + table + "\n")
    failed = [
        (form, variant)
        for form, row in results.items()
        for variant, cell in row.items()
        if not isinstance(cell, str) and not all(cell)
    ]
    assert failed == [], table
    # すべての書き方が、原形と CRLF・CP932 で試されている（当てはまらないとして外していない）
    for row in results.values():
        assert all(not isinstance(row[v], str) for v in (ORIGINAL, CRLF, CP932, IN_XLSX))


def _run_lines(tmp_path, cases: list[LineCase]) -> Results:
    results: Results = {}
    for case in cases:
        row = results.setdefault(case.form, {})
        for variant in VARIANTS:
            try:
                doc, value = line_variant(case, variant)
            except NotApplicable as exc:
                row[variant] = str(exc)
                continue
            found = scan_doc(tmp_path, doc)
            ok = detected(found, [Expect(value, case.confidence, (case.rule_id,))])
            cell = row.setdefault(variant, [])
            assert isinstance(cell, list)
            cell.append(ok)
    return results


def test_label_variants(tmp_path):
    """ラベルと値の正例のすべての変形を検出する。"""
    cases = _line_cases(LABEL_POSITIVES, url=False)
    results = _run_lines(tmp_path, [c for c in cases if not c.form.startswith("ID/PW")])
    # ID/PW は同じ値の区間に、近接の根拠も加わる。
    for case in (c for c in cases if c.form.startswith("ID/PW")):
        row = results.setdefault(case.form, {})
        for variant in VARIANTS:
            doc, value = line_variant(case, variant)
            ids = (case.rule_id,) if variant == DESU else (case.rule_id, "proximity-password")
            row[variant] = [
                detected(scan_doc(tmp_path, doc), [Expect(value, case.confidence, ids)])
            ]
    check_all("ラベルと値", results)


def test_following_label_variants(tmp_path):
    """ラベルが続く形の正例のすべての変形を検出する。"""
    positives = [(form, STRONG, conf, rule) for form, _, conf, rule in FOLLOWING]
    check_all("ラベルが続く形", _run_lines(tmp_path, _line_cases(positives, url=False)))


def test_url_variants(tmp_path):
    """URL の正例のすべての変形を検出する。"""
    results = _run_lines(tmp_path, _line_cases(URL_POSITIVES, url=True))
    check_all("URL の中の認証情報", results)


def test_table_variants(tmp_path):
    """表の正例のすべての変形を検出する。"""
    results: Results = {}
    for form in TABLE_FORMS:
        row = results.setdefault(form.form, {})
        for value, conf, rule_id in form.values:
            for variant in VARIANTS:
                try:
                    doc, shown, others = table_variant(form, value, variant)
                except NotApplicable as exc:
                    row[variant] = str(exc)
                    continue
                expects = [Expect(shown, conf, (rule_id,))]
                expects += [Expect(others[v], c, (r,)) for v, c, r in form.others]
                found = scan_doc(tmp_path, doc)
                cell = row.setdefault(variant, [])
                assert isinstance(cell, list)
                cell.append(detected(found, expects))
    check_all("表", results)


def test_variant_table_is_complete():
    """試験の前提: 正例のすべての書き方を試し、外す変形には理由がある。"""
    label_forms = {case.form for case in _line_cases(LABEL_POSITIVES, url=False)}
    url_forms = {case.form for case in _line_cases(URL_POSITIVES, url=True)}
    assert len(label_forms) >= 14 and len(url_forms) >= 15 and len(TABLE_FORMS) == 7
    # ラベルと値の正例の代表的な書き方がすべて入っている
    for template in [
        "パスワード：{v}",
        "パスワードは{v}です",
        "PW：{v}（半角）",
        "パスワード：「{v}」",
        "**パスワード**：{v}",
        "パスワード（初期）：{v}",
        "PW・・・{v}",
        "【暗証番号】{v}",
        "ID/PW：alice/{v}",
        "DB_PASSWORD={v}",
        '"password": "{v}"',
        "合言葉：{v}",
        "暗証番号：{v}",
        "aws_session_token={v}",
    ]:
        assert template in label_forms, template


# ---------------------------------------------------------------------------
# 「合言葉」などに続く日本語の値の境界

_KANA = "ぬゑゐぢづぴぷぺぽぱびぶべぼぎぐげござじずぜぞ"
PHRASE_LABELS = ["合言葉", "パスフレーズ", "秘密の質問の答え"]
# 切り出しの境界（値の後ろに続けるもの）。空は単位の終わり
BOUNDARIES = {
    "行末（LF）": "\n次の行",
    "行末（CRLF）": "\r\n次の行",
    "句点": "。次の文",
    "閉じ括弧（）": "）次",
    "閉じ括弧」": "」次",
    "単位の終わり": "",
}


def _phrase(length: int, seed: str) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(_KANA) for _ in range(length))


def _phrase_hits(tmp_path, text: str, where: str) -> list[Hit]:
    doc = Doc("text", text=text) if where == "text" else _csv_doc(text)
    return scan_doc(tmp_path, doc)


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("boundary", list(BOUNDARIES))
@pytest.mark.parametrize("length", [2, 20])
@pytest.mark.parametrize("label_word", PHRASE_LABELS)
def test_phrase_boundaries(tmp_path, label_word, length, boundary, where):
    phrase = _phrase(length, f"{label_word}{length}{boundary}")
    text = f"{label_word}：{phrase}{BOUNDARIES[boundary]}"
    found = _phrase_hits(tmp_path, text, where)
    start = text.index(phrase)
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in found] == [
        (start, start + length, "low", ["label-password"])
    ]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("boundary", list(BOUNDARIES))
@pytest.mark.parametrize("length", [1, 21])
@pytest.mark.parametrize("label_word", PHRASE_LABELS)
def test_phrase_length_out_of_bounds(tmp_path, label_word, length, boundary, where):
    phrase = _phrase(length, f"{label_word}{length}{boundary}")
    text = f"{label_word}：{phrase}{BOUNDARIES[boundary]}"
    assert _phrase_hits(tmp_path, text, where) == []


# 構造と近接、直後の包み、包んだ値、包みや入れ物の中のラベル、空白の手前までのラベル、
# JSON の文字列の中の JSON の正例は、文末や包みを追加すると条件が変わるので、
# 指定の 6 変形だけを使う。
def test_structure_variants(tmp_path):
    from test_label import ESCAPED_POSITIVES, IMMEDIATE_POSITIVES
    from test_pair import POSITIVES as PAIR_POSITIVES
    from test_structure import POSITIVES as STRUCTURE_POSITIVES
    from test_table import WRAPPED_VALUES

    pairs = [
        (template.format(v="{v}"), value, conf, rule)
        for template, value, conf, rule in PAIR_POSITIVES
    ]
    pair_cases = _line_cases(pairs, url=False)
    assert [case.line for case in pair_cases] == [
        template.format(v=value) for template, value, _, _ in PAIR_POSITIVES
    ]
    positives = STRUCTURE_POSITIVES + IMMEDIATE_POSITIVES + ESCAPED_POSITIVES + QUOTED_LABELS
    positives += WRAPPED_POSITIVES + SPACED_LABEL_POSITIVES
    quoted = FOLLOWING_QUOTED + CONTAINERS
    positives += [(form, STRONG, conf, rule) for form, _, conf, rule in quoted]
    wrapped_table = '\n| 項目 | PW |\n|---|---|\n| db | "{v}" |\n'
    positives += [(wrapped_table, value, "medium", "table-password") for value in WRAPPED_VALUES]
    variants = [ORIGINAL, FULLWIDTH, NBSP_NAME, CRLF, CP932, IN_CSV, IN_XLSX]
    results: Results = {}
    for case in _line_cases(positives, url=False) + pair_cases:
        row = results.setdefault(case.form, {})
        for variant in variants:
            # NBSP は既存の空白を置き換える。空白の無い形は、構造を保って行頭に置く。
            if variant == NBSP_NAME:
                line = case.line.replace(" ", NBSP).replace("　", NBSP)
                if line == case.line:
                    line = NBSP + line
                doc, value = _text_doc(line), case.value
            elif variant == CRLF:
                doc, value = _text_doc(case.line.replace("\n", "\r\n"), "\r\n"), case.value
            else:
                doc, value = line_variant(case, variant)
            found = scan_doc(tmp_path, doc)
            cell = row.setdefault(variant, [])
            assert isinstance(cell, list)
            cell.append(detected(found, [Expect(value, case.confidence, (case.rule_id,))]))
    check_all("構造と近接・直後の包み・包みや入れ物の中のラベル・JSON の文字列の中の JSON", results)
