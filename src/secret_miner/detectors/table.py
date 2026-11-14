"""表の検出器（6.5）: CSV・TSV・Excel の列と横の並び、Markdown の表。

CSV・TSV の 1 件と Excel のシートの 1 行（sources.Row）を、それに効く見出しの行と一緒に受け取る。
Markdown の表（見出しの行と `|---|` の区切りの行を持つもの）は、テキストと、CSV・TSV・Excel の欄の
中から探し、同じ形にして扱う。

- 列: 見出しの欄が、パスワード系かシークレット系のラベルの語で終わる列の値を拾う。見出しの欄は、
  末尾の括弧書きと `※` 以降を外してから照らす（`パスワード（必須）` は拾い、`パスワード変更日` は
  拾わない）。語の照らし方は、ラベルと値の検出器と同じ
- 横の並び: ラベルだけの欄の右にある欄の値を拾う。間の空欄は 3 つまで飛ばす
- 値は 6.3 の切り出し（extract.extract_value）で切り出し、6.7 の除外をかける
- ラベルの語と ID の語は値にしない（見出しの行と、2 列で縦に並べた一覧の項目名。データの行の
  既定値・弱いパスワードに見える値は残す）。見出しの行の横の並びは、値が検出用の値らしい文字列の
  ときだけ拾う（`Password,Notes` の `Notes` を拾わないため）
- 確度は、値が強ければ「中」、弱ければ「低」（既定値・弱いパスワードに見える値は「低」）
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from functools import lru_cache

from ..extract import extract_value, skip_spaces, url_spans
from ..normalize import word_key
from ..rules import CONFIDENCE_RANK, Labels, Rule
from ..sources import Row, Unit
from ..values import (
    MAX_VALUE,
    Reason,
    confidence,
    discard_reason,
    is_detect_like,
    is_weak_password,
)
from . import Hit
from .label import CELL_LABEL_MAX, LabelInfo, LabelResult, Matcher, matcher_for

_NO_PATTERN = re.compile("(?!)")

PASSWORD_RULE = Rule(
    id="table-password",
    name="パスワード（表）",
    kind="表",
    confidence="medium",
    keywords=(),
    pattern=_NO_PATTERN,
    group=0,
    show_prefix=0,
    known_format=False,
)
SECRET_RULE = Rule(
    id="table-secret",
    name="シークレット（表）",
    kind="表",
    confidence="medium",
    keywords=(),
    pattern=_NO_PATTERN,
    group=0,
    show_prefix=0,
    known_format=False,
)

# 横の並びで、ラベルの欄と値の欄の間に飛ばす空欄の数の上限
HORIZONTAL_SKIP = 3
# 値を切り出すときに見る、欄の先頭からの長さ（値の上限と、前後の空白・包み・続く語の分）
_CELL_WINDOW = MAX_VALUE + 128

# Markdown の表の区切りの行の候補（`|`、`:`、`-`、空白だけの行）
_SEPARATOR_LINE_RE = re.compile(r"^[ \t]*[|:-][|: \t-]*\r?$", re.MULTILINE)
_SEPARATOR_CELL_RE = re.compile(r":?-+:?")


@dataclass(frozen=True)
class Cell:
    """表の欄。検査の単位の [start, end) の範囲（CSV の欄なら単位の全体）。"""

    unit: Unit
    start: int
    end: int

    def blank(self) -> bool:
        piece = self.unit.norm[self.start : self.end]
        return not piece or piece.isspace()


@lru_cache(maxsize=64)
def _columns(header: tuple[str, ...], labels: Labels) -> dict[int, LabelInfo]:
    """見出しの行から、ラベルの語で終わる見出しの列（列の位置と、そのラベル）を求める。"""
    matcher = matcher_for(labels)
    columns: dict[int, LabelInfo] = {}
    for index, name in enumerate(header):
        info = matcher.cell_label(name, whole=False) if name else None
        if info is not None:
            columns[index] = info
    return columns


def _header_key(header: list[str]) -> tuple[str, ...]:
    # 長い欄はラベルとみなさないので、照らす前に空にする（覚えておく文字列を小さくするため）
    return tuple(name if len(name) <= CELL_LABEL_MAX else "" for name in header)


def is_header_word(value: str, matcher: Matcher, labels: Labels) -> bool:
    """値が、表の見出しの行のラベルの語か ID の語か（`PW`、`Password`、`ID`）。"""
    if word_key(value) in labels.header_words:
        return True
    return matcher.cell_label(value, whole=True) is not None


def _in_url(norm: str, pos: int) -> bool:
    """pos が、norm の中の URL の範囲にあるか。"""
    return "://" in norm and any(s <= pos < e for s, e in url_spans(norm))


def _value_hit(
    cell: Cell, info: LabelInfo, matcher: Matcher, labels: Labels, *, header_row: bool
) -> Hit | None:
    """欄の値を切り出し、除外をかけて、候補にする。"""
    limit = min(cell.end, cell.start + _CELL_WINDOW)
    norm = cell.unit.norm[cell.start : limit]
    text = cell.unit.text[cell.start : limit]
    ext = extract_value(norm, text, skip_spaces(norm, 0), particles=False)
    if ext.reason is not None:
        return None
    # URL の中で始まる値は、URL の検出器に任せる（ラベルと値の検出器と同じ扱い）
    if _in_url(norm, ext.start):
        return None
    value = norm[ext.start : ext.end]
    if discard_reason(value, secret=info.secret, password=not info.secret) is not None:
        return None
    # ラベルの語と ID の語は値にしない（見出しの行と、2 列で縦に並べた一覧の項目名）。データの行の
    # 既定値・弱いパスワード（`password`、`admin`）は、6.7 のとおり「低」で残す
    if is_header_word(value, matcher, labels) and (header_row or not is_weak_password(value)):
        return None
    if header_row and not is_detect_like(value):
        return None
    conf = confidence(value, strong_separator=False, low_label=info.low)
    rule = SECRET_RULE if info.secret else PASSWORD_RULE
    start = cell.start + ext.start
    return Hit(cell.unit, start, start + len(value), rule, conf, [rule.id])


def _scan_cells(
    cells: list[Cell | None],
    columns: dict[int, LabelInfo],
    is_header: bool,
    labels: Labels,
) -> list[Hit]:
    matcher = matcher_for(labels)
    hits: list[Hit] = []
    # 列: 見出しがラベルの語で終わる列の値
    if not is_header:
        for index, info in columns.items():
            cell = cells[index] if index < len(cells) else None
            if cell is None or cell.blank():
                continue
            hit = _value_hit(cell, info, matcher, labels, header_row=False)
            if hit is not None:
                hits.append(hit)
    # 横の並び: ラベルだけの欄の右の欄の値（間の空欄は HORIZONTAL_SKIP まで飛ばす）
    for index, cell in enumerate(cells):
        if cell is None or cell.end - cell.start > CELL_LABEL_MAX:
            continue
        info = matcher.cell_label(cell.unit.text[cell.start : cell.end], whole=True)
        if info is None:
            continue
        for right in cells[index + 1 : index + HORIZONTAL_SKIP + 2]:
            if right is None or right.blank():
                continue
            hit = _value_hit(right, info, matcher, labels, header_row=is_header)
            if hit is not None:
                hits.append(hit)
            break
    return hits


def detect_row(row: Row, labels: Labels) -> list[Hit]:
    """CSV・TSV の 1 件の、列と横の並びの値の候補を返す。

    候補には、その件（row）を付ける（レポートの前後の文脈に、同じ行の欄を見せるため）。
    """
    cells = [None if u is None else Cell(u, 0, len(u.norm)) for u in row.cells]
    columns: dict[int, LabelInfo] = {}
    if row.header is not None and not row.is_header:
        columns = _columns(_header_key(row.header), labels)
    hits = _scan_cells(cells, columns, row.is_header, labels)
    for hit in hits:
        hit.row = row
    return hits


# ---------------------------------------------------------------------------
# Markdown の表


def _split_cells(norm: str, start: int, end: int) -> list[tuple[int, int]]:
    """表の行 [start, end) を欄に分け、前後の空白を除いた欄の範囲を返す。

    `\\|` は区切りにしない。
    """
    s, e = start, end
    while s < e and norm[s] in " \t":
        s += 1
    while e > s and norm[e - 1] in " \t\r":
        e -= 1
    if s < e and norm[s] == "|":
        s += 1
    if e > s and norm[e - 1] == "|" and not (e - 2 >= s and norm[e - 2] == "\\"):
        e -= 1
    bounds: list[tuple[int, int]] = []
    cell_start = s
    i = norm.find("|", s, e)
    while i >= 0:
        if i > s and norm[i - 1] == "\\":
            i = norm.find("|", i + 1, e)
            continue
        bounds.append((cell_start, i))
        cell_start = i + 1
        i = norm.find("|", cell_start, e)
    bounds.append((cell_start, e))
    out = []
    for a, b in bounds:
        while a < b and norm[a] in " \t":
            a += 1
        while b > a and norm[b - 1] in " \t":
            b -= 1
        out.append((a, b))
    return out


def _line_end(norm: str, pos: int) -> int:
    end = norm.find("\n", pos)
    return len(norm) if end < 0 else end


# Markdown の表の行: 行の範囲、欄の範囲、欄の開始の位置、見出しの行か
_MarkdownRow = tuple[int, int, list[tuple[int, int]], list[int], bool]


@dataclass
class MarkdownTables:
    """Markdown の表の検出の結果。rows は表の行（見出しの行とデータの行。開始の位置の順）。"""

    hits: list[Hit] = field(default_factory=list)
    rows: list[_MarkdownRow] = field(default_factory=list)
    _starts: list[int] = field(default_factory=list)

    def add_row(self, start: int, end: int, cells: list[tuple[int, int]], is_header: bool) -> None:
        self.rows.append((start, end, cells, [a for a, _ in cells], is_header))
        self._starts.append(start)

    def cell_at(self, pos: int) -> tuple[int, bool] | None:
        """pos を含む表の欄の終わりと、その行が見出しの行か。表の欄の中でなければ None。"""
        i = bisect.bisect_right(self._starts, pos) - 1
        if i < 0:
            return None
        start, end, cells, cell_starts, is_header = self.rows[i]
        if not start <= pos < end:
            return None
        j = bisect.bisect_right(cell_starts, pos) - 1
        if j < 0 or not cells[j][0] <= pos < cells[j][1]:
            return None
        return cells[j][1], is_header


def detect_markdown(unit: Unit, labels: Labels) -> MarkdownTables:
    """テキストか CSV の欄の中の Markdown の表から、列と横の並びの値の候補を返す。"""
    result = MarkdownTables()
    norm = unit.norm
    if "|" not in norm or "-" not in norm:
        return result
    n = len(norm)
    pos = 0
    while pos < n:
        sep = _SEPARATOR_LINE_RE.search(norm, pos)
        if sep is None:
            break
        sep_start, sep_end = sep.span()
        pos = sep_end + 1
        if "|" not in sep.group() or sep_start == 0:
            continue
        sep_cells = _split_cells(norm, sep_start, sep_end)
        if not all(_SEPARATOR_CELL_RE.fullmatch(norm, a, b) for a, b in sep_cells):
            continue
        head_end = sep_start - 1
        head_start = norm.rfind("\n", 0, head_end) + 1
        if "|" not in norm[head_start:head_end]:
            continue
        head_cells = _split_cells(norm, head_start, head_end)
        if len(head_cells) != len(sep_cells):
            continue

        result.add_row(head_start, head_end, head_cells, True)
        header = [unit.text[a:b] for a, b in head_cells]
        columns = _columns(_header_key(header), labels)
        rows = [(head_cells, True)]
        line = sep_end + 1
        while line < n:
            end = _line_end(norm, line)
            if "|" not in norm[line:end] or not norm[line:end].strip():
                break
            spans = _split_cells(norm, line, end)
            result.add_row(line, end, spans, False)
            rows.append((spans, False))
            line = end + 1
        pos = max(pos, line)
        for spans, is_header in rows:
            cells: list[Cell | None] = [Cell(unit, a, b) for a, b in spans]
            result.hits.extend(_scan_cells(cells, columns, is_header, labels))
    return result


def drop_header_words(
    hits: list[Hit],
    tables: MarkdownTables,
    labels: Labels,
    header_drops: set[int] | None = None,
) -> list[Hit]:
    """Markdown の表の中のラベルの検出を、表の決まりに合わせる。

    値を、その欄の区切り（`|`）で切る（`|PW|Password|` の `Password|` を `Password` にする）。切った
    値には除外をかけ直し、確度は元の確度と切った値の確度の低い方にする。そのうえで、ラベルの語と
    ID の語を値にした検出を除く（`| PW | Password |`、`| PW | Username |`）。ただし、データの行の
    既定値・弱いパスワードに見える値は残す（表の検出器と同じ）。

    header_drops があれば、見出しの語を値にしたために除いた検出の id を足す（取りこぼしの集計で、
    表のラベルの欄として数えるため）。
    """
    if not tables.rows:
        return hits
    matcher = matcher_for(labels)
    out = []
    for hit in hits:
        found = tables.cell_at(hit.start)
        if found is None:
            out.append(hit)
            continue
        cell_end, is_header = found
        end = min(hit.end, cell_end)
        value = hit.unit.norm[hit.start : end]
        if not value:
            continue
        if is_header_word(value, matcher, labels) and (is_header or not is_weak_password(value)):
            if header_drops is not None:
                header_drops.add(id(hit))
            continue
        if end != hit.end:
            if value.isascii():
                secret = hit.rule.id == "label-secret"
                if discard_reason(value, secret=secret, password=not secret) is not None:
                    continue
                conf = confidence(value, strong_separator=True)
                if CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[hit.confidence]:
                    conf = hit.confidence
            elif len(value) >= 2:
                conf = "low"  # 「合言葉」などに続く日本語の値
            else:
                continue
            hit = Hit(hit.unit, hit.start, end, hit.rule, conf, list(hit.rule_ids))
        out.append(hit)
    return out


def table_label_results(
    unit: Unit,
    results: list[LabelResult],
    header_drops: set[int],
    tables: MarkdownTables,
    labels: Labels,
) -> frozenset[int]:
    """ラベルの検出の結果のうち、表のラベルの欄に当たるものの番号（取りこぼしの集計に使う）。

    表のラベルの欄の値は表の検出器が見るので、集計では「値が無かった」と数えない。当たるのは、
    CSV・TSV の欄の全体がラベルの語（見出しの欄、横の並びのラベルの欄）で値が無かったものと、
    Markdown の表（テキストの中と CSV・TSV の欄の中）で、欄の残りがラベルの語だけで値が無かった
    もの、見出しの語を値にしたために drop_header_words で捨てたもの（header_drops に id がある
    もの）。それ以外の理由で捨てたものは、今までどおりに数える。
    """
    matcher = matcher_for(labels)
    label_cell = unit.is_row_cell and matcher.cell_label(unit.text, whole=True) is not None
    out: set[int] = set()
    for index, result in enumerate(results):
        no_value = result.hit is None and result.reason is Reason.NO_VALUE
        if no_value and label_cell:
            out.add(index)
            continue
        if result.hit is not None:
            if id(result.hit) in header_drops:
                out.add(index)
            continue
        found = tables.cell_at(result.start)
        if not no_value or found is None:
            continue
        cell_end, _ = found
        # 長い残りは写さない（ラベルとして照らせる長さを超えるので、ラベルだけの欄ではない）
        if cell_end - result.start > CELL_LABEL_MAX:
            continue
        if matcher.cell_label(unit.text[result.start : cell_end], whole=True) is not None:
            out.add(index)
    return frozenset(out)
