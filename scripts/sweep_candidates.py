#!/usr/bin/env python3
"""secret-miner が検出しなかった候補を、管理者が人の目で確かめるための一覧（HTML）に出す。

secret-miner の検出は、既知形式、ラベルと値、URL、表、構造と近接の手がかりに頼る。この
スクリプトは、その手がかりが無いために拾えない書き方の候補を、次の 3 つに分けて並べる。

1. 語に頼らない候補: 見落としの確認と同じ切り出しと条件（英字と数字の両方を含む 8〜64 文字
   など）を、単位のすべての行にかけたもの。
2. ラベルの直後でも捨てた値: ラベルの語が当たり、値を切り出したが、短すぎるなどの理由で
   捨てた箇所。ラベルの語と、その後ろの文を示す（値の区間は持たない）。
3. 語の後ろのメッセージ: 認証を示す語を含む件（CSV・TSV の 1 件、Excel のシートの 1 行、
   テキストの 1 行）の後ろ N 件にある、4〜64 文字の候補。英字だけ・数字だけの値も入れる。

1 と 3 は、同じ値を 1 つにまとめ、回数の少ない順に並べる。どちらも、検出の区間と重なる候補と、
レポートに出る検出と同じ値の候補を除く。2 には値での除外をかけない。

使い方:

    uv run python scripts/sweep_candidates.py PATH... --out FILE [--config FILE] [--after N]

PATH と --config は `secret-miner scan` と同じ。--out は出力する HTML のパス（既にあれば
誤り）。--after は 3 で語の後ろに見る件数・行数（既定 3）。

出力の HTML は、見つけた値をそのまま含む（`report-unmasked.html` と同じ扱い。共有しない、
同期フォルダに置かない、確認が済んだら消す）。端末には件数だけを出し、値・文脈・入力の
パス・出力のパスは出さない。

終了コード: 0 は最後まで検査して書き出せたとき。2 は、引数・設定の誤り、入力の拒否、
書き出しの失敗、一部のみ検査・未検査のファイルがあるとき、検査したファイルが 0 件のとき。
"""

from __future__ import annotations

import argparse
import bisect
import os
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from importlib import resources

from secret_miner import __version__, cli, review
from secret_miner.detectors import Hit, label, table
from secret_miner.detectors.url import is_uuid
from secret_miner.filters import Policy
from secret_miner.mask import CONTEXT_WIDTH, literal
from secret_miner.report import (
    STATUS_LABEL,
    _context_html,
    _text,
    _UnmaskedDisplay,
    _where_html,
    write_unmasked_private,
)
from secret_miner.rules import (
    Labels,
    Rule,
    RuleFileError,
    load_known_rules,
    load_labels,
    load_user_rules,
)
from secret_miner.sources import (
    RESET,
    Entry,
    FileRecord,
    InputError,
    Location,
    Row,
    ScanSettings,
    Unit,
    collect_files,
    path_matches,
    read_units,
)
from secret_miner.stats import OUTCOME_LABEL
from secret_miner.values import Reason, discard_reason

DEFAULT_AFTER = 3
# 1 つの値につき、場所と文脈を示す箇所の数
PLACES_SHOWN = 3
# 2 の文脈: ラベルの語の前と後ろに見せる文字数
LABEL_BEFORE = 20
LABEL_AFTER = 40
# 3 の候補の長さ
LOOSE_MIN = 4
LOOSE_MAX = 64
_ALNUM = re.compile(r"[A-Za-z0-9]")
# 数字と区切り記号だけの並び（時刻・金額・電話番号・数字の ID）と、そのうち残す 4〜8 桁の数字
_NUMERIC = re.compile(r"[0-9.,:\-/]+")
_SHORT_NUMBER = re.compile(r"[0-9]{4,8}")
_REASON_ORDER = {key: index for index, key in enumerate(OUTCOME_LABEL)}
_DISPLAY = _UnmaskedDisplay()

TITLE = "検出しなかった候補の一覧（伏せ字なし）"
WARNING = "警告: 値をそのまま含む一覧を書き出しました。共有せず、確認が済んだら消してください"
_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

LIMITATIONS = [
    "ここに並ぶのは検出ではない。大半は ID・製品名・名前など、認証情報でない文字列になる。",
    "1 は、英字と数字の両方を含む 8〜64 文字の ASCII の並びだけを対象にする。"
    "英字だけ・数字だけの値が、認証を示す語なしで書かれた場合は、この一覧に出ない。",
    "日本語の値は、1 と 3 に出ない（候補の切り出しは ASCII の並びだけを見る）。"
    "認証を示す語なしで書かれた日本語の値は、この一覧に出ない。",
    "3 は、認証を示す語を含む件の後ろ N 件（--after）だけを見る。それより離れた値、"
    "語より前に書かれた値、Excel の別のシートの値は出ない。Excel のリンク先と数式は 3 に使わない。",
    "2 は、ラベルの語と後ろの文を示すだけで、値での除外（許可リストの値、検出した値）をかけない。",
    "画像、添付ファイル、Word・PowerPoint・PDF の中身は見ない"
    "（テキストか CSV に変換して渡したものだけを見る）。",
    "secret-miner のレポートの「この検査で分からないこと」と同じ限界がある"
    "（読める形式、文字コード、Excel で見る部分、読めなかったファイルなど）。",
]


class UsageError(Exception):
    """引数の誤り。メッセージには入力した値を入れない。"""


# ---------------------------------------------------------------------------
# 写しと集計


@dataclass(frozen=True)
class Excerpt:
    """単位の全体を持たず、[start, end) の前後だけを写したもの。"""

    text: str
    start: int
    end: int
    cut_head: bool
    cut_tail: bool


def excerpt(
    text: str, start: int, end: int, before: int = CONTEXT_WIDTH, after: int = CONTEXT_WIDTH
) -> Excerpt:
    lo = max(0, start - before)
    hi = min(len(text), end + after)
    return Excerpt(text[lo:hi], start - lo, end - lo, lo > 0, hi < len(text))


@dataclass(frozen=True)
class Word:
    """3 の直前の語の場所と文脈。"""

    location: Location
    context: Excerpt


@dataclass(frozen=True)
class Place:
    location: Location
    context: Excerpt
    word: Word | None = None


@dataclass(frozen=True)
class Discard:
    """2 の 1 か所（理由、ラベルの語の場所、ラベルの前後の写し）。"""

    reason: str
    location: Location
    context: Excerpt


@dataclass
class _Values:
    count: int = 0
    keys: list[tuple] = field(default_factory=list)
    places: list[Place] = field(default_factory=list)


class Tally:
    """値ごとの回数と、場所の順で最初の PLACES_SHOWN か所だけを持つ。"""

    def __init__(self) -> None:
        self.values: dict[str, _Values] = {}

    def _insert(self, item: _Values, key: tuple, make: Callable[[], Place]) -> None:
        if len(item.keys) >= PLACES_SHOWN and key >= item.keys[-1]:
            return
        index = bisect.bisect_right(item.keys, key)
        item.keys.insert(index, key)
        item.places.insert(index, make())
        del item.keys[PLACES_SHOWN:]
        del item.places[PLACES_SHOWN:]

    def add(self, value: str, location: Location, make: Callable[[], Place]) -> None:
        item = self.values.get(value)
        if item is None:
            item = self.values[value] = _Values()
        item.count += 1
        self._insert(item, location.sort_key(), make)

    def merge(self, other: Tally) -> None:
        for value, theirs in other.values.items():
            item = self.values.get(value)
            if item is None:
                self.values[value] = theirs
                continue
            item.count += theirs.count
            for key, place in zip(theirs.keys, theirs.places, strict=True):
                self._insert(item, key, lambda place=place: place)

    def ranked(self, detected: set[str]) -> list[tuple[str, int, list[Place]]]:
        """検出した値を除き、回数の少ない順・最初の場所の順・値の順に並べる。"""
        items = [(v, item) for v, item in self.values.items() if v not in detected]
        items.sort(key=lambda vi: (vi[1].count, vi[1].keys[0], vi[0]))
        return [(v, item.count, list(item.places)) for v, item in items]


def loose_value(value: str) -> bool:
    """3 の候補の条件（位置によらないもの）。"""
    if not LOOSE_MIN <= len(value) <= LOOSE_MAX or not _ALNUM.search(value):
        return False
    if discard_reason(value, secret=False, password=True) is not None or is_uuid(value):
        return False
    return not (_NUMERIC.fullmatch(value) and not _SHORT_NUMBER.fullmatch(value))


class _Prepared:
    """1 つの単位の、候補の切り出しに使う索引。"""

    def __init__(
        self, unit: Unit, results: list[label.LabelResult], hits: list[Hit], labels: Labels
    ) -> None:
        self.unit = unit
        self.results = results
        self.urls = review.url_intervals(unit.norm)
        self.excluded = review._Intervals((h.start, h.end) for h in hits if h.unit is unit)
        self.splitter = review.Splitter(unit.norm, results)
        self.words = review.word_spans(unit.norm, results, labels, self.urls)

    def values(
        self, start: int, end: int, condition: Callable[[str], bool], policy: Policy
    ) -> Iterable[tuple[int, int]]:
        norm = self.unit.norm
        for vs, ve in self.splitter.pieces(start, end):
            value = norm[vs:ve]
            if (
                condition(value)
                and not self.urls.overlaps(vs, ve)
                and not self.excluded.overlaps(vs, ve)
                and not policy.allowed_value(value)
            ):
                yield vs, ve

    def last_word(self) -> Word | None:
        if not self.words:
            return None
        start, end, _ = max(self.words)
        return Word(self.unit.location(start), excerpt(self.unit.text, start, end))


class FileSweep:
    """1 つのファイルの候補。読み直し（RESET）では作り直す。"""

    def __init__(self, labels: Labels, policy: Policy, after: int) -> None:
        self.labels = labels
        self.policy = policy
        self.after = after
        self.free = Tally()
        self.following = Tally()
        self.discards: list[Discard] = []
        self.detected: set[str] = set()
        self._sheet: int | None = None
        self._word_row: int | None = None
        self._word: Word | None = None

    def _place(self, prepared: _Prepared, start: int, end: int, word: Word | None) -> None:
        unit = prepared.unit
        tally = self.free if word is None else self.following
        location = unit.location(start)
        tally.add(
            unit.text[start:end],
            location,
            lambda: Place(location, excerpt(unit.text, start, end), word),
        )

    def unit(self, prepared: _Prepared, table_labels: frozenset[int]) -> None:
        """1 と 2、テキストの単位なら 3 も集める。"""
        unit = prepared.unit
        for index, result in enumerate(prepared.results):
            reason = result.reason
            if reason is None or reason is Reason.NO_VALUE or index in table_labels:
                continue
            self.discards.append(
                Discard(
                    reason.value,
                    unit.location(result.start),
                    excerpt(unit.text, result.start, result.end, LABEL_BEFORE, LABEL_AFTER),
                )
            )
        for start, end in prepared.values(
            0, len(unit.norm), review.is_candidate_value, self.policy
        ):
            self._place(prepared, start, end, None)
        if unit.kind == "text":
            self._following_lines(prepared)

    def _following_lines(self, prepared: _Prepared) -> None:
        """テキストの単位で、語を含む行の後ろ N 行にある候補を集める。"""
        if not prepared.words:
            return
        starts, ends = review.line_bounds(prepared.unit.norm)
        last: dict[int, tuple[int, int]] = {}
        for start, end, _ in prepared.words:
            line = bisect.bisect_right(starts, start) - 1
            if end > ends[line]:
                continue
            if line not in last or start > last[line][0]:
                last[line] = (start, end)
        lines = sorted(last)
        unit = prepared.unit
        for k, line in enumerate(lines):
            # 次に語を含む行より後ろは、その行の語の後ろとして見る
            limit = min(line + self.after, len(starts) - 1)
            if k + 1 < len(lines):
                limit = min(limit, lines[k + 1])
            if limit <= line:
                continue
            start, end = last[line]
            word = Word(unit.location(start), excerpt(unit.text, start, end))
            for index in range(line + 1, limit + 1):
                for vs, ve in prepared.values(starts[index], ends[index], loose_value, self.policy):
                    self._place(prepared, vs, ve, word)

    def row(self, cells: list[_Prepared]) -> None:
        """CSV・TSV の 1 件か Excel の 1 行で、語を含む件の後ろ N 件にある候補を集める。"""
        if not cells:
            return
        first = cells[0].unit
        number = first.row or 0
        if first.sheet_index != self._sheet:
            self._sheet = first.sheet_index
            self._word_row = None
            self._word = None
        if self._word_row is not None and 0 < number - self._word_row <= self.after:
            for prepared in cells:
                for vs, ve in prepared.values(0, len(prepared.unit.norm), loose_value, self.policy):
                    self._place(prepared, vs, ve, self._word)
        word = None
        for prepared in cells:
            word = prepared.last_word() or word
        if word is not None:
            self._word_row = number
            self._word = word


# ---------------------------------------------------------------------------
# 検査


class _LabelResults:
    """cli.detect_unit の stats に渡し、ラベルの結果と表のラベルの欄の番号を受け取る。"""

    def __init__(self) -> None:
        self.results: list[label.LabelResult] = []
        self.table_labels: frozenset[int] = frozenset()

    def add(
        self,
        unit: Unit,
        results: list[label.LabelResult],
        table_labels: frozenset[int] = frozenset(),
    ) -> None:
        self.results = results
        self.table_labels = table_labels


@dataclass
class SweepResult:
    records: list[FileRecord]
    after: int
    free: list[tuple[str, int, list[Place]]]
    discards: list[Discard]
    following: list[tuple[str, int, list[Place]]]


class Sweep:
    """すべてのファイルの候補と、レポートに出る検出の値。"""

    def __init__(self, after: int) -> None:
        self.after = after
        self.free = Tally()
        self.following = Tally()
        self.discards: list[Discard] = []
        self.detected: set[str] = set()

    def add(self, file: FileSweep) -> None:
        self.free.merge(file.free)
        self.following.merge(file.following)
        self.discards.extend(file.discards)
        self.detected |= file.detected

    def result(self, records: list[FileRecord]) -> SweepResult:
        discards = sorted(
            self.discards,
            key=lambda d: (
                _REASON_ORDER[d.reason],
                d.location.sort_key(),
                d.context.text,
                d.context.start,
            ),
        )
        return SweepResult(
            records,
            self.after,
            self.free.ranked(self.detected),
            discards,
            self.following.ranked(self.detected),
        )


def _settled_values(found: list[Hit], policy: Policy, allowed_path: bool) -> set[str]:
    return {hit.value for hit in cli._settle(found, policy, allowed_path)}


def sweep_entry(
    entry: Entry,
    settings: ScanSettings,
    record: FileRecord,
    rules: list[Rule],
    labels: Labels,
    policy: Policy,
    sweep: Sweep,
) -> None:
    """1 つのファイルを、cli.scan_entry と同じ順と扱いで検査し、候補を集める。"""
    allowed_path = path_matches(policy.allow_paths, entry.display, entry.rel)
    file = FileSweep(labels, policy, sweep.after)
    # 行の確定を待つ検出と、行の欄の単位（ラベルの結果、表のラベルの欄、単位の検出）
    pending: list[Hit] = []
    pending_cells: list[tuple[Unit, _LabelResults, list[Hit]]] = []

    def finish_row(row_hits: list[Hit] | None) -> None:
        # row_hits が None なら、行（Row）が届かなかった欄（3 の件としては見ない）
        # 行の検出は、先に欄ごとに振り分ける（欄の数と検出の数の積で走査しない）
        by_unit: dict[int, list[Hit]] = {}
        for hit in row_hits or []:
            by_unit.setdefault(id(hit.unit), []).append(hit)
        cells = []
        for unit, collected, hits in pending_cells:
            prepared = _Prepared(unit, collected.results, hits + by_unit.get(id(unit), []), labels)
            file.unit(prepared, collected.table_labels)
            cells.append(prepared)
        if row_hits is not None:
            file.row(cells)
        pending_cells.clear()

    for item in read_units(entry, settings, record):
        if item is RESET:
            # 読み直す前の候補と検出は捨てる
            file = FileSweep(labels, policy, sweep.after)
            pending = []
            pending_cells.clear()
            continue
        if allowed_path:
            # 許可リストのパスに当たるファイルは、候補も検出も出さない（記録のために読む）
            continue
        if isinstance(item, Row):
            row_hits = table.detect_row(item, labels)
            pending.extend(row_hits)
            finish_row(row_hits)
            file.detected |= _settled_values(pending, policy, allowed_path)
            pending = []
            continue
        assert isinstance(item, Unit)
        collected = _LabelResults()
        mask_only: list[Hit] = []
        found = cli.detect_unit(item, rules, labels, collected, mask_only_hits=mask_only)
        if item.is_row_cell:
            pending.extend(found)
            pending_cells.append((item, collected, found + mask_only))
        else:
            file.unit(
                _Prepared(item, collected.results, found + mask_only, labels),
                collected.table_labels,
            )
            file.detected |= _settled_values(found, policy, allowed_path)
    if pending_cells:
        finish_row(None)
    file.detected |= _settled_values(pending, policy, allowed_path)
    sweep.add(file)


def sweep_paths(
    paths: list[str],
    out: str,
    settings: ScanSettings,
    rules: list[Rule],
    labels: Labels,
    policy: Policy,
    after: int,
) -> SweepResult:
    entries, records = collect_files(paths, out, settings)
    sweep = Sweep(after)
    rels: dict[str, str] = {}
    for entry in entries:
        rels[entry.display] = entry.rel
        record = FileRecord(path=entry.display, kind=entry.table or "text")
        sweep_entry(entry, settings, record, rules, labels, policy, sweep)
        records.append(record)
    # 表示するパスの検出も、同じ値の除外に使う（パスの単位からは候補を探さない）
    for record in records:
        path_unit = Unit(record.path, record.path, "path")
        found = cli.detect_unit(path_unit, rules, labels)
        allowed_path = path_matches(policy.allow_paths, record.path, rels.get(record.path))
        sweep.detected |= _settled_values(found, policy, allowed_path)
    return sweep.result(records)


# ---------------------------------------------------------------------------
# HTML


def _input(text: str) -> str:
    """入力から来た文字列を、制御文字を見える記号にしてから、HTML のテキストにする。"""
    return _text(literal(text))


def _context(context: Excerpt) -> str:
    return _context_html(
        _DISPLAY.window_parts(
            context.text,
            context.start,
            context.end,
            cut_head=context.cut_head,
            cut_tail=context.cut_tail,
        )
    )


def _value_list_html(items: list[tuple[str, int, list[Place]]], *, with_word: bool) -> str:
    if not items:
        return "<p>候補はありません。</p>"
    lines = [
        '<table class="grid"><tr><th>値</th><th>回数</th><th>場所と前後の文脈'
        + ("（直前の語を添える）" if with_word else "")
        + "</th></tr>"
    ]
    for value, count, places in items:
        cells = []
        for place in places:
            cell = f"<div>{_where_html(place.location, _DISPLAY)}{_context(place.context)}"
            if with_word and place.word is not None:
                cell += (
                    f'<div class="sub">直前の語: {_where_html(place.word.location, _DISPLAY)}'
                    f"{_context(place.word.context)}</div>"
                )
            cells.append(cell + "</div>")
        if count > len(places):
            cells.append(f'<div class="sub">ほか {count - len(places):,} か所</div>')
        lines.append(
            f'<tr><td class="mono">{_text(_DISPLAY.mask_value(value, 0))}</td>'
            f'<td class="n">{count:,} 回</td><td>{"".join(cells)}</td></tr>'
        )
    lines.append("</table>")
    return "\n".join(lines)


def _discards_html(discards: list[Discard]) -> str:
    if not discards:
        return "<p>候補はありません。</p>"
    lines = [
        '<table class="grid"><tr><th>理由</th><th>場所</th>'
        "<th>ラベルの語（強調）と後ろの文</th></tr>"
    ]
    for item in discards:
        lines.append(
            f"<tr><td>{_text(OUTCOME_LABEL[item.reason])}</td>"
            f"<td>{_where_html(item.location, _DISPLAY)}</td>"
            f"<td>{_context(item.context)}</td></tr>"
        )
    lines.append("</table>")
    return "\n".join(lines)


def render_html(result: SweepResult) -> str:
    """スタイルを埋め込んだ、スクリプトと外部の読み込みの無い一覧。"""
    css = resources.files("secret_miner").joinpath("data/report.css").read_text(encoding="utf-8")
    records = result.records
    inspected = sum(r.inspected for r in records)
    partial = sum(r.status == "partial" for r in records)
    unscanned = sum(r.status == "unscanned" for r in records)
    free_count = sum(count for _, count, _ in result.free)
    following_count = sum(count for _, count, _ in result.following)
    lines = [
        '<!doctype html><html lang="ja"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_text(TITLE)}</title>",
        f'<style>\n{css}</style></head><body><div class="wrap unmasked"><header>',
        f'<h1>{_text(TITLE)}</h1><dl class="meta">',
    ]
    for name, value in (
        ("secret-miner の版", __version__),
        ("語の後ろに見る件数（--after）", f"{result.after:,}"),
    ):
        lines.append(f"<div><dt>{_text(name)}</dt><dd>{_text(value)}</dd></div>")
    lines.append('</dl><ul class="nav">')
    for anchor, name in (
        ("summary", "概要"),
        ("free", "1. 語に頼らない候補"),
        ("discarded", "2. ラベルの直後でも捨てた値"),
        ("following", "3. 語の後ろのメッセージ"),
        ("files", "読めなかったファイル"),
        ("limits", "この一覧で分からないこと"),
    ):
        lines.append(f'<li><a href="#{anchor}">{_text(name)}</a></li>')
    lines += [
        '</ul><p class="note unmasked-warning">このファイルは、見つけた値をそのまま含む。'
        "共有しない。同期フォルダに置かない。確認が済んだら消す。</p></header>",
        '<section id="summary"><h2>概要</h2><table class="mini">',
    ]
    for name, value in (
        ("検査したファイル", f"{inspected:,} 件"),
        ("一部のみ検査のファイル", f"{partial:,} 件"),
        ("未検査のファイル", f"{unscanned:,} 件"),
        ("1. 語に頼らない候補", f"値 {len(result.free):,} 件（出てきた回数 {free_count:,} 回）"),
        ("2. ラベルの直後でも捨てた値", f"{len(result.discards):,} か所"),
        (
            "3. 語の後ろのメッセージ",
            f"値 {len(result.following):,} 件（出てきた回数 {following_count:,} 回）",
        ),
    ):
        lines.append(f'<tr><td>{_text(name)}</td><td class="n">{_text(value)}</td></tr>')
    lines += [
        "</table>",
        "<p>secret-miner が検出しなかった書き方の候補。検出ではなく、大半は認証情報でない文字列に"
        "なる。文脈を見て怪しいものだけ、元のデータを開いて確かめる。"
        "1 と 3 は、同じ値を 1 つにまとめ、回数の少ない順に並べる。"
        f"1 つの値につき、場所の順に最初の {PLACES_SHOWN} か所までを示す。</p>",
    ]
    if partial or unscanned:
        lines.append(
            f'<div class="verdict v-gap"><strong>検査が欠けたファイルが {partial + unscanned:,} '
            '件あります</strong><span><a href="#files">理由を見る</a></span></div>'
        )
    lines += [
        "</section>",
        '<section id="free"><h2>1. 語に頼らない候補<small>認証を示す語の近くになくても、'
        "パスワードらしい文字列</small></h2>",
        "<p>英字と数字の両方を含む 8〜64 文字の並び（見落としの確認と同じ切り出しと条件）を、"
        "語のある行に限らず、すべての行から集めた。検出の区間と重なるもの、"
        "レポートに出る検出と同じ値、許可リストの値は除いている。</p>",
        _value_list_html(result.free, with_word=False),
        "</section>",
        '<section id="discarded"><h2>2. ラベルの直後でも捨てた値<small>ラベルの語が当たり、'
        "値を切り出したが捨てた箇所</small></h2>",
        "<p>理由の順、同じ理由なら場所の順に並べる。値の区間を持たないので、"
        "許可リストの値と、検出した値による除外はかけていない。"
        f"文脈は、ラベルの語の前 {LABEL_BEFORE} 文字と後ろ {LABEL_AFTER} 文字。</p>",
        _discards_html(result.discards),
        "</section>",
        '<section id="following"><h2>3. 語の後ろのメッセージ<small>認証を示す語を含む件の'
        f"後ろ {result.after:,} 件にある候補</small></h2>",
        "<p>CSV・TSV は 1 件、Excel はシートの 1 行（同じシートの中だけ）、テキストは 1 行を"
        "「件」とし、語を含む件の番号より大きく、番号の差が "
        f"{result.after:,} 以下の件を見る（語を含む件そのものは見ない）。"
        "4〜64 文字で、英字だけ・数字だけの値も入れる。数字と区切り記号だけの並びは、"
        "4〜8 桁の数字だけのものを除いて入れない。検出の区間と重なるもの、"
        "レポートに出る検出と同じ値、許可リストの値は除いている。</p>",
        _value_list_html(result.following, with_word=True),
        "</section>",
        '<section id="files"><h2>読めなかったファイル</h2>',
    ]
    listed = sorted((r for r in records if r.status != "scanned"), key=lambda r: (r.status, r.path))
    if listed:
        lines.append('<table class="grid"><tr><th>ファイル</th><th>状態</th><th>理由</th></tr>')
        for rec in listed:
            lines.append(
                f'<tr><td class="path">{_input(rec.path)}</td><td>'
                f'<span class="st st-{rec.status}">{_text(STATUS_LABEL[rec.status])}</span>'
                f"</td><td>{_input('、'.join(rec.reasons))}</td></tr>"
            )
        lines.append("</table>")
    else:
        lines.append("<p>読めなかったファイルはありません。</p>")
    lines += [
        "</section>",
        '<section id="limits"><h2>この一覧で分からないこと</h2><ul class="limits">',
    ]
    lines += [f"<li>{_text(item)}</li>" for item in LIMITATIONS]
    lines.append(
        "</ul></section><footer>secret-miner の補助のスクリプト（sweep_candidates.py）が作成。"
        "このファイルは、スクリプトと外部の読み込みを含まない。</footer>"
        "</div></body></html>"
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 引数と入口


def _after(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise UsageError("--after は 1 以上の整数で指定してください") from None
    if number < 1:
        raise UsageError("--after は 1 以上の整数で指定してください")
    return number


class _Parser(argparse.ArgumentParser):
    """誤りの文言を、入力された値を含まない決まった文言に置き換える。"""

    def error(self, message: str) -> None:  # type: ignore[override]
        for pattern, text in cli._ARGPARSE_MESSAGES:
            if pattern in message:
                raise UsageError(text)
        raise UsageError("引数が正しくありません")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="sweep_candidates.py",
        description=(
            "secret-miner が検出しなかった候補を、値を伏せない HTML の一覧に出す"
            "（管理者が確かめる用。共有しない）"
        ),
        allow_abbrev=False,
    )
    parser.add_argument("paths", nargs="+", metavar="PATH", help="検査するファイルかディレクトリ")
    parser.add_argument(
        "--out", metavar="FILE", required=True, help="出力する HTML（既にあれば誤り）"
    )
    parser.add_argument(
        "--config", metavar="FILE", help="設定ファイル（既定: ./secret-miner.toml）"
    )
    parser.add_argument(
        "--after",
        metavar="N",
        type=_after,
        default=DEFAULT_AFTER,
        help=f"語の後ろに見る件数・行数（既定: {DEFAULT_AFTER}）",
    )
    return parser


def _err(message: str) -> None:
    print(f"エラー: {message}", file=sys.stderr)


def _cleanup_error(_path: str) -> None:
    # パスを出さない（出力のパスに値が入っていても、端末に出ないようにするため）
    _err("書きかけの一覧が残っています。手で消してください")


def run(argv: list[str] | None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except UsageError as exc:
        _err(f"{exc}。`--help` で使い方を確かめてください")
        return 2
    out = args.out
    if os.path.lexists(out):
        _err("出力のファイルが既にあります（上書きしません）")
        return 2
    if not os.path.isdir(os.path.dirname(out) or "."):
        _err("出力のファイルを置くディレクトリがありません")
        return 2
    try:
        config = cli.load_config(args.config)
        rules, labels = load_user_rules(config.rule_files, load_known_rules(), load_labels())
    except cli.ConfigError as exc:
        _err(str(exc))
        return 2
    except RuleFileError:
        # 誤りの文言には、利用者が書いた規則の ID が入るので出さない
        _err(
            "利用者の規則ファイルを読めません"
            "（どの規則かは、同じ設定で secret-miner scan を実行すると分かります）"
        )
        return 2
    settings = config.scan
    settings.header_words = labels.header_words
    try:
        result = sweep_paths(args.paths, out, settings, rules, labels, config.policy, args.after)
    except InputError as exc:
        _err(str(exc))
        return 2

    try:
        write_unmasked_private(out, render_html(result), _cleanup_error)
    except OSError as exc:
        _err(f"一覧を書き出せません（{type(exc).__name__}）")
        return 2
    print(WARNING, file=sys.stderr)

    records = result.records
    inspected = sum(r.inspected for r in records)
    incomplete = any(r.status in ("partial", "unscanned") for r in records)
    if inspected == 0:
        _err("検査したファイルが 0 件です")
    elif incomplete:
        _err(
            "検査が欠けたファイルがあります（詳しくは一覧の「読めなかったファイル」を見てください）"
        )
    free_count = sum(count for _, count, _ in result.free)
    following_count = sum(count for _, count, _ in result.following)
    print(f"検査したファイル: {inspected:,} 件")
    print(f"1. 語に頼らない候補: 値 {len(result.free):,} 件（出てきた回数 {free_count:,} 回）")
    print(f"2. ラベルの直後でも捨てた値: {len(result.discards):,} か所")
    print(
        f"3. 語の後ろのメッセージ: 値 {len(result.following):,} 件"
        f"（出てきた回数 {following_count:,} 回）"
    )
    return 2 if inspected == 0 or incomplete else 0


def main(argv: list[str] | None = None) -> int:
    """入口。想定外の例外は、例外のクラス名だけを添えた決まった文言にする。"""
    try:
        return run(argv)
    except SystemExit as exc:  # --help
        return exc.code if isinstance(exc.code, int) else 0
    except KeyboardInterrupt:
        _err("中断しました")
        return 2
    except Exception as exc:  # トレースバックと例外の文字列を出さないため
        _err(f"想定外のエラーで止まりました（{type(exc).__name__}）")
        return 2


if __name__ == "__main__":
    sys.exit(main())
