"""伏せ字と、出力する文字列の処理（7.1）。伏せ字なしのレポートでは集計の型にだけ適用する。

- 値: 見せてよい接頭辞だけを見せる（`ghp_…（40 文字）`）。接頭辞の無い規則は文字を見せない
  （`•••（9 文字・英大／英小／数字／記号）`）
- 入力由来のファイルのパス、列名、警告などから、今回検出した値と見落としの確認で選んだ値を伏せる
- 前後の文脈は、すべての検出が終わってから作る。元の単位の上で、検出した値の区間、今回
  検出したどれかの値と同じ文字列のすべての出現、伏せ字用の値らしい文字列（3 文字以上の
  ASCII の英数字・記号の並び。語の一覧の語は除く）を伏せてから、前後 40 文字に切る。
  語の一覧と同じ値は、文脈では検出した区間だけを伏せる（CSV の読み直し前の値を除く）
- 取りこぼしの集計の型（12.1）も、同じ伏せ方で伏せてから切る（window_pattern）
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

from .detectors import Hit
from .normalize import alnum_to_halfwidth, to_halfwidth, word_key
from .sources import Unit

CONTEXT_WIDTH = 40
# 取りこぼしの集計の型で、伏せた区間に書く文字列
# （長さは書かない。同じ書き方を 1 つの型に数えるため）
PATTERN_MASK = "•••"


_UPPER_RE = re.compile("[A-Z]")
_LOWER_RE = re.compile("[a-z]")
_DIGIT_RE = re.compile("[0-9]")
_ASCII_SYMBOL_RE = re.compile("[\\x00-\\x2f\\x3a-\\x40\\x5b-\\x60\\x7b-\\x7f]")
_NON_ASCII_RE = re.compile("[^\\x00-\\x7f]")


def char_classes(value: str) -> str:
    """値の文字の種類（英大／英小／数字／記号／日本語など）。

    全角の英数字・記号は半角として数える。ASCII でない文字のうち、文字（Unicode の分類が L で
    始まるもの。ひらがな・カタカナ・漢字など）は「日本語など」と数え、それ以外（`●`、`・` など）は
    「記号」と数える。
    """
    norm = to_halfwidth(value)
    symbol = _ASCII_SYMBOL_RE.search(norm) is not None
    letter = False
    if not norm.isascii():
        for c in set(_NON_ASCII_RE.findall(norm)):
            if unicodedata.category(c).startswith("L"):
                letter = True
            else:
                symbol = True
    names = []
    if _UPPER_RE.search(norm):
        names.append("英大")
    if _LOWER_RE.search(norm):
        names.append("英小")
    if _DIGIT_RE.search(norm):
        names.append("数字")
    if symbol:
        names.append("記号")
    if letter:
        names.append("日本語など")
    return "／".join(names)


def mask_value(value: str, show_prefix: int) -> str:
    """値の伏せ字。接頭辞を見せてよい規則なら接頭辞と長さ、それ以外は長さと文字の種類。"""
    n = len(value)
    if 0 < show_prefix < n:
        return f"{value[:show_prefix]}…（{n:,} 文字）"
    return f"•••（{n:,} 文字・{char_classes(value)}）"


def mask_run(length: int) -> str:
    """文脈の中の、伏せ字用の値らしい文字列の伏せ字。"""
    return f"•••（{length:,} 文字）"


def literal(text: str) -> str:
    """改行・タブ・制御文字を、1 行の表示に使える文字に置き換える。"""
    text = text.replace("\r\n", "⏎").replace("\n", "⏎").replace("\r", "⏎")
    text = text.replace("\u2028", "⏎").replace("\u2029", "⏎").replace("\t", " ")
    return "".join("\ufffd" if unicodedata.category(c) == "Cc" else c for c in text)


def _merge(intervals: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """重なる区間をまとめる。1 つだけの区間はその表示を、複数ならまとめた長さの伏せ字にする。"""
    merged: list[tuple[int, int, str]] = []
    for start, end, display in sorted(intervals, key=lambda iv: (iv[0], -iv[1])):
        if merged and start < merged[-1][1]:
            last_start, last_end, last_display = merged[-1]
            if end <= last_end:
                continue
            merged[-1] = (last_start, end, mask_run(end - last_start))
        else:
            merged.append((start, end, display))
    return merged


def _subtract(start: int, end: int, intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """[start, end) から intervals の区間を除いた残りの区間。"""
    pieces = [(start, end)]
    for vs, ve in intervals:
        next_pieces = []
        for ps, pe in pieces:
            if ve <= ps or vs >= pe:
                next_pieces.append((ps, pe))
                continue
            if ps < vs:
                next_pieces.append((ps, vs))
            if ve < pe:
                next_pieces.append((ve, pe))
        pieces = next_pieces
    return pieces


# 索引のかぎ（値の末尾の文字数）と、索引に入れる値の長さの上限。上限を超える値は 1 つずつ探す
# （索引で探す範囲が、索引に入れた値の最大の長さだけ前後に広がるため）
_KEY_LEN = 3
_INDEX_MAX_LEN = 512


def _collect(
    region: str,
    offset: int,
    value: str,
    prefix: int,
    lo: int,
    hi: int,
    found: list[tuple[int, int, int]],
) -> None:
    """region の中の value のすべての出現のうち、[lo, hi) と重なるものを found に足す。"""
    i = region.find(value)
    while i != -1:
        start = offset + i
        end = start + len(value)
        if end > lo and start < hi:
            found.append((start, end, prefix))
        i = region.find(value, i + 1)


# 並びの索引を持っておく単位の文字数の合計の上限
_RUNS_CACHE_CHARS = 1_000_000

# この長さ以上の並びだけを索引に入れる。短い並びの端は、その場で数えて探す
_LONG_RUN = 256
_ANY_RUN_RE = re.compile(r"[!-~]+")
_LONG_RUN_RE = re.compile(rf"[!-~]{{{_LONG_RUN},}}")
_ALNUM_RE = re.compile(r"[A-Za-z0-9]")


class _UnitRuns:
    """検査の単位の中の、伏せ字用の値らしい文字列の並び（前後の文脈を作るときに使う）。

    並びは、全角の英数字を半角にした写しの上で、ASCII の英数字・記号の続く区間とする。
    長い並び（空白の無い 1 行の JSON など）の両端を、文脈ごとに数え直さないよう、長い並びの
    区間を 1 回だけ索引にする。並びの一部の伏せ字（ラベルの語の例外を含む）は、前後の記号を
    除いた部分の両端を探して決めるので、並びの長さによらない時間で済む。
    """

    def __init__(self, unit: Unit, label_words: frozenset[str]) -> None:
        self.unit = unit
        self.norm = alnum_to_halfwidth(unit.text)
        self._reversed: str | None = None
        self._long_starts: list[int] = []
        self._long_ends: list[int] = []
        for match in _LONG_RUN_RE.finditer(self.norm):
            self._long_starts.append(match.start())
            self._long_ends.append(match.end())
        self._label_words = label_words
        self._label_max = max((len(w) for w in label_words), default=0)

    def _run_at(self, pos: int) -> tuple[int, int]:
        """pos（並びの中の位置）を含む並びの全体。"""
        i = bisect.bisect_right(self._long_starts, pos) - 1
        if i >= 0 and pos < self._long_ends[i]:
            return self._long_starts[i], self._long_ends[i]
        norm = self.norm
        start = pos
        while start > 0 and "!" <= norm[start - 1] <= "~":
            start -= 1
        end = pos + 1
        while end < len(norm) and "!" <= norm[end] <= "~":
            end += 1
        return start, end

    def runs_in(self, lo: int, hi: int) -> list[tuple[int, int]]:
        """[lo, hi) と重なる、3 文字以上の並びの全体。"""
        out = []
        for match in _ANY_RUN_RE.finditer(self.norm, lo, hi):
            start, end = match.span()
            if start == lo or end == hi:
                start, end = self._run_at(start)
            if end - start >= 3:
                out.append((start, end))
        return out

    def _last_alnum(self, start: int, end: int) -> int:
        """[start, end) の最後の英数字の位置（start 以上に英数字があること）。"""
        if self._reversed is None:
            self._reversed = self.norm[::-1]
        n = len(self.norm)
        match = _ALNUM_RE.search(self._reversed, n - end, n - start)
        assert match is not None
        return n - 1 - match.start()

    def piece_masks(self, start: int, end: int) -> list[tuple[int, int, str]]:
        """並びの一部（検出した値の区間を除いた残り）の伏せる区間を返す。

        前後の記号を除いた部分がラベルの語なら、その部分だけを伏せない。残りは、英数字を
        含むか、記号だけで 3 文字以上なら伏せる。3 文字未満の記号（`:`、`=`、`":` など）は残す。
        """
        first = _ALNUM_RE.search(self.norm, start, end)
        if first is None:
            # 記号だけ
            return [(start, end, mask_run(end - start))] if end - start >= 3 else []
        core_start = first.start()
        core_end = self._last_alnum(core_start, end) + 1
        if core_end - core_start <= self._label_max and (
            word_key(self.norm[core_start:core_end]) in self._label_words
        ):
            masks = []
            for ps, pe in ((start, core_start), (core_end, end)):
                if pe - ps >= 3:
                    masks.append((ps, pe, mask_run(pe - ps)))
            return masks
        return [(start, end, mask_run(end - start))]


@dataclass(frozen=True)
class ContextPart:
    """伏せた文脈の区間。kind は text、mask、その検出の hit。"""

    text: str
    kind: str = "text"


def context_text(parts: list[ContextPart]) -> str:
    return "".join(part.text for part in parts)


class Masker:
    """検出した値と見落としの確認で選んだ値を持ち、出力する文字列を伏せる。"""

    def __init__(
        self,
        hits: list[Hit],
        label_words: frozenset[str],
        extra_hits: Iterable[Hit] = (),
        reset_hits: Iterable[Hit] = (),
        extra_values: Iterable[str] = (),
    ) -> None:
        """hits は表示に使う検出（重なりをまとめた後のもの）。

        extra_hits は、重なりのまとめ・許可リストなどで消した検出も含む。区間も文脈で伏せる。
        reset_hits は CSV の読み直し前の検出。元の区間を使えないため、語の例外を当てない。
        extra_values は見落としの確認で選んだ値。単位を持たず、すべての出現を伏せる。
        """
        extra_hits = list(extra_hits)
        reset_hits = list(reset_hits)
        extra_values = list(extra_values)
        self.user_rule_ids = {h.rule.id for h in [*hits, *extra_hits] if h.rule.user_defined}
        self._context_exempt = (
            {
                to_halfwidth(h.value)
                for h in [*hits, *extra_hits]
                if word_key(h.value) in label_words
            }
            - {to_halfwidth(h.value) for h in reset_hits}
            - {to_halfwidth(v) for v in extra_values}
        )
        prefixes: dict[str, int] = {}
        for hit in hits:
            norm = to_halfwidth(hit.value)
            prefixes[norm] = max(prefixes.get(norm, 0), hit.rule.show_prefix)
        extra_prefixes: dict[str, int] = {}
        longest_prefix = max((h.rule.show_prefix for h in hits), default=0)
        for hit in [*extra_hits, *reset_hits]:
            norm = to_halfwidth(hit.value)
            if norm not in prefixes:
                extra_prefixes[norm] = max(extra_prefixes.get(norm, 0), hit.rule.show_prefix)
            longest_prefix = max(longest_prefix, hit.rule.show_prefix)
        prefixes.update(extra_prefixes)
        prefixes.update((to_halfwidth(v), 0) for v in extra_values)
        # パスなどは literal を先にかけるので、制御文字を置き換えた値も照らす。
        for value in list(prefixes):
            rendered = literal(value)
            if rendered != value:
                # 制御文字の置き換えで長さが変わるため、元の接頭辞の長さは使わない。
                prefixes[rendered] = 0
        # 長い値から探す（短い値が長い値の一部であることがあるため）
        self._values = sorted(prefixes.items(), key=lambda kv: (-len(kv[0]), kv[0]))
        # 値を末尾の 3 文字で引ける索引にする。文字列ごとに、そこに現れる 3 文字の組に当たる値だけを
        # 確かめるため（値の数が多くても、文字列ごとにすべての値を探さずに済む）。
        # 末尾で引くのは、トークンの先頭（`ghp_` など）は多くの値で同じだが、末尾はばらつくため。
        # 3 文字未満の値と、索引に入れるには長い値は、これまでどおり 1 つずつ探す
        self._index: dict[str, list[tuple[str, int]]] = {}
        self._direct: list[tuple[str, int]] = []
        for value, prefix in self._values:
            if _KEY_LEN <= len(value) <= _INDEX_MAX_LEN:
                self._index.setdefault(value[-_KEY_LEN:], []).append((value, prefix))
            else:
                self._direct.append((value, prefix))
        self._index_len = max((len(v) for vs in self._index.values() for v, _ in vs), default=0)
        self._direct_len = max((len(v) for v, _ in self._direct), default=0)
        # 見せる接頭辞に含まれうる短い値（接頭辞を見せてよいかの確認に使う）
        self._short_values = [v for v in prefixes if len(v) <= longest_prefix]
        self._label_words = label_words
        self._runs_cache: dict[int, _UnitRuns] = {}
        self._runs_cache_chars = 0
        # 単位ごとの候補（開始の位置の順）。文脈を作るときに、窓にかかる候補だけを探すため
        by_unit: dict[int, list[Hit]] = {}
        for hit in [*hits, *extra_hits]:
            by_unit.setdefault(id(hit.unit), []).append(hit)
        self._unit_hits: dict[int, tuple[list[int], list[Hit], int]] = {}
        for key, unit_hits in by_unit.items():
            # 同じ区間の表示は、表示用の検出を優先する。
            unique = {}
            for hit in unit_hits:
                unique.setdefault((hit.start, hit.end), hit)
            unit_hits = sorted(unique.values(), key=lambda h: (h.start, h.end))
            starts = [h.start for h in unit_hits]
            longest = max(h.end - h.start for h in unit_hits)
            self._unit_hits[key] = (starts, unit_hits, longest)

    def mask_value(self, value: str, show_prefix: int) -> str:
        """値の伏せ字。見せる接頭辞が今回検出したどれかの値を含むときは、接頭辞を見せない。"""
        if show_prefix > 0:
            shown = to_halfwidth(value[:show_prefix])
            if any(v in shown for v in self._short_values):
                show_prefix = 0
        return mask_value(value, show_prefix)

    def _occurrences(self, norm: str, lo: int, hi: int) -> list[tuple[int, int, int]]:
        """norm[lo:hi] と重なる、検出した値の出現（開始、終了、接頭辞の長さ）を返す。"""
        found: list[tuple[int, int, int]] = []
        n = len(norm)
        if self._index:
            # 重なる出現は、この範囲の中にすべて収まる（値の長さは _index_len 以下）
            a = max(0, lo - self._index_len)
            region = norm[a : min(n, hi + self._index_len)]
            grams = {region[i : i + _KEY_LEN] for i in range(len(region) - _KEY_LEN + 1)}
            for key in grams & self._index.keys():
                for value, prefix in self._index[key]:
                    _collect(region, a, value, prefix, lo, hi, found)
        if self._direct:
            a = max(0, lo - self._direct_len)
            region = norm[a : min(n, hi + self._direct_len)]
            for value, prefix in self._direct:
                if value in region:
                    _collect(region, a, value, prefix, lo, hi, found)
        return found

    def mask_text(self, text: str) -> str:
        """文字列の中の、今回検出した値のすべての出現を伏せる（パス・列名・警告に使う）。"""
        if not self._values or not text:
            return text
        norm = to_halfwidth(text)
        intervals = [
            (s, e, self.mask_value(text[s:e], p))
            for s, e, p in self._occurrences(norm, 0, len(norm))
        ]
        if not intervals:
            return text
        out = []
        pos = 0
        for start, end, display in _merge(intervals):
            out.append(text[pos:start])
            out.append(display)
            pos = end
        out.append(text[pos:])
        return "".join(out)

    def _runs(self, unit: Unit) -> _UnitRuns:
        """検査の単位の並びの索引（最近使った単位のものを使い回す）。

        表の行の文脈では、同じ行の欄を順に使うので、いくつかの単位の索引を持っておく。持つ量は、
        単位の文字数の合計で抑える（大きな単位の写しを、いくつも持たないため）。
        """
        cache = self._runs_cache
        cached = cache.get(id(unit))
        if cached is None or cached.unit is not unit:
            size = len(unit.text)
            if self._runs_cache_chars + size > _RUNS_CACHE_CHARS:
                cache.clear()
                self._runs_cache_chars = 0
            cached = _UnitRuns(unit, self._label_words)
            cache[id(unit)] = cached
            self._runs_cache_chars += size
        return cached

    def context(self, unit: Unit, hit: Hit) -> str:
        """候補の前後の文脈を、伏せてから前後 40 文字に切って返す。"""
        return context_text(self.context_parts(unit, hit))

    def context_parts(self, unit: Unit, hit: Hit) -> list[ContextPart]:
        return self.excerpt_parts(
            unit,
            max(0, hit.start - CONTEXT_WIDTH),
            min(len(unit.text), hit.end + CONTEXT_WIDTH),
            hit,
        )

    def excerpt(self, unit: Unit, ws: int, we: int) -> str:
        """検査の単位の [ws, we) を、前後の文脈と同じ伏せ方で伏せてから切り出して返す。

        単位の先頭・末尾まで届かないときは、その側に `…` を付ける。
        """
        return context_text(self.excerpt_parts(unit, ws, we))

    def excerpt_parts(
        self, unit: Unit, ws: int, we: int, focus: Hit | None = None
    ) -> list[ContextPart]:
        """元の区間を伏せ、HTML の装飾と独立した区間の並びを返す。"""
        text, norm = unit.text, unit.norm
        n = len(text)

        starts, unit_hits, longest = self._unit_hits.get(id(unit), ([], [], 0))
        lo = bisect.bisect_left(starts, ws - longest)
        hi = bisect.bisect_left(starts, we)
        values: list[tuple[int, int, str]] = []
        for other in unit_hits[lo:hi]:
            if other.end > ws and other.start < we:
                values.append(
                    (other.start, other.end, self.mask_value(other.value, other.rule.show_prefix))
                )
        hit_spans = {(s, e) for s, e, _ in values}
        for start, end, _prefix in self._occurrences(norm, ws, we):
            if (start, end) not in hit_spans and norm[start:end] not in self._context_exempt:
                values.append((start, end, mask_run(end - start)))
        values = _merge(values)

        masks = list(values)
        # 伏せ字用の値らしい文字列: ASCII の英数字・記号（全角の英数字を含む）の並び。
        # 全角の記号（「：」など）は区切りとして扱う。窓の端にかかる並びは、全体を見てから伏せる
        runs = self._runs(unit)
        for rs, re_ in runs.runs_in(ws, we):
            # 値の区間を除いた残りを、それぞれ伏せる
            for ps, pe in _subtract(rs, re_, [(vs, ve) for vs, ve, _ in values]):
                masks.extend(runs.piece_masks(ps, pe))
        masks.sort()

        parts = [ContextPart("…")] if ws > 0 else []
        pos = ws
        for start, end, display in masks:
            if end <= ws or start >= we:
                continue
            if start > pos:
                parts.append(ContextPart(literal(text[pos:start])))
            is_focus = focus is not None and start < focus.end and end > focus.start
            parts.append(ContextPart(display, "hit" if is_focus else "mask"))
            pos = max(pos, end)
        if pos < we:
            parts.append(ContextPart(literal(text[pos:we])))
        if we < n:
            parts.append(ContextPart("…"))
        return parts

    def review_context_parts(
        self,
        text: str,
        start: int,
        end: int,
        *,
        cut_head: bool,
        cut_tail: bool,
        detected_spans: Iterable[tuple[int, int]] = (),
    ) -> list[ContextPart]:
        """写しと、その端で切れた検出の区間を伏せてから切る。語と同じ値も伏せる。"""
        unit = Unit(text, "", "text")
        ws, we = max(0, start - CONTEXT_WIDTH), min(len(text), end + CONTEXT_WIDTH)
        # 写しの端で切れた並びは、全角の記号も含めて一続きで伏せる。
        # 別の単位で検出した長い値は、写しの中だけでは出現を照合できないため。
        edges = []
        if cut_head:
            head = _ANY_RUN_RE.match(unit.norm)
            if head is not None:
                edges.append(head.span())
        if cut_tail:
            tail = len(text)
            while tail > 0 and "!" <= unit.norm[tail - 1] <= "~":
                tail -= 1
            if tail < len(text):
                edges.append((tail, len(text)))
        # 別の場所の値が焦点を含む場合も、焦点は独立した伏せ字として示す。
        values = _merge(
            [(s, e, mask_run(e - s)) for s, e, _ in self._occurrences(unit.norm, ws, we)]
            + [(s, e, mask_run(e - s)) for s, e in detected_spans]
            + [(s, e, mask_run(e - s)) for s, e in edges]
        )
        masks = []
        for vs, ve, display in values:
            for ps, pe in _subtract(vs, ve, [(start, end)]):
                masks.append((ps, pe, display if (ps, pe) == (vs, ve) else mask_run(pe - ps)))
        masks.append((start, end, self.mask_value(text[start:end], 0)))
        runs = _UnitRuns(unit, self._label_words)
        spans = [(s, e) for s, e, _ in values] + [(start, end)]
        for rs, re_ in runs.runs_in(ws, we):
            at_edge = (cut_head and rs == 0) or (cut_tail and re_ == len(text))
            for ps, pe in _subtract(rs, re_, spans):
                if at_edge:
                    masks.append((ps, pe, mask_run(pe - ps)))
                else:
                    masks.extend(runs.piece_masks(ps, pe))
        parts = [ContextPart("…")] if ws > 0 or cut_head else []
        pos = ws
        for ms, me, display in sorted(masks):
            if me <= ws or ms >= we:
                continue
            if ms > pos:
                parts.append(ContextPart(literal(text[pos:ms])))
            parts.append(ContextPart(display, "hit" if (ms, me) == (start, end) else "mask"))
            pos = max(pos, me)
        if pos < we:
            parts.append(ContextPart(literal(text[pos:we])))
        if we < len(text) or cut_tail:
            parts.append(ContextPart("…"))
        return parts

    def window_pattern(
        self, text: str, start: int, end: int, *, cut_head: bool, cut_tail: bool
    ) -> str:
        """取りこぼしの集計の型。text の [start, end) を、伏せてから切り出して返す。

        text は、検査の単位のうち、窓 [start, end) の前後に余白を付けた範囲の写し。伏せ方は
        前後の文脈と同じで、今回検出したどれかの値と同じ文字列の出現（検出した値の区間を含む）と、
        伏せ字用の値らしい文字列の並びを、窓に切る前に伏せる。伏せた区間は、長さを書かずに
        PATTERN_MASK にする（続けて伏せた区間は 1 つにする）。改行は `⏎`、タブは `⇥` にする。

        cut_head・cut_tail が真なら、写しの先頭・末尾の外にも単位が続いている。その端にかかる
        並びは全体を見られないので、検出した値の区間で分かれた断片も含めて、ラベルの語の例外を
        かけずに、写しの中の部分をすべて伏せる。
        """
        unit = Unit(text, "", "text")
        n = len(text)
        values = [
            (s, e)
            for s, e, _ in _merge(
                [(s, e, "") for s, e, _ in self._occurrences(unit.norm, start, end)]
            )
        ]
        masks = list(values)
        runs = _UnitRuns(unit, self._label_words)
        for rs, re_ in runs.runs_in(start, end):
            # 写しの端にかかる並びは、分ける前の並びで判定し、検出した値の区間を除いた残りの
            # 断片もすべて伏せる（写しの外に続く部分に、検出した値があるかもしれないため）
            at_edge = (cut_head and rs == 0) or (cut_tail and re_ == n)
            for ps, pe in _subtract(rs, re_, values):
                if at_edge:
                    masks.append((ps, pe))
                else:
                    masks.extend((ms, me) for ms, me, _ in runs.piece_masks(ps, pe))

        masked = [False] * (end - start)
        for ms, me in masks:
            for i in range(max(ms, start), min(me, end)):
                masked[i - start] = True
        parts: list[str] = []
        i = 0
        width = end - start
        while i < width:
            j = i
            while j < width and masked[j] == masked[i]:
                j += 1
            if masked[i]:
                parts.append(PATTERN_MASK)
            else:
                parts.append(literal(text[start + i : start + j].replace("\t", "⇥")))
            i = j
        return "".join(parts)
