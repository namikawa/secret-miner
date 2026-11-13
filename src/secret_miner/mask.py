"""伏せ字と、出力する文字列の処理（7.1）。

- 値: 見せてよい接頭辞だけを見せる（`ghp_…（40 文字）`）。接頭辞の無い規則は文字を見せない
  （`•••（9 文字・英大／英小／数字／記号）`）
- ファイルのパス、列名、警告など、出力するすべての文字列から、今回検出した値を伏せる
- 前後の文脈は、すべての検出が終わってから作る。元の単位の上で、検出した値の区間、今回
  検出したどれかの値と同じ文字列のすべての出現、伏せ字用の値らしい文字列（3 文字以上の
  ASCII の英数字・記号の並び。語の一覧の語は除く）を伏せてから、前後 40 文字に切る
"""

from __future__ import annotations

import bisect
import re
import string
import unicodedata

from .detectors import Hit
from .normalize import alnum_to_halfwidth, is_fullwidth_alnum, to_halfwidth, word_key
from .sources import Unit

CONTEXT_WIDTH = 40
_RUN_RE = re.compile(r"[!-~]{3,}")
_PUNCT = string.punctuation


def _run_char(c: str) -> bool:
    return "!" <= c <= "~" or is_fullwidth_alnum(c)


def char_classes(value: str) -> str:
    norm = to_halfwidth(value)
    names = []
    if any("A" <= c <= "Z" for c in norm):
        names.append("英大")
    if any("a" <= c <= "z" for c in norm):
        names.append("英小")
    if any("0" <= c <= "9" for c in norm):
        names.append("数字")
    if any(not ("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9") for c in norm):
        names.append("記号")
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


class Masker:
    """今回検出した値を持ち、出力する文字列を伏せる。"""

    def __init__(self, hits: list[Hit], label_words: frozenset[str]) -> None:
        prefixes: dict[str, int] = {}
        for hit in hits:
            norm = to_halfwidth(hit.value)
            prefixes[norm] = max(prefixes.get(norm, 0), hit.rule.show_prefix)
        # 長い値から探す（短い値が長い値の一部であることがあるため）
        self._values = sorted(prefixes.items(), key=lambda kv: (-len(kv[0]), kv[0]))
        self._max_len = max((len(v) for v in prefixes), default=0)
        # 見せる接頭辞に含まれうる短い値（接頭辞を見せてよいかの確認に使う）
        longest_prefix = max((h.rule.show_prefix for h in hits), default=0)
        self._short_values = [v for v in prefixes if len(v) <= longest_prefix]
        self._label_words = label_words
        # 単位ごとの候補（開始の位置の順）。文脈を作るときに、窓にかかる候補だけを探すため
        by_unit: dict[int, list[Hit]] = {}
        for hit in hits:
            by_unit.setdefault(id(hit.unit), []).append(hit)
        self._unit_hits: dict[int, tuple[list[int], list[Hit], int]] = {}
        for key, unit_hits in by_unit.items():
            unit_hits.sort(key=lambda h: (h.start, h.end))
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
        found = []
        a = max(0, lo - self._max_len)
        b = min(len(norm), hi + self._max_len)
        region = norm[a:b]
        for value, prefix in self._values:
            if value not in region:
                continue
            i = region.find(value)
            while i != -1:
                start = a + i
                end = start + len(value)
                if end > lo and start < hi:
                    found.append((start, end, prefix))
                i = region.find(value, i + 1)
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

    def _piece_masks(self, start: int, segment: str) -> list[tuple[int, int, str]]:
        """並びの一部（検出した値の区間を除いた残り）の伏せる区間を返す。

        前後の記号を除いた部分がラベルの語なら、その部分だけを伏せない。残りは、英数字を
        含むか、記号だけで 3 文字以上なら伏せる。3 文字未満の記号（`:`、`=`、`":` など）は残す。
        """
        core = segment.strip(_PUNCT)
        if core and word_key(core) in self._label_words:
            head = segment.index(core)
            rests = [(0, head), (head + len(core), len(segment))]
        else:
            rests = [(0, len(segment))]
        masks = []
        for ps, pe in rests:
            rest = segment[ps:pe]
            if not rest:
                continue
            if any(c.isalnum() for c in rest) or len(rest) >= 3:
                masks.append((start + ps, start + pe, mask_run(pe - ps)))
        return masks

    def context(self, unit: Unit, hit: Hit) -> str:
        """候補の前後の文脈を、伏せてから前後 40 文字に切って返す。"""
        text, norm = unit.text, unit.norm
        n = len(text)
        ws = max(0, hit.start - CONTEXT_WIDTH)
        we = min(n, hit.end + CONTEXT_WIDTH)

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
            if (start, end) not in hit_spans:
                values.append((start, end, mask_run(end - start)))
        values = _merge(values)

        masks = list(values)
        # 伏せ字用の値らしい文字列: ASCII の英数字・記号（全角の英数字を含む）の並び。
        # 全角の記号（「：」など）は区切りとして扱う。窓の端にかかる並びは、全体を見てから伏せる
        a = ws
        while a > 0 and _run_char(text[a - 1]):
            a -= 1
        b = we
        while b < n and _run_char(text[b]):
            b += 1
        runs_text = alnum_to_halfwidth(text[a:b])
        for run in _RUN_RE.finditer(runs_text):
            rs, re_ = run.start() + a, run.end() + a
            if re_ <= ws or rs >= we:
                continue
            # 値の区間を除いた残りを、それぞれ伏せる
            pieces = [(rs, re_)]
            for vs, ve, _ in values:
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
            for ps, pe in pieces:
                masks.extend(self._piece_masks(ps, runs_text[ps - a : pe - a]))
        masks.sort()

        parts = ["…"] if ws > 0 else []
        pos = ws
        for start, end, display in masks:
            if end <= ws or start >= we:
                continue
            if start > pos:
                parts.append(literal(text[pos:start]))
            parts.append(display)
            pos = max(pos, end)
        if pos < we:
            parts.append(literal(text[pos:we]))
        if we < n:
            parts.append("…")
        return "".join(parts)
