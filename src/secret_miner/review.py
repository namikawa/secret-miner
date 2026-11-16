"""見落としの確認（12.3）。検出とは別に数え、場所から選んだ最大 N 箇所だけを持つ。"""

from __future__ import annotations

import bisect
import hashlib
import heapq
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from . import values
from .detectors import Hit, label, structure
from .detectors.url import is_uuid
from .extract import url_spans
from .filters import Policy
from .mask import CONTEXT_WIDTH, ContextPart, Masker, context_text
from .rules import Labels
from .sources import Location, Unit

DEFAULT_LIMIT = 20
KINDS = ("password", "secret", "proximity")
KIND_LABELS = (
    "パスワード系のラベルの近く",
    "シークレット系のラベルの近く",
    "近接の語の近く",
)
_MARGIN = 64
_BREAK = re.compile(r"\r\n|[\r\n\u2028\u2029]")
_RUN = re.compile(r"[!-~]+")
_SPLIT = re.compile(r"[()\[\]{}<>\"'`,;|=:]")
_ALPHA = re.compile(r"[A-Za-z]")
_DIGIT = re.compile(r"[0-9]")
_EDGE = re.compile(r"[^A-Za-z0-9]")
_ELEMENT = re.compile(r"[^,;|]+")
_BRACKETS = {"(": ")", "[": "]", "{": "}"}
_QUOTES = "\"'`"


class _Intervals:
    """重なりを二分探索する索引（区間の数と候補の数の積で走査しない）。"""

    def __init__(self, spans: Iterable[tuple[int, int]]) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []
        for start, end in sorted(spans):
            if self.ends and start <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], end)
            else:
                self.starts.append(start)
                self.ends.append(end)

    def overlaps(self, start: int, end: int) -> bool:
        i = bisect.bisect_left(self.starts, end) - 1
        return i >= 0 and self.ends[i] > start

    def clipped(self, start: int, end: int) -> tuple[tuple[int, int], ...]:
        """窓と重なる区間だけを、窓の中の位置に直して返す。"""
        lo = bisect.bisect_right(self.ends, start)
        hi = bisect.bisect_left(self.starts, end)
        return tuple(
            (max(start, self.starts[i]) - start, min(end, self.ends[i]) - start)
            for i in range(lo, hi)
        )


def _excluded(value: str) -> bool:
    return (
        values.is_masked(value)
        or values.is_template(value)
        or values.is_descriptive(value)
        or values.is_not_value_form(value)
    )


def _excluded_element(value: str) -> bool:
    """要素の元の形、外側の括弧を外した形、引用符を外した形に除外を当てる。"""
    if _excluded(value):
        return True
    start, end = 0, len(value)
    # 波括弧はひな形を示すため外さない。配列で別の要素に閉じがある括弧も外す。
    while start < end and value[start] in "([":
        start += 1
    if start < end and value[start] in _QUOTES:
        quote_end = value.find(value[start], start + 1, end)
        if quote_end != -1 and not value[quote_end + 1 : end].strip(")]}"):
            # 引用符の中の括弧を数えず、閉じの引用符の外の記号だけを外す。
            end = quote_end + 1
    # 要素の外の閉じだけを外し、関数呼び出しなどの内側の括弧は残す。
    excess = {
        closing: value.count(closing, start, end) - value.count(opening, start, end)
        for opening, closing in _BRACKETS.items()
    }
    while start < end and excess.get(value[end - 1], 0) > 0:
        excess[value[end - 1]] -= 1
        end -= 1
    if _excluded(value[start:end]):
        return True
    while end - start >= 2 and value[start] in _QUOTES:
        # 最初の閉じが末尾にあるときだけ、要素全体を包む引用符とみなす。
        if value.find(value[start], start + 1, end) != end - 1:
            break
        start, end = start + 1, end - 1
        if _excluded(value[start:end]):
            return True
    return False


def url_intervals(norm: str) -> _Intervals:
    """単位の写しの中の URL の区間の索引。"""
    return _Intervals(url_spans(norm) if "://" in norm else [])


def word_spans(
    norm: str, results: list[label.LabelResult], labels: Labels, urls: _Intervals
) -> list[tuple[int, int, str]]:
    """認証を示す語（ラベルの結果のすべてと近接の語）の区間と種類。URL の中の語は除く。"""
    proximity, _ = structure.patterns(labels)
    words = [(r.start, r.end, "secret" if r.secret else "password") for r in results]
    words.extend(
        (*m.span(), "proximity")
        for m in proximity.finditer(norm)
        if structure.proximity_word(norm, *m.span())
    )
    return [(s, e, k) for s, e, k in words if not urls.overlaps(s, e)]


def line_bounds(norm: str) -> tuple[list[int], list[int]]:
    """行の始まりと終わりの位置（改行は `\\r\\n`・`\\r`・`\\n`・U+2028・U+2029）。"""
    starts = [0]
    ends = []
    for match in _BREAK.finditer(norm):
        ends.append(match.start())
        starts.append(match.end())
    ends.append(len(norm))
    return starts, ends


class Splitter:
    """ASCII の並びを要素と区切り（ラベルの語の区間を含む）で分け、端の記号を外した区間を返す。"""

    def __init__(self, norm: str, results: list[label.LabelResult]) -> None:
        self.norm = norm
        # ラベルの語の区間も分割する。各並びにつき重なる語だけを見る。
        self.label_spans = sorted((r.start, r.end) for r in results)
        self.label_starts = [s for s, _ in self.label_spans]
        self.label_ends = [e for _, e in self.label_spans]

    def pieces(self, start: int, end: int) -> Iterator[tuple[int, int]]:
        """[start, end) の中の切り出した値の区間（空のこともある）を、位置の順に返す。"""
        norm = self.norm
        for run in _RUN.finditer(norm, start, end):
            for element in _ELEMENT.finditer(norm, run.start(), run.end()):
                if _excluded_element(element.group()):
                    continue
                rs, re_ = element.span()
                cuts = [(m.start(), m.end()) for m in _SPLIT.finditer(norm, rs, re_)]
                lo = bisect.bisect_right(self.label_ends, rs)
                hi = bisect.bisect_left(self.label_starts, re_)
                cuts.extend((max(rs, s), min(re_, e)) for s, e in self.label_spans[lo:hi])
                pos = rs
                for cs, ce in sorted(cuts) + [(re_, re_)]:
                    if cs > pos:
                        piece = norm[pos:cs]
                        if not _excluded(piece):
                            vs, ve = pos, cs
                            while vs < ve and _EDGE.fullmatch(norm[vs]):
                                vs += 1
                            while ve > vs and _EDGE.fullmatch(norm[ve - 1]):
                                ve -= 1
                            yield vs, ve
                    pos = max(pos, ce)


def is_candidate_value(value: str) -> bool:
    """見落としの確認の値の条件（位置によらないもの）。"""
    return bool(
        8 <= len(value) <= 64
        and _ALPHA.search(value)
        and _DIGIT.search(value)
        and values.is_detect_like(value)
        and values.discard_reason(value, secret=False, password=True) is None
        and not is_uuid(value)
    )


def candidates(
    unit: Unit, results: list[label.LabelResult], labels: Labels, hits: list[Hit], policy: Policy
) -> Iterator[tuple[str, int, int]]:
    """語のある行と次の行だけを、一度ずつ走査する。値は元の単位の区間で返す。"""
    if unit.kind == "path":
        return
    norm = unit.norm
    if not results and not structure.patterns(labels)[0].search(norm):
        return
    urls = url_intervals(norm)
    words = word_spans(norm, results, labels, urls)
    if not words:
        return
    starts, ends = line_bounds(norm)
    kinds: dict[int, str] = {}
    for start, end, kind in words:
        li = bisect.bisect_right(starts, start) - 1
        if end > ends[li]:
            continue
        for index in (li, li + 1):
            if index < len(starts):
                old = kinds.get(index)
                if old is None or KINDS.index(kind) < KINDS.index(old):
                    kinds[index] = kind
    splitter = Splitter(norm, results)
    excluded = _Intervals((h.start, h.end) for h in hits if h.unit is unit)
    for li, kind in sorted(kinds.items()):
        for start, end in splitter.pieces(starts[li], ends[li]):
            value = norm[start:end]
            if (
                is_candidate_value(value)
                and not urls.overlaps(start, end)
                and not excluded.overlaps(start, end)
                and not policy.allowed_value(value)
            ):
                yield kind, start, end


@dataclass(frozen=True)
class Sample:
    """単位全体を残さず、場所・値と、文脈の窓に余白を付けた写しだけを持つ。"""

    kind: str
    location: Location
    value: str
    text: str
    start: int
    end: int
    cut_head: bool
    cut_tail: bool
    # 同じ単位の検出のうち、写しの範囲にかかる区間（写しの外は切る）。
    detected_spans: tuple[tuple[int, int], ...]


@dataclass
class _Choice:
    rank: tuple[bytes, str]
    sample: Sample

    def __lt__(self, other: _Choice) -> bool:
        # heapq の先頭を、残した箇所のうち最も大きいハッシュにする。
        return self.rank > other.rank


@dataclass
class ReviewItem:
    location: Location
    masked_value: str
    length: int
    context_parts: list[ContextPart]

    @property
    def context(self) -> str:
        return context_text(self.context_parts)


@dataclass
class ReviewKind:
    kind: str
    count: int
    items: list[ReviewItem]


@dataclass
class ReviewSummary:
    limit: int
    kinds: list[ReviewKind]


class Review:
    """語の種類ごとの件数と、場所のハッシュの小さい最大 N 箇所を集める。"""

    def __init__(self, limit: int = DEFAULT_LIMIT) -> None:
        self.limit = limit
        self.counts = dict.fromkeys(KINDS, 0)
        self._choices: dict[str, list[_Choice]] = {kind: [] for kind in KINDS}

    def samples(self, kind: str) -> list[Sample]:
        return [choice.sample for choice in self._choices[kind]]

    def _keep(self, kind: str, choice: _Choice) -> None:
        heap = self._choices[kind]
        if len(heap) < self.limit:
            heapq.heappush(heap, choice)
        elif self.limit and choice.rank < heap[0].rank:
            heapq.heapreplace(heap, choice)

    def add(
        self,
        unit: Unit,
        results: list[label.LabelResult],
        labels: Labels,
        hits: list[Hit],
        policy: Policy,
    ) -> None:
        detected: _Intervals | None = None
        for kind, start, end in candidates(unit, results, labels, hits, policy):
            self.counts[kind] += 1
            if self.limit == 0:
                continue
            location = unit.location(start)
            key = json.dumps(
                (
                    location.path,
                    location.kind,
                    location.line,
                    location.column,
                    location.row,
                    location.column_index,
                    location.start_line,
                    location.sheet_index,
                    location.part,
                    location.char,
                    start,
                ),
                ensure_ascii=True,
                separators=(",", ":"),
            )
            rank = hashlib.sha256(key.encode("utf-8")).digest(), key
            heap = self._choices[kind]
            if len(heap) == self.limit and rank >= heap[0].rank:
                continue
            lo = max(0, start - CONTEXT_WIDTH - _MARGIN)
            hi = min(len(unit.text), end + CONTEXT_WIDTH + _MARGIN)
            if detected is None:
                detected = _Intervals((h.start, h.end) for h in hits if h.unit is unit)
            sample = Sample(
                kind,
                location,
                unit.text[start:end],
                unit.text[lo:hi],
                start - lo,
                end - lo,
                lo > 0,
                hi < len(unit.text),
                detected.clipped(lo, hi),
            )
            self._keep(kind, _Choice(rank, sample))

    def extend(self, other: Review) -> None:
        for kind in KINDS:
            self.counts[kind] += other.counts[kind]
            for choice in other._choices[kind]:
                self._keep(kind, choice)

    def selected_values(self) -> Iterator[str]:
        for kind in KINDS:
            for choice in self._choices[kind]:
                yield choice.sample.value

    def summarize(self, masker: Masker) -> ReviewSummary:
        kinds = []
        for kind in KINDS:
            items = []
            for sample in sorted(self.samples(kind), key=lambda s: s.location.sort_key()):
                parts = masker.review_context_parts(
                    sample.text,
                    sample.start,
                    sample.end,
                    cut_head=sample.cut_head,
                    cut_tail=sample.cut_tail,
                    detected_spans=sample.detected_spans,
                )
                items.append(
                    ReviewItem(
                        sample.location,
                        masker.mask_value(sample.value, 0),
                        len(sample.value),
                        parts,
                    )
                )
            kinds.append(ReviewKind(kind, self.counts[kind], items))
        return ReviewSummary(self.limit, kinds)
