"""構造と近接（6.6）のうち、近接の語に続く ID と値、ラベルに続く次の行の値を拾う。

各行の候補と、許されない文字の位置を一度だけ整理する。語ごとに行の残りを走査し直さず、
位置の二分探索で候補を選ぶ。次の行の切り出しも行ごとに一度だけ行う。
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from dataclasses import dataclass, replace
from functools import lru_cache

from ..extract import WRAPPERS, arn_spans, escaped_quote_end, extract_value, url_spans
from ..normalize import word_key
from ..rules import CONFIDENCE_RANK, Labels
from ..sources import Unit
from ..values import Reason, confidence, discard_reason, is_detect_like, is_masked, is_template
from . import Hit, label

PROXIMITY_RULE = replace(
    label.PASSWORD_RULE, id="proximity-password", name="パスワード（近接）", kind="構造と近接"
)
NEXTLINE_PASSWORD_RULE = replace(
    PROXIMITY_RULE, id="nextline-password", name="パスワード（次の行）"
)
NEXTLINE_SECRET_RULE = replace(PROXIMITY_RULE, id="nextline-secret", name="シークレット（次の行）")
_SPACES = " \t\u00a0"
_HEAD = "\"'`([{<*|,;:"
_WORD_DELIMITERS = "/:=()[]{}<>\"'`,;|"
_PAIRS = {"(": ")", "[": "]", "{": "}", '"': '"', "'": "'", "`": "`"}
_CLOSERS = {")": "(", "]": "[", "}": "{", ">": "<"}
_LABEL_TAIL = _SPACES + "*_`\"')]}」』】〕〉》>: =→⇒|….・･-は"
_BREAK = re.compile(r"\r\n|[\r\n\u2028\u2029]")
# ASCII の箇条書きは空白が続くときだけ。値そのものの先頭の記号・数字は残す。
_LEADER = re.compile(
    r"[ \t\u00a0]{0,64}(?:(?:[-+*]|[0-9]{1,16}[.)])(?=[ \t\u00a0])"
    r"[ \t\u00a0]{1,64}|[・●■□◆※>][ \t\u00a0]{0,64}){0,32}"
)
_RUN = re.compile(r"[!-~]{1,4097}")


@lru_cache(maxsize=8)
def patterns(labels: Labels) -> tuple[re.Pattern, re.Pattern]:
    """近接の語と表の見出しの照合器。見落としの確認も同じ語の見分け方を使う。"""
    return tuple(
        re.compile(
            label._trie_pattern(label._variants(words)) if words else "(?!)",
            re.IGNORECASE | re.ASCII,
        )
        for words in (labels.proximity, labels.header_words)
    )


def _alnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def _bounded_word(norm: str, start: int, end: int) -> bool:
    first, last = norm[start], norm[end - 1]
    return not (
        (first.isascii() and first.isalpha() and start > 0 and _alnum(norm[start - 1]))
        or (last.isascii() and last.isalpha() and end < len(norm) and _alnum(norm[end]))
    )


def proximity_word(norm: str, start: int, end: int) -> bool:
    """英字の近接の語は、ID や値をつなぐ記号に接していないときだけ使う。"""
    for edge, neighbor in (
        (norm[start], norm[start - 1] if start else ""),
        (norm[end - 1], norm[end] if end < len(norm) else ""),
    ):
        if edge.isascii() and edge.isalpha() and neighbor:
            if neighbor.isascii() and not (neighbor.isspace() or neighbor in _WORD_DELIMITERS):
                return False
    return True


@dataclass(slots=True)
class _Line:
    start: int
    end: int
    body: int
    tail: int
    ignored: bool


def _lines(norm: str) -> list[_Line]:
    lines = []
    start = 0
    for end, after in [(m.start(), m.end()) for m in _BREAK.finditer(norm)] + [
        (len(norm), len(norm))
    ]:
        body = _LEADER.match(norm, start, end).end()
        content = norm[body:end]
        tail = body + len(content.rstrip(_LABEL_TAIL))
        lines.append(
            _Line(start, end, body, tail, not content.strip(_SPACES) or content.startswith("```"))
        )
        start = after
    return lines


def _single(unit: Unit, line: _Line) -> tuple[int, int] | None:
    """包みと行頭の記号を除くと並びが 1 つだけの行。その並びを返す。"""
    norm = unit.norm
    pos = line.body
    if norm.startswith("|", pos):
        return None
    ext = extract_value(norm, unit.text, pos, particles=False)
    if ext.reason is not None or ext.start == ext.end:
        return None
    after = ext.end
    escaped_end = escaped_quote_end(norm, pos)
    if escaped_end is not None:
        closing = norm[pos:escaped_end]
    elif norm.startswith("**", pos):
        closing = "**"
    else:
        closing = WRAPPERS.get(norm[pos : pos + 1], "")
    if closing and norm.startswith(closing, after):
        after += len(closing)
    # 切り出しが外した対応の無い閉じ記号も、値を包む閉じとして許す。
    if norm[after : line.end].strip(_SPACES + ")]」』】\"'`"):
        return None
    return ext.start, ext.end


def _trim_span(norm: str, start: int, end: int) -> tuple[int, int]:
    """外側の区切りと対の無い閉じを除き、対になった包みは 1 組だけ外す。"""
    if start > 0 and end < len(norm) and norm[end] == WRAPPERS.get(norm[start - 1]):
        # 「」などの ASCII でない包みは、ASCII の並びの外にある。
        if not norm[start - 1].isascii():
            return start, end
    counts = {c: norm.count(c, start, end) for c in "()[]{}<>\"'`"}
    while start < end:
        first, last = norm[start], norm[end - 1]
        if first in ",;:|":
            start += 1
        elif last in ",;:|":
            end -= 1
        elif end - start >= 4 and norm.startswith("**", start) and norm.startswith("**", end - 2):
            return start + 2, end - 2
        elif end - start >= 2 and _PAIRS.get(first) == last:
            return start + 1, end - 1
        elif (first in _CLOSERS and counts[first] > counts[_CLOSERS[first]]) or (
            first in "\"'`" and counts[first] % 2
        ):
            counts[first] -= 1
            start += 1
        elif (last in _CLOSERS and counts[last] > counts[_CLOSERS[last]]) or (
            last in "\"'`" and counts[last] % 2
        ):
            counts[last] -= 1
            end -= 1
        else:
            break
    return start, end


@dataclass(frozen=True, slots=True)
class _Token:
    """包みを外した並び、包みを外す前の範囲、語と区切りも外す前の並び全体。"""

    start: int
    end: int
    raw_start: int
    raw_end: int
    whole_start: int
    whole_end: int


def _token_span(norm: str, start: int, end: int, headers: re.Pattern) -> _Token:
    """飾り付きのラベルと区切り、外側の包みを外す。ID か値かはここでは決めない。"""
    whole_start, whole_end = start, end
    prefix = start
    while prefix < min(end, start + 64) and norm[prefix] in _HEAD + "_":
        prefix += 1
    header = headers.match(norm, prefix, end)
    if header is not None:
        after, _ = label._skip_decorations(norm, header.end(), None)
        if after < end and norm[after] in ":=":
            start = after + 1
    raw_start = start
    start, trimmed_end = _trim_span(norm, start, end)
    return _Token(start, trimmed_end, raw_start, end, whole_start, whole_end)


def _parts(
    unit: Unit,
    line: _Line,
    headers: re.Pattern,
    boundaries: list[int],
    urls: list[tuple[int, int]],
    url_starts: list[int],
    labels: Labels,
) -> tuple[list[_Token], list[int]]:
    """近接で数える並びと、許されない文字の位置。行全体を一度だけ読む。"""
    norm = unit.norm
    tokens: list[_Token] = []
    invalid: list[int] = []
    at = line.body
    while at < line.end:
        ui = bisect.bisect_right(url_starts, at) - 1
        if ui >= 0 and at < urls[ui][1]:
            at = min(line.end, urls[ui][1])
            continue
        header = headers.match(norm, at, line.end)
        if header is not None and _bounded_word(norm, at, header.end()):
            decorated_end, _ = label._skip_decorations(norm, header.end(), None)
            if decorated_end < line.end and norm[decorated_end] in ":=":
                at = decorated_end + 1
                continue
            after = header.end()
            # 語だけ、または語＋区切りを外す。長い値やラベルの一部は外さない。
            if after == line.end or norm[after] in _SPACES + ":=「『【（)]}」』】/\"'`*_":
                at = after
                if at < line.end and norm[at] in ":=":
                    at += 1
                continue
        c = norm[at]
        if "!" <= c <= "~":
            boundary = bisect.bisect_right(boundaries, at)
            limit = boundaries[boundary] if boundary < len(boundaries) else line.end
            if ui + 1 < len(url_starts):
                limit = min(limit, url_starts[ui + 1])
            match = _RUN.match(norm, at, min(line.end, limit))
            end = match.end()
            # 上限を超える並びは分割して数えず、行を対象外にする。
            if end < min(line.end, limit) and "!" <= norm[end] <= "~":
                invalid.append(at)
                at = end
                continue
            token = _token_span(norm, at, end, headers)
            at = match.end()
            value = norm[token.start : token.end]
            if (
                value
                and any(_alnum(ch) for ch in value)
                and word_key(value.strip("/")) not in labels.header_words
            ):
                tokens.append(token)
        else:
            if not c.isascii() and unicodedata.category(c).startswith("L"):
                invalid.append(at)
            at += 1
    return tokens, invalid


def detect(
    unit: Unit,
    labels: Labels,
    results: list[label.LabelResult],
    *,
    table_labels: frozenset[int] = frozenset(),
    paired_labels: frozenset[int] = frozenset(),
) -> list[Hit]:
    """近接と次の行の候補。次の行で採った結果はラベルの結果にも反映する（12.1）。

    表のラベルと、組として読めた名前のラベルからは、次の行の値を探さない。
    """
    if unit.kind == "path":
        return []
    norm = unit.norm
    proximity, headers = patterns(labels)
    proximity_spans = [
        match.span() for match in proximity.finditer(norm) if proximity_word(norm, *match.span())
    ]
    nextline_results = [
        result
        for index, result in enumerate(results)
        if result.reason is Reason.NO_VALUE
        and index not in table_labels
        and index not in paired_labels
    ]
    # 語も次の行の候補も無い単位では、行の一覧とその位置を持たない。
    if not proximity_spans and not nextline_results:
        return []
    lines = _lines(norm)
    starts = [line.start for line in lines]
    urls = url_spans(norm) if "://" in norm else []
    url_starts = [s for s, _ in urls]
    arns = arn_spans(norm)
    arn_starts = [s for s, _ in arns]
    matcher = label.matcher_for(labels)
    found: dict[tuple[int, int, str], Hit] = {}

    def add(span: tuple[int, int], rule, low: bool = False) -> Hit:
        start, end = span
        hit = Hit(
            unit,
            start,
            end,
            rule,
            confidence(norm[start:end], strong_separator=False, low_label=low),
            [rule.id],
        )
        key = start, end, rule.id
        previous = found.get(key)
        if (
            previous is None
            or CONFIDENCE_RANK[hit.confidence] > CONFIDENCE_RANK[previous.confidence]
        ):
            found[key] = hit
        return hit

    def in_url(at: int) -> bool:
        i = bisect.bisect_right(url_starts, at) - 1
        return i >= 0 and at < urls[i][1]

    def in_arn(at: int) -> bool:
        i = bisect.bisect_right(arn_starts, at) - 1
        return i >= 0 and at < arns[i][1]

    matches: dict[int, list[int]] = {}
    for start, end in proximity_spans:
        if in_url(start):
            continue
        li = bisect.bisect_right(starts, start) - 1
        if end <= lines[li].end:
            matches.setdefault(li, []).append(end)
    parsed = {}

    def parts(li: int):
        if li not in parsed:
            tokens, invalid = _parts(
                unit, lines[li], headers, matches.get(li, []), urls, url_starts, labels
            )
            parsed[li] = tokens, [token.start for token in tokens], invalid
        return parsed[li]

    for li, ends in matches.items():
        for end in ends:
            tokens, positions, invalid = parts(li)
            index = bisect.bisect_left(positions, end)
            if bisect.bisect_left(invalid, end) < len(invalid):
                continue
            count = len(tokens) - index
            if count == 0 and li + 1 < len(lines):
                # URL を除いて数えていても、URL のある行は「語で終わる行」にはしない。
                next_url = bisect.bisect_left(url_starts, end)
                if next_url < len(urls) and url_starts[next_url] < lines[li].end:
                    continue
                tokens, positions, invalid = parts(li + 1)
                index, count = 0, len(tokens)
                if invalid:
                    continue
            if count not in (1, 2):
                continue
            pair = tokens[index : index + count]
            if count == 1:
                token = pair[0]
                start, stop = token.start, token.end
                if norm.count("/", start, stop) != 1:
                    continue
                slash = norm.find("/", start, stop)
                value_span = _token_span(norm, slash + 1, stop, headers)
                pair = [
                    _Token(start, slash, token.raw_start, slash, token.whole_start, slash),
                    value_span,
                ]
            id_token, value_token = pair
            if id_token.end - id_token.start < 3:
                continue
            raw_value = norm[value_token.raw_start : value_token.raw_end]
            whole_value = norm[value_token.whole_start : value_token.whole_end]
            if (
                is_masked(whole_value)
                or is_template(whole_value)
                or is_masked(raw_value)
                or is_template(raw_value)
            ):
                continue
            span = value_token.start, value_token.end
            value = norm[span[0] : span[1]]
            if (
                discard_reason(value, secret=False, password=True) is None
                and is_detect_like(value)
                and not in_url(span[0])
                and not in_arn(span[0])
            ):
                add(span, PROXIMITY_RULE)

    significant = [i for i, line in enumerate(lines) if not line.ignored]
    singles: dict[int, tuple[int, int] | None] = {}
    for result in nextline_results:
        li = bisect.bisect_right(starts, result.end) - 1
        if result.end < lines[li].tail:
            continue
        info = matcher.cell_label(norm[result.start : result.end], whole=True)
        if info is None:
            continue
        index = bisect.bisect_right(significant, li)
        skip_id = matcher.id_before(norm, result.start)
        for next_li in significant[index : index + 3]:
            if next_li not in singles:
                singles[next_li] = _single(unit, lines[next_li])
            span = singles[next_li]
            if span is None:
                continue
            if skip_id:
                skip_id = False
                continue
            value = norm[span[0] : span[1]]
            if (
                in_url(span[0])
                or discard_reason(value, secret=info.secret, password=not info.secret) is not None
                or not is_detect_like(value)
            ):
                continue
            rule = NEXTLINE_SECRET_RULE if info.secret else NEXTLINE_PASSWORD_RULE
            result.hit = add(span, rule, info.low)
            result.reason = None
            break
    return sorted(found.values(), key=lambda hit: (hit.start, hit.end, hit.rule.id))


def drop_containing(
    hits: list[Hit],
    other_hits: list[Hit],
    results: list[label.LabelResult],
    *,
    mask_only_hits: list[Hit] | None = None,
) -> list[Hit]:
    """ほかの検出器の値の区間を真に含む候補を捨て、次の行のラベルの結果も戻す。

    開始位置の順に、後ろの区間の最小の終わりを持つ。各候補の比較は二分探索で行い、
    候補と既存の検出の数の積で遅くならないようにする。
    捨てた候補は mask_only_hits に足し、表示用の検出に含めず伏せ字用に残す。
    """
    if not hits:
        return hits
    unit = hits[0].unit
    spans = sorted((h.start, h.end) for h in other_hits if h.unit is unit)
    if not spans:
        return hits
    starts = [start for start, _ in spans]
    min_ends = [len(unit.text) + 1] * (len(spans) + 1)
    for i in range(len(spans) - 1, -1, -1):
        min_ends[i] = min(spans[i][1], min_ends[i + 1])
    kept = []
    dropped = set()
    for hit in hits:
        at = bisect.bisect_left(starts, hit.start)
        after = bisect.bisect_right(starts, hit.start)
        if min_ends[at] < hit.end or min_ends[after] <= hit.end:
            dropped.add((hit.start, hit.end))
            if mask_only_hits is not None:
                mask_only_hits.append(hit)
        else:
            kept.append(hit)
    for result in results:
        hit = result.hit
        if (
            hit is not None
            and hit.rule.id in (NEXTLINE_PASSWORD_RULE.id, NEXTLINE_SECRET_RULE.id)
            and (hit.start, hit.end) in dropped
        ):
            result.hit = None
            result.reason = Reason.NO_VALUE
    return kept
