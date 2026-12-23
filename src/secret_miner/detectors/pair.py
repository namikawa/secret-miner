"""名前と値の組（6.6）。波括弧内の項目、YAML の隣り合う 2 行、AWS CLI の引数から値を拾う。"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import chain

from ..extract import strip_tail, url_spans
from ..rules import Labels
from ..sources import Unit
from ..values import MAX_VALUE, confidence, discard_reason
from . import Hit, label
from .structure import PROXIMITY_RULE

PASSWORD_RULE = replace(PROXIMITY_RULE, id="pair-password", name="パスワード（名前と値の組）")
SECRET_RULE = replace(PROXIMITY_RULE, id="pair-secret", name="シークレット（名前と値の組）")

_MAX_NAME = 200
_MAX_GAP = 200
_NAME_KEY = r"(?:[Nn]ame|[Kk]ey|[Pp]arameterKey|[Oo]utputKey)"
_VALUE_KEY_BODY = r"(?:[Vv]alue|[Pp]arameterValue|[Oo]utputValue)"
_SPACE = r"[ \t\u00a0]"
_LINE_BREAK = r"\r\n|[\r\n\u2028\u2029]"
_PADDING = rf"(?:{_SPACE}|[+\->])*+"
_COMMENT_MARK = r"#+|//+"
_LINE_HEAD = rf"{_PADDING}(?:(?P<comment>{_COMMENT_MARK}){_PADDING})?"
_HEAD = re.compile(_LINE_HEAD)


def _whitespace(head: str) -> str:
    """改行直後には、指定した行頭の記号も許す。"""
    return rf"(?:{_SPACE}|(?:{_LINE_BREAK}){head}|\\[rn])*+"


_WS = _whitespace(rf"(?:{_SPACE}|[+\->]|{_COMMENT_MARK})*+")


@lru_cache(maxsize=64)
def _separator(comment: str) -> re.Pattern[str]:
    head = rf"{_PADDING}(?:{re.escape(comment)}{_PADDING})?" if comment else _PADDING
    space = _whitespace(head)
    return re.compile(rf"{space}[:=]{space}")


_MARK = r"(?<!\\)\\*+[\"']"
_STRING_MARK = r"(?<!\\)\\*+[\"'`]"
_QUOTE = re.compile(_MARK)
_STRING_QUOTE = re.compile(_STRING_MARK)
_QUOTE_OR_BREAK = re.compile(rf"{_STRING_MARK}|{_LINE_BREAK}")
_BREAK = re.compile(_LINE_BREAK)
_ESCAPED_BREAK = re.compile(rf"{_LINE_BREAK}|\\[rn]")
_NAME_BODY = rf"[^\"'\\\r\n\u2028\u2029]{{1,{_MAX_NAME}}}"
# 閉じていない名前を読んでも、その途中から始まる別の組を探す。
_NAME_ITEM = re.compile(
    rf"(?=(?P<item>(?:(?P<key>{_MARK}){_NAME_KEY}(?P=key)|[{{,]{_WS}(?P<bare>{_NAME_KEY}))"
    rf"(?P<separator>{_WS}[:=]{_WS})(?P<open>{_MARK})(?P<name>{_NAME_BODY})(?P=open)))"
)
_VALUE_KEY = re.compile(
    rf"(?:(?P<key>{_MARK}){_VALUE_KEY_BODY}(?P=key)|(?<![\w.$\-]){_VALUE_KEY_BODY})"
)
# 値のキーが上限の位置から始まる場合も見られるよう、候補の先頭 1 文字を探す。
_TOKEN = re.compile(
    r"""(?P<quote>(?<!\\)[\\"'`])|(?P<comment>#|/(?=/))|[VvPpOo{}()\[\]]"""
    rf"|(?P<line>{_LINE_BREAK})"
)
_BRACKETS = {"}": "{", "]": "[", ")": "("}
# 同じ行だけを見る（差分の形では、次の行の頭に `+` が付く）
_EXPRESSION = re.compile(rf"{_SPACE}*+[+.%]")
_NAME = re.compile(_NAME_BODY)
_ASCII_VALUE = re.compile(r"[!-~]+")
_SCHEME = re.compile(rf"(?:Bearer|Basic){_SPACE}+", re.IGNORECASE | re.ASCII)
_YAML_NAME = re.compile(rf"(?P<head>{_LINE_HEAD}){_NAME_KEY}{_SPACE}*:{_SPACE}*")
_YAML_VALUE = re.compile(rf"(?P<head>{_LINE_HEAD}){_VALUE_KEY_BODY}{_SPACE}*:{_SPACE}*")
_YAML_COMMENT = re.compile(rf"(?<={_SPACE})#")
_YAML_TAIL = re.compile(rf"{_SPACE}*(?:(?<={_SPACE})#[^\r\n\u2028\u2029]*)?\Z")
_YAML_SPECIAL = "\"'`*&!|>%@[{"
_CLI_NAME = re.compile(
    rf"[Pp]arameterKey=(?P<open>(?:{_MARK})?)(?P<name>[^\s,=\"'\\]{{1,{_MAX_NAME}}})(?P=open)"
    r",[Pp]arameterValue="
)
# 記号の前の `\` は値の一部とし、英数字・引用符・バッククォートの前の `\` では切る。
# HTML のタグの手前でも切る。値の先頭の `<` は、ひな形（`<password>`）を除外できるように残す。
_CLI_VALUE = re.compile(
    r"(?:(?:\\+(?![0-9A-Za-z\\\"'`])|(?![\\,\"'`]|(?<![Pp]arameterValue=)<[/!A-Za-z]))[!-~])++"
)

_Span = tuple[int, int]


@dataclass(frozen=True, slots=True)
class Pair:
    """読めた組。値が除外に当たったときも名前の区間を返す。"""

    name: _Span
    hit: Hit | None


def _close(norm: str, mark: re.Match[str], end: int, *, multiline: bool = False) -> _Span:
    """閉じの前後の位置。閉じが無ければ両方とも行末（または探索範囲の末尾）。"""
    opening = mark.group()
    end = min(end, mark.end() + MAX_VALUE + len(opening))
    for token in _QUOTE_OR_BREAK.finditer(norm, mark.end(), end):
        if token.group() == opening:
            return token.span()
        if not multiline and token[0][0] in "\r\n\u2028\u2029":
            return token.start(), token.start()
    return end, end


def _line_comment(norm: str, key: int) -> str:
    """名前のキーから 200 文字以内に行頭があれば、注釈の種類を返す。"""
    floor = max(0, key - _MAX_GAP - 1)
    start = max(norm.rfind(c, floor, key) for c in "\r\n\u2028\u2029") + 1
    if key - start > _MAX_GAP:
        return ""
    return _HEAD.match(norm, start, key)["comment"] or ""


def _value_start(norm: str, name: re.Match[str], comment: str) -> int | None:
    """名前の閉じから 200 文字までに始まる、同じ階層の最初の値の中身の位置。"""
    at = name.end("item")
    limit = min(len(norm), at + _MAX_GAP + 1)
    brackets = []
    breaks = _ESCAPED_BREAK if name["open"].startswith("\\") else _BREAK
    quoted = name["key"] is not None
    separator = _separator(comment)
    while (token := _TOKEN.search(norm, at, limit)) is not None:
        at = token.end()
        kind = token[0]
        if token["line"]:
            head = _HEAD.match(norm, at, limit)
            mark = head["comment"]
            # 記号が余る行は、注釈にした設定の中でも注釈として扱う。
            at = head.end() if mark is None or mark == comment else head.start("comment")
        elif kind in ("{", "[", "("):
            brackets.append(kind)
        elif kind in _BRACKETS:
            if not brackets or brackets.pop() != _BRACKETS[kind]:
                return None
        elif token["comment"]:
            line_end = breaks.search(norm, at, limit)
            if line_end is None:
                return None
            at = line_end.end() if line_end[0].startswith("\\") else line_end.start()
        else:
            if (
                not brackets
                and (key := _VALUE_KEY.match(norm, token.start()))
                and (assign := separator.match(norm, key.end()))
            ):
                return assign.end() if (key["key"] is not None) == quoted else None
            if token["quote"] and (mark := _STRING_QUOTE.match(norm, token.start(), limit)):
                close, at = _close(norm, mark, limit, multiline=True)
                if close == at:
                    return None
    return None


def _braced_items(norm: str) -> Iterator[tuple[_Span, _Span | None, bool]]:
    """前に何が書いてあっても名前を探し、名前より後ろを組として読む。"""
    for name in _NAME_ITEM.finditer(norm):
        key = "bare" if name["key"] is None else "key"
        comment = _line_comment(norm, name.start(key))
        if not _separator(comment).fullmatch(norm, *name.span("separator")):
            continue
        # 名前が式の一部なら、全体の名前は分からない。
        if _EXPRESSION.match(norm, name.end("item")):
            continue
        at = _value_start(norm, name, comment)
        if at is None or (mark := _QUOTE.match(norm, at)) is None:
            continue
        close, after = _close(norm, mark, len(norm), multiline=True)
        if close < after:
            span = None if _EXPRESSION.match(norm, after) else (mark.end(), close)
            yield name.span("name"), span, True


def _yaml_fields(norm: str, at: int, end: int) -> tuple[_Span, bool] | None:
    """引用符の有無に応じて、1 行の中身と引用符の有無を返す。"""
    if at == end:
        return None
    if norm[at] in "\"'":
        mark = _QUOTE.match(norm, at, end)
        close, after = _close(norm, mark, end)
        if close == after or _YAML_TAIL.fullmatch(norm, after, end) is None:
            return None
        return (mark.end(), close), True
    if norm[at] in _YAML_SPECIAL or norm[at] == "#":
        return None
    comment = _YAML_COMMENT.search(norm, at, end)
    stop = comment.start() if comment else end
    return (at, at + len(norm[at:stop].rstrip(" \t\u00a0"))), False


def _yaml_items(norm: str) -> Iterator[tuple[_Span, _Span, bool]]:
    """名前の直後の行に、同じ桁で値のキーがある組を読む。"""
    previous = None
    start = 0
    for line_break in _BREAK.finditer(norm):
        end = line_break.start()
        if previous is not None:
            yield from _yaml_value(norm, start, end, *previous)
        previous = None
        name = _YAML_NAME.match(norm, start, end)
        if name is not None and (field := _yaml_fields(norm, name.end(), end)) is not None:
            span, quoted = field
            if _NAME.fullmatch(norm, *span):
                previous = (span, span[1] + quoted, len(name["head"]), name["comment"] or "")
        start = line_break.end()
    if previous is not None:
        yield from _yaml_value(norm, start, len(norm), *previous)


def _yaml_value(
    norm: str, start: int, end: int, name: _Span, closed_at: int, column: int, comment: str
) -> Iterator[tuple[_Span, _Span, bool]]:
    if start + column - closed_at > _MAX_GAP:
        return
    match = _YAML_VALUE.match(norm, start, end)
    if (
        match is not None
        and len(match["head"]) == column
        and (match["comment"] is None or match["comment"] == comment)
    ):
        field = _yaml_fields(norm, match.end(), end)
        if field is not None:
            span, quoted = field
            yield name, span, quoted


def _cli_items(unit: Unit) -> Iterator[tuple[_Span, _Span, bool]]:
    """AWS CLI の引数の省略記法（`ParameterKey=<名前>,ParameterValue=<値>`）を読む。"""
    norm = unit.norm
    for name in _CLI_NAME.finditer(norm):
        at = name.end()
        if (mark := _QUOTE.match(norm, at)) is not None:
            close, after = _close(norm, mark, len(norm))
            if close < after:
                yield name.span("name"), (mark.end(), close), True
        elif (value := _CLI_VALUE.match(norm, at)) is not None:
            yield name.span("name"), (at, strip_tail(norm, unit.text, at, value.end())), False


def detect(unit: Unit, labels: Labels) -> list[Pair]:
    """組を探し、名前がラベルの語で終わるものを返す。"""
    norm = unit.norm
    if unit.kind == "path" or "alue" not in norm:
        return []
    matcher = label.matcher_for(labels)
    urls = url_spans(norm) if "://" in norm else []
    url_starts = [start for start, _ in urls]
    pairs = []
    items = chain(_braced_items(norm), _yaml_items(norm), _cli_items(unit))
    for (name_start, name_end), span, quoted in items:
        name = label.heading_text(norm[name_start:name_end])
        info = matcher.heading_label(name, whole=any(c.isspace() for c in name))
        if info is None:
            continue
        start = norm.find(name, name_start, name_end)
        hit = None
        if span is not None:
            value_start, value_end = span
            if quoted and (scheme := _SCHEME.match(norm, value_start, value_end)):
                value_start = scheme.end()
            i = bisect.bisect_right(url_starts, value_start) - 1
            if (
                0 < value_end - value_start <= MAX_VALUE
                and not (i >= 0 and value_start < urls[i][1])
                and _ASCII_VALUE.fullmatch(norm, value_start, value_end)
            ):
                value = norm[value_start:value_end]
                if discard_reason(value, secret=info.secret, password=not info.secret) is None:
                    rule = SECRET_RULE if info.secret else PASSWORD_RULE
                    conf = confidence(value, strong_separator=False, low_label=info.low)
                    hit = Hit(unit, value_start, value_end, rule, conf, [rule.id])
        pairs.append(Pair((start, start + len(name)), hit))
    return pairs
