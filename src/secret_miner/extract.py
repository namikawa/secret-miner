"""値の切り出し（6.3）と、URL・ARN の範囲（6.4、6.2）。

位置は、検査の単位の中の位置（元の文字列と、全角を半角にした写しで同じ）で扱う。切り出しは
写し（norm）の上で行い、全角だったかどうかは元の文字列（text）で見る。

どの処理も、見る範囲に上限を付ける（改行の無い長い欄でも、ラベルの数と値の長さの積で
遅くならないように）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .values import MAX_VALUE, Reason, is_masked, value_words

# ---------------------------------------------------------------------------
# URL の範囲（6.4）

# URL の終わり: 空白、日本語の文字（ASCII でない文字）、引用符（`"`、`'`、バッククォート）、`<`、`>`
# の手前まで
_URL_TAIL_RE = re.compile(r"[!#-&(-;=?-_a-~]*")
_SCHEME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-")
_SCHEME_MAX = 32


def url_spans(norm: str) -> list[tuple[int, int]]:
    """文字列の中の URL（`<スキーム>://…`）の範囲を、開始の位置の順に返す。

    URL の終わりは、空白、日本語の文字、引用符、`<`、`>` の手前とする。末尾の `.`、`,`、`;` と、
    URL の中に対応する `(` が無い `)` は、URL に含めない。URL の直前が `**` で、URL の末尾も `**`
    なら、末尾の `**` を URL に含めない（Markdown の太字）。文字列は書き換えない。
    """
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        sep = norm.find("://", pos)
        if sep < 0:
            return spans
        start = sep
        while start > 0 and sep - start < _SCHEME_MAX and norm[start - 1] in _SCHEME_CHARS:
            start -= 1
        # スキームは英字で始まる
        while start < sep and not ("A" <= norm[start] <= "Z" or "a" <= norm[start] <= "z"):
            start += 1
        body = sep + 3
        if start == sep:
            pos = body
            continue
        end = _URL_TAIL_RE.match(norm, body).end()
        opens = norm.count("(", start, end)
        closes = norm.count(")", start, end)
        bold = norm.startswith("**", max(0, start - 2), start)
        while end > body:
            last = norm[end - 1]
            if last in ".,;":
                end -= 1
            elif bold and end - 2 > body and norm.startswith("**", end - 2, end):
                end -= 2
                bold = False
            elif last == ")" and opens < closes:
                end -= 1
                closes -= 1
            else:
                break
        if end > body:
            spans.append((start, end))
        pos = max(end, body)


# ---------------------------------------------------------------------------
# AWS の ARN の範囲（6.2）

# `arn:<パーティション>:<サービス>:<リージョン>:<アカウント>:<リソース>`。値の置き場所を指す参照で、
# 値そのものではない。サービスのほかは、`${AWS::Region}`・`{{ region }}`・`<region>`・`*` のような
# 変数やひな形のこともある
_ARN_VAR = r"(?:\$\{|\$?\{\{)[^{}\r\n]{1,64}\}{1,2}"
_ARN_FIELD = rf"(?:{_ARN_VAR}|[^\s\"',;=:]{{0,64}})"
# 名前の中の `<…>` と `{…}` は、区切りの後ろだけ（名前の直後に続く `<div>` などのタグを除く）
_ARN_NAME_PART = r"(?<=[:/_.-])(?:<[^<>/\s\"']{3,64}>|\{[^{}\s\"']{1,64}\})"
_ARN = (
    rf"(?<![0-9A-Za-z])arn:(?=aws|[$<{{*%]){_ARN_FIELD}:(?P<service>[a-z0-9-]{{1,64}})"
    rf":{_ARN_FIELD}:{_ARN_FIELD}:(?:{_ARN_VAR}|{_ARN_NAME_PART}|[0-9A-Za-z/_+.@:*$%-])*+"
)
_ARN_RE = re.compile(_ARN)
_WRAPPED_ARN_RE = re.compile(rf"[^\w\s]{{0,8}} ?{_ARN}")


def arn_spans(norm: str, service: str | None = None) -> list[tuple[int, int]]:
    """文字列の中の ARN の範囲を、位置の順に返す。service があれば、そのサービスのものだけ。"""
    if "arn:" not in norm:
        return []
    return [m.span() for m in _ARN_RE.finditer(norm) if service in (None, m["service"])]


def arn_end(norm: str, pos: int) -> int | None:
    """pos から始まる値（包む記号が前にあってもよい）が ARN なら、ARN の終わり。"""
    match = _WRAPPED_ARN_RE.match(norm, pos)
    return match.end() if match is not None else None


# ---------------------------------------------------------------------------
# 値の切り出し（6.3）

# 値を包む記号と、その閉じの記号
WRAPPERS = {
    "「": "」",
    "『": "』",
    '"': '"',
    "'": "'",
    "`": "`",
    "(": ")",
    "[": "]",
    "【": "】",
}
_PAIRS = {")": "(", "]": "[", "}": "{", ">": "<"}
_QUOTES = "\"'`"

# `key=value` が続く形での切れ目: `&` か `;` の後ろに `<名前>=` が続くところと、
# HTML のタグの始まりの `<`。HTML の `&amp;` もクエリの区切りとして読む
_KV_CUT = r"[&;](?:amp;)?[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,64}=|<[/!A-Za-z]"


def _run_re(excluded: str) -> re.Pattern[str]:
    """空白でない ASCII の文字の並び（excluded の文字と、`key=value` の切れ目の手前まで）。"""
    chars = "".join(re.escape(c) for c in excluded)
    cls = "[!-~]" if not chars else f"(?![{chars}])[!-~]"
    # 先頭の文字は切れ目として見ない（`<your-token>` のような値を、ひな形として判定するため）
    return re.compile(rf"{cls}(?:(?!{_KV_CUT}){cls}){{0,{MAX_VALUE}}}")


_RUN_RE = _run_re("")
_WRAPPED_RUN_RE = {closer: _run_re(closer) for closer in {*WRAPPERS.values(), "*"}}
_SPACES_RE = re.compile(r"[ \t\u00a0]{0,64}")
_LINE_BREAKS = "\r\n\u2028\u2029"
_ESCAPED_QUOTE_RE = re.compile(r"\\{1,4096}[\"']")


def escaped_quote_end(norm: str, pos: int) -> int | None:
    """バックスラッシュを伴う引用符の直後。包みでなければ None。"""
    match = _ESCAPED_QUOTE_RE.match(norm, pos)
    return match.end() if match is not None else None


def quoted_range(norm: str, pos: int) -> tuple[int, int] | None:
    """pos から始まる引用符（バックスラッシュ付きを含む）の、中身の範囲。

    引用符でないときと、MAX_VALUE 文字までに閉じが無いときは None。閉じは、直前のバックスラッシュの
    数が開きと同じもの（`"a\\"b"` の中の `\\"` は閉じとみなさない）。
    """
    start = escaped_quote_end(norm, pos)
    if start is None:
        if pos >= len(norm) or norm[pos] not in _QUOTES:
            return None
        start = pos + 1
    closing = norm[pos:start]
    limit = start + MAX_VALUE + len(closing)
    end = norm.find(closing, start, limit)
    while end >= 0 and norm[end - 1] == "\\":
        end = norm.find(closing, end + 1, limit)
    return None if end < 0 else (skip_spaces(norm, start), end)


@dataclass(frozen=True)
class Extracted:
    """切り出しの結果。reason が None なら [start, end) が値。

    値を採らなかったときも、end は切り出しで見た範囲の終わり（続きを探す位置に使う）。
    closed_wrapper は、WRAPPERS の包みの閉じまで切り出したときだけ真（`**` の包みは含めない）。
    """

    start: int
    end: int
    reason: Reason | None = None
    closed_wrapper: bool = False


def skip_spaces(norm: str, pos: int) -> int:
    """空白・タブ（改行は含まない）を読み飛ばした位置。"""
    return _SPACES_RE.match(norm, pos).end()


def _is_fullwidth_symbol(c: str) -> bool:
    return 0xFF01 <= ord(c) <= 0xFF5E and not c.isalnum()


def strip_tail(norm: str, text: str, start: int, end: int) -> int:
    """末尾の、元のデータで全角だった記号と、対応の取れない閉じ括弧・引用符を除いた終わり。"""
    counts = {c: norm.count(c, start, end) for c in "()[]{}<>\"'`"}
    while end > start:
        c = norm[end - 1]
        if _is_fullwidth_symbol(text[end - 1]):
            pass
        elif c in _PAIRS and counts[_PAIRS[c]] < counts[c]:
            pass
        elif c in _QUOTES and counts[c] % 2 == 1:
            pass
        else:
            break
        if c in counts:
            counts[c] -= 1
        end -= 1
    return end


def _followed(norm: str, end: int, particles: bool) -> bool:
    """値の直後に単位の語が続くか、particles が真なら助詞などが続くか。"""
    words = value_words()
    at = skip_spaces(norm, end)
    rest = norm[at : at + 8]
    if any(rest.startswith(u) for u in words.units):
        return True
    if particles and any(rest.startswith(p) for p in words.particles):
        return not any(rest.startswith(x) for x in words.particle_exceptions)
    return False


def extract_value(norm: str, text: str, pos: int, *, particles: bool) -> Extracted:
    """pos から始まる値を切り出す（6.3 の 1〜6）。

    1. 値を包む記号（「」、『』、引用符、バッククォート、`**`、括弧、【】）を外す。
       バックスラッシュ付きの引用符は、同数のバックスラッシュが前にある最初の同じ引用符までを
       包みとし、値のエスケープは戻さない
    2. 包みを外した先頭が日本語の文字なら、値は無いとする（MENTION）。伏せ字の記号（`●` など）
       なら、伏せ字とする（MASKED）
    3. 空白でない ASCII の文字の並びを値とし、日本語の文字か空白で切る
    4. 末尾の、元のデータで全角だった記号と、対応の取れない閉じ括弧・引用符を除く
    5. `key=value` が続く形では、`&`、`;`、`<` で切る
    6. 単位の語が続けば捨てる。particles が真（区切りが「は」か空白）なら、助詞などが続いても捨てる
    """
    n = len(norm)
    if pos >= n or norm[pos] in _LINE_BREAKS:
        return Extracted(pos, pos, Reason.NO_VALUE)
    start = pos
    closer = None
    escaped_end = escaped_quote_end(norm, start)
    escape_count = 0
    if escaped_end is not None:
        escape_count = escaped_end - start - 1
        closer = norm[escaped_end - 1]
        start = escaped_end
    elif norm.startswith("**", start) and not norm.startswith("***", start):
        closer = "**"
        start += 2
    elif norm[start] in WRAPPERS:
        closer = WRAPPERS[norm[start]]
        start += 1
    if closer is not None:
        start = skip_spaces(norm, start)
    if start >= n or norm[start] in _LINE_BREAKS or norm[start] in " \t\u00a0":
        return Extracted(pos, start, Reason.NO_VALUE)
    head = norm[start]
    words = value_words()
    if not "!" <= head <= "~":
        if head in words.mask_chars:
            end = start
            while end < n and end - start <= MAX_VALUE and norm[end] in words.mask_chars:
                end += 1
            return Extracted(start, end, Reason.MASKED)
        return Extracted(start, start, Reason.MENTION)

    if escape_count or closer is None:
        run_re = _RUN_RE
    else:
        run_re = _WRAPPED_RUN_RE["*" if closer == "**" else closer]
    match = run_re.match(norm, start)
    if match is None:
        # 先頭が `key=value` の切れ目（`&x=` など）
        return Extracted(start, start, Reason.NO_VALUE)
    end = match.end()
    if escape_count:
        # 各引用符の直前の連続するバックスラッシュを数える。開きと同数の最初の閉じだけを使う。
        slashes = 0
        for at in range(start, end):
            char = norm[at]
            if char == closer and slashes == escape_count:
                end = at - escape_count
                break
            slashes = slashes + 1 if char == "\\" else 0
    if end - start > MAX_VALUE:
        return Extracted(start, end, Reason.TOO_LONG)
    if is_masked(norm[start:end]):
        return Extracted(start, end, Reason.MASKED)
    closing = "\\" * escape_count + closer if escape_count else closer
    wrapped = closing is not None and norm.startswith(closing, end)
    closed_wrapper = wrapped and closer != "**"
    if not wrapped:
        end = strip_tail(norm, text, start, end)
    if end <= start:
        return Extracted(start, match.end(), Reason.NO_VALUE)
    if _followed(norm, end, particles):
        return Extracted(start, end, Reason.FOLLOWED, closed_wrapper=closed_wrapper)
    return Extracted(start, end, closed_wrapper=closed_wrapper)


def extract_after_id(norm: str, text: str, pos: int, *, particles: bool) -> Extracted:
    """`ID/PW：<ID>/<値>` の形で、ID の後ろの値を切り出す。

    最初の並びに `/` があれば、その後ろ（空白を挟んでよい）を値とする。無ければ、空白（と `/`）を
    挟んだ次の並びを値とする。次の並びが無ければ、値は無いとする（最初の並びは ID なので、
    値にしない）。
    """
    match = _RUN_RE.match(norm, pos)
    if match is None:
        return extract_value(norm, text, pos, particles=particles)
    slash = norm.find("/", pos, match.end())
    if slash >= 0:
        return extract_value(norm, text, skip_spaces(norm, slash + 1), particles=particles)
    at = skip_spaces(norm, match.end())
    if at < len(norm) and norm[at] == "/":
        at = skip_spaces(norm, at + 1)
    elif at == match.end():
        return Extracted(pos, match.end(), Reason.NO_VALUE)
    return extract_value(norm, text, at, particles=particles)


def phrase_start(norm: str, pos: int) -> int:
    """日本語の値の、包む記号（6.3 の 1）を外した先頭の位置。包みが無ければ pos。"""
    if norm.startswith("**", pos):
        return pos + 2
    if pos < len(norm) and norm[pos] in WRAPPERS:
        return pos + 1
    return pos


def extract_phrase(norm: str, pos: int) -> Extracted:
    """「合言葉」などに続く日本語の値を切り出す（6.7）。

    区切りの後ろから、行末・句点・閉じ括弧までを値とする。包む記号（「」、『』、【】、括弧、
    引用符、バッククォート、`**`）で包んだ値は、包みを外して中身を値とする。2〜20 文字で、
    言及を示す語（別途、後ほど、送り など）を含まないときだけ値とする。
    """
    n = len(norm)
    start = phrase_start(norm, pos)
    closer = None
    if start != pos:
        closer = "**" if norm.startswith("**", pos) else WRAPPERS[norm[pos]]
        start = skip_spaces(norm, start)
    limit = min(n, start + 64)
    stops = "。)]】」』" + _LINE_BREAKS
    end = start
    while end < limit and norm[end] not in stops:
        if closer is not None and norm.startswith(closer, end):
            break
        end += 1
    closed_wrapper = closer is not None and closer != "**" and norm.startswith(closer, end)
    while end > start and norm[end - 1] in " \t\u00a0":
        end -= 1
    length = end - start
    if length < 2:
        return Extracted(start, end, Reason.TOO_SHORT)
    if length > 20:
        return Extracted(start, end, Reason.TOO_LONG)
    phrase = norm[start:end]
    if any(word in phrase for word in value_words().phrase_mentions):
        return Extracted(start, end, Reason.MENTION)
    return Extracted(start, end, closed_wrapper=closed_wrapper)
