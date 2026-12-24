"""ラベルと値の検出器（6.2）。

`パスワード：<値>` のように、認証情報を示すラベルの後ろの値を拾う。

- ラベルの語は、語の一覧（Labels）のパスワード系とシークレット系の語から作る。長音の異体、
  半角カナの形、字の間の空白（`Ｐ　Ｗ`）、`_`・`-`・空白でつないだ語の書き分け
  （`api_key`・`api-key`・`API キー`）を同じ語として照らす
- 英字のラベルは、前後が英字でないときだけラベルとみなす（`PWA`、`passport`、`bypass` を除く）。
  英字の後ろに大文字で始まるラベルが付いた形（`DBPW:`、`dbPassword:`）は、区切り記号があり値が
  強いときだけ拾う。`_`・`-`・`.` でつないだ識別子の
  中では、識別子の末尾がラベルの語で終わるときだけラベルとみなす（`DB_PASSWORD` は認め、
  `password_reset_url` は認めない）
- 「パス」は、直前がカタカナでなく、直後に区切り記号があるときだけラベルとみなす
- ラベルと区切り記号の間の飾り（`**`、`__`、バッククォート、引用符、閉じ括弧）と、括弧書きか
  `※` で始まる 15 文字までの注記を読み飛ばす。括弧で囲んだラベル（`【パスワード】`、`[PW]`、
  `<PW>`）は、閉じ括弧を区切りとみなす
- ラベルの直後の包みの中にある値も拾う。JSON の文字列の中の JSON では、引用符の前の
  バックスラッシュも飾り・包みに含め、値のエスケープを戻さずに採る
- URL の中では働かない（URL の中の値は URL の検出器が扱う）。URL の直後に続く `<…>`（URL は `<` の
  手前で終わる）も、URL の中のひな形（`postgres://user:<password>@host/db`）とみなし、ラベルを探さない
- AWS Secrets Manager の ARN（`arn:aws:secretsmanager:…:secret:<名前>`）の中でも、ラベルを探さない

ラベルが当たった箇所ごとに、値を採ったか、値が無かったか、どの理由で捨てたか（values.Reason）を
返す（scan）。detect は、採った値の候補（Hit）だけを返す。
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

from ..extract import (
    WRAPPERS,
    Extracted,
    arn_end,
    arn_spans,
    escaped_quote_end,
    extract_after_id,
    extract_phrase,
    extract_value,
    phrase_start,
    skip_spaces,
    url_spans,
)
from ..normalize import to_halfwidth, word_key
from ..rules import Labels, Rule
from ..sources import Unit, strip_header_note
from ..values import (
    Reason,
    confidence,
    discard_reason,
    is_detect_like,
    is_strong,
    value_words,
)
from . import Hit

_NO_PATTERN = re.compile("(?!)")

PASSWORD_RULE = Rule(
    id="label-password",
    name="パスワード（ラベル）",
    kind="ラベルと値",
    confidence="high",
    keywords=(),
    pattern=_NO_PATTERN,
    group=0,
    show_prefix=0,
    known_format=False,
)
SECRET_RULE = Rule(
    id="label-secret",
    name="シークレット（ラベル）",
    kind="ラベルと値",
    confidence="high",
    keywords=(),
    pattern=_NO_PATTERN,
    group=0,
    show_prefix=0,
    known_format=False,
)

# 語の照らし方の部品
_LONG_VOWEL = "[ー\\-ｰ―—‐−]"  # 長音の異体（全角の「－」は写しで「-」になる）
_GAP = "[ \\u00a0]?"  # 字の間の空白（`Ｐ　Ｗ`、`API キー`）
_JOIN = "[ _\\-]?"  # 語の中の `_`・`-`（`api_key`・`api-key`・`API key`・`apikey`）

# 区切り記号（6.2）。`-` は前後に空白があるときだけ、`は` は日本語の「は」
_SEP_RE = re.compile(r"->|=>|[:=→⇒>|]|…+|[・･]{2,8}|\.{3,8}|-(?=[ \t\u00a0])|は")
# `※` の注記の終わりにする区切り記号
_NOTE_SEPS = ":=→⇒>"
_NOTE_MAX = 15
# ラベルと区切り記号の間の閉じ括弧（`>` は `<PW>` の形のときだけ）
_CLOSERS = ")]」』】}〕〉》"
# 括弧で囲んだラベルの開き括弧と閉じ括弧
_BRACKETS = {"【": "】", "[": "]", "<": ">"}
_LINE_BREAKS = "\r\n\u2028\u2029"
_BOLD_MARK_RE = re.compile(r"\*+|[\r\n\u2028\u2029]")
_BOLD_TAIL_RE = re.compile(r"(?<!\*\*)\*\*:?$", re.ASCII)
_SPACES = " \t\u00a0"
# ID の語を探す範囲（`ID/PW` の形）
_ID_WINDOW = 40
# URL の直後に続く `<…>` を、URL の中のひな形とみなす長さの上限
_URL_TEMPLATE_MAX = 64
# 表の欄をラベルとして照らす長さの上限（長い欄はラベルとみなさない）
CELL_LABEL_MAX = 200
# 表の欄の前後から外す飾りと区切り（`**PW**`、`【パスワード】`、`パスワード：`）
_CELL_DECORATIONS = " \t\u00a0*_`\"'【】[]<>「」『』:="


def _ascii_alnum(c: str) -> bool:
    return c.isascii() and c.isalnum()


def _katakana(c: str) -> bool:
    return "\u30a1" <= c <= "\u30fc" or "\uff66" <= c <= "\uff9d"


@lru_cache(maxsize=1)
def _halfwidth_kana() -> dict[str, str]:
    """全角のカタカナから半角カナへの表（濁点・半濁点の付いた字は 2 文字になる）。"""
    table: dict[str, str] = {}
    halves = [chr(cp) for cp in range(0xFF66, 0xFF9E) if cp != 0xFF70]
    for half in halves:
        full = unicodedata.normalize("NFKC", half)
        if len(full) == 1:
            table.setdefault(full, half)
    for half in halves:
        for mark in ("\uff9e", "\uff9f"):
            full = unicodedata.normalize("NFKC", half + mark)
            if len(full) == 1 and full not in table:
                table[full] = half + mark
    return table


def canonical(text: str) -> str:
    """ラベルの語を照らすための形（半角カナを全角にし、空白・`_`・`-`・長音を除く）。"""
    key = word_key(unicodedata.normalize("NFKC", text))
    return key.replace("_", "").replace("-", "").replace("ー", "")


def heading_text(text: str) -> str:
    """見出しや組の名前から末尾の注記と前後の飾りを外す。"""
    return to_halfwidth(strip_header_note(text)).strip(_CELL_DECORATIONS)


def _atoms(word: str, halfwidth: bool) -> tuple[str, ...]:
    """語を、正規表現の部品の並びにする。halfwidth なら、カタカナを半角カナにする。"""
    kana = _halfwidth_kana()
    atoms: list[str] = []
    for c in word:
        if c in "_-":
            atom = _JOIN
        elif c == "ー":
            atom = _LONG_VOWEL
        elif halfwidth and c in kana:
            atom = re.escape(kana[c])
        else:
            atom = re.escape(c)
        if atoms and atom != _JOIN and atoms[-1] != _JOIN:
            atoms.append(_GAP)
        atoms.append(atom)
    return tuple(atoms)


def _trie_pattern(sequences: list[tuple[str, ...]]) -> str:
    """部品の並びの一覧を、共通の先頭をまとめた 1 つの正規表現にする（長い語を優先する）。"""
    root: dict = {}
    for atoms in sequences:
        node = root
        for atom in atoms:
            node = node.setdefault(atom, {})
        node[""] = {}

    def build(node: dict) -> str:
        alts = [atom + build(child) for atom, child in sorted(node.items()) if atom]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if "" in node:
            return f"(?:{body})?"
        return body

    return build(root)


def _variants(words: frozenset[str]) -> list[tuple[str, ...]]:
    out = []
    for word in sorted(words):
        key = word_key(word)
        if not key:
            continue
        full = _atoms(key, halfwidth=False)
        half = _atoms(key, halfwidth=True)
        out.append(full)
        if half != full:
            out.append(half)
    return out


@dataclass(frozen=True)
class LabelInfo:
    secret: bool  # シークレット系のラベル（偽ならパスワード系）
    phrase: bool  # 区切り記号に続く日本語の値を拾うラベル（「合言葉」など）
    low: bool  # 確度を「低」にするラベル（`Cookie`）
    pas: bool  # 「パス」


class Matcher:
    """語の一覧から作った、ラベルの照らし方。"""

    def __init__(self, labels: Labels) -> None:
        words = value_words()
        phrase = {canonical(w) for w in words.phrase_labels}
        low = {canonical(w) for w in words.low_labels}
        pas = canonical("パス")
        self.info: dict[str, LabelInfo] = {}
        for group, secret in ((labels.password, False), (labels.secret, True)):
            for word in sorted(group):
                key = canonical(word)
                if key and key not in self.info:
                    self.info[key] = LabelInfo(secret, key in phrase, key in low, key == pas)
        sequences = _variants(labels.password | labels.secret)
        self.pattern = re.compile(_trie_pattern(sequences), re.IGNORECASE | re.ASCII)
        id_pattern = _trie_pattern(_variants(labels.id))
        self.id_pair = re.compile(
            f"(?:{id_pattern})[ \\u00a0]?/[ \\u00a0]?\\Z", re.IGNORECASE | re.ASCII
        )

    def cell_label(self, cell: str, *, whole: bool) -> LabelInfo | None:
        """表の欄のラベル（パスワード系かシークレット系）。ラベルでなければ None。

        末尾の括弧書きと `※` 以降、前後の飾りと区切り（`**`、括弧、`：`）を外してから照らす。
        whole が真なら、欄の全体がラベルの語のときだけ（横の並びのラベルの欄）、偽なら、欄が
        ラベルの語で終わるとき（列の見出し。`パスワード変更日` は終わらないので当たらない）。
        語の見分け方は、ラベルと値の検出器と同じ（`bypass` は当たらない）。「パス」は、欄の全体が
        「パス」のときだけ（`ファイルパス`、`URL のパス` を除くため）。
        """
        if len(cell) > CELL_LABEL_MAX:
            return None
        return self.heading_label(heading_text(cell), whole=whole)

    def heading_label(self, norm: str, *, whole: bool) -> LabelInfo | None:
        """整えた見出しの末尾をラベルの語と照らす。"""
        n = len(norm)
        for start in range(1 if whole else n):
            match = self.pattern.fullmatch(norm, start)
            if match is None:
                continue
            info = self.info.get(canonical(match.group()))
            if info is None or (info.pas and start > 0):
                continue
            if _accept(norm, start, n, info) is None:
                continue
            return info
        return None

    def id_before(self, norm: str, start: int) -> bool:
        """ラベルの直前が `<ID の語>/` か（`ID/PW`、`ユーザー名／パスワード`）。"""
        j = start
        while j > 0 and start - j < 2 and norm[j - 1] in " \u00a0":
            j -= 1
        if j == 0 or norm[j - 1] != "/":
            return False
        return self.id_pair.search(norm, max(0, start - _ID_WINDOW), start) is not None


@lru_cache(maxsize=8)
def matcher_for(labels: Labels) -> Matcher:
    """語の一覧ごとに、照らし方を 1 回だけ作る。"""
    return Matcher(labels)


@dataclass
class LabelResult:
    """ラベルが当たった箇所の結果。hit があれば値を採った。無ければ reason が理由。

    reason が Reason.NO_VALUE なら値が無かった。それ以外は、値を切り出したが捨てた理由。
    """

    start: int
    end: int
    secret: bool
    hit: Hit | None = None
    reason: Reason | None = None


def _note_end(norm: str, pos: int) -> int | None:
    """pos（空白を挟んでよい）から始まる注記の終わり。注記でなければ None。

    注記は、括弧書き（15 文字まで）の後ろに区切り記号か閉じ括弧が続くもの
    （`パスワード（初期）：`）と、`※` から 15 文字以内の区切り記号の手前まで
    （`パスワード※半角：`）。
    """
    n = len(norm)
    at = skip_spaces(norm, pos)
    if at >= n:
        return None
    if norm[at] == "(":
        close = norm.find(")", at + 1, at + _NOTE_MAX + 2)
        if close < 0 or any(c in _LINE_BREAKS for c in norm[at:close]):
            return None
        after = skip_spaces(norm, close + 1)
        if after < n and (_SEP_RE.match(norm, after) or norm[after] in _CLOSERS + ">"):
            return close + 1
        return None
    if norm[at] == "※":
        for i in range(at + 1, min(n, at + _NOTE_MAX + 2)):
            c = norm[i]
            if c in _LINE_BREAKS:
                return None
            if c in _NOTE_SEPS:
                return i
    return None


def _skip_decorations(norm: str, pos: int, bracket: str | None) -> tuple[int, bool]:
    """ラベルと区切り記号の間の飾りと注記を読み飛ばす。括弧で囲んだラベルの閉じ括弧を見たか返す。

    括弧で囲んだラベルの閉じ括弧の後ろの `**`・`__` は、区切り記号が続くときだけ飾りとみなす
    （`【暗証番号】**<値>**` の `**` は、値を包む記号として残す）。
    """
    n = len(norm)
    closed = False
    for _ in range(16):
        if norm.startswith(("**", "__"), pos):
            if closed and not _SEP_RE.match(norm, skip_spaces(norm, pos + 2)):
                break
            pos += 2
            continue
        if pos >= n:
            break
        c = norm[pos]
        escaped_end = escaped_quote_end(norm, pos)
        if escaped_end is not None:
            pos = escaped_end
            continue
        if c in "`\"'":
            pos += 1
            continue
        if bracket is not None and not closed and c == bracket:
            closed = True
            pos += 1
            continue
        if c in _CLOSERS:
            pos += 1
            continue
        note = _note_end(norm, pos)
        if note is not None:
            pos = note
            continue
        break
    return pos, closed


def _accept(norm: str, start: int, end: int, info: LabelInfo) -> bool | None:
    """当たった語をラベルとみなすか（6.2 の見分け方）。

    みなさないなら None、みなすなら「英字の後ろに付いた形か」（`DBPW`）を返す。
    """
    n = len(norm)
    prev = norm[start - 1] if start > 0 else ""
    nxt = norm[end] if end < n else ""
    first, last = norm[start], norm[end - 1]
    if _ascii_alnum(last):
        if _ascii_alnum(nxt):
            return None
        # 識別子が続く（`password_reset_url`、`password-reset`、`password.length`）
        if nxt in "_-." and end + 1 < n and _ascii_alnum(norm[end + 1]):
            return None
    if info.pas and _katakana(prev):
        return None
    glued = _ascii_alnum(first) and _ascii_alnum(prev)
    # 英字の後ろに付いた形は、ラベルが大文字で始まるとき（`DBPW`、`ZIPPW`、`dbPassword`）だけ
    # 認める。小文字で続く語（`bypass`、`compass`）は、英単語の一部とみなす
    if glued and not first.isupper():
        return None
    return glued


def _url_end_at(urls: list[tuple[int, int]], starts: list[int], pos: int) -> int | None:
    i = bisect.bisect_right(starts, pos) - 1
    if i >= 0 and urls[i][0] <= pos < urls[i][1]:
        return urls[i][1]
    return None


def _url_templates(norm: str, urls: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """URL の直後に続く `<…>` の範囲（`https://user:<password>@host` の `<password>`）。

    URL の範囲は `<` の手前で終わるので、URL の中に書いたひな形は URL の外に出る。そのラベルの語を
    括弧で囲んだラベルと読むと、後ろの `@host/…` を値として拾ってしまうため、ラベルを探さない。
    """
    templates: list[tuple[int, int]] = []
    n = len(norm)
    for _, end in urls:
        if end >= n or norm[end] != "<":
            continue
        close = norm.find(">", end + 1, end + 2 + _URL_TEMPLATE_MAX)
        if close > end + 1 and not any(c in _LINE_BREAKS for c in norm[end + 1 : close]):
            templates.append((end, close + 1))
    return templates


def _starts_japanese(norm: str, pos: int) -> bool:
    pos = skip_spaces(norm, phrase_start(norm, pos))
    if pos >= len(norm):
        return False
    c = norm[pos]
    # 伏せ字の記号（`●` など）は、通常の切り出しで伏せ字として捨てる
    return (
        not ("!" <= c <= "~")
        and c not in _SPACES + _LINE_BREAKS
        and c not in value_words().mask_chars
    )


def _bold_transitions(norm: str) -> list[int]:
    """太字の状態が変わる位置。位置までの個数が奇数なら、同じ行で太字が開いている。

    2〜3 個の星だけを数え、4 個以上の伏せ字は数えない。改行で状態を閉じ、
    長い行でもラベルごとに行頭から数え直さない。
    """
    positions: list[int] = []
    opened = False
    for mark in _BOLD_MARK_RE.finditer(norm):
        stars = mark.group()
        if stars.startswith("*"):
            if len(stars) not in (2, 3):
                continue
            opened = not opened
            positions.append(mark.end())
        elif opened:
            opened = False
            positions.append(mark.end())
    return positions


def _read(
    unit: Unit,
    matcher: Matcher,
    info: LabelInfo,
    glued: bool,
    start: int,
    end: int,
    urls: list[tuple[int, int]],
    url_starts: list[int],
    bold_positions: list[int],
) -> tuple[LabelResult | None, int]:
    """ラベルの後ろの区切りと値を読む。

    ラベルとみなさないなら、結果を None にする。2 つ目の戻り値は、続きを探す位置。
    """
    norm, text = unit.norm, unit.text
    n = len(norm)
    prev = norm[start - 1] if start > 0 else ""
    bracket = _BRACKETS.get(prev)
    pos, closed = _skip_decorations(norm, end, bracket)

    after = skip_spaces(norm, pos)
    had_space = after > pos
    had_tab = "\t" in norm[pos:after]
    pos = after
    kind = None  # symbol（区切り記号）、ha（は）、space（空白だけ）、is（英語の is）
    sep = _SEP_RE.match(norm, pos)
    if sep is not None and (sep.group() != "-" or had_space):
        kind = "ha" if sep.group() == "は" else "symbol"
        pos = skip_spaces(norm, sep.end())
    elif (
        had_space
        and norm[pos : pos + 2].lower() == "is"
        and pos + 2 < n
        and norm[pos + 2] in _SPACES
    ):
        kind = "is"
        pos = skip_spaces(norm, pos + 2)
    elif closed:
        # 括弧で囲んだラベルは、閉じ括弧を区切りとみなす。`<PW>` は、値が空白を挟まずに続くときだけ
        # （`-p<password> --host=…` のようなコマンドの書式を拾わないため）
        kind = None if bracket == ">" and had_space else "symbol"
    elif had_tab:
        kind = "symbol"
    elif had_space:
        kind = "space"

    # 「パス」と、英字の後ろに付いたラベルは、区切り記号が無ければラベルとみなさない
    if info.pas and kind not in ("symbol", "ha"):
        return None, end
    if glued and kind != "symbol":
        return None, end

    # 同じ行でラベルより前に開いた太字だけを追い、区切り前に読み飛ばした飾りも数える。
    bold_open = bisect.bisect_right(bold_positions, start) % 2 == 1
    bold_open = bold_open and bisect.bisect_right(bold_positions, pos) % 2 == 1
    if bold_open and norm.startswith("**", pos) and not norm.startswith("****", pos):
        pos = skip_spaces(norm, pos + 2)
        bold_open = False

    result = LabelResult(start, end, info.secret)
    if kind is None and end < n and _note_end(norm, end) is None:
        # 直後の包みは元の文字で選ぶ。日本語のラベルでは ASCII の包みも認める。
        opening = text[end]
        japanese = any(not c.isascii() for c in text[start:end])
        if opening in "「『【（" or (japanese and opening in "(\"'`"):
            closer = WRAPPERS[norm[end]]
            close = norm.find(closer, end + 1, end + 66)
            value = norm[end + 1 : close] if close >= 0 else ""
            reason = discard_reason(value, secret=info.secret, password=not info.secret)
            if (
                reason is None
                and is_detect_like(value)
                and _url_end_at(urls, url_starts, end + 1) is None
            ):
                rule = SECRET_RULE if info.secret else PASSWORD_RULE
                result.hit = Hit(
                    unit,
                    end + 1,
                    close,
                    rule,
                    confidence(value, strong_separator=False, low_label=info.low),
                    [rule.id],
                )
                return result, close + 1
    if kind is None or pos >= n or norm[pos] in _LINE_BREAKS:
        result.reason = Reason.NO_VALUE
        return result, end
    # 値が ARN なら参照。`,` などで続く後ろのラベルを、ARN の終わりから探し直す
    after_arn = arn_end(norm, pos)
    if after_arn is not None:
        result.reason = Reason.TEMPLATE
        return result, after_arn

    strong_separator = kind in ("symbol", "ha")
    particles = kind in ("ha", "space", "is")
    phrase = False
    if matcher.id_before(norm, start):
        ext: Extracted = extract_after_id(norm, text, pos, particles=particles)
    elif info.phrase and kind == "symbol" and _starts_japanese(norm, pos):
        ext = extract_phrase(norm, pos)
        phrase = True
    else:
        ext = extract_value(norm, text, pos, particles=particles)
    # `**Token Usage**:` のように、閉じの直後に続くコロンも値の外に置く。
    bold_tail = (
        _BOLD_TAIL_RE.search(norm, ext.start, ext.end)
        if bold_open and not ext.closed_wrapper
        else None
    )
    if bold_tail and bisect.bisect_right(bold_positions, bold_tail.start()) % 2 == 1:
        ext = Extracted(ext.start, bold_tail.start(), ext.reason)
    # 日本語の候補は、空白や後ろのラベルを含みうるので、捨てたときはラベルの直後から探し直す
    next_pos = end if phrase and ext.reason is not None else max(end, ext.end)
    if ext.reason is not None:
        result.reason = ext.reason
        return result, next_pos
    if _url_end_at(urls, url_starts, ext.start) is not None:
        result.reason = Reason.IN_URL
        return result, next_pos

    value = norm[ext.start : ext.end]
    if phrase:
        # 値がラベルの語そのもの（「合言葉：パスフレーズ」）
        if canonical(value) in matcher.info:
            result.reason = Reason.DESCRIPTIVE
            return result, end
        conf = "low"
    else:
        reason = discard_reason(value, secret=info.secret, password=not info.secret)
        if reason is None and kind in ("space", "is") and not is_detect_like(value):
            reason = Reason.NOT_VALUE_LIKE
        if reason is None and glued and not is_strong(value):
            reason = Reason.GLUED_WEAK
        if reason is not None:
            result.reason = reason
            return result, next_pos
        conf = confidence(value, strong_separator=strong_separator, low_label=info.low)
    rule = SECRET_RULE if info.secret else PASSWORD_RULE
    result.hit = Hit(unit, ext.start, ext.end, rule, conf, [rule.id])
    return result, next_pos


def scan(unit: Unit, labels: Labels) -> list[LabelResult]:
    """ラベルが当たった箇所ごとの結果を、位置の順に返す。"""
    matcher = matcher_for(labels)
    norm = unit.norm
    n = len(norm)
    urls = url_spans(norm) if "://" in norm else []
    url_starts = [s for s, _ in urls]
    templates = _url_templates(norm, urls) if urls else []
    template_starts = [s for s, _ in templates]
    # Secrets Manager の ARN の `secret` は種類の名前。ほかのサービスの ARN は、末尾の名前がラベルに
    # なることがある（`…:parameter/prod/db/password: <値>`）ので、中も探す
    arns = arn_spans(norm, "secretsmanager")
    arn_starts = [s for s, _ in arns]
    bold_positions = _bold_transitions(norm)
    results: list[LabelResult] = []
    pos = 0
    while pos < n:
        match = matcher.pattern.search(norm, pos)
        if match is None:
            break
        start, end = match.span()
        url_end = _url_end_at(urls, url_starts, start)
        if url_end is None and templates:
            url_end = _url_end_at(templates, template_starts, start)
        if url_end is None and arns:
            url_end = _url_end_at(arns, arn_starts, start)
        if url_end is not None:
            pos = url_end
            continue
        info = matcher.info.get(canonical(match.group()))
        glued = _accept(norm, start, end, info) if info is not None else None
        if info is None or glued is None:
            pos = start + 1
            continue
        result, next_pos = _read(
            unit, matcher, info, glued, start, end, urls, url_starts, bold_positions
        )
        if result is None:
            pos = start + 1
            continue
        results.append(result)
        pos = next_pos
    return results


def detect(unit: Unit, labels: Labels) -> list[Hit]:
    """ラベルの後ろの値の候補を返す。"""
    return [r.hit for r in scan(unit, labels) if r.hit is not None]
