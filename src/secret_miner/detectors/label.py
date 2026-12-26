"""ラベルと値の検出器（6.2）。

`パスワード：<値>` のように、認証情報を示すラベルの後ろの値を拾う。

- ラベルの語は、語の一覧（Labels）のパスワード系とシークレット系の語から作る。長音の異体、
  半角カナの形、字の間の空白（`Ｐ　Ｗ`）、`_`・`-`・空白でつないだ語の書き分け
  （`api_key`・`api-key`・`API キー`）を同じ語として照らす。空白をまたぐ語がラベルとみなせなければ、
  最後の空白の手前までの語でも読み、読めた値を足す（`PW d3…`）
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
- ラベルと値が同じ引用符の中にあるときは、閉じの引用符で値を切る
- URL の中では働かない（URL の中の値は URL の検出器が扱う）。URL の直後に続く `<…>`（URL は `<` の
  手前で終わる）も、URL の中のひな形（`postgres://user:<password>@host/db`）とみなし、ラベルを探さない
- AWS Secrets Manager の ARN（`arn:aws:secretsmanager:…:secret:<名前>`）の中でも、ラベルを探さない
- 値の候補が別のラベルで始まるとき（`Access Token Secret: <値>`、`認証情報: password=<値>`）は、
  後ろのラベルから読み直す。前のラベルから採れた値は、範囲を狭めるか、ラベルの語そのもののときの
  ほかは消さず、両方を残す（ラベルの語を含むだけの値を失わないため）
- 値が入れ物（JSON のオブジェクトなど）のときは、中のラベルを続けて探す

ラベルが当たった箇所ごとに、値を採ったか、値が無かったか、どの理由で捨てたか（values.Reason）を
返す（scan）。detect は、採った値の候補（Hit）だけを返す。
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import NamedTuple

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
    quoted_range,
    quoted_spans,
    skip_spaces,
    url_spans,
)
from ..normalize import to_halfwidth, word_key
from ..rules import Labels, Rule
from ..sources import Unit, strip_header_note
from ..values import (
    DETECT_MAX,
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
# ラベルの直後の、飾りの閉じ
_CLOSING_RE = re.compile(r"""\*\*|__|\\*["']|[`)\]」』】]""")
# 後ろに値が続くことがはっきりしている区切り記号（空白・`|`・`-`・`は` などは含めない）。ラベルとの
# 間には、飾りの閉じ（1 つ目のグループ）と空白だけを挟んでよい。空白の後ろの絵文字（`:tada:`）の
# `:` は含めない。2 つ目のグループは矢印
_ASSIGN_RE = re.compile(
    rf"""((?:{_CLOSING_RE.pattern}){{0,4}})(?![ \t\u00a0]+:[a-z0-9_+-]+:)"""
    r"""[ \t\u00a0]*(?:=>|[:=]|(->|[→⇒]))"""
)
_OPENERS = {closer: opener for opener, closer in WRAPPERS.items()}
# 項目の区切りになる記号・括弧・引用符を含まない値
_SINGLE_RE = re.compile(r"[^:=,;/|>()\[\]{}\"'`]+")
# 飾りの開きを、前のラベルからさかのぼって探す長さの上限
_HEAD_MAX = 64
# 値の候補の先頭の、飾りと包む記号
_OPENING_RE = re.compile(r"(?:\*\*|__|\\*[\"']|[`(\[「『【]){0,4}")
# ラベルの語を末尾に持つ識別子（`DB_PASSWORD`、`dbPassword`）の、ラベルの語より前の長さの上限
_NAME_MAX = 128
_NAME_RE = re.compile(rf"[A-Za-z0-9_.-]{{0,{_NAME_MAX}}}")
# 続けて読み直すラベルの数の上限（`PW=PW=PW=…` のような入力で、候補を何度も切り出さないため）
_FOLLOW_MAX = 8
# 入れ物（JSON のオブジェクトなど）の始まり。`{` の直後が、引用符で囲んだキーか、区切り記号の続く
# 名前のもの。名前のときは、書式の指定（`{password:>12}`、`{password=:>12}`）と見分けるため、
# 区切り記号の前に空白があるか、`:` の後ろに空白・引用符・括弧が続くか、`=` の後ろが `:` でないもの
_CONTAINER_RE = re.compile(
    r"""(?:(?:\\*["']|[`(\[「『【])[ \t\u00a0]{0,8}){0,4}"""
    r"""\{(?=\\*["']|[A-Za-z_][A-Za-z0-9_.-]{0,63}"""
    r"""(?:[ \t\u00a0]{1,8}[:=]|:(?! [<>^]\d)[ \t\u00a0\\"'`{(\[「『【]|=(?!:)))"""
)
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
# コマンドの引数（`--password --host=db1` の `--host=db1`）
_OPTION_RE = re.compile(r"--[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*(?:=.*|[,.;:)]*)")
# ラベルの語の後ろに続く、次の項目の代入（`API_TOKEN=token PORT=3000`）とコメント。`=` で終わる
# Base64 と見分けるため、`=` の後ろに値が続くものだけ
_NEXT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=[\"']?[A-Za-z0-9_/$~]|#")
# 捨てた理由のうち、値でないことがはっきりしているもの（短すぎるなど、決められないものは含めない）
_NOT_VALUES = {
    Reason.MASKED,
    Reason.TEMPLATE,
    Reason.DESCRIPTIVE,
    Reason.NOT_VALUE,
    Reason.IN_URL,
}
# 値の後ろに続く、引用符で囲んだ文字列をいくつまで見るか
_QUOTED_MAX = 8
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


class Label(NamedTuple):
    """当たったラベルの範囲と語。glued は、英数字にそのまま続く形（`DBPW`）か。"""

    start: int
    end: int
    info: LabelInfo
    glued: bool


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

    def label_at(self, norm: str, start: int, end: int) -> Label | None:
        """当たった語 [start, end) をラベルとみなすなら、そのラベル。"""
        info = self.info.get(canonical(norm[start:end]))
        glued = _accept(norm, start, end, info) if info is not None else None
        return None if info is None or glued is None else Label(start, end, info, glued)

    def leading(self, norm: str, pos: int) -> Label | None:
        """値の候補（pos から）の先頭のラベル。`DB_PASSWORD` のような識別子の、末尾の語も含める。

        英数字にそのまま続く語は、識別子の全体が値らしければ（`Test1Password`）、値の一部とみなす。
        """
        pos = at = _OPENING_RE.match(norm, pos).end()
        limit = _NAME_RE.match(norm, pos).end()
        while (match := self.pattern.search(norm, at, limit + _NAME_MAX)) is not None:
            # 識別子の直後の語（`<値>暗証番号：1234`）は、識別子の一部ではない
            if match.start() > pos and match.start() >= limit:
                break
            label = self.label_at(norm, *match.span())
            if label is not None:
                value_like = label.glued and is_detect_like(norm[pos : label.end])
                return None if value_like else label
            at = match.start() + 1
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
    value は切り出した値の候補（捨てたときも残す）で、value_pos は読み始めた位置（包みの開きを
    含む）。spaced は、ラベルとの間が空白だけか。
    """

    start: int
    end: int
    secret: bool
    hit: Hit | None = None
    reason: Reason | None = None
    value: Extracted | None = None
    value_pos: int = 0
    spaced: bool = False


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


class _Quotes:
    """ラベルと値を囲む引用符を、ラベルのある行だけ、前から順に調べる。"""

    def __init__(self, norm: str) -> None:
        self.norm = norm
        self.checked = 0
        self.rest = quoted_spans(norm, 0)
        self.ahead: list[tuple[int, int]] = []

    def end(self, start: int, pos: int) -> int | None:
        """ラベル（start から）と値（pos から）の両方を囲む引用符の、閉じの位置。"""
        line = max(self.norm.rfind(c, self.checked, start) for c in _LINE_BREAKS) + 1
        if line > 0:
            self.rest, self.ahead = quoted_spans(self.norm, line), []
        self.checked = start
        self.ahead = [span for span in self.ahead if span[1] > start]
        while len(self.ahead) < _QUOTED_MAX and (span := next(self.rest, None)) is not None:
            if span[1] > start:
                self.ahead.append(span)
        return next((e for s, e in self.ahead if s <= start and e > pos), None)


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
    quotes: _Quotes,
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

    result = LabelResult(start, end, info.secret, spaced=kind == "space")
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
                result.value, result.value_pos = Extracted(end + 1, close), end
                return result, close + 1
    if kind is None or pos >= n or norm[pos] in _LINE_BREAKS:
        result.reason = Reason.NO_VALUE
        return result, end
    # 値が ARN なら参照。`,` などで続く後ろのラベルを、ARN の終わりから探し直す
    after_arn = arn_end(norm, pos)
    if after_arn is not None:
        result.reason, result.value = Reason.TEMPLATE, Extracted(pos, after_arn)
        return result, after_arn
    # 値が入れ物なら、全体を捨てずに、中のラベルを続けて探す
    if _CONTAINER_RE.match(norm, pos):
        result.reason, result.value = Reason.TEMPLATE, Extracted(pos, pos)
        return result, end

    strong_separator = kind in ("symbol", "ha")
    particles = kind in ("ha", "space", "is")
    limit = quotes.end(start, pos)
    phrase = False
    if matcher.id_before(norm, start):
        ext: Extracted = extract_after_id(norm, text, pos, particles=particles, limit=limit)
    elif info.phrase and kind == "symbol" and _starts_japanese(norm, pos):
        ext = extract_phrase(norm, pos, limit=limit)
        phrase = True
    else:
        ext = extract_value(norm, text, pos, particles=particles, limit=limit)
    # `**Token Usage**:` のように、閉じの直後に続くコロンも値の外に置く。
    bold_tail = (
        _BOLD_TAIL_RE.search(norm, ext.start, ext.end)
        if bold_open and not ext.closed_wrapper
        else None
    )
    if bold_tail and bisect.bisect_right(bold_positions, bold_tail.start()) % 2 == 1:
        ext = Extracted(ext.start, bold_tail.start(), ext.reason)
    result.value, result.value_pos = ext, pos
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
        if reason is None and kind in ("space", "is"):
            if _OPTION_RE.fullmatch(value) or not is_detect_like(value):
                reason = Reason.NOT_VALUE_LIKE
        if reason is None and glued and not is_strong(value):
            reason = Reason.GLUED_WEAK
        if reason is not None:
            result.reason = reason
            if reason is Reason.NOT_VALUE_LIKE and len(value) > DETECT_MAX:
                # 長すぎる候補は、後ろの項目まで含むことがある。中のラベルも探す
                next_pos = end
            return result, next_pos
        conf = confidence(value, strong_separator=strong_separator, low_label=info.low)
    rule = SECRET_RULE if info.secret else PASSWORD_RULE
    result.hit = Hit(unit, ext.start, ext.end, rule, conf, [rule.id])
    return result, next_pos


def _assign(norm: str, result: LabelResult, label: Label) -> re.Match[str] | None:
    """値の候補の先頭のラベルの直後に続く、はっきりした区切り記号。

    飾りの閉じは、開きがあるものだけを読み飛ばす。無ければ値の一部とみなす（`PW: MyPass**=x1`）。
    """
    sep = _ASSIGN_RE.match(norm, label.end)
    if sep is None:
        return None
    # 開きは、前のラベルより手前にもある（`"Twitter Access Token Secret": …`）
    head = norm[max(result.start - _HEAD_MAX, 0) : label.start]
    marks = _CLOSING_RE.findall(sep.group(1))
    return sep if all(_OPENERS.get(mark, mark) in head for mark in marks) else None


def _replaces(
    norm: str, other: LabelResult, label: Label, sep: re.Match[str] | None, value: Extracted
) -> bool:
    """前のラベルから採れた値 value を、後ろのラベルから読んだ結果 other に置き換えてよいか。

    other が、値か、明らかに値でないもの（短すぎるなど、決められないものは含めない）で、次のどちらか
    のときに限る。範囲を狭めるだけ（`password=<値>`）か、value がラベルの語そのもの
    （`password: <値>`。矢印は値の変更にも使うので除く）。
    """
    if sep is None or (other.hit is None and other.reason not in _NOT_VALUES):
        return False
    whole = label.start == _OPENING_RE.match(norm, value.start).end()
    return sep.end() < value.end or (whole and sep.group(2) is None)


def _word_only(norm: str, result: LabelResult, label: Label) -> bool:
    """区切り記号の無い形（`Access Token Secret <値>`）で、候補がラベルの語だけか。

    パスワード系のラベルから値を採れたときは、ラベルの語が値そのもの（`PW: password`）とみなす。
    """
    if label.start != result.value.start or (result.hit is not None and not result.secret):
        return False
    end, _ = _skip_decorations(norm, label.end, None)
    at = skip_spaces(norm, end)
    if at >= len(norm) or norm[at] in _LINE_BREAKS:
        # 前のラベルとの間も空白だけなら、次の行の値を読めるように、後ろのラベルとみなす
        return result.spaced
    if _NEXT_RE.match(norm, at):
        return False
    # 語がそのまま続くなら（`PW トークン管理メモ`）、ラベルではない
    return at > end or _SEP_RE.match(norm, at) is not None


def _is_word(norm: str, result: LabelResult) -> bool:
    """採れたのが、値らしくない語か（`| API Key | Secret | Description |` の `Description`）。"""
    if result.hit is None:
        return False
    start, end = result.value.start, result.value.end
    return not is_detect_like(norm[start : min(end, start + DETECT_MAX)])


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
    quotes = _Quotes(norm)
    results: list[LabelResult] = []

    def read(label: Label) -> tuple[LabelResult | None, int]:
        start, end, info, glued = label
        return _read(
            unit, matcher, info, glued, start, end, urls, url_starts, bold_positions, quotes
        )

    def read_shorter(start: int, end: int) -> LabelResult | None:
        """ラベルとみなせなかった語 [start, end) を、最後の空白の手前までで読む（`PW d3…`）。

        空白の後ろは、続く値の先頭かもしれない。後ろの項目まで続くことがあるので、区切りの記号・
        括弧・引用符を含む値は採らない。
        """
        gap = max(norm.rfind(c, start, end) for c in _SPACES)
        label = matcher.label_at(norm, start, gap) if gap > start else None
        result = read(label)[0] if label is not None else None
        hit = result.hit if result is not None else None
        if hit is None or not _SINGLE_RE.fullmatch(norm, hit.start, hit.end):
            return None
        return result

    def within(start: int, limit: int) -> list[LabelResult]:
        """[start, limit) だけを切り出して読んだ結果。"""
        part = scan(Unit(unit.text[start:limit], unit.path, unit.kind), labels)
        for result in part:
            result.start, result.end = result.start + start, result.end + start
            if (value := result.value) is not None:
                result.value = replace(value, start=value.start + start, end=value.end + start)
            if (hit := result.hit) is not None:
                result.hit = replace(hit, unit=unit, start=hit.start + start, end=hit.end + start)
        return part

    def follow(result: LabelResult, next_pos: int) -> tuple[list[LabelResult], int]:
        """値の候補が別のラベルで始まるなら、後ろのラベルから読み直す。

        前のラベルから採れた値は、_replaces の形のほかは消さない。後ろからも採れれば、両方を残す。
        """
        for _ in range(_FOLLOW_MAX):
            value = result.value
            label = matcher.leading(norm, value.start) if value is not None else None
            if label is None:
                break
            sep = _assign(norm, result, label)
            if sep is None and not _word_only(norm, result, label):
                break
            # 候補が引用符の中なら、その中だけで読む（`"password: <値>","host":…` の、閉じまで）。
            # 区切りが閉じより後ろなら、引用符は飾りなので、外側から読む
            quoted = quoted_range(norm, result.value_pos)
            after = sep.end() if sep is not None else label.end
            if quoted is not None and quoted[0] == value.start and after <= quoted[1]:
                part, rest = within(*quoted), max(quoted[1], next_pos)
                if not part:
                    break
                keep = result.hit is not None and not _replaces(norm, part[0], label, sep, value)
                if sep is None and _is_word(norm, part[0]):
                    part, keep = part[1:], True
                if part and part[-1].reason is Reason.NO_VALUE:
                    # 最後のラベルの値は、引用符の外にあるかもしれない
                    rest = part.pop().start
                if keep:
                    part = [result, *(r for r in part if r.hit is not None or r.start >= next_pos)]
                return part, rest
            other, other_pos = read(label)
            if other is None or (sep is None and _is_word(norm, other)):
                break
            if result.hit is not None and not _replaces(norm, other, label, sep, value):
                return [result], next_pos if other.hit is None else label.start
            result, next_pos = other, other_pos
        return [result], next_pos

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
        label = matcher.label_at(norm, start, end)
        result, next_pos = read(label) if label is not None else (None, 0)
        if result is None:
            if (shorter := read_shorter(start, end)) is not None:
                results.append(shorter)
            pos = start + 1
            continue
        found, pos = follow(result, next_pos)
        results += found
    return results


def detect(unit: Unit, labels: Labels) -> list[Hit]:
    """ラベルの後ろの値の候補を返す。"""
    return [r.hit for r in scan(unit, labels) if r.hit is not None]
