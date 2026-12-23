"""値の判定（6.7）: 除外とその理由、値の強さ、検出用の値らしさ、確度。

ラベル・URL・表・構造と近接の検出器が切り出した値に使う。捨てるときは、捨てた理由（Reason）を
返す。理由は、ラベルが当たった箇所ごとの結果の集計（12.1）に使う。

語の一覧（既定値・弱いパスワード、説明に使う英単語、単位の語など）は data/values.toml に置く。
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from importlib import resources

from .normalize import word_key

# 値の長さの上限と下限（6.7 の「長さ」）
MAX_VALUE = 4096
MIN_VALUE = 4
# 値が強いとみなす長さの下限と、文字の種類の数の下限
STRONG_LENGTH = 8
STRONG_CLASSES = 2
# シークレット系のラベルの値の長さの下限
SECRET_MIN = 8
# 検出用の値らしい文字列の長さの範囲
DETECT_MIN = 6
DETECT_MAX = 64


class Reason(StrEnum):
    """値を採らなかった理由。NO_VALUE だけは「値が無かった」で、ほかは「捨てた理由」。"""

    NO_VALUE = "no_value"  # ラベルの後ろに区切りか値が無い
    MENTION = "mention"  # 日本語で始まる言及（「別途お送りします」など）
    FOLLOWED = "followed"  # 単位の語・助詞が続く（`8文字以上`、`Slack で送ります`）
    MASKED = "masked"  # 伏せ字・空欄
    TEMPLATE = "template"  # ひな形・変数の参照・コードの式
    DESCRIPTIVE = "descriptive"  # 説明に使う英単語
    NOT_VALUE = "not_value"  # メールアドレス、ファイルのパス、日付・時刻、バージョン番号
    IN_URL = "in_url"  # 値が URL の中で始まる（URL の中の値は URL の検出器が扱う）
    TOO_SHORT = "too_short"  # 4 文字未満
    TOO_LONG = "too_long"  # 4,096 文字超
    SECRET_SHORT = "secret_short"  # シークレット系のラベルの、数字だけか 8 文字未満の値
    NOT_VALUE_LIKE = "not_value_like"  # 空白だけの区切り・英語の is で、値が検出用の値らしくない
    GLUED_WEAK = "glued_weak"  # 英字に続くラベル（`DBPW`）で、区切り記号が無いか値が弱い


@dataclass(frozen=True)
class ValueWords:
    low_labels: frozenset[str]
    phrase_labels: frozenset[str]
    phrase_mentions: tuple[str, ...]
    units: tuple[str, ...]
    particles: tuple[str, ...]
    particle_exceptions: tuple[str, ...]
    mask_chars: frozenset[str]
    mask_words: frozenset[str]
    template_words: frozenset[str]
    template_prefixes: tuple[str, ...]
    code_roots: frozenset[str]
    descriptive: frozenset[str]
    weak: frozenset[str]


@lru_cache(maxsize=1)
def value_words() -> ValueWords:
    """同梱の語の一覧（data/values.toml）を読む。"""
    data = resources.files("secret_miner").joinpath("data", "values.toml").read_bytes()
    doc = tomllib.loads(data.decode("utf-8"))

    def lower(table: str, key: str) -> frozenset[str]:
        return frozenset(w.lower() for w in doc[table][key])

    return ValueWords(
        low_labels=frozenset(word_key(w) for w in doc["labels"]["low"]),
        phrase_labels=frozenset(word_key(w) for w in doc["labels"]["phrase"]),
        phrase_mentions=tuple(doc["phrase"]["mention"]),
        units=tuple(doc["follow"]["units"]),
        particles=tuple(doc["follow"]["particles"]),
        particle_exceptions=tuple(doc["follow"]["particle_exceptions"]),
        mask_chars=frozenset(doc["mask"]["chars"]),
        mask_words=lower("mask", "words"),
        template_words=lower("template", "words"),
        template_prefixes=tuple(w.lower() for w in doc["template"]["prefixes"]),
        code_roots=lower("template", "code_roots"),
        descriptive=lower("descriptive", "words"),
        weak=lower("weak", "words"),
    )


# ---------------------------------------------------------------------------
# 値の形

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
# コードの式: 呼び出し・添字をつないだ形。名前だけの引数は、呼び出す名前に `.` があるか、
# 引数が定数の表記（大文字・数字・`_`）のときだけ認める（`Abc(def)` のような値を残す）。
_STRING = r"""(?:"[^"]*"|'[^']*')"""
_INDEX = rf"\[\s*(?:{_STRING}|:\w+)\s*\]"
_CALL = rf"\(\s*(?:{_STRING}|{_IDENT})?\s*\)"
_BARE_CALL = rf"\(\s*(?:{_STRING}|[A-Z_][A-Z0-9_]*)?\s*\)"
_CALL_RE = re.compile(
    rf"(?:{_IDENT}{_BARE_CALL}|{_IDENT}(?:\.{_IDENT})+{_CALL}"
    rf"|{_IDENT}(?:\.{_IDENT})*{_INDEX})"
    rf"(?:{_BARE_CALL}|{_INDEX}|(?:\.{_IDENT})+(?:{_CALL}|{_INDEX}))*"
    rf"(?:\.{_IDENT})*",
    re.ASCII,
)
_DOTTED_RE = re.compile(rf"({_IDENT})(?:\.{_IDENT})+", re.ASCII)
# `%NAME%`（Windows の環境変数）
_PERCENT_VAR_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%", re.ASCII)
# パーセントエンコードの 1 文字（`%2B`）
_PERCENT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}", re.ASCII)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_PATH_RE = re.compile(r"(?:/|~/|\./|\.\./|[A-Za-z]:\\|\\\\)", re.ASCII)
_DATE_RE = re.compile(
    r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}"
    r"(?:[T_ ]?\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}"
    r"|\d{1,2}:\d{2}(?::\d{2})?",
    re.ASCII,
)
_VERSION_RE = re.compile(r"[vV]?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?", re.ASCII)
# 識別子（`snake_case`、`SCREAMING_SNAKE`、英字だけを `-` でつないだ語）
_IDENTIFIER_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+|[A-Za-z]+(?:-[A-Za-z]+)+", re.ASCII
)
# 拡張子付きの名前（`report.pdf`、`config.yaml`）
_FILENAME_RE = re.compile(r"[\w\-]+(?:\.[\w\-]+)*\.[A-Za-z][A-Za-z0-9]{0,4}", re.ASCII)
_X_RUN_RE = re.compile(r"[xX]{4}")


def _ascii_alpha(c: str) -> bool:
    return "A" <= c <= "Z" or "a" <= c <= "z"


def char_class_count(value: str) -> int:
    """文字の種類（英大文字・英小文字・数字・記号）の数。"""
    upper = lower = digit = symbol = False
    for c in value:
        if "A" <= c <= "Z":
            upper = True
        elif "a" <= c <= "z":
            lower = True
        elif "0" <= c <= "9":
            digit = True
        else:
            symbol = True
    return upper + lower + digit + symbol


def is_strong(value: str) -> bool:
    """値が強い: 8 文字以上で、文字の種類が 2 種以上。"""
    return len(value) >= STRONG_LENGTH and char_class_count(value) >= STRONG_CLASSES


# 式の名前を語に分ける境目（`db_password`、`accessToken`、`DBPassword`）
_WORD_BREAK_RE = re.compile(r"_|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# 式の末尾の名前か、その最後の語で、値でなく式とみなすもの（`config.password`、`res.accessToken`）
_CODE_LABEL_TAILS = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pw",
        "pwd",
        "secret",
        "token",
        "key",
        "api_key",
        "apikey",
        "access_token",
        "secret_key",
        "client_secret",
        "private_key",
        "credentials",
    }
)


def is_masked(value: str) -> bool:
    """伏せ字・空欄（`****`、`xxxx`、`●●●`、`-`、`N/A`）。"""
    words = value_words()
    if not value:
        return True
    return all(c in words.mask_chars for c in value) or value.lower() in words.mask_words


def is_template(value: str) -> bool:
    """ひな形・変数の参照・コードの式（`<password>`、`${X}`、`your-api-key`、`os.environ[...]`）。"""
    if not value:
        return False
    words = value_words()
    lower = value.lower()
    head = value[0]
    if head in "<{":
        return True
    # `%` で始まる値は、パーセントエンコード（`%2B…`）でなければひな形（`%(name)s` など）
    if head == "%" and not _PERCENT_HEX_RE.match(value):
        return True
    if head == "$" and len(value) > 1 and (value[1] in "{(_" or _ascii_alpha(value[1])):
        return True
    if "${" in value or "{{" in value or _PERCENT_VAR_RE.fullmatch(value):
        return True
    if lower in words.template_words:
        return True
    if any(lower.startswith(p) for p in words.template_prefixes):
        return True
    if _X_RUN_RE.search(value):
        return True
    expression = value.removesuffix(";")
    if _CALL_RE.fullmatch(expression):
        return True
    dotted = _DOTTED_RE.fullmatch(expression)
    if dotted:
        if dotted.group(1).lower() in words.code_roots:
            return True
        name = expression.rsplit(".", 1)[1]
        if {name.lower(), _WORD_BREAK_RE.split(name)[-1].lower()} & _CODE_LABEL_TAILS:
            return True
    return False


def is_descriptive(value: str) -> bool:
    """説明に使う英単語（`required`、`none` など）。"""
    return value.lower() in value_words().descriptive


def is_not_value_form(value: str) -> bool:
    """値でない形（メールアドレス、ファイルのパス、区切り記号のある日付・時刻、バージョン番号）。"""
    return bool(
        _EMAIL_RE.fullmatch(value)
        or _PATH_RE.match(value)
        or _DATE_RE.fullmatch(value)
        or _VERSION_RE.fullmatch(value)
    )


def is_weak_password(value: str) -> bool:
    """既定値・弱いパスワードに見える値（`password`、`changeme`、`admin`、`1234` など）。"""
    return value.lower() in value_words().weak


def is_detect_like(value: str) -> bool:
    """検出用の値らしい文字列（6.7）。

    6〜64 文字の ASCII の並びで、英字と数字の両方を含むか、記号を含むもの。識別子
    （`snake_case` など）、拡張子付きの名前、バージョン番号、日付の形は除く。文の終わりの記号
    （`.`、`,` など）は、記号として数えない（`valid.` のような語を拾わないため）。
    """
    if not DETECT_MIN <= len(value) <= DETECT_MAX:
        return False
    if not all("!" <= c <= "~" for c in value):
        return False
    core = value.rstrip(".,;:!?")
    has_alpha = any(_ascii_alpha(c) for c in core)
    has_digit = any("0" <= c <= "9" for c in core)
    has_symbol = any(not (_ascii_alpha(c) or "0" <= c <= "9") for c in core)
    if not ((has_alpha and has_digit) or has_symbol):
        return False
    if (
        _IDENTIFIER_RE.fullmatch(value)
        or _FILENAME_RE.fullmatch(value)
        or _VERSION_RE.fullmatch(value)
        or _DATE_RE.fullmatch(value)
    ):
        return False
    return True


def is_short_digits(value: str) -> bool:
    """3 桁の数字（パスワード系のラベルに続くものは、長さの下限をかけずに「低」で残す）。"""
    return len(value) == 3 and value.isascii() and value.isdigit()


# ---------------------------------------------------------------------------
# 除外と確度


def _masked_or_template(value: str) -> Reason | None:
    """伏せ字・空欄と、ひな形・変数の参照・コードの式。"""
    if is_masked(value):
        return Reason.MASKED
    if is_template(value):
        return Reason.TEMPLATE
    return None


def free_form_reason(value: str) -> Reason | None:
    """値の形が決まっていない既知形式の規則の値にかける除外（伏せ字・空欄、ひな形、4 文字未満）。

    `mysql -p;` の `;` や `curl -u a:b` の `b` のような、値でない短い文字を拾わないため。
    """
    reason = _masked_or_template(value)
    if reason is not None:
        return reason
    if len(value) < MIN_VALUE:
        return Reason.TOO_SHORT
    return None


def discard_reason(value: str, *, secret: bool, password: bool) -> Reason | None:
    """6.7 の表の除外のうち、どの検出器にも共通のもの。捨てるなら理由を、残すなら None を返す。

    value は全角を半角にした写しから切り出した値。secret はシークレット系のラベルの値か、
    password はパスワード系のラベルの値か（3 桁の数字を残すかどうかに使う）。
    """
    reason = _masked_or_template(value)
    if reason is not None:
        return reason
    if is_descriptive(value):
        return Reason.DESCRIPTIVE
    if is_not_value_form(value):
        return Reason.NOT_VALUE
    if len(value) > MAX_VALUE:
        return Reason.TOO_LONG
    if len(value) < MIN_VALUE and not (password and is_short_digits(value)):
        return Reason.TOO_SHORT
    if secret and (value.isdigit() or len(value) < SECRET_MIN):
        return Reason.SECRET_SHORT
    return None


def confidence(value: str, *, strong_separator: bool, low_label: bool = False) -> str:
    """値の確度（6.7 の表）。

    strong_separator は、ラベル＋区切り記号のように、値が強ければ「高」になる書き方か。
    そうでない書き方（空白だけの区切り、英語の is、表の列など）は、強ければ「中」、弱ければ「低」。
    既定値・弱いパスワードに見える値、確度を下げるラベル（`Cookie`）、3 桁の数字は「低」にする。
    """
    if low_label or is_weak_password(value) or len(value) < MIN_VALUE:
        return "low"
    strong = is_strong(value)
    if strong_separator:
        return "high" if strong else "medium"
    return "medium" if strong else "low"
