"""規則ファイル（known.toml）と語の一覧（labels.toml）の読み込みと検査。

利用者の規則ファイル（設定の `[rules]` の `files`）も読み、同梱の規則と語に足す。
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, replace
from importlib import resources

from .normalize import word_key

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_LABEL = {"high": "高", "medium": "中", "low": "低"}

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

# 試験用の値の型（example）で使える文字の種類と、その文字の集合
EXAMPLE_CLASSES = {
    "alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "alpha": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "digit": "0123456789",
    "hex": "0123456789abcdef",
    "base64": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "base64url": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    "base32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
}
EXAMPLE_MAX_LENGTH = 4096
_PLACEHOLDER_RE = re.compile(r"\{([a-z0-9]{1,16}):([0-9]{1,4})\}")

_REQUIRED_KEYS = {
    "id",
    "name",
    "kind",
    "confidence",
    "keywords",
    "regex",
    "group",
    "show_prefix",
    "source",
    "source_version",
    "example",
}
_OPTIONAL_KEYS = {"ignore_values", "free_form"}

# Python の re で意味が変わる、または使えない記法（Go の正規表現の記法）
_POSIX_CLASS_RE = re.compile(r"\[:\^?[a-z]{1,10}:\]")
_INLINE_FLAGS_RE = re.compile(r"\(\?[a-zA-Z]{1,8}\)")
# 下限を書かない量指定子（`x{,n}`、`x{,}`）。Python では量指定子、Go では文字どおりの並び
_EMPTY_MIN_RE = re.compile(r"\{,[0-9]*\}")
_GO_ESCAPES = {
    "z": "\\z（文字列の終わり）",
    "Q": "\\Q…\\E（文字どおりの並び）",
    "E": "\\Q…\\E（文字どおりの並び）",
    "p": "\\p（Unicode の文字の分類）",
    "P": "\\P（Unicode の文字の分類）",
    "C": "\\C（任意の 1 バイト）",
}


class RuleFileError(Exception):
    """規則ファイルの誤り。メッセージには規則の ID か番号だけを入れる。"""


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    kind: str
    confidence: str
    keywords: tuple[str, ...]
    pattern: re.Pattern[str]
    group: int
    show_prefix: int
    source: str = "secret-miner"
    source_version: str = "-"
    example: str = ""
    # 値（group の部分）が一致したら捨てる正規表現（文書の例として公開されている値など）
    ignore_values: tuple[re.Pattern[str], ...] = ()
    # 値の形が決まっていない規則（認証ヘッダ、コマンドの引数）
    free_form: bool = False
    # 既知形式の規則（同梱の known.toml と利用者の規則ファイルの規則）か。ラベル・URL・表の
    # 検出器の規則は偽にする。同じ位置のまとめで、表示に使う規則を選ぶのに使う（6.8）
    known_format: bool = True
    # 利用者の規則の表示名・種類・ID は、入力由来の文字列として伏せる
    user_defined: bool = False

    def ignored(self, value: str) -> bool:
        """値が ignore_values のどれかに当たれば True。"""
        return any(p.search(value) for p in self.ignore_values)


@dataclass(frozen=True)
class Labels:
    password: frozenset[str]
    secret: frozenset[str]
    id: frozenset[str]
    proximity: frozenset[str]

    @property
    def header_words(self) -> frozenset[str]:
        """CSV の見出しの判定に使う語（ラベルの語と ID の語）。"""
        return self.password | self.secret | self.id

    @property
    def all_words(self) -> frozenset[str]:
        """伏せ字の例外にする語（ラベルの語、ID の語、近接の語）。"""
        return self.password | self.secret | self.id | self.proximity


def _read_data(name: str) -> dict:
    data = resources.files("secret_miner").joinpath("data", name).read_bytes()
    return tomllib.loads(data.decode("utf-8"))


def _rule_label(index: int, item: object) -> str:
    rid = item.get("id") if isinstance(item, dict) else None
    if isinstance(rid, str) and _ID_RE.fullmatch(rid):
        return rid
    return f"{index + 1} 番目の規則"


def unsupported_syntax(source: str) -> str | None:
    """Python の re で意味が変わる、または使えない記法を探し、その種類の説明を返す。

    見るもの: POSIX の文字クラス（`[[:alpha:]]`）、式の途中に置いた全体のフラグ（`a(?i)b`）、
    Go だけの記法（`\\z`、`\\Q…\\E`、`\\p{…}`、`\\C`、`\\x{…}`、`(?U)`、`x{,n}`、`x{,}`）。
    説明は決まった文言で、式の中身は含まない。
    """
    in_class = False
    i = 0
    n = len(source)
    while i < n:
        c = source[i]
        if c == "\\":
            nxt = source[i + 1] if i + 1 < n else ""
            if nxt in _GO_ESCAPES:
                return _GO_ESCAPES[nxt]
            if nxt == "x" and source.startswith("{", i + 2):
                return "\\x{…}（16 進の文字の指定）"
            i += 2
            continue
        if in_class:
            if source.startswith("[:", i) and _POSIX_CLASS_RE.match(source, i):
                return "POSIX の文字クラス"
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 1
            # 先頭の ^ と、先頭の ] は文字として扱う
            if i < n and source[i] == "^":
                i += 1
            if i < n and source[i] == "]":
                i += 1
            continue
        if c == "(" and source.startswith("(?", i):
            flags = _INLINE_FLAGS_RE.match(source, i)
            if flags:
                if "U" in flags.group(0):
                    return "(?U)（最短一致の切り替え）"
                if i > 0:
                    return "式の途中に置いた全体のフラグ"
            elif re.match(r"\(\?[a-zA-Z-]{0,8}U", source[i:]):
                return "(?U)（最短一致の切り替え）"
        if c == "{" and _EMPTY_MIN_RE.match(source, i):
            return "x{,n}・x{,} の形の量指定子（Go では文字どおりの並び）"
        i += 1
    return None


def _compile(source: str, label: str) -> re.Pattern[str]:
    kind = unsupported_syntax(source)
    if kind is not None:
        raise RuleFileError(
            f"規則の正規表現に、Python で意味が変わる記法があります（{kind}）: {label}"
        )
    try:
        return re.compile(source, re.ASCII)
    except (re.error, OverflowError):
        raise RuleFileError(f"規則の正規表現を読めません: {label}") from None


def parse_example(example: str) -> list[str | tuple[str, int]]:
    """試験用の値の型を、文字どおりの部分（str）と、文字の種類と長さの組に分ける。

    型の書き方: `{種類:長さ}` が、その種類の文字を長さの数だけ並べた部分になり、それ以外の
    文字はそのまま使う（例: `ghp_{alnum:36}`）。誤りがあれば ValueError を出す。
    """
    parts: list[str | tuple[str, int]] = []
    pos = 0
    total = 0
    for m in _PLACEHOLDER_RE.finditer(example):
        literal = example[pos : m.start()]
        if "{" in literal or "}" in literal:
            raise ValueError("型の括弧が正しくありません")
        if literal:
            parts.append(literal)
            total += len(literal)
        name, length = m.group(1), int(m.group(2))
        if name not in EXAMPLE_CLASSES or length < 1:
            raise ValueError("型の文字の種類か長さが正しくありません")
        parts.append((name, length))
        total += length
        pos = m.end()
    rest = example[pos:]
    if "{" in rest or "}" in rest:
        raise ValueError("型の括弧が正しくありません")
    if rest:
        parts.append(rest)
        total += len(rest)
    if not any(isinstance(p, tuple) for p in parts) or total > EXAMPLE_MAX_LENGTH:
        raise ValueError("型に文字の種類の指定が無いか、長すぎます")
    return parts


def _short_text(value: object, limit: int = 200) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value.isprintable()
        and value == value.strip()
    )


def parse_rules(doc: dict) -> list[Rule]:
    """TOML を読んだ辞書から規則を作る。誤りがあれば RuleFileError を出す。"""
    items = doc.get("rules")
    if not isinstance(items, list) or not items:
        raise RuleFileError("規則ファイルに規則がありません")
    rules: list[Rule] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        label = _rule_label(index, item)
        if not isinstance(item, dict):
            raise RuleFileError(f"規則ファイルの項目が正しくありません: {label}")
        keys = set(item)
        if not _REQUIRED_KEYS <= keys or not keys <= _REQUIRED_KEYS | _OPTIONAL_KEYS:
            raise RuleFileError(f"規則ファイルの項目が正しくありません: {label}")
        rid = item["id"]
        if not isinstance(rid, str) or not _ID_RE.fullmatch(rid) or rid in seen:
            raise RuleFileError(f"規則の ID が正しくないか重なっています: {label}")
        seen.add(rid)
        ignore_sources = item.get("ignore_values", [])
        free_form = item.get("free_form", False)
        ok = (
            isinstance(item["name"], str)
            and isinstance(item["kind"], str)
            and isinstance(item["confidence"], str)
            and item["confidence"] in CONFIDENCE_RANK
            and isinstance(item["keywords"], list)
            and item["keywords"]
            and all(isinstance(k, str) and k and k == k.lower() for k in item["keywords"])
            and isinstance(item["regex"], str)
            and isinstance(item["group"], int)
            and not isinstance(item["group"], bool)
            and isinstance(item["show_prefix"], int)
            and not isinstance(item["show_prefix"], bool)
            and item["show_prefix"] >= 0
            and _short_text(item["source"])
            and _short_text(item["source_version"], 40)
            and isinstance(item["example"], str)
            and isinstance(ignore_sources, list)
            and all(isinstance(v, str) and v for v in ignore_sources)
            and isinstance(free_form, bool)
        )
        if not ok:
            raise RuleFileError(f"規則ファイルの項目が正しくありません: {label}")
        try:
            parse_example(item["example"])
        except ValueError:
            raise RuleFileError(f"規則の試験用の値の型が正しくありません: {label}") from None
        pattern = _compile(item["regex"], label)
        if not 0 <= item["group"] <= pattern.groups:
            raise RuleFileError(f"規則の値のグループが正しくありません: {label}")
        ignore_values = tuple(_compile(v, label) for v in ignore_sources)
        rules.append(
            Rule(
                id=rid,
                name=item["name"],
                kind=item["kind"],
                confidence=item["confidence"],
                keywords=tuple(item["keywords"]),
                pattern=pattern,
                group=item["group"],
                show_prefix=item["show_prefix"],
                source=item["source"],
                source_version=item["source_version"],
                example=item["example"],
                ignore_values=ignore_values,
                free_form=free_form,
            )
        )
    return rules


def load_known_rules() -> list[Rule]:
    """同梱の既知形式の規則を読む。"""
    return parse_rules(_read_data("known.toml"))


def load_labels() -> Labels:
    """同梱の語の一覧を読む。"""
    doc = _read_data("labels.toml")

    def words(table: str) -> frozenset[str]:
        return frozenset(word_key(w) for w in doc[table]["words"])

    return Labels(
        password=words("password"),
        secret=words("secret"),
        id=words("id"),
        proximity=words("proximity"),
    )


# 利用者の規則ファイルに書ける語の表（labels.toml と同じ表の名前）
LABEL_TABLES = ("password", "secret", "id", "proximity")


def _user_file(position: int) -> str:
    return f"利用者の規則ファイル（[rules] の files の {position} 番目）"


def _read_user_file(path: str, where: str) -> dict:
    # メッセージには、ファイルのパスも中身も入れない（何番目のファイルかだけを示す）
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        raise RuleFileError(f"{where}が見つかりません") from None
    except OSError as exc:
        raise RuleFileError(f"{where}を読めません（{type(exc).__name__}）") from None
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise RuleFileError(f"{where}を UTF-8 の TOML として読めません") from None


def _user_words(doc: dict, table: str, where: str) -> frozenset[str]:
    """語の表（`[password]` など）の words を、照らす形にそろえて返す。"""
    body = doc[table]
    if not isinstance(body, dict):
        raise RuleFileError(f"{where}の [{table}] が表ではありません")
    if not set(body) <= {"words"}:
        # 知らないキーの名前は出さない。出すのは、このツールが決めた表の名前だけ
        raise RuleFileError(f"{where}の [{table}] の中に使えないキーがあります")
    words = body.get("words")
    if not isinstance(words, list) or not words:
        raise RuleFileError(f"{where}の [{table}] の words が正しくありません（空でない配列）")
    keys = set()
    for word in words:
        key = word_key(word) if isinstance(word, str) else ""
        if not key:
            raise RuleFileError(
                f"{where}の [{table}] の words が正しくありません（空でない文字列の配列）"
            )
        keys.add(key)
    return frozenset(keys)


def load_user_rules(
    paths: list[str], rules: list[Rule], labels: Labels
) -> tuple[list[Rule], Labels]:
    """利用者の規則ファイルを files の順に読み、規則と語を足した写しを返す。

    規則は、同梱の規則のあとに、ファイルの順・ファイルの中の順で並べる。語は word_key で
    そろえてから、同梱の語の集合に足す。誤りがあれば RuleFileError を出す。メッセージには、
    files の何番目のファイルかと、規則の ID（読めなければ番号）か、このツールが決めた表の
    名前だけを入れる。
    """
    merged = list(rules)
    taken = {rule.id for rule in rules}
    added: dict[str, set[str]] = {table: set() for table in LABEL_TABLES}
    for position, path in enumerate(paths, start=1):
        where = _user_file(position)
        doc = _read_user_file(path, where)
        if not set(doc) <= {"rules", *LABEL_TABLES}:
            raise RuleFileError(f"{where}に使えない表かキーがあります")
        if not doc:
            raise RuleFileError(f"{where}に規則も語もありません")
        file_rules: list[Rule] = []
        if "rules" in doc:
            try:
                file_rules = [replace(rule, user_defined=True) for rule in parse_rules(doc)]
            except RuleFileError as exc:
                raise RuleFileError(f"{where}: {exc}") from None
        for rule in file_rules:
            if rule.id in taken:
                raise RuleFileError(
                    f"{where}: 規則の ID が、同梱の規則かほかの利用者の規則と重なっています: "
                    f"{rule.id}"
                )
            taken.add(rule.id)
        for table in LABEL_TABLES:
            if table in doc:
                added[table] |= _user_words(doc, table, where)
        merged.extend(file_rules)
    merged_labels = replace(
        labels, **{table: getattr(labels, table) | added[table] for table in LABEL_TABLES}
    )
    return merged, merged_labels
