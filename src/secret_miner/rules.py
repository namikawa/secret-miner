"""規則ファイル（known.toml）と語の一覧（labels.toml）の読み込みと検査。"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources

from .normalize import word_key

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_LABEL = {"high": "高", "medium": "中", "low": "低"}

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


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
        expected = {
            "id",
            "name",
            "kind",
            "confidence",
            "keywords",
            "regex",
            "group",
            "show_prefix",
        }
        if set(item) != expected:
            raise RuleFileError(f"規則ファイルの項目が正しくありません: {label}")
        rid = item["id"]
        if not isinstance(rid, str) or not _ID_RE.fullmatch(rid) or rid in seen:
            raise RuleFileError(f"規則の ID が正しくないか重なっています: {label}")
        seen.add(rid)
        ok = (
            isinstance(item["name"], str)
            and isinstance(item["kind"], str)
            and item["confidence"] in CONFIDENCE_RANK
            and isinstance(item["keywords"], list)
            and item["keywords"]
            and all(isinstance(k, str) and k and k == k.lower() for k in item["keywords"])
            and isinstance(item["regex"], str)
            and isinstance(item["group"], int)
            and isinstance(item["show_prefix"], int)
            and item["show_prefix"] >= 0
        )
        if not ok:
            raise RuleFileError(f"規則ファイルの項目が正しくありません: {label}")
        try:
            pattern = re.compile(item["regex"], re.ASCII)
        except re.error:
            raise RuleFileError(f"規則の正規表現を読めません: {label}") from None
        if not 0 <= item["group"] <= pattern.groups:
            raise RuleFileError(f"規則の値のグループが正しくありません: {label}")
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
