"""検出器。各検出器は検査の単位を受け取り、候補（Hit）を返す。"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..rules import Rule
from ..sources import Row, Unit


@dataclass
class Hit:
    """候補。start と end は検査の単位の中の位置（元の文字列と写しで同じ）。

    rule は表示に使う規則（同じ位置をまとめたときは確度の最も高いもの、含む区間にまとめたときは
    含む方の規則）、rule_ids は根拠のすべて。row は、CSV・TSV の表の検出（列と横の並び）なら、
    その件（同じ行の欄を、レポートの前後の文脈に見せるため）。
    """

    unit: Unit
    start: int
    end: int
    rule: Rule
    confidence: str
    rule_ids: list[str] = field(default_factory=list)
    row: Row | None = field(default=None, compare=False, repr=False)

    @property
    def value(self) -> str:
        """元の文字列から切り出した値。"""
        return self.unit.text[self.start : self.end]
