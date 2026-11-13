"""既知形式の検出器（6.1）。

規則の正規表現を、全角を半角にした写しに対して re.ASCII で実行する。前置きのキーワードが
どれも単位に無ければ、その規則の正規表現は実行しない。
"""

from __future__ import annotations

from ..rules import Rule
from ..sources import Unit
from . import Hit


def detect(unit: Unit, rules: list[Rule]) -> list[Hit]:
    hits: list[Hit] = []
    lower = unit.norm.lower()
    for rule in rules:
        if not any(keyword in lower for keyword in rule.keywords):
            continue
        for match in rule.pattern.finditer(unit.norm):
            start, end = match.span(rule.group)
            if start < 0 or start == end:
                continue
            hits.append(Hit(unit, start, end, rule, rule.confidence, [rule.id]))
    return hits
