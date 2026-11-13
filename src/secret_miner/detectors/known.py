"""既知形式の検出器（6.1）。

規則の正規表現を、全角を半角にした写しに対して re.ASCII で実行する。前置きのキーワードが
どれも単位に無ければ、その規則の正規表現は実行しない。値が規則の ignore_values に当たれば捨てる。
値の形が決まっていない規則（free_form）の値は、伏せ字・空欄とひな形・変数の参照（6.7。
`Bearer YOUR_ACCESS_TOKEN` など）なら捨てる。

AWS のアクセスキー ID は、単独では確度「中」にする。同じ検査の単位の中で、同じ行か前後 3 行に
40 文字の英数字と `/` `+` の並び（前後が英数字・`/`・`+` でないもの。英大文字と英小文字の両方を
含むもの）があれば、それをシークレットアクセスキーとして拾い、組として ID とシークレットの
両方を「高」にする。
"""

from __future__ import annotations

import bisect
import re

from ..rules import Rule
from ..sources import Unit
from ..values import free_form_reason
from . import Hit

AWS_KEY_ID_RULE = "aws-access-key-id"
AWS_SECRET_RULE = "aws-secret-access-key"
# ID の行から前後何行までを組の相手として探すか
AWS_PAIR_LINES = 3
_NEWLINE_RE = re.compile(r"\n")
_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_AWS_SECRET_RE = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])", re.ASCII)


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
            if rule.ignore_values and rule.ignored(unit.norm[start:end]):
                continue
            if rule.free_form and free_form_reason(unit.norm[start:end]) is not None:
                continue
            hits.append(Hit(unit, start, end, rule, rule.confidence, [rule.id]))
    _pair_aws(unit, rules, hits)
    return hits


def _pair_aws(unit: Unit, rules: list[Rule], hits: list[Hit]) -> None:
    """AWS のアクセスキー ID と、前後 3 行以内の 40 文字の並びを組にして、両方を「高」にする。"""
    ids = [h for h in hits if h.rule.id == AWS_KEY_ID_RULE]
    secret_rule = next((r for r in rules if r.id == AWS_SECRET_RULE), None)
    if not ids or secret_rule is None:
        return
    norm = unit.norm
    newlines = [m.start() for m in _NEWLINE_RE.finditer(norm)]
    # 行番号を集合で持ち、前後 AWS_PAIR_LINES 行の行番号を引くだけにする
    # （ID と候補が同じ行に多くても、時間が ID の数と候補の数の積にならないように）
    id_lines = {bisect.bisect_right(newlines, h.start) for h in ids}
    secret_lines: set[int] = set()
    secrets: list[tuple[int, int]] = []
    for match in _AWS_SECRET_RE.finditer(norm):
        start, end = match.span()
        candidate = norm[start:end]
        # 本物のシークレットは英大文字と英小文字が混ざる（git のコミットの SHA などを除くため）
        if not (_UPPER_RE.search(candidate) and _LOWER_RE.search(candidate)):
            continue
        if secret_rule.ignored(candidate):
            continue
        line = bisect.bisect_right(newlines, start)
        if not _near(line, id_lines):
            continue
        secret_lines.add(line)
        secrets.append((start, end))
    if not secrets:
        return
    for hit in ids:
        if _near(bisect.bisect_right(newlines, hit.start), secret_lines):
            hit.confidence = "high"
    for start, end in secrets:
        hits.append(Hit(unit, start, end, secret_rule, "high", [secret_rule.id]))


def _near(line: int, lines: set[int]) -> bool:
    """line の前後 AWS_PAIR_LINES 行（同じ行を含む）に、lines のどれかがあれば True。"""
    return any(n in lines for n in range(line - AWS_PAIR_LINES, line + AWS_PAIR_LINES + 1))
