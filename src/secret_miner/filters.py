"""重なりのまとめ方と、まとめた後の除外（6.8）。

- 同じ位置を複数の規則が拾ったときは 1 つにまとめる。確度の高い方を採り、根拠はすべて残す。
  表示に使う規則は、既知形式の規則があればそれにする（形式の手がかりと、見せてよい接頭辞を
  残すため）。既知形式の規則どうし、検出器の規則どうしでは、確度の高い方の規則にする
- 一方の値の区間が、もう一方の値の区間を含むときは、含む方（長い方）の 1 つにまとめ、含まれる方の
  規則の ID を根拠に足す。確度は高い方を採る（例: Google Chat の Webhook の URL の中の API キー）。
  表示に使う規則は含む方のままにする（含まれる方の規則の見せる接頭辞を、長い値に当てないため）
- 区間が一部だけ重なる（どちらも他方を含まない）ときは、両方を残す
- まとめた後に、会議のパスコードを「低」のままにし（設定で出さないとしたときは消し）、許可リストの
  値に当たる検出を消す（apply_policy）。消した値も、伏せる値の一覧には残す（呼び出す側で、まとめる
  前の検出を伏せる値の一覧に入れる）
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .detectors import Hit
from .detectors.url import MEETING_RULE
from .normalize import to_halfwidth
from .rules import CONFIDENCE_RANK

MEETING_REPORT = "report"
MEETING_IGNORE = "ignore"


@dataclass(frozen=True)
class Policy:
    """まとめた後の除外の設定（9 章の `[detect]` と `[allowlist]`）。

    meeting_passcode は "report"（「低」で出す）か "ignore"（出さない）。allow_values は値に
    `search` で照らす正規表現（全角の英数字・記号を半角にした値に照らす）、allow_paths は
    検出を出さないパスの glob（`[scan]` の `exclude` と同じ照らし方。呼び出す側でかける）。
    """

    meeting_passcode: str = MEETING_REPORT
    allow_values: tuple[re.Pattern[str], ...] = ()
    allow_paths: tuple[re.Pattern[str], ...] = ()

    def allowed_value(self, value: str) -> bool:
        if not self.allow_values:
            return False
        norm = to_halfwidth(value)
        return any(p.search(norm) for p in self.allow_values)


def _absorb(kept: Hit, other: Hit, keep_rule: bool = False) -> None:
    """other の根拠を kept に足し、確度の高い方を kept に採る。

    keep_rule が真なら、表示に使う規則（名前、種類、見せる接頭辞）は kept のままにする。偽なら、
    既知形式の規則を、ラベル・URL・表の検出器の規則より先に採り、どちらも同じ側なら確度の
    高い方の規則を採る。
    """
    for rule_id in other.rule_ids:
        if rule_id not in kept.rule_ids:
            kept.rule_ids.append(rule_id)
    # CSV・TSV の表の検出の件は、まとめた後も残す（前後の文脈に同じ行の欄を見せるため）
    if kept.row is None:
        kept.row = other.row
    higher = CONFIDENCE_RANK[other.confidence] > CONFIDENCE_RANK[kept.confidence]
    if not keep_rule:
        if other.rule.known_format != kept.rule.known_format:
            if other.rule.known_format:
                kept.rule = other.rule
        elif higher:
            kept.rule = other.rule
    if higher:
        kept.confidence = other.confidence


def merge_same_position(hits: list[Hit]) -> list[Hit]:
    """同じ単位の同じ区間の候補を 1 つにまとめる。確度の高い方を採り、根拠はすべて残す。

    表示に使う規則は、既知形式の規則があればそれにする（_absorb）。
    """
    merged: dict[tuple[int, int, int], Hit] = {}
    for hit in hits:
        key = (id(hit.unit), hit.start, hit.end)
        kept = merged.get(key)
        if kept is None:
            merged[key] = Hit(
                hit.unit, hit.start, hit.end, hit.rule, hit.confidence, list(hit.rule_ids), hit.row
            )
            continue
        _absorb(kept, hit)
    return list(merged.values())


def merge_contained(hits: list[Hit]) -> list[Hit]:
    """他の候補の区間に含まれる候補を、含む方（最も外側のもの）にまとめる。

    同じ位置のまとめ（merge_same_position）の後に使う。区間が一部だけ重なる候補は両方を残す。
    """
    by_unit: dict[int, list[Hit]] = {}
    for hit in hits:
        by_unit.setdefault(id(hit.unit), []).append(hit)
    result: list[Hit] = []
    for unit_hits in by_unit.values():
        # 開始の位置の順、同じ開始なら長い順。それまでで最も後ろまで届く候補が、
        # 後の候補を含むかどうかを見る（含むなら、それが最も外側の候補になる）
        unit_hits.sort(key=lambda h: (h.start, -h.end))
        outer: Hit | None = None
        for hit in unit_hits:
            if outer is not None and hit.end <= outer.end:
                _absorb(outer, hit, keep_rule=True)
                continue
            result.append(hit)
            outer = hit
    return result


def merge_hits(hits: list[Hit]) -> list[Hit]:
    """同じ位置のまとめと、含まれる区間のまとめをかける。"""
    return merge_contained(merge_same_position(hits))


def apply_policy(raw: list[Hit], merged: list[Hit], policy: Policy) -> list[Hit]:
    """まとめた後の検出（merged）に、会議のパスコードの扱いと許可リストの値をかける。

    raw は、まとめる前の検出（会議のパスコードの位置を知るために使う）。会議のパスコードの位置の
    検出は、ほかの規則と同じ位置でまとめられていても「低」にし、表示の規則を会議のパスコードにする。
    """
    meeting = {(id(h.unit), h.start, h.end) for h in raw if h.rule.id == MEETING_RULE.id}
    out: list[Hit] = []
    for hit in merged:
        if meeting and (id(hit.unit), hit.start, hit.end) in meeting:
            if policy.meeting_passcode == MEETING_IGNORE:
                continue
            hit.confidence = "low"
            hit.rule = MEETING_RULE
        if policy.allowed_value(hit.value):
            continue
        out.append(hit)
    return out
