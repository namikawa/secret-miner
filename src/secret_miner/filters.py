"""重なりのまとめ方（6.8）。

- 同じ位置を複数の規則が拾ったときは 1 つにまとめる。確度の高い方を採り、根拠はすべて残す
- 一方の値の区間が、もう一方の値の区間を含むときは、含む方（長い方）の 1 つにまとめ、含まれる方の
  規則の ID を根拠に足す。確度は高い方を採る（例: Google Chat の Webhook の URL の中の API キー）。
  表示に使う規則は含む方のままにする（含まれる方の規則の見せる接頭辞を、長い値に当てないため）
- 区間が一部だけ重なる（どちらも他方を含まない）ときは、両方を残す
"""

from __future__ import annotations

from .detectors import Hit
from .rules import CONFIDENCE_RANK


def _absorb(kept: Hit, other: Hit, keep_rule: bool = False) -> None:
    """other の根拠を kept に足し、確度の高い方を kept に採る。

    keep_rule が真なら、表示に使う規則（名前、種類、見せる接頭辞）は kept のままにする。
    """
    for rule_id in other.rule_ids:
        if rule_id not in kept.rule_ids:
            kept.rule_ids.append(rule_id)
    if CONFIDENCE_RANK[other.confidence] > CONFIDENCE_RANK[kept.confidence]:
        if not keep_rule:
            kept.rule = other.rule
        kept.confidence = other.confidence


def merge_same_position(hits: list[Hit]) -> list[Hit]:
    """同じ単位の同じ区間の候補を 1 つにまとめる。確度の高い方を採り、根拠はすべて残す。"""
    merged: dict[tuple[int, int, int], Hit] = {}
    for hit in hits:
        key = (id(hit.unit), hit.start, hit.end)
        kept = merged.get(key)
        if kept is None:
            merged[key] = Hit(
                hit.unit, hit.start, hit.end, hit.rule, hit.confidence, list(hit.rule_ids)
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
