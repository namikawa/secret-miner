"""重なりのまとめ方（6.8）。

このバージョンでは、同じ位置を複数の規則が拾ったときに 1 つにまとめる（6.8 の 1）だけを行う。
"""

from __future__ import annotations

from .detectors import Hit
from .rules import CONFIDENCE_RANK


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
        for rule_id in hit.rule_ids:
            if rule_id not in kept.rule_ids:
                kept.rule_ids.append(rule_id)
        if CONFIDENCE_RANK[hit.confidence] > CONFIDENCE_RANK[kept.confidence]:
            kept.rule = hit.rule
            kept.confidence = hit.confidence
    return list(merged.values())
