"""伏せ字の値の探し方（Masker の索引）の試験。

文字列ごとに、そこに現れうる値だけを索引で探す作りが、検出したすべての値を 1 つずつ探す
単純な作りと、1 文字も変わらない結果を出すことを、乱数で作った値と文字列で確かめる。
"""

from __future__ import annotations

import random
import re

import pytest
from fakes import fullwidth

from secret_miner.detectors import Hit
from secret_miner.mask import Masker
from secret_miner.normalize import to_halfwidth
from secret_miner.rules import Rule
from secret_miner.sources import Unit


class NaiveMasker(Masker):
    """比べる相手: 検出したすべての値を、文字列ごとに 1 つずつ探す。"""

    def _occurrences(self, norm: str, lo: int, hi: int) -> list[tuple[int, int, int]]:
        found = []
        max_len = max((len(v) for v, _ in self._values), default=0)
        a = max(0, lo - max_len)
        b = min(len(norm), hi + max_len)
        region = norm[a:b]
        for value, prefix in self._values:
            if value not in region:
                continue
            i = region.find(value)
            while i != -1:
                start = a + i
                end = start + len(value)
                if end > lo and start < hi:
                    found.append((start, end, prefix))
                i = region.find(value, i + 1)
        return found


def _rule(show_prefix: int) -> Rule:
    return Rule(f"r{show_prefix}", "r", "x", "high", ("x",), re.compile("x"), 0, show_prefix)


# 値どうしが重なり、含み合うよう、少ない文字から作る
_ALPHABET = "abAB12-_"


def _random_value(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.05:
        n = rng.randint(1, 2)  # 3 文字未満（1 つずつ探す側）
    elif r < 0.1:
        n = rng.randint(513, 700)  # 索引に入れない長さ（1 つずつ探す側）
    else:
        n = rng.randint(3, 24)
    return "".join(rng.choice(_ALPHABET) for _ in range(n))


def _random_text(rng: random.Random, values: list[str], n_pieces: int) -> str:
    pieces = []
    for _ in range(n_pieces):
        r = rng.random()
        if r < 0.3:
            value = rng.choice(values)
            pieces.append(fullwidth(value) if rng.random() < 0.3 else value)
        elif r < 0.4:
            # 値の一部、値どうしをつないだもの
            value = rng.choice(values)
            cut = rng.randint(0, len(value))
            pieces.append(value[:cut] + rng.choice(values))
        elif r < 0.7:
            pieces.append("".join(rng.choice(_ALPHABET) for _ in range(rng.randint(1, 12))))
        else:
            pieces.append(rng.choice(["パスワード：", "です。", "\n", " ", "　", "｜", "（", "）"]))
    return "".join(pieces)


def _build(seed: int) -> tuple[list[Hit], list[Unit]]:
    rng = random.Random(seed)
    values = [_random_value(rng) for _ in range(rng.randint(5, 60))]
    units = []
    hits = []
    for _ in range(3):
        unit_text = _random_text(rng, values, 120)
        unit = Unit(unit_text, "x.txt", "text")
        units.append(unit)
        for value in rng.sample(values, min(len(values), 15)):
            for form in (value, fullwidth(value)):
                i = unit_text.find(form)
                if i != -1:
                    hits.append(
                        Hit(unit, i, i + len(form), _rule(rng.randint(0, 5)), "high", ["r"])
                    )
    return hits, units


@pytest.mark.parametrize("seed", range(40))
def test_index_gives_the_same_result_as_naive_search(seed):
    hits, units = _build(seed)
    assert hits
    labels = frozenset({"パスワード", "pw"})
    fast, naive = Masker(hits, labels), NaiveMasker(hits, labels)
    rng = random.Random(seed + 1000)
    values = list({h.value for h in hits})
    for _ in range(30):
        text = _random_text(rng, values, rng.randint(1, 60))
        assert fast.mask_text(text) == naive.mask_text(text)
        norm = to_halfwidth(text)
        lo = rng.randint(0, len(norm))
        hi = rng.randint(lo, len(norm))
        assert sorted(fast._occurrences(norm, lo, hi)) == sorted(naive._occurrences(norm, lo, hi))
    for hit in hits:
        assert fast.context(hit.unit, hit) == naive.context(hit.unit, hit)
    for unit in units:
        assert fast.mask_text(unit.text) == naive.mask_text(unit.text)


def test_extra_hits_only_add_values_to_hide():
    """extra_hits の値は伏せる値の一覧にだけ入る。

    表示（見せる接頭辞、文脈の伏せ字）は hits で決まる。
    """
    inner = "AbCdEf234567"
    outer_value = "zz" + inner + "yy"
    text = f"値 {outer_value} です"
    unit = Unit(text, "x.txt", "text")
    start = text.index(outer_value)
    outer = Hit(unit, start, start + len(outer_value), _rule(0), "high", ["outer"])
    contained = Hit(unit, start + 2, start + 2 + len(inner), _rule(4), "high", ["inner"])
    same = Hit(unit, outer.start, outer.end, _rule(3), "medium", ["same"])
    labels = frozenset()
    plain = Masker([outer], labels)
    extended = Masker([outer], labels, [outer, contained, same])
    # 文脈は変わらない
    assert extended.context(unit, outer) == plain.context(unit, outer)
    # 内側の値は、別の場所に出たときに伏せる（接頭辞は内側の規則のもの）
    elsewhere = f"backup_{inner}.txt"
    assert plain.mask_text(elsewhere) == elsewhere
    assert extended.mask_text(elsewhere) == f"backup_{inner[:4]}…（{len(inner)} 文字）.txt"
    # hits にある値の接頭辞は、hits の規則のもの（extra_hits の同じ値の規則では変えない）
    assert extended.mask_text(outer_value) == plain.mask_text(outer_value)
