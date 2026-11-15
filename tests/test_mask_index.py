"""伏せ字の値の探し方（Masker の索引）の試験。

文字列ごとに、そこに現れうる値だけを索引で探す作りが、検出したすべての値を 1 つずつ探す
単純な作りと、1 文字も変わらない結果を出すことを、乱数で作った値と文字列で確かめる。
前後の文脈も、検査の単位ごとの並びの索引を使う作りが、文脈ごとに並びの全体を調べ直す単純な
作りと、1 文字も変わらない結果を出すことを確かめる。
"""

from __future__ import annotations

import bisect
import random
import re
import string

import pytest
from fakes import FakeFactory, fragments, fullwidth

from secret_miner.detectors import Hit
from secret_miner.mask import CONTEXT_WIDTH, Masker, _merge, literal, mask_run
from secret_miner.normalize import alnum_to_halfwidth, is_fullwidth_alnum, to_halfwidth, word_key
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

    def _piece_masks(self, start: int, segment: str) -> list[tuple[int, int, str]]:
        core = segment.strip(string.punctuation)
        if core and word_key(core) in self._label_words:
            head = segment.index(core)
            rests = [(0, head), (head + len(core), len(segment))]
        else:
            rests = [(0, len(segment))]
        masks = []
        for ps, pe in rests:
            rest = segment[ps:pe]
            if not rest:
                continue
            if any(c.isalnum() for c in rest) or len(rest) >= 3:
                masks.append((start + ps, start + pe, mask_run(pe - ps)))
        return masks

    def context(self, unit: Unit, hit: Hit) -> str:
        """文脈ごとに、窓の両端から並びの全体まで広げて調べ直す作り。"""
        text, norm = unit.text, unit.norm
        n = len(text)
        ws = max(0, hit.start - CONTEXT_WIDTH)
        we = min(n, hit.end + CONTEXT_WIDTH)
        starts, unit_hits, longest = self._unit_hits.get(id(unit), ([], [], 0))
        lo = bisect.bisect_left(starts, ws - longest)
        hi = bisect.bisect_left(starts, we)
        values = []
        for other in unit_hits[lo:hi]:
            if other.end > ws and other.start < we:
                values.append(
                    (other.start, other.end, self.mask_value(other.value, other.rule.show_prefix))
                )
        hit_spans = {(s, e) for s, e, _ in values}
        for start, end, _prefix in self._occurrences(norm, ws, we):
            if (start, end) not in hit_spans:
                values.append((start, end, mask_run(end - start)))
        values = _merge(values)
        masks = list(values)

        def run_char(c: str) -> bool:
            return "!" <= c <= "~" or is_fullwidth_alnum(c)

        a = ws
        while a > 0 and run_char(text[a - 1]):
            a -= 1
        b = we
        while b < n and run_char(text[b]):
            b += 1
        runs_text = alnum_to_halfwidth(text[a:b])
        for run in re.finditer(r"[!-~]{3,}", runs_text):
            rs, re_ = run.start() + a, run.end() + a
            if re_ <= ws or rs >= we:
                continue
            pieces = [(rs, re_)]
            for vs, ve, _ in values:
                next_pieces = []
                for ps, pe in pieces:
                    if ve <= ps or vs >= pe:
                        next_pieces.append((ps, pe))
                        continue
                    if ps < vs:
                        next_pieces.append((ps, vs))
                    if ve < pe:
                        next_pieces.append((ve, pe))
                pieces = next_pieces
            for ps, pe in pieces:
                masks.extend(self._piece_masks(ps, runs_text[ps - a : pe - a]))
        masks.sort()
        parts = ["…"] if ws > 0 else []
        pos = ws
        for start, end, display in masks:
            if end <= ws or start >= we:
                continue
            if start > pos:
                parts.append(literal(text[pos:start]))
            parts.append(display)
            pos = max(pos, end)
        if pos < we:
            parts.append(literal(text[pos:we]))
        if we < n:
            parts.append("…")
        return "".join(parts)


def _rule(show_prefix: int) -> Rule:
    return Rule(f"r{show_prefix}", "r", "x", "high", ("x",), re.compile("x"), 0, show_prefix)


@pytest.mark.parametrize("separator", ["\r\n", "\n", "\t", "\x01"])
def test_literal_value_hides_prefix_without_leaking_secret_fragments(separator):
    prefix = separator.join(["AA", "BB", "CC", "DD", ""])
    secret = FakeFactory().mixed(14)
    value = prefix + secret
    unit = Unit(value, "x.txt", "text")
    hit = Hit(unit, 0, len(value), _rule(len(prefix)), "high", ["r"])
    masker = Masker([hit], frozenset())

    masked = masker.mask_text(literal("資料/" + value))
    assert masked == "資料/" + masker.mask_value(literal(value), 0)
    assert not fragments(value[len(prefix) :]) & fragments(masked)
    # 元の形の値では、指定された接頭辞を引き続き見せる。
    assert masker.mask_text(value) == f"{prefix}…（{len(value)} 文字）"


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


# 空白の無い長い並び（1 行の JSON など）を作る部品。記号だけの長い区間、ラベルの語、
# 全角の英数字を含む
_LONG_PIECES = ['{"user":"', '","pw":"', '"},', "PW", "pw:", "::::", "!!!!!!!!", "ｐｗ", "Ｘ９"]


def _build_long_runs(seed: int) -> tuple[list[Hit], list[Unit]]:
    rng = random.Random(seed)
    values = [
        "".join(rng.choice("ABCDabcd2345") for _ in range(rng.randint(3, 16)))
        for _ in range(rng.randint(3, 12))
    ]
    units = []
    hits = []
    for _ in range(2):
        pieces = []
        for _ in range(rng.randint(100, 400)):
            r = rng.random()
            if r < 0.3:
                pieces.append(rng.choice(values))
            elif r < 0.75:
                pieces.append(rng.choice(_LONG_PIECES))
            elif r < 0.8:
                pieces.append("!" * rng.randint(100, 400))
            elif r < 0.97:
                pieces.append("".join(rng.choice("xyz019_-.") for _ in range(rng.randint(1, 6))))
            else:
                pieces.append(rng.choice([" ", "\n", "：", "です"]))
        text = "".join(pieces)
        unit = Unit(text, "x.json", "text")
        units.append(unit)
        # 値の出現の多くを検出として拾う（密に並ぶ）
        for value in values:
            i = text.find(value)
            while i != -1:
                if rng.random() < 0.7:
                    hits.append(Hit(unit, i, i + len(value), _rule(0), "high", ["r"]))
                i = text.find(value, i + len(value))
    return hits, units


@pytest.mark.parametrize("seed", range(20))
def test_context_in_long_runs_gives_the_same_result(seed):
    """空白の無い長い並びに検出が密に並ぶときも、文脈は単純な作りと 1 文字も変わらない。"""
    hits, units = _build_long_runs(seed)
    assert hits
    assert any(len(u.text) > 1000 for u in units)
    labels = frozenset({"パスワード", "pw"})
    fast, naive = Masker(hits, labels), NaiveMasker(hits, labels)
    # 単位をまたいで交互に呼んでも、結果は変わらない
    for hit in sorted(hits, key=lambda h: (h.start, id(h.unit))):
        assert fast.context(hit.unit, hit) == naive.context(hit.unit, hit)


def test_extra_hits_keep_display_priority_and_hide_contained_values():
    """extra_hits の値と区間も伏せる。同じ区間の表示用の検出があれば、その表示を優先する。"""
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
