"""取りこぼしの集計（12.1）。

ラベルと値の検出器（detectors.label.scan）で、ラベルが当たった箇所ごとに、結果（値を採った、
値が無かった、どの理由で捨てた）を数え、値を採れなかった箇所（捨てた、値が無かった）の、ラベルの
後ろ 12 文字の書き方の型を、件数の多い順に上位 20 まで出す（値を採った件数は、結果ごとの件数で
示す）。表と URL の検出器、表示するパスの単位は数えない。

型は、前後の文脈と同じ伏せ方（7.1）で、すべての検出が終わってから作る。伏せてから 12 文字に
切る（切ってから伏せると、切れた値の一部が残るため）。単位の全体を最後まで持たないよう、走査の
時点では、12 文字の窓の前後に SAMPLE_MARGIN 文字の余白を付けた範囲だけを写して持つ。
余白は、窓にかかる値の出現と並びの全体を見るためのもの。余白を超えて続く並びは、写しの端で
並びとして伏せる（Masker.window_pattern）。
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .detectors.label import LabelResult
from .mask import Masker
from .sources import Unit
from .values import Reason

# 型にする、ラベルの後ろの文字数
PATTERN_WIDTH = 12
# 出す型の数
PATTERN_TOP = 20
# 型を作るために、窓の前後に写して持つ文字数
SAMPLE_MARGIN = 64

TAKEN = "taken"
# 表のラベルの欄（CSV の見出しの欄や、ラベルだけの欄。値は表の検出器が見る）
TABLE_LABEL = "table_label"
NO_VALUE = Reason.NO_VALUE.value
# 結果の種類（findings.json のキーと、report.html に並べる順）
DISCARD_REASONS: tuple[str, ...] = tuple(r.value for r in Reason if r is not Reason.NO_VALUE)
OUTCOMES: tuple[str, ...] = (TAKEN, TABLE_LABEL, NO_VALUE, *DISCARD_REASONS)

OUTCOME_LABEL = {
    TAKEN: "値を採った",
    TABLE_LABEL: "表のラベルの欄（値は表の検出器が見る）",
    NO_VALUE: "値が無かった",
    Reason.MENTION.value: "日本語で始まる言及",
    Reason.FOLLOWED.value: "単位の語・助詞が続く",
    Reason.MASKED.value: "伏せ字・空欄",
    Reason.TEMPLATE.value: "ひな形・変数の参照・コードの式",
    Reason.DESCRIPTIVE.value: "説明に使う語",
    Reason.NOT_VALUE.value: "値でない形（メールアドレス・パス・日付・バージョン番号）",
    Reason.IN_URL.value: "URL の中の値",
    Reason.TOO_SHORT.value: "短すぎる",
    Reason.TOO_LONG.value: "長すぎる",
    Reason.SECRET_SHORT.value: "シークレット系のラベルの短い値・数字だけの値",
    Reason.NOT_VALUE_LIKE.value: "空白だけの区切り・is の後ろが値らしくない",
    Reason.GLUED_WEAK.value: "英字に続くラベルで、区切り記号が無いか値が弱い",
}


@dataclass(frozen=True)
class _Sample:
    """ラベルが当たった 1 か所の結果と、型を作るための写し。

    text は単位の一部の写しで、[start, end) が型にする窓。cut_head・cut_tail は、写しの
    先頭・末尾の外にも単位が続いているか。
    """

    outcome: str
    text: str
    start: int
    end: int
    cut_head: bool
    cut_tail: bool


def _outcome(result: LabelResult) -> str:
    if result.hit is not None:
        return TAKEN
    assert result.reason is not None
    return result.reason.value


class LabelStats:
    """ラベルが当たった箇所の結果を集める。"""

    def __init__(self) -> None:
        self._samples: list[_Sample] = []

    def __len__(self) -> int:
        return len(self._samples)

    def add(
        self, unit: Unit, results: list[LabelResult], table_labels: frozenset[int] = frozenset()
    ) -> None:
        """検査の単位のラベルの結果を足す（窓の前後だけを写して持つ）。

        table_labels は、表のラベルの欄に当たる結果の番号（results の中の位置）。値は表の検出器が
        見るので、「値が無かった」でなく TABLE_LABEL として数え、型には入れない。
        """
        text = unit.text
        n = len(text)
        for index, result in enumerate(results):
            outcome = TABLE_LABEL if index in table_labels else _outcome(result)
            start = result.end
            end = min(n, start + PATTERN_WIDTH)
            lo = max(0, start - SAMPLE_MARGIN)
            hi = min(n, end + SAMPLE_MARGIN)
            self._samples.append(
                _Sample(outcome, text[lo:hi], start - lo, end - lo, lo > 0, hi < n)
            )

    def extend(self, other: LabelStats) -> None:
        self._samples.extend(other._samples)

    def summarize(self, masker: Masker) -> StatsSummary:
        """すべての検出が終わった後に、件数と型の上位を作る。

        件数は、値を採った箇所と表のラベルの欄を含めて数える。型は、値を採れなかった箇所だけから
        作る（表のラベルの欄は、値を表の検出器が見るので入れない）。
        """
        outcomes = dict.fromkeys(OUTCOMES, 0)
        by_pattern: dict[str, Counter[str]] = {}
        for sample in self._samples:
            outcomes[sample.outcome] += 1
            if sample.outcome in (TAKEN, TABLE_LABEL):
                continue
            pattern = masker.window_pattern(
                sample.text,
                sample.start,
                sample.end,
                cut_head=sample.cut_head,
                cut_tail=sample.cut_tail,
            )
            by_pattern.setdefault(pattern, Counter())[sample.outcome] += 1
        # 件数の多い順。同じ件数なら型の文字列の順（毎回同じ順にするため）
        ranked = sorted(by_pattern.items(), key=lambda kv: (-kv[1].total(), kv[0]))
        patterns = [
            PatternCount(
                pattern,
                counts.total(),
                {key: counts[key] for key in OUTCOMES if counts[key]},
            )
            for pattern, counts in ranked[:PATTERN_TOP]
        ]
        return StatsSummary(len(self._samples), outcomes, patterns, len(by_pattern))


@dataclass
class PatternCount:
    pattern: str
    count: int
    # 結果の種類ごとの件数（0 件の種類は持たない。並びは OUTCOMES の順）
    outcomes: dict[str, int] = field(default_factory=dict)


@dataclass
class StatsSummary:
    """取りこぼしの集計の結果。

    outcomes は OUTCOMES のすべての種類の件数（0 件を含む。値を採った箇所も含む）。patterns は、
    値を採れなかった箇所の型の上位、pattern_kinds はその型の種類の数。
    """

    total: int
    outcomes: dict[str, int]
    patterns: list[PatternCount]
    pattern_kinds: int

    @property
    def discarded(self) -> int:
        return sum(self.outcomes[key] for key in DISCARD_REASONS)
