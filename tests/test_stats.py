"""取りこぼしの集計（12.1）。PR 3c の受け入れ基準 2。

ラベルが当たった箇所ごとの結果（値を採った、値が無かった、理由ごとに捨てた）の数と、ラベルの後ろ
12 文字の型の上位 20 が、report.md と findings.json に出て、伏せ字を通っていることを確かめる。
値は試験の実行時に作る。
"""

from __future__ import annotations

import csv
import json
import random

from fakes import DIGITS, LOWER, FakeFactory, fragments
from test_label_leak import PIN
from test_label_leak import build_dataset as build_label_dataset
from test_leak import assert_no_fragments, format_fragments, json_strings

from secret_miner import cli
from secret_miner.detectors import known, label
from secret_miner.mask import PATTERN_MASK, Masker
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Unit
from secret_miner.stats import OUTCOMES, PATTERN_TOP, LabelStats

RULES = load_known_rules()
LABELS = load_labels()

F = FakeFactory(seed=83)
STRONG = F.mixed(14)
WEAK = F.mixed(6, (LOWER, DIGITS))
_KANA = "ぬゑゐぢづぴぷぺぽぱびぶべぼぎぐげござじずぜぞ"


def write(path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def write_csv(path, rows) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(rows)


def label_stats(run) -> dict:
    return run.findings["label_stats"]


def stats_section(report: str) -> str:
    start = report.index("## 取りこぼしの集計")
    end = report.index("## この検査で分からないこと")
    return report[start:end]


# ---------------------------------------------------------------------------
# 数


def test_counts_by_outcome(tmp_path, scan):
    lines = [
        f"パスワード：{STRONG}",  # 値を採った
        f"PW: {WEAK}",  # 値を採った
        "パスワードは別途お送りします",  # 日本語で始まる言及
        "パスワード：8文字以上",  # 単位の語が続く
        "PW: ****",  # 伏せ字
        "DB_PASSWORD=${PASSWORD}",  # ひな形
        "トークン数：1234",  # 値が無かった（「トークン」の後ろに区切りが無い）
        "パスワード",  # 値が無かった
        "API キー：1234567890",  # シークレット系の数字だけの値
        "PW sakura",  # 空白だけの区切りで、値らしくない
    ]
    write(tmp_path / "a.md", "\n".join(lines) + "\n")
    run = scan("a.md")
    stats = label_stats(run)
    assert stats["labels"] == len(lines)
    assert (stats["taken"], stats["no_value"], stats["discarded"]) == (2, 2, 6)
    expected = dict.fromkeys(OUTCOMES, 0)
    expected.update(
        taken=2,
        no_value=2,
        mention=1,
        followed=1,
        masked=1,
        template=1,
        secret_short=1,
        not_value_like=1,
    )
    assert stats["by_outcome"] == expected
    assert list(stats["by_outcome"]) == list(OUTCOMES)
    assert stats["pattern_width"] == 12

    section = stats_section(run.report)
    assert "- ラベルが当たった箇所: 10 件" in section
    assert "- 値を採った: 2 件" in section
    assert "- 値が無かった: 2 件" in section
    assert "- 値を捨てた: 6 件" in section
    assert "  - 日本語で始まる言及: 1 件" in section
    assert "  - ひな形・変数の参照・コードの式: 1 件" in section
    # 0 件の理由は report.md には並べない
    assert "URL の中の値" not in section


def test_table_url_and_path_are_not_counted(tmp_path, scan):
    """表と URL の検出器と、ファイルのパスは数えない。欄の中のラベルは数える。"""
    write_csv(
        tmp_path / "a.csv",
        [
            ["ID", "PW", "メモ"],
            ["alice", STRONG, f"https://example.com/?token={F.mixed(14)}"],
        ],
    )
    (tmp_path / f"memo-PW={F.mixed(12)}.txt").write_text("本文\n", encoding="utf-8")
    run = scan(".")
    rule_ids = {rid for f in run.findings["findings"] for rid in f["rule_ids"]}
    assert {"table-password", "url-credential", "label-password"} <= rule_ids
    stats = label_stats(run)
    # 見出しの欄の「PW」だけ（ラベルの後ろに値が無い）
    assert (stats["labels"], stats["taken"], stats["no_value"]) == (1, 0, 1)
    assert stats["patterns"] == [{"pattern": "", "count": 1, "by_outcome": {"no_value": 1}}]
    assert "| 1 | （後ろに文字なし） | 1 | 値が無かった 1 |" in run.report


def test_no_label_hits(tmp_path, scan):
    write(tmp_path / "a.md", "ラベルの無い文書\n")
    run = scan("a.md")
    stats = label_stats(run)
    assert stats["labels"] == 0 and stats["patterns"] == [] and stats["pattern_kinds"] == 0
    assert "ラベルが当たった箇所はありません。" in stats_section(run.report)


def test_reread_csv_is_counted_once(tmp_path, scan):
    """引用符の崩れた CSV をテキストとして読み直しても、同じ箇所を 2 回数えない。"""
    write(tmp_path / "a.csv", 'ID,メモ\nalice,"abc"def,パスワード：別途\n')
    run = scan("a.csv")
    assert run.code == 2  # 一部のみ検査
    assert label_stats(run)["labels"] == 1


def test_allowlisted_paths_are_not_counted(tmp_path, scan):
    (tmp_path / "samples").mkdir()
    write(tmp_path / "samples" / "a.md", "パスワードは別途お送りします\n")
    write(tmp_path / "b.md", "PW: ****\n")
    write(tmp_path / "secret-miner.toml", '[allowlist]\npaths = ["samples/**"]\n')
    run = scan(".", out_dir=tmp_path / "out")
    stats = label_stats(run)
    assert (stats["labels"], stats["by_outcome"]["masked"]) == (1, 1)


# ---------------------------------------------------------------------------
# 型


def test_patterns_top_20_in_count_order(tmp_path, scan):
    """型は件数の多い順に上位 20 まで。同じ件数なら型の文字列の順。"""
    rng = random.Random(3)
    words = sorted({"".join(rng.choice(_KANA) for _ in range(3)) for _ in range(40)})[:25]
    counts = [1 + (i % 4) for i in range(25)]
    rows = [["ID", "メモ"]]
    for word, count in zip(words, counts, strict=True):
        rows += [["alice", f"パスワード：{word}"]] * count
    write_csv(tmp_path / "a.csv", rows)
    run = scan("a.csv")
    stats = label_stats(run)
    expected = sorted(
        ((f"：{w}", c) for w, c in zip(words, counts, strict=True)), key=lambda x: (-x[1], x[0])
    )[:PATTERN_TOP]
    assert [(p["pattern"], p["count"]) for p in stats["patterns"]] == expected
    assert all(p["by_outcome"] == {"mention": p["count"]} for p in stats["patterns"])
    assert stats["pattern_kinds"] == 25
    assert stats["labels"] == sum(counts)

    section = stats_section(run.report)
    rows_md = [line for line in section.splitlines() if line.startswith("| ") and "型" not in line]
    assert len(rows_md) == PATTERN_TOP
    assert rows_md[0] == f"| 1 | {expected[0][0]} | {expected[0][1]} | 日本語で始まる言及 4 |"
    assert "型は全部で 25 種類。" in section
    # 同じ入力なら、毎回同じ結果になる
    again = scan("a.csv")
    assert label_stats(again) == stats


def test_patterns_mask_values_and_runs(tmp_path, scan):
    """型は、検出した値と ASCII の並びを伏せてから 12 文字に切る。日本語・記号・改行は残す。"""
    lines = [
        f"パスワード：{WEAK}です。",
        "パスワード：別途 abc123 で送ります",
        "PW:\t****",
        "パスワード",
        "　次の行",
    ]
    write(tmp_path / "a.md", "\n".join(lines))
    run = scan("a.md")
    patterns = {p["pattern"]: p["by_outcome"] for p in label_stats(run)["patterns"]}
    assert patterns == {
        f"：{PATTERN_MASK}です。⏎パ": {"taken": 1},
        f"：別途 {PATTERN_MASK} で": {"mention": 1},
        f":⇥{PATTERN_MASK}⏎パスワード": {"masked": 1},
        "⏎　次の行": {"no_value": 1},
    }
    assert f"| ：別途␣{PATTERN_MASK}␣で | 1 | 日本語で始まる言及 1 |" in run.report
    assert WEAK not in json.dumps(run.findings, ensure_ascii=False) + run.report


def test_window_is_cut_after_masking():
    """12 文字の窓の端で切れる値も、伏せてから切るので、値の一部が残らない。"""
    long_value = F.mixed(30)
    text = f"パスワード：{long_value}"
    unit = Unit(text, "x.md", "text")
    stats = LabelStats()
    results = label.scan(unit, LABELS)
    stats.add(unit, results)
    masker = Masker([r.hit for r in results if r.hit], LABELS.all_words)
    summary = stats.summarize(masker)
    assert [p.pattern for p in summary.patterns] == [f"：{PATTERN_MASK}"]
    # 検出していない並びも、窓の外まで続くものは全体を見てから伏せる
    masker = Masker([], LABELS.all_words)
    assert stats.summarize(masker).patterns[0].pattern == f"：{PATTERN_MASK}"


def test_long_run_beyond_the_sample_is_masked():
    """窓の前後の写しを超えて続く並びは、写しの端で並びとして伏せる（ラベルの語の例外をかけない）。"""
    value = F.chars("base64", 1000)
    text = f"aws_session_token={value}"
    unit = Unit(text, "x.md", "text")
    stats = LabelStats()
    results = label.scan(unit, LABELS)
    assert [r.hit is not None for r in results] == [True]
    stats.add(unit, results)
    summary = stats.summarize(Masker([], LABELS.all_words))
    assert [p.pattern for p in summary.patterns] == [PATTERN_MASK]


def test_masker_window_pattern_keeps_label_words_and_short_symbols():
    gh = F.github()
    unit = Unit(f"x {gh.value}", "x.md", "text")
    masker = Masker(known.detect(unit, RULES), LABELS.all_words)
    text = '{"password": "' + gh.value + '", "id": 1}'
    start = text.index('"password"') + len('"password')
    pattern = masker.window_pattern(text, start, start + 12, cut_head=False, cut_tail=False)
    assert pattern == f'": "{PATTERN_MASK}'
    # 検出していない値は、前後の記号ごと並びとして伏せる
    text = '{"password": "abcdef", "id": 1}'
    pattern = masker.window_pattern(text, start, start + 12, cut_head=False, cut_tail=False)
    assert pattern == f'": {PATTERN_MASK}'


# ---------------------------------------------------------------------------
# 漏れ


def _stat_strings(doc: dict) -> str:
    return "\0".join(json_strings(doc["label_stats"]))


def test_no_fragments_in_patterns(tmp_path, capsys, monkeypatch):
    """型に、検出した値の 4 文字以上の断片も、窓の端で切れた値の一部も残らない。

    12 文字より長い「合言葉」の値と、同じ値を検出されない書き方で置いた行、3 桁の暗証番号を含む
    （test_label_leak の合成のデータ）。
    """
    monkeypatch.chdir(tmp_path)
    planted, phrase = build_label_dataset(tmp_path, FakeFactory(seed=89))
    assert len(phrase) > 12
    # 窓の端で切れる長い値（窓の 12 文字より長い）を、ラベルの直後に置く
    cut = F.mixed(24)
    planted.append((cut, 0))
    with open(tmp_path / "data" / "notes.md", "a", encoding="utf-8") as fh:
        fh.write(f"パスワード：{cut}\n合言葉：{phrase}\n")

    assert cli.main(["scan", "data", "--out", "out"]) == 1
    captured = capsys.readouterr()
    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)

    patterns = [p["pattern"] for p in doc["label_stats"]["patterns"]]
    # 試験の前提: 値を伏せた型と、「合言葉」の値の再掲を伏せた型が、上位に出ている
    assert f"：{PATTERN_MASK}" in patterns
    assert doc["label_stats"]["taken"] >= 30

    outputs = {
        "label_stats": _stat_strings(doc),
        "report.md(集計)": stats_section(report),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    assert_no_fragments(planted, outputs, format_fragments())
    for name, text in outputs.items():
        assert PIN not in text, name
        assert not (fragments(phrase) & fragments(text)), name
        assert not (fragments(cut) & fragments(text)), name


def test_phrase_repeated_without_label_is_masked_in_pattern(tmp_path, scan):
    """「合言葉」の値を、検出されない書き方で別の行に置いても、型では伏せる。"""
    phrase = "".join(random.Random(7).choice(_KANA) for _ in range(14))
    write(tmp_path / "a.md", f"合言葉：{phrase}\nパスワード：同じ{phrase}\n")
    run = scan("a.md")
    patterns = {p["pattern"] for p in label_stats(run)["patterns"]}
    # 14 文字の値は、窓（12 文字）の端で切れる
    assert patterns == {f"：{PATTERN_MASK}", f"：同じ{PATTERN_MASK}"}
    text = json.dumps(run.findings, ensure_ascii=False) + run.report
    assert not (fragments(phrase) & fragments(text))
