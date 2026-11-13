"""レポートの文字列、伏せ字、権限。受け入れ基準 7・9。"""

from __future__ import annotations

import os
import re
import stat

import pytest
from fakes import FakeFactory

from secret_miner.detectors import known
from secret_miner.mask import Masker, mask_value
from secret_miner.report import md_escape
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Location, Unit

RULES = load_known_rules()
LABELS = load_labels()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def unescaped_pipes(line: str) -> int:
    return len(re.findall(r"(?<!\\)\|", line))


def test_markdown_table_survives_pipes_backticks_and_tags(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "a|b`<i>.md",
        f"表 | 列 ` 記号 <i 名 </b> 本文 ** {gh.value} ** ~ & [x] <script>\n",
    )
    run = scan(".")
    rows = [line for line in run.report.splitlines() if line.startswith("| #")]
    assert len(rows) == 1
    # 6 列の表: 区切りの | は 7 個だけ
    assert unescaped_pipes(rows[0]) == 7
    assert not re.search(r"(?<!\\)[<>`]", rows[0])
    for line in run.report.splitlines():
        if line.startswith(("| ", "- ", "  - ")):
            assert not re.search(r"(?<!\\)<", line), line
    assert "\\| 列 \\` 記号 \\<i 名" in rows[0]


def test_md_escape():
    text = "a|b`c<script>alert(1)</script>*_[x]~&\\\nnext"
    escaped = md_escape(text)
    assert "\n" not in escaped
    assert escaped == ("a\\|b\\`c\\<script\\>alert(1)\\</script\\>\\*\\_\\[x\\]\\~\\&\\\\⏎next")


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
def test_permissions(tmp_path, scan, umask):
    write(tmp_path / "a.txt", "x")
    old = os.umask(umask)
    try:
        run = scan("a.txt")
    finally:
        os.umask(old)
    assert stat.S_IMODE(run.run_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o700
    for name in ("report.md", "findings.json"):
        assert stat.S_IMODE((run.run_dir / name).stat().st_mode) == 0o600


def test_run_dir_names_do_not_collide(tmp_path, scan):
    write(tmp_path / "a.txt", "x")
    names = {scan("a.txt").run_dir.name for _ in range(3)}
    assert len(names) == 3
    assert all(re.fullmatch(r"\d{8}-\d{6}(-\d+)?", n) for n in names)


def test_findings_json_fields(tmp_path, scan):
    f = FakeFactory()
    gh, bearer = f.github(), f.bearer()
    write(tmp_path / "a.txt", f"キーは{gh.value}です\n{bearer.text}\n")
    write(tmp_path / "b.txt", f"同じ値 {gh.value}\n")
    run = scan(".")
    doc = run.findings
    assert doc["exit_code"] == 1
    assert doc["summary"]["findings"] == 2
    first, second = doc["findings"]
    assert first["id"] == "#1" and second["id"] == "#2"
    gh_finding = next(x for x in doc["findings"] if "github-token" in x["rule_ids"])
    assert gh_finding["masked_value"] == "ghp_…（40 文字）"
    assert gh_finding["confidence"] == "high"
    assert [loc["path"] for loc in gh_finding["locations"]] == ["./a.txt", "./b.txt"]
    loc = gh_finding["locations"][0]
    assert (loc["line"], loc["column"]) == (1, 4)
    assert loc["context"].startswith("キーはghp_…（40 文字）です⏎")
    bearer_finding = next(x for x in doc["findings"] if "authorization-header" in x["rule_ids"])
    assert re.fullmatch(r"•••（40 文字・英大／英小／数字）", bearer_finding["masked_value"])
    text = (run.run_dir / "findings.json").read_text(encoding="utf-8")
    assert "hash" not in text and "sha" not in text.lower()


def test_mask_value():
    assert mask_value("abcdefgh", 3) == "abc…（8 文字）"
    assert mask_value("Ab1!", 0) == "•••（4 文字・英大／英小／数字／記号）"


def _context(text: str) -> str:
    unit = Unit(text, "x.txt", "text")
    hits = known.detect(unit, RULES)
    masker = Masker(hits, LABELS.all_words)
    return masker.context(unit, hits[0])


def test_context_masks_ascii_runs_but_keeps_labels_and_japanese():
    f = FakeFactory()
    gh = f.github()
    other = f.undetected()
    ctx = _context(f"ログイン情報 ID：alice01 token={gh.value} PW:{other} です")
    # 全角の「：」は区切り。ラベルの語は残し、値らしい並びは伏せる
    assert ctx == "ログイン情報 ID：•••（7 文字） token=ghp_…（40 文字） •••（17 文字） です"


def test_context_masks_fullwidth_values():
    f = FakeFactory()
    gh = f.github()
    ctx = _context(f"キーは{gh.value}、ＰＷ：Ａｂｃ１２３です")
    assert "ＰＷ：•••（6 文字）です" in ctx


def test_context_is_cut_after_masking():
    f = FakeFactory()
    gh = f.github()
    long_run = f.undetected() * 5  # 窓の端をまたぐ長い並び
    ctx = _context(long_run + "\u3000" + "あ" * 30 + gh.value + "い" * 50)
    assert ctx.startswith("…•••（70 文字）")
    assert ctx.endswith("…")


def test_context_masks_other_occurrences_of_detected_values():
    f = FakeFactory()
    gh = f.github()
    ctx = _context(f"{gh.value}\u3000前に書いた値は {gh.value[4:]} の部分")
    assert gh.value[4:] not in ctx


def test_column_name_rules(tmp_path, scan):
    f = FakeFactory()
    gh = f.github()
    write(
        tmp_path / "a.csv",
        "ID,パスワード2,token_value,パスワード（共通）,x"
        + "y" * 40
        + "\n"
        + ",".join([gh.value] * 5)
        + "\n",
    )
    run = scan("a.csv")
    (finding,) = run.findings["findings"]
    names = [loc["column_name"] for loc in finding["locations"]]
    assert names == ["ID", None, "token_value", "パスワード（共通）", None]


def test_location_display_formats():
    from secret_miner.report import format_location

    masker = Masker([], LABELS.all_words)
    csv_loc = Location(
        path="export/chat-1.csv",
        kind="csv",
        row=1235,
        column_index=3,
        column_name="text",
        char=567,
        start_line=5678,
    )
    assert format_location(csv_loc, masker) == (
        "export/chat-1.csv  1,235 行目・text 列・567 文字目（ファイルの 5,678 行目から）"
    )
    text_loc = Location(path="docs/ops/accounts.md", kind="text", line=33, column=12)
    assert format_location(text_loc, masker) == "docs/ops/accounts.md  33 行目・12 桁目"


def test_context_masks_symbol_only_values_next_to_labels():
    gh = FakeFactory().github()
    ctx = _context(f"PW:!@#$%^&* と {gh.value}")
    assert ctx == "PW•••（9 文字） と ghp_…（40 文字）"


def test_context_masks_symbols_glued_to_a_value():
    gh = FakeFactory().github()
    ctx = _context(f"キーは {gh.value}@#$%^ です")
    assert ctx == "キーは ghp_…（40 文字）•••（5 文字） です"


def test_context_keeps_label_word_and_short_symbols():
    gh = FakeFactory().github()
    ctx = _context(f'{{"password": "{gh.value}", "id": 1}}')
    assert ctx.startswith('{"password": "ghp_…（40 文字）",')


def test_prefix_is_hidden_when_it_contains_a_detected_value(tmp_path, scan):
    stripe = FakeFactory().stripe()
    write(tmp_path / "d" / "a.txt", "Authorization: " + "Bearer sk_" + "live_\n")
    write(tmp_path / "d" / f"{stripe.value}.txt", "なし\n")
    run = scan("d")
    outputs = [run.report, (run.run_dir / "findings.json").read_text(encoding="utf-8")]
    outputs += [run.stdout, run.stderr]
    for text in outputs:
        assert "sk_" + "live_" not in text
        assert stripe.value[8:12] not in text
    assert "•••（32 文字・英大／英小／数字／記号）" in run.report


def test_rule_id_equal_to_a_detected_value_is_masked(tmp_path, scan):
    write(tmp_path / "a.txt", "Authorization: " + "Bearer authorization-header\n")
    run = scan("a.txt")
    assert run.code == 1
    raw_json = (run.run_dir / "findings.json").read_text(encoding="utf-8")
    for text in (run.report, raw_json, run.stdout, run.stderr):
        assert "authorization-header" not in text
