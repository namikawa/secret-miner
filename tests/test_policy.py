"""会議のパスコードの設定と許可リスト（6.8・9 章）。PR 3b の受け入れ基準 4。

まとめた後に、会議のパスコードを「低」のままにし（設定で出さないとしたときは消し）、許可リストの
値とパスに当たる検出を消す。消した値も、出力では伏せる。
"""

from __future__ import annotations

import json

import pytest
from fakes import FakeFactory, fragments

from secret_miner.cli import ConfigError, parse_config
from secret_miner.detectors import Hit
from secret_miner.detectors.url import MEETING_RULE
from secret_miner.filters import Policy, apply_policy, merge_hits
from secret_miner.rules import Rule
from secret_miner.sources import Unit

F = FakeFactory(seed=71)
ZOOM = F.mixed(32) + ".1"
STRONG = F.mixed(12)
MEETING_URL = f"https://us02web.zoom.us/j/81234567890?pwd={ZOOM}"


def write(path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def summary(run) -> list[tuple[str, list[str]]]:
    return sorted((f["confidence"], f["rule_ids"]) for f in run.findings["findings"])


# ---------------------------------------------------------------------------
# 会議のパスコード


def test_meeting_passcode_reported_low_by_default(tmp_path, scan):
    write(tmp_path / "a.md", f"定例: {MEETING_URL}\nPW: {STRONG}\n")
    run = scan("a.md")
    assert summary(run) == [("high", ["label-password"]), ("low", ["meeting-passcode"])]


def test_meeting_passcode_report_explicitly(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", '[detect]\nmeeting_passcode = "report"\n')
    write(tmp_path / "a.md", f"定例: {MEETING_URL}\n")
    run = scan("a.md")
    assert summary(run) == [("low", ["meeting-passcode"])]


def test_meeting_passcode_ignored(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", '[detect]\nmeeting_passcode = "ignore"\n')
    # 会議のホストでない URL の `pwd=` は、会議のパスコードではないので残る
    write(
        tmp_path / "a.md",
        f"定例: {MEETING_URL}\nログイン: https://example.com/?pwd={STRONG}\n",
    )
    run = scan("a.md")
    assert run.code == 1
    assert summary(run) == [("high", ["url-credential"])]
    # 消した値も、出力では伏せる（同じ値を、検出される値の隣の文脈に置く）
    write(tmp_path / "b.md", f"PW: {STRONG} {ZOOM}\n")
    run = scan("a.md", "b.md")
    outputs = run.report + run.stdout + run.stderr + json.dumps(run.findings, ensure_ascii=False)
    assert not fragments(ZOOM[:32]) & fragments(outputs)


def test_meeting_passcode_stays_low_after_merge():
    """同じ位置をほかの規則が高い確度で拾っても、会議のパスコードは「低」のまま。"""
    unit = Unit(f"x {ZOOM} y", "x.txt", "text")
    start = unit.text.index(ZOOM)
    other = Rule("other", "other", "other", "high", (), MEETING_RULE.pattern, 0, 0)
    found = [
        Hit(unit, start, start + len(ZOOM), other, "high", ["other"]),
        Hit(unit, start, start + len(ZOOM), MEETING_RULE, "low", [MEETING_RULE.id]),
    ]
    (hit,) = apply_policy(found, merge_hits(found), Policy())
    assert (hit.confidence, hit.rule.id, hit.rule_ids) == (
        "low",
        MEETING_RULE.id,
        ["other", MEETING_RULE.id],
    )
    assert apply_policy(found, merge_hits(found), Policy(meeting_passcode="ignore")) == []


# ---------------------------------------------------------------------------
# 許可リスト


def test_allowlist_values(tmp_path, scan):
    token = F.github()
    allowed = "PRJ-" + F.mixed(10)
    write(
        tmp_path / "secret-miner.toml",
        '[allowlist]\nvalues = ["^PRJ-", "^' + token.value[:8] + '"]\n',
    )
    write(
        tmp_path / "a.md",
        f"PW: {allowed}\ntoken: {token.value}\nhttps://example.com/?token={allowed}\n"
        f"API キー：{STRONG}\n",
    )
    run = scan("a.md")
    assert summary(run) == [("high", ["label-secret"])]
    # 許可リストで消した値も、出力では伏せる
    outputs = run.report + json.dumps(run.findings, ensure_ascii=False)
    assert allowed not in outputs and token.value[4:] not in outputs


def test_allowlist_values_match_halfwidth(tmp_path, scan):
    """許可リストの正規表現は、全角の英数字・記号を半角にした値に照らす。"""
    write(tmp_path / "secret-miner.toml", '[allowlist]\nvalues = ["^PRJ-[0-9]+$"]\n')
    write(tmp_path / "a.md", "PW：ＰＲＪ－１２３４５\n")
    assert scan("a.md").findings["findings"] == []


def test_allowlist_values_use_search_and_ascii(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", '[allowlist]\nvalues = ["\\\\w-sample$"]\n')
    write(tmp_path / "a.md", f"PW: {STRONG}-sample\nPW: {STRONG}\n")
    run = scan("a.md")
    assert run.findings["summary"]["findings"] == 1


def test_allowlist_paths(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", '[allowlist]\npaths = ["samples/**", "*.example.md"]\n')
    write(tmp_path / "data" / "samples" / f"PW={STRONG}.md", f"PW: {STRONG}\n")
    write(tmp_path / "data" / "a.example.md", f"PW: {STRONG}\n")
    other = F.mixed(14)
    write(tmp_path / "data" / "notes.md", f"PW: {other}\n")
    run = scan("data")
    (finding,) = run.findings["findings"]
    assert finding["locations"][0]["path"] == "data/notes.md"
    # 許可リストのパスで消した値も、出力では伏せる
    assert STRONG not in run.report


def test_allowlist_paths_for_csv(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", '[allowlist]\npaths = ["fixtures/*.csv"]\n')
    write(tmp_path / "in" / "fixtures" / "accounts.csv", f"ID,PW\nalice,{STRONG}\n")
    run = scan("in")
    assert run.code == 0
    assert run.findings["findings"] == []


# ---------------------------------------------------------------------------
# 設定の読み込み


def test_parse_policy():
    config = parse_config(
        {
            "detect": {"meeting_passcode": "ignore"},
            "allowlist": {"values": ["^PRJ-[0-9]+$"], "paths": ["samples/**"]},
        }
    )
    policy = config.policy
    assert policy.meeting_passcode == "ignore"
    assert policy.allowed_value("PRJ-123") and not policy.allowed_value("xPRJ-123")
    assert [p.fullmatch("samples/a/b.txt") is not None for p in policy.allow_paths] == [True]
    assert parse_config({}).policy == Policy()


@pytest.mark.parametrize(
    "doc,message",
    [
        ({"detect": {"meeting_passcode": "drop"}}, "detect.meeting_passcode"),
        ({"detect": {"meeting_passcode": True}}, "detect.meeting_passcode"),
        ({"detect": {"x": 1}}, "設定の [detect] の中に使えないキーがあります"),
        ({"detect": "report"}, "設定の値が正しくありません（表）: detect"),
        ({"allowlist": {"values": "^x"}}, "allowlist.values"),
        ({"allowlist": {"values": [""]}}, "allowlist.values"),
        ({"allowlist": {"values": [1]}}, "allowlist.values"),
        ({"allowlist": {"values": ["("]}}, "設定の正規表現を読めません: allowlist.values"),
        ({"allowlist": {"values": ["x{99999999999}"]}}, "設定の正規表現を読めません"),
        ({"allowlist": {"values": ["\\z"]}}, "Python で意味が変わる記法があります"),
        ({"allowlist": {"paths": [1]}}, "allowlist.paths"),
        ({"allowlist": {"x": []}}, "設定の [allowlist] の中に使えないキーがあります"),
    ],
)
def test_policy_config_errors(doc, message):
    with pytest.raises(ConfigError) as info:
        parse_config(doc)
    assert message in str(info.value)


def test_allowlist_paths_apply_to_files_given_directly(tmp_path, scan):
    """`exclude` と違い、引数で直接指定したファイルにもかける。"""
    write(tmp_path / "secret-miner.toml", '[allowlist]\npaths = ["samples/**"]\n')
    write(tmp_path / "samples" / "a.md", f"PW: {STRONG}\n")
    run = scan("samples/a.md")
    assert run.code == 0
    assert run.findings["findings"] == []
