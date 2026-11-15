"""漏れの試験（12.2）のうち、ラベルと値の検出器の値。PR 3a の受け入れ基準 4。

ラベルの値を、テキストと CSV の欄とファイル名に埋め、すべての出力（report.html、findings.json を
読み戻した文字列、標準出力、標準エラー）に、値の 4 文字以上の断片が無いことを確かめる。
4 文字未満の値（3 桁の暗証番号）は、値そのものも探す。12 文字より長い「合言葉」の値を埋め、
同じ値を、検出されない書き方で、検出される値の隣にも置く。
"""

from __future__ import annotations

import csv
import json
import random

import pytest
from fakes import FakeFactory, fragments
from test_leak import assert_no_fragments, format_fragments, json_strings, without_run_time

from secret_miner import cli

# 決まった文言に出てこない字（「合言葉」の値の断片が、偶然に文言と一致しないように）
_KANA = "ぬゑゐぢづぴぷぺぽぱびぶべぼぎぐげござじずぜぞ"
# 行番号・桁・件数・バイト数と重ならない 3 桁の数字（下の前提の確認で確かめる）
PIN = "806"

TEMPLATES = [
    "パスワード：{v}",
    "パスワードは{v}です",
    "PW：{v}（半角）",
    "パスワード：「{v}」",
    "**パスワード**：{v}",
    "パスワード（初期）：{v}",
    "PW・・・{v}",
    "【暗証番号】{v}",
    "ID/PW：alice/{v}",
    "DB_PASSWORD={v}",
    '"password": "{v}"',
    "PW {v}",
    "password is {v}",
    "api_key: {v}",
    "Cookie: {v}",
]


def numbers(node) -> list[int | float]:
    if isinstance(node, dict):
        return [n for v in node.values() for n in numbers(v)]
    if isinstance(node, list):
        return [n for v in node for n in numbers(v)]
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return [node]
    return []


def build_dataset(root, f: FakeFactory) -> tuple[list[tuple[str, int]], str]:
    planted: list[tuple[str, int]] = []

    def value() -> str:
        v = f.mixed(14)
        planted.append((v, 0))
        return v

    def hidden() -> str:
        v = f.undetected()
        planted.append((v, 0))
        return v

    rng = random.Random(41)
    phrase = "".join(rng.choice(_KANA) for _ in range(14))
    planted.append((phrase, 0))

    data = root / "data"
    data.mkdir()
    lines = []
    for template in TEMPLATES:
        lines.append(template.format(v=value()) + f" 隣の値 {hidden()}")
    lines.append(f"合言葉：{phrase}")
    # 同じ値を、検出されない書き方で、検出される値の隣に置く（文脈に入る）
    lines.append(f"パスワード：同じ{phrase}　PW：{value()}")
    lines.append(f"暗証番号：{PIN}")
    lines.append(f"メモ {PIN}番の部屋")
    (data / "notes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    with open(data / "accounts.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["サービス", "メモ"])
        for template in TEMPLATES:
            writer.writerow(["svc", template.format(v=value())])
        writer.writerow(["phrase", f"合言葉：「{phrase}」"])
        writer.writerow(["pin", f"暗証番号：{PIN}"])

    # ファイル名の中のラベルの値
    (data / f"memo-PW={value()}.txt").write_text("本文\n", encoding="utf-8")
    return planted, phrase


@pytest.mark.usefixtures("unmasked_reports")
def test_no_label_fragments_in_any_output(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=43)
    planted, phrase = build_dataset(tmp_path, f)

    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 1

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)

    # 試験の前提: ラベルの値を検出している（3 桁の暗証番号と「合言葉」の値を含む）
    rule_ids = {rid for finding in doc["findings"] for rid in finding["rule_ids"]}
    assert {"label-password", "label-secret"} <= rule_ids
    lengths = sorted(finding["length"] for finding in doc["findings"])
    assert 3 in lengths and len(phrase) in lengths
    assert doc["summary"]["findings"] >= 2 * len(TEMPLATES)
    # 試験の前提: 数（行番号、桁、件数、バイト数）が、暗証番号の値を含まない
    assert not any(PIN in str(n) for n in numbers(doc))

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    assert_no_fragments(planted, outputs, format_fragments())
    for name, text in outputs.items():
        # 実行日時の数字（08:06 台など）と偶然に重ならないよう、実行日時を除いてから探す
        assert PIN not in without_run_time(text), name
        assert not (fragments(phrase) & fragments(text)), name


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("opener,closer", [("【", "】"), ("（", "）"), ('"', '"'), ("『", "』")])
def test_wrapped_phrase_and_bare_repeat_are_masked(
    tmp_path, capsys, monkeypatch, where, opener, closer
):
    """包んだ「合言葉」の値は包みを外して伏せ、包みの無い再掲も伏せる。"""
    monkeypatch.chdir(tmp_path)
    rng = random.Random(f"{opener}{where}")
    phrase = "".join(rng.choice(_KANA) for _ in range(14))
    body = f"合言葉：{opener}{phrase}{closer}\n再掲：{phrase}"
    if where == "text":
        (tmp_path / "a.md").write_text(body + "\n", encoding="utf-8")
    else:
        with open(tmp_path / "a.csv", "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["ID", "メモ"], ["alice", body]])

    assert cli.main(["scan", ".", "--out", "out"]) == 0  # 確度「低」だけ
    captured = capsys.readouterr()
    (run_dir,) = list((tmp_path / "out").iterdir())
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)
    (finding,) = doc["findings"]
    assert (finding["confidence"], finding["length"]) == ("low", len(phrase))

    outputs = {
        "report.html": (run_dir / "report.html").read_text(encoding="utf-8"),
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    for name, text in outputs.items():
        assert phrase not in text, name
        assert not (fragments(phrase) & fragments(text)), name
