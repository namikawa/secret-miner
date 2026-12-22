"""漏れの試験（12.2）のうち、URL と表の検出器の値。

URL と表の値を、テキストと CSV の欄とファイル名に埋め、すべての出力（report.html、findings.json を
読み戻した文字列、標準出力、標準エラー）に、値の 4 文字以上の断片が無いことを確かめる。`&amp;pwd=`
の値、許可リストで消した値、出さない設定にした会議のパスコードも含める。消した値は、検出される
値の隣（前後の文脈に入るところ）にも置く。CSV の表の検出の文脈に並ぶ、同じ行の他の欄にも、
検出しない値を置く。
"""

from __future__ import annotations

import csv
import json

import pytest
from fakes import FakeFactory
from test_leak import assert_no_fragments, format_fragments, json_strings

from secret_miner import cli


def build_dataset(root, f: FakeFactory) -> tuple[list[tuple[str, int]], list[str]]:
    planted: list[tuple[str, int]] = []

    def value(n: int = 14) -> str:
        v = f.mixed(n)
        planted.append((v, 0))
        return v

    def hidden() -> str:
        v = f.undetected()
        planted.append((v, 0))
        return v

    # 許可リストに当たる値（`ALW` で始まる）と、会議のパスコード（出さない設定にする）
    allowed = "ALW" + f.mixed(13)
    meeting = f.mixed(32) + ".1"
    planted += [(allowed, 0), (meeting, 0)]
    dropped = [allowed, meeting]

    data = root / "data"
    data.mkdir()
    amp = value()
    in_name = value()
    signature = f.chars("hex", 64)
    planted.append((signature, 0))
    lines = [
        f"DB: postgres://app:{value()}@db.example.com/app 隣の値 {hidden()}",
        f"API: https://api.example.com/v1?token={value()}&x=1 隣の値 {hidden()}",
        f'<a href="https://example.com/login?user=alice&amp;pwd={amp}">ログイン</a>',
        f"[リンク](https://example.com/?pwd={value()}) と {hidden()}",
        f"戻り先: https://example.com/cb#access_token={value()}&state=1 隣の値 {hidden()}",
        f"共有: https://bucket.s3.amazonaws.com/a.pdf?X-Amz-Signature={signature}",
        f"https://example.com/app?session={value(24)}",
        f"定例: https://us02web.zoom.us/j/81234567890?pwd={meeting} PW: {value()}",
        f"許可: PW: {allowed} 隣の値 PW: {value()}",
        f"同じ値: https://example.com/?token={in_name}",
        "",
        "| サービス | ID | PW |",
        "|---|---|---|",
        f"| db | alice | {value()} |",
        f"| パスワード | | {value()} |",
    ]
    (data / "notes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    with open(data / "accounts.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["サービス", "ID", "パスワード（必須）", "パスワード変更日", "メモ"])
        writer.writerow(["db", "alice", value(), hidden(), f"https://example.com/?pwd={value()}"])
        writer.writerow(["パスワード", "", value(), "", f"&amp;pwd={hidden()}"])
        writer.writerow(["web", "bob", allowed, "", f"https://zoom.us/j/1?pwd={meeting}"])
        # 同じ行の他の欄に、検出しない値を置く（表の検出の文脈に、同じ行の欄が並ぶ）。メモの欄の
        # 値は、欄の文脈の 40 文字の端をまたぐ
        writer.writerow(
            ["本番", hidden(), value(), hidden(), "あ" * 33 + f" {hidden()} と {hidden()}"]
        )

    with open(data / "credentials.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["Access key ID", "Secret access key"])
        key_id = f.aws()
        secret = f.chars("base64", 40)
        planted += [(key_id.value, key_id.show_prefix), (secret, 0)]
        writer.writerow([key_id.value, secret])

    # ファイル名とディレクトリ名に、URL と表で検出される値を置く
    (data / f"backup-{in_name}.txt").write_text("本文に値は無い\n", encoding="utf-8")
    table_value = value()
    with open(data / "list.csv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["ID", "PW"], ["carol", table_value]])
    (data / f"dir-{table_value}").mkdir()
    (data / f"dir-{table_value}" / "a.txt").write_text("なし\n", encoding="utf-8")
    # 消した値を、検出のあるファイルの名前に置く（場所の表示に出るパスの中で伏せる）
    (data / f"memo-{allowed}.txt").write_text(f"PW: {value()}\n", encoding="utf-8")
    (data / f"zoom-{meeting}.txt").write_text(f"PW: {value()}\n", encoding="utf-8")
    return planted, dropped


@pytest.mark.usefixtures("unmasked_reports")
def test_no_url_and_table_fragments_in_any_output(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=73)
    planted, dropped = build_dataset(tmp_path, f)
    (tmp_path / "secret-miner.toml").write_text(
        '[detect]\nmeeting_passcode = "ignore"\n[allowlist]\nvalues = ["^ALW"]\n',
        encoding="utf-8",
    )

    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 1

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)

    # 試験の前提: URL と表の検出器が値を拾い、消した値は結果に出ない
    rule_ids = {rid for finding in doc["findings"] for rid in finding["rule_ids"]}
    assert {
        "url-password",
        "url-credential",
        "url-signature",
        "url-ambiguous",
        "table-password",
        "table-secret",
    } <= rule_ids
    assert "meeting-passcode" not in rule_ids
    # 試験の前提: CSV の表の検出の文脈に、同じ行の他の欄が並んでいる
    contexts = [loc["context"] for f in doc["findings"] for loc in f["locations"]]
    assert any(c.startswith("サービス: 本番 / ID: ") for c in contexts)
    lengths = {finding["length"] for finding in doc["findings"]}
    assert all(len(v) not in lengths for v in dropped)

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    assert_no_fragments(planted, outputs, format_fragments())


@pytest.mark.usefixtures("unmasked_reports")
def test_values_found_before_reread_are_masked(tmp_path, capsys, monkeypatch):
    """引用符が崩れた CSV をテキストとして読み直しても、表の列だけで見つけた値は伏せる。"""
    monkeypatch.chdir(tmp_path)
    value = FakeFactory(seed=79).mixed(12)
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / f"backup-{value}.csv").write_text(
        f'ID,PW\nalice,{value}\n"broken\n', encoding="utf-8"
    )
    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 2  # 一部のみ検査

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)
    # 試験の前提: 読み直したファイルの警告がパスとともに出る
    assert doc["files"][0]["status"] == "partial"
    assert "警告: " in captured.err

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    for name, text in outputs.items():
        assert value not in text, name
    assert_no_fragments([(value, 0)], outputs)
