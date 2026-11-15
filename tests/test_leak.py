"""漏れの試験（12.2）。受け入れ基準 6。

合成のデータにかけた後、すべての出力（report.html、findings.json を読み戻した文字列、
標準出力、標準エラー）から、埋めた値の、見せてよい接頭辞を除く 4 文字以上の断片を探し、
0 件であることを確かめる。4 文字の断片が無ければ、それより長い断片も無い。形式の決まった
部分（`webhooks/` など、試験用の値の型の文字どおりの部分）の断片は、秘密ではないので除く。
実行日時（出力先のディレクトリの名前と、レポートの実行日時）は、このツールが作る文字列で
入力から来ないので、探す前に除く（実行した時刻によって、埋めた値の断片と偶然に重なるため）。
"""

from __future__ import annotations

import csv
import json
import re

import pytest
from fakes import Fake, FakeFactory, fragments, fullwidth
from html_helpers import html_text

from secret_miner import cli
from secret_miner.rules import load_known_rules, load_labels, load_user_rules, parse_example


def json_strings(node) -> list[str]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (k, *json_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in json_strings(v)]
    return [str(node)]


def secret_part(value: str, show_prefix: int) -> str:
    return value[show_prefix:]


def format_fragments() -> set[str]:
    """形式の決まった部分（試験用の値の型の、文字の種類の指定でない部分）の断片。

    `webhooks/`、`&token=`、`_pat_` のような形式の決まった部分は秘密ではなく、規則の種類の名前や
    ほかの値の見せてよい接頭辞として出力に現れうるので、探す断片から除く。
    """
    out: set[str] = set()
    for rule in load_known_rules():
        for part in parse_example(rule.example):
            if isinstance(part, str):
                out |= fragments(part)
    out |= fragments("github" + "_pat_")
    return out


# 出力先のディレクトリの名前（20261116-002324、同じ秒なら -2 など）と、
# レポートの実行日時（2026-11-16 00:23:24、JSON は 2026-11-16T00:23:24）
_RUN_TIME = re.compile(r"\d{8}-\d{6}(?:-\d+)?|\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")


def without_run_time(text: str) -> str:
    return _RUN_TIME.sub("", text)


def assert_no_fragments(
    planted: list[tuple[str, int]], outputs: dict[str, str], ignore: set[str] = frozenset()
) -> None:
    outputs = {name: without_run_time(text) for name, text in outputs.items()}
    for name, text in list(outputs.items()):
        if text.startswith("<!doctype html>"):
            outputs[name + "(text)"] = html_text(text)
    leaks = []
    for value, prefix in planted:
        part = secret_part(value, prefix)
        assert len(part) >= 4
        # 見せてよい接頭辞にも含まれる断片（秘密鍵の「-----」など）と、
        # 形式の決まった部分の断片は除く
        targets = {
            frag for frag in fragments(part) if frag not in value[:prefix] and frag not in ignore
        }
        assert targets
        for name, text in outputs.items():
            found = targets & fragments(text)
            if found:
                leaks.append((name, sorted(found)[:3]))
    assert leaks == []


def test_run_time_is_not_taken_as_a_fragment():
    """実行日時の数字が、埋めた値の断片と重なっても漏れとみなさない。本物の漏れは見逃さない。"""
    f = FakeFactory(seed=12)
    head, tail = f.mixed(6), f.mixed(6)
    planted = [(head + "2324" + tail, 0)]
    times = {
        "stdout": "レポート: out/20261116-002324-2/report.html",
        "report.html": "<!doctype html><title>2026-11-16 00:23:24</title>",
        "findings.json": '{"started_at": "2026-11-16T00:23:24"}',
    }
    assert_no_fragments(planted, times)
    with pytest.raises(AssertionError):
        assert_no_fragments(planted, {"stdout": f"レポート: out/20261116-002324/{head}.html"})


def build_dataset(root, f: FakeFactory) -> list[tuple[str, int]]:
    """合成のデータを作り、埋めた値と見せてよい接頭辞の長さの一覧を返す。"""
    planted: list[tuple[str, int]] = []

    def plant(fake: Fake) -> Fake:
        planted.append((fake.value, fake.show_prefix))
        return fake

    def hidden() -> str:
        value = f.undetected()
        planted.append((value, 0))
        return value

    data = root / "data"
    data.mkdir()

    # テキスト: PR 1 の代表 12 種を、前後が日本語・全角・JSON の文字列の中に置き、
    # 隣に検出されない値を置く
    lines = []
    for fake in f.all_rules():
        plant(fake)
        lines.append(f"設定のキーは{fake.text}です。隣の値 {hidden()} と、{hidden()}")
        lines.append(f"{hidden()},{fake.text}/{hidden()}")
    for fake in (f.github(), f.stripe(), f.jwt()):
        plant(fake)
        wide = fullwidth(fake.text)
        planted.append((wide, fake.show_prefix))
        lines.append(f"全角のキーは{wide}です（{fullwidth(hidden())}）")
    # 記号だけの値: ラベルの直後と、検出される値の直後（空白なし）
    symbols, glued = "!@#$%^&*", "@#$%^"
    planted += [(symbols, 0), (glued, 0)]
    near = plant(f.gitlab())
    lines.append(f"PW:{symbols} と {near.text}{glued} です")
    pem = plant(f.private_key(json_escaped=True))
    jwt = plant(f.jwt())
    lines.append(
        json.dumps(
            {"private_key": pem.value, "token": jwt.text, "memo": hidden()}, ensure_ascii=False
        )
    )
    (data / "notes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # すべての規則の値（試験用の値の型から作る）を、テキストと CSV の欄に置く
    rule_lines = []
    rule_rows = []
    for rule in load_known_rules():
        in_text, in_csv = plant(f.for_rule(rule)), plant(f.for_rule(rule))
        rule_lines.append(f"{rule.name}は{in_text.text}です。隣の値 {hidden()}")
        rule_lines.append("")
        rule_rows.append([rule.id, f"設定：{in_csv.text}", hidden()])
    (data / "rules.md").write_text("\n".join(rule_lines) + "\n", encoding="utf-8")
    with open(data / "rules.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["規則", "メモ", "ID"])
        writer.writerows(rule_rows)

    # 見出しの無い CSV: 1 行目に検出されない値と検出される値
    stripe, google = plant(f.stripe()), plant(f.google())
    with open(data / "raw.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([hidden(), stripe.value, hidden()])
        writer.writerow(["foo", f"{google.value} {hidden()}", "bar"])

    # 見出しのある CSV（改行を含む欄）
    slack, gitlab = plant(f.slack_token()), plant(f.gitlab())
    with open(data / "accounts.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["サービス", "ID", "パスワード", "メモ"])
        writer.writerow(["chat", hidden(), slack.value, f"1行目\n{hidden()}\n{gitlab.text}"])

    # ファイル名に検出される値を置く
    name_token = plant(f.github())
    (data / f"{name_token.value}.txt").write_text("本文に値は無い\n", encoding="utf-8")
    dir_token = plant(f.stripe())
    (data / dir_token.value).mkdir()
    (data / dir_token.value / "a.txt").write_text("なし\n", encoding="utf-8")

    # 警告の経路: 一部のみ検査（壊れた UTF-8）、引用符の崩れ、バイナリ、上限超え、列の数
    broken_name = plant(f.google())
    broken_body = plant(f.anthropic())
    (data / f"broken-{broken_name.value}.log").write_bytes(
        ("日本語の文章です。" * 120).encode() + b"\xff" + f"値 {broken_body.text}\n".encode()
    )
    quote_name = plant(f.gitlab())
    quote_body = plant(f.openai())
    (data / f"q-{quote_name.value}.csv").write_text(
        f'ID,メモ\n{hidden()},"abc"def,{quote_body.text}\n', encoding="utf-8"
    )
    bin_name = plant(f.slack_token())
    (data / f"{bin_name.value}.bin").write_bytes(b"\x00\x01" + f.github().value.encode())
    big_name = plant(f.github())
    (data / f"big-{big_name.value}.txt").write_text("あ" * 6000, encoding="utf-8")
    cols_name = plant(f.stripe())
    (data / f"cols-{cols_name.value}.csv").write_text(
        f"ID,パスワード,メモ\nalice\nbob,{hidden()},x\n", encoding="utf-8"
    )
    return planted


@pytest.mark.usefixtures("unmasked_reports")
def test_no_fragments_in_any_output(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=7)
    planted = build_dataset(tmp_path, f)
    (tmp_path / "secret-miner.toml").write_text("[scan]\nmax_text_mb = 0.015\n", encoding="utf-8")

    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 2  # 一部のみ検査・未検査がある

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    doc = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))

    # 試験の前提: 警告の経路を通っている
    statuses = sorted(entry["status"] for entry in doc["files"])
    assert statuses == ["excluded", "partial", "partial", "unscanned"]
    assert doc["warnings"]
    assert "警告: " in captured.err
    assert doc["summary"]["findings"] >= 20 + 2 * len(load_known_rules())

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": (run_dir / "findings.json").read_text(encoding="utf-8"),
        "stdout": captured.out,
        "stderr": captured.err,
    }
    assert_no_fragments(planted, outputs, format_fragments())


@pytest.mark.usefixtures("unmasked_reports")
def test_no_fragments_in_error_paths(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=11)
    token = f.github()
    other = f.undetected()
    (tmp_path / "a.txt").write_text(token.value, encoding="utf-8")
    runs = [
        ["scan", "a.txt", "--fail-on", token.value],
        ["scan", "a.txt", f"--{other}"],
        ["scan", f"{token.value}.txt"],
        ["scan", "a.txt", "--config", f"{other}.toml"],
        [other],
    ]
    for argv in runs:
        assert cli.main(argv) == 2
    (tmp_path / "secret-miner.toml").write_text(
        f'[output]\nfail_on = "{token.value}"\n[scan]\nexclude = "{other}"\n',
        encoding="utf-8",
    )
    assert cli.main(["scan", "a.txt"]) == 2
    (tmp_path / "secret-miner.toml").write_text(
        f"[scan]\n{token.value} = 1\n[{other}]\nx = 1\n", encoding="utf-8"
    )
    assert cli.main(["scan", "a.txt"]) == 2
    captured = capsys.readouterr()
    assert_no_fragments(
        [(token.value, token.show_prefix), (other, 0)],
        {"stdout": captured.out, "stderr": captured.err},
    )


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("where", ["file", "dir"])
def test_contained_value_elsewhere_is_masked(tmp_path, capsys, monkeypatch, where):
    """他の検出に含まれて 1 件にまとめた値（URL の中の API キー）も、別の場所では伏せる。

    API キーをファイル名かディレクトリ名に入れる。名前の中では直前が `_` なので、API キーは
    単独では検出されない。本文の Google Chat の Webhook の URL の中で検出した値として伏せる。
    """
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=17)
    key = f.google().value
    url = (
        "https://chat."
        + "googleapis.com/v1/spaces/"
        + f.chars("base64url", 11)
        + "/messages?key="
        + key
        + "&token="
        + f.chars("base64url", 43)
    )
    body = f"通知先: {url}\n"
    if where == "file":
        (tmp_path / f"backup_{key}.txt").write_text(body, encoding="utf-8")
    else:
        (tmp_path / f"backup_{key}").mkdir()
        (tmp_path / f"backup_{key}" / "a.txt").write_text(body, encoding="utf-8")

    code = cli.main(["scan", ".", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 1

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    raw_json = (run_dir / "findings.json").read_text(encoding="utf-8")
    doc = json.loads(raw_json)

    # 試験の前提: URL の 1 件にまとまり、根拠に API キーの規則と、URL の中のクエリの規則が載る
    (finding,) = doc["findings"]
    assert finding["rule_ids"] == [
        "google-chat-webhook-url",
        "google-api-key",
        "url-ambiguous",
        "url-credential",
    ]
    # パスの中の API キーは、見せてよい接頭辞と長さの伏せ字になる
    (location,) = finding["locations"]
    assert f"backup_{key[:4]}…（{len(key)} 文字）" in location["path"]

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": raw_json,
        "stdout": captured.out,
        "stderr": captured.err,
    }
    for name, text in outputs.items():
        assert key not in text, name
    assert_no_fragments([(key, 4), (url, 27)], outputs, format_fragments())


# 利用者の規則ファイル（9 章）の規則。実在のサービスの形式ではない、試験用の形式
USER_RULES = """
[[rules]]
id = "acme-token"
name = "ACME のトークン"
kind = "業務のサービス"
confidence = "high"
keywords = ["acme_"]
regex = '''\\bacme_[A-Za-z0-9]{32}(?![A-Za-z0-9])'''
group = 0
show_prefix = 5
source = "secret-miner"
source_version = "-"
example = "acme_{alnum:32}"

[[rules]]
id = "orbit-pass"
name = "Orbit のパスコード"
kind = "業務のサービス"
confidence = "medium"
keywords = ["orbit-pass="]
regex = '''orbit-pass=([A-Za-z0-9]{20})(?![A-Za-z0-9])'''
group = 1
show_prefix = 0
source = "secret-miner"
source_version = "-"
example = "orbit-pass={alnum:20}"

[password]
words = ["vaultcode", "合鍵"]

[id]
words = ["担当者コード"]
"""


@pytest.mark.usefixtures("unmasked_reports")
def test_no_fragments_with_user_rules(tmp_path, capsys, monkeypatch):
    """利用者の規則で検出した値も、すべての出力に断片を残さない（PR 5 の受け入れ基準 5）。"""
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=23)
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "my-rules.toml").write_text(USER_RULES, encoding="utf-8")
    (tmp_path / "secret-miner.toml").write_text(
        '[rules]\nfiles = ["conf/my-rules.toml"]\n', encoding="utf-8"
    )
    rules, _ = load_user_rules(["conf/my-rules.toml"], [], load_labels())
    acme_rule, orbit_rule = rules

    planted: list[tuple[str, int]] = []

    def plant(fake: Fake) -> Fake:
        planted.append((fake.value, fake.show_prefix))
        return fake

    def hidden() -> str:
        value = f.undetected()
        planted.append((value, 0))
        return value

    data = tmp_path / "data"
    data.mkdir()
    lines = []
    for rule in (acme_rule, orbit_rule):
        for _ in range(2):
            fake = plant(f.for_rule(rule))
            lines.append(f"{rule.name}は{fake.text}です。隣の値 {hidden()} と、{hidden()}")
            lines.append(f"vaultcode: {fake.text} 合鍵：{hidden()}")
            wide = fullwidth(fake.text)
            lines.append(f"全角は{wide}です（{fullwidth(hidden())}）")
            planted.append((fullwidth(fake.value), fake.show_prefix))
        in_json = plant(f.for_rule(rule))
        lines.append(json.dumps({"token": in_json.text, "memo": hidden()}))
    (data / "notes.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 表題の行の後に、利用者の語の見出しがある CSV
    acme, orbit = plant(f.for_rule(acme_rule)), plant(f.for_rule(orbit_rule))
    with open(data / "accounts.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["顧客台帳"])
        writer.writerow(["担当者コード", "合鍵", "メモ"])
        writer.writerow([hidden(), acme.value, f"1行目\n{hidden()}\n{orbit.text}"])

    # ファイル名に、利用者の規則で検出される値を置く
    name_token = plant(f.for_rule(acme_rule))
    (data / f"{name_token.value}.txt").write_text("本文に値は無い\n", encoding="utf-8")

    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 1, captured.err

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.html").read_text(encoding="utf-8")
    doc = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))

    # 試験の前提: 利用者の規則で検出し、見出しの行が利用者の語で見つかっている。利用者の語
    # （vaultcode・合鍵）と JSON の token はラベルとしても働くので、ラベルの値の検出も加わる
    found_rules = {rid for finding in doc["findings"] for rid in finding["rule_ids"]}
    assert {"acme-token", "orbit-pass"} <= found_rules
    # テキストの 4 件とその全角の 4 件（全角は別の値）、JSON 2 件、CSV 2 件、ファイル名 1 件
    assert doc["summary"]["findings"] >= 13
    columns = {
        loc["column_name"]
        for finding in doc["findings"]
        for loc in finding["locations"]
        if loc["kind"] == "csv"
    }
    assert columns == {"合鍵", "メモ"}

    outputs = {
        "report.html": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": (run_dir / "findings.json").read_text(encoding="utf-8"),
        "stdout": captured.out,
        "stderr": captured.err,
    }
    ignore = format_fragments() | fragments("acme_") | fragments("orbit-pass=")
    assert_no_fragments(planted, outputs, ignore)
