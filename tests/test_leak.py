"""漏れの試験（12.2）。受け入れ基準 6。

合成のデータにかけた後、すべての出力（report.md、findings.json を読み戻した文字列、
標準出力、標準エラー）から、埋めた値の、見せてよい接頭辞を除く 4 文字以上の断片を探し、
0 件であることを確かめる。4 文字の断片が無ければ、それより長い断片も無い。
"""

from __future__ import annotations

import csv
import json

from fakes import Fake, FakeFactory, fragments, fullwidth

from secret_miner import cli


def json_strings(node) -> list[str]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (k, *json_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in json_strings(v)]
    return [str(node)]


def secret_part(value: str, show_prefix: int) -> str:
    return value[show_prefix:]


def assert_no_fragments(planted: list[tuple[str, int]], outputs: dict[str, str]) -> None:
    leaks = []
    for value, prefix in planted:
        part = secret_part(value, prefix)
        assert len(part) >= 4
        # 見せてよい接頭辞にも含まれる断片（秘密鍵の「-----」など）は除く
        targets = {frag for frag in fragments(part) if frag not in value[:prefix]}
        for name, text in outputs.items():
            found = targets & fragments(text)
            if found:
                leaks.append((name, sorted(found)[:3]))
    assert leaks == []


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

    # テキスト: 代表 12 種を、前後が日本語・全角・JSON の文字列の中に置き、隣に検出されない値を置く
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


def test_no_fragments_in_any_output(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = FakeFactory(seed=7)
    planted = build_dataset(tmp_path, f)
    (tmp_path / "secret-miner.toml").write_text("[scan]\nmax_text_mb = 0.015\n", encoding="utf-8")

    code = cli.main(["scan", "data", "--out", "out"])
    captured = capsys.readouterr()
    assert code == 2  # 一部のみ検査・未検査がある

    (run_dir,) = list((tmp_path / "out").iterdir())
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    doc = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))

    # 試験の前提: 警告の経路を通っている
    statuses = sorted(entry["status"] for entry in doc["files"])
    assert statuses == ["excluded", "partial", "partial", "unscanned"]
    assert doc["warnings"]
    assert "警告: " in captured.err
    assert doc["summary"]["findings"] >= 20

    outputs = {
        "report.md": report,
        "findings.json": "\0".join(json_strings(doc)),
        "findings.json(raw)": (run_dir / "findings.json").read_text(encoding="utf-8"),
        "stdout": captured.out,
        "stderr": captured.err,
    }
    assert_no_fragments(planted, outputs)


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
