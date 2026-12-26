"""表の検出器（6.5・6.7）。

CSV・TSV の列と横の並び、Markdown の表（テキストと CSV の欄の中）、AWS の認証情報の CSV を
確かめる。値は試験の実行時に作る。
"""

from __future__ import annotations

import csv
import json

import pytest
from fakes import DIGITS, LOWER, FakeFactory

from secret_miner.cli import detect_unit, scan_entry
from secret_miner.detectors import Hit, label, table
from secret_miner.filters import Policy, apply_policy, merge_hits
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, Row, ScanSettings, Unit

RULES = load_known_rules()
LABELS = load_labels()
DEFAULT_POLICY = Policy()

F = FakeFactory(seed=61)
S1, S2, S3, S4 = F.mixed(12), F.mixed(13), F.mixed(14), F.mixed(15)
WEAK = F.mixed(6, (LOWER, DIGITS))
PW, SECRET = "table-password", "table-secret"
WRAPPED_VALUES = [S1[:2] + "<cd" + S1[2:], S1[:2] + r"\"" + S1[2:]]


def write_table(path, rows, delimiter=","):
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f, delimiter=delimiter).writerows(rows)


def scan_table(path, policy: Policy = DEFAULT_POLICY) -> list[Hit]:
    """CLI と同じ流れで 1 つのファイルを検査し、表示に使う検出を返す。"""
    name = path.name
    kind = "tsv" if name.endswith(".tsv") else "csv" if name.endswith(".csv") else None
    entry = Entry(str(path), str(path), name, kind)
    settings = ScanSettings(header_words=LABELS.header_words)
    found, _raw = scan_entry(entry, settings, FileRecord(path=str(path)), RULES, LABELS, policy)
    return found


def rows_of(found: list[Hit]) -> list[tuple]:
    return sorted(
        (h.unit.row or 0, h.unit.column_index or 0, h.value, h.confidence, h.rule_ids)
        for h in found
    )


def text_hits(text: str) -> list[Hit]:
    unit = Unit(text, "x.md", "text")
    found = detect_unit(unit, RULES, LABELS)
    return apply_policy(found, merge_hits(found), DEFAULT_POLICY)


def values_of(found: list[Hit]) -> list[tuple[str, str, list[str]]]:
    return [(h.value, h.confidence, h.rule_ids) for h in found]


# ---------------------------------------------------------------------------
# CSV・TSV の列


@pytest.mark.parametrize("name,delimiter", [("a.csv", ","), ("a.tsv", "\t"), ("b.csv", ";")])
def test_columns(tmp_path, name, delimiter):
    path = tmp_path / name
    write_table(
        path,
        [
            ["サービス", "ID", "PW", "パスワード（必須）", "パスワード変更日", "メモ"],
            ["db", "alice", S1, S2, S3, "なし"],
            ["web", "bob", WEAK, "changeme", S4, "別途"],
            ["mail", "carol", "****", "別途送付", "", ""],
        ],
        delimiter,
    )
    assert rows_of(scan_table(path)) == [
        (2, 3, S1, "medium", [PW]),
        (2, 4, S2, "medium", [PW]),
        (3, 3, WEAK, "low", [PW]),
        (3, 4, "changeme", "low", [PW]),
    ]


@pytest.mark.parametrize("value", WRAPPED_VALUES, ids=["less-than", "escaped-quote"])
def test_column_keeps_wrapped_value(tmp_path, value):
    path = tmp_path / "a.csv"
    write_table(path, [["ID", "PW"], ["alice", f'"{value}"']])
    assert rows_of(scan_table(path)) == [(2, 2, value, "medium", [PW])]


@pytest.mark.parametrize(
    "header,secret",
    [
        ("PW", False),
        ("パスワード（必須）", False),
        ("パスワード※半角英数", False),
        ("初期パスワード", False),
        ("DBパスワード", False),
        ("管理者PW", False),
        ("DB_PASSWORD", False),
        ("ﾊﾟｽﾜｰﾄﾞ", False),
        ("**PW**", False),
        ("暗証番号", False),
        ("API キー", True),
        ("Secret access key", True),
        ("client_secret", True),
        ("アクセストークン", True),
        ("パス", False),
    ],
)
def test_column_headers(tmp_path, header, secret):
    path = tmp_path / "a.csv"
    write_table(path, [["ID", header], ["alice", S1]])
    assert rows_of(scan_table(path)) == [(2, 2, S1, "medium", [SECRET if secret else PW])]


@pytest.mark.parametrize(
    "header",
    [
        "パスワード変更日",
        "パスワード有効期限",
        "PW変更日",
        "パスワードの確認",
        "ファイルパス",
        "URL のパス",
        "Bypass",
        "Passport",
        "max_tokens",
        "Access key ID",
        "password_reset_url",
        "メモ",
    ],
)
def test_headers_not_taken(tmp_path, header):
    path = tmp_path / "a.csv"
    write_table(path, [["ID", header], ["alice", S1]])
    assert scan_table(path) == []


def test_column_values_are_cut_and_checked(tmp_path):
    """値は 6.3 の切り出しで取り出し、6.7 の除外をかける。シークレット系の列の短い値は捨てる。"""
    path = tmp_path / "a.csv"
    write_table(
        path,
        [
            ["ID", "PW", "トークン"],
            ["a", f"「{S1}」", "1234"],
            ["b", f"{S2}（半角）", "Ab3456"],
            ["c", "${PASSWORD}", S3],
            ["d", "パスワードは別途", "<your-token>"],
            ["e", "739", ""],
        ],
    )
    assert rows_of(scan_table(path)) == [
        (2, 2, S1, "medium", [PW]),
        (3, 2, S2, "medium", [PW]),
        (4, 3, S3, "medium", [SECRET]),
        (6, 2, "739", "low", [PW]),
    ]


def test_title_row_then_header(tmp_path):
    """1 行目が表題の CSV でも、見出しの行（5.4）の列を使う。"""
    path = tmp_path / "a.csv"
    write_table(path, [["アカウント一覧"], [], ["ID", "パスワード"], ["alice", S1]])
    assert rows_of(scan_table(path)) == [(4, 2, S1, "medium", [PW])]


# ---------------------------------------------------------------------------
# 横の並び


def test_horizontal(tmp_path):
    path = tmp_path / "a.csv"
    write_table(
        path,
        [
            ["項目", "値", "", "", "", "", "備考"],
            ["パスワード", S1, "", "", "", "", ""],
            ["PW", "", S2, "", "", "", ""],
            ["【パスワード】", "", "", "", S3, "", ""],
            ["パスワード：", "", "", "", "", S4, ""],
            ["トークン", F.mixed(16), "", "", "", "", ""],
            ["パスワード", "別途送付", "", "", "", "", ""],
        ],
    )
    found = rows_of(scan_table(path))
    assert [(r, c, conf, ids) for r, c, _v, conf, ids in found] == [
        (2, 2, "medium", [PW]),
        (3, 3, "medium", [PW]),
        (4, 5, "medium", [PW]),
        (6, 2, "medium", [SECRET]),
    ]
    assert [v for _r, _c, v, _conf, _ids in found][:3] == [S1, S2, S3]


def test_horizontal_header_row(tmp_path):
    """見出しの行の横の並びは、検出用の値らしい値だけを拾う（`Password,Notes` を拾わない）。"""
    path = tmp_path / "a.csv"
    write_table(path, [["Name", "Password", "Notes"], ["alice", S1, "see wiki"]])
    assert rows_of(scan_table(path)) == [(2, 2, S1, "medium", [PW])]
    # 見出しの無い、2 列で縦に並べた一覧の 1 行目
    path = tmp_path / "b.csv"
    write_table(
        path,
        [["パスワード", S1], ["ID", "alice"], ["Username", "bob"], ["Token", "see wiki"]],
    )
    assert rows_of(scan_table(path)) == [(1, 2, S1, "medium", [PW])]


def test_label_words_are_not_values(tmp_path):
    """ラベルの語と ID の語は値にしない。データの行の既定値・弱いパスワードは「低」で残す。"""
    path = tmp_path / "a.csv"
    write_table(
        path,
        [["ID", "PW"], ["alice", "Token"], ["bob", "Username"], ["carol", "password"]],
    )
    assert rows_of(scan_table(path)) == [(4, 2, "password", "low", [PW])]


def test_column_and_horizontal_same_value(tmp_path):
    """列と横の並びが同じ値を拾ったときは、1 件にまとまる。"""
    path = tmp_path / "a.csv"
    write_table(path, [["項目", "PW"], ["PW", S1]])
    assert rows_of(scan_table(path)) == [(2, 2, S1, "medium", [PW])]


def test_label_and_table_same_value(tmp_path):
    """同じ欄の同じ値をラベルと表の両方が拾ったときは、1 件にまとめて確度の高い方を採る。"""
    path = tmp_path / "a.csv"
    write_table(path, [["ID", "PW"], ["alice", f"PW: {S1}"], ["bob", f"{S2} PW: {S3}"]])
    assert values_of(scan_table(path)) == [
        (S1, "high", ["label-password"]),
        (S2, "medium", [PW]),
        (S3, "high", ["label-password"]),
    ]


# ---------------------------------------------------------------------------
# AWS の認証情報の CSV


def test_aws_credentials_csv(tmp_path):
    key_id = F.aws().value
    secret = F.chars("base64", 40)
    path = tmp_path / "credentials.csv"
    write_table(path, [["Access key ID", "Secret access key"], [key_id, secret]])
    assert rows_of(scan_table(path)) == [
        (2, 1, key_id, "medium", ["aws-access-key-id"]),
        (2, 2, secret, "medium", [SECRET]),
    ]


def test_aws_console_credentials_csv(tmp_path):
    key_id = F.aws().value
    secret = F.chars("base64", 40)
    path = tmp_path / "user_credentials.csv"
    write_table(
        path,
        [
            ["User name", "Password", "Access key ID", "Secret access key", "Console login link"],
            ["alice", S1, key_id, secret, "https://123456789012.signin.aws.amazon.com/console"],
        ],
    )
    assert rows_of(scan_table(path)) == [
        (2, 2, S1, "medium", [PW]),
        (2, 3, key_id, "medium", ["aws-access-key-id"]),
        (2, 4, secret, "medium", [SECRET]),
    ]


# ---------------------------------------------------------------------------
# Markdown の表


def markdown(*rows: list[str]) -> str:
    lines = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
    lines += ["| " + " | ".join(r) + " |" for r in rows[1:]]
    return "\n".join(lines)


def test_markdown_columns():
    text = "# 一覧\n\n" + markdown(
        ["サービス", "ID", "PW", "パスワード（必須）", "パスワード変更日"],
        ["db", "alice", S1, S2, S3],
        ["web", "bob", WEAK, "別途", S4],
    )
    assert values_of(text_hits(text)) == [
        (S1, "medium", [PW]),
        (S2, "medium", [PW]),
        (WEAK, "low", [PW]),
    ]


def test_markdown_horizontal():
    text = markdown(
        ["項目", "値", "備考"],
        ["パスワード", "", S1],
        ["ID", "alice", ""],
    )
    assert values_of(text_hits(text)) == [(S1, "medium", [PW])]


def test_markdown_header_row_label_words_are_dropped():
    """見出しの行（`| PW | Password |`）のラベルの語は、ラベルの検出器の結果も捨てる。"""
    text = markdown(["PW", "Password"], [S1, S2])
    unit = Unit(text, "x.md", "text")
    # 試験の前提: ラベルの検出器だけなら、見出しの行の `Password` を「低」で拾う
    assert [(h.value, h.confidence) for h in label.detect(unit, LABELS)] == [("Password", "low")]
    assert values_of(text_hits(text)) == [(S1, "medium", [PW]), (S2, "medium", [PW])]


def test_markdown_label_and_table_merge():
    text = markdown(["項目", "値"], ["PW", S1])
    assert values_of(text_hits(text)) == [(S1, "high", ["label-password", PW])]


def test_markdown_alignment_and_escaped_pipe():
    text = (
        "| ID | PW | メモ |\n"
        "|:---|:---:|---:|\n"
        f"| alice | {S1} | a \\| b |\n"
        f"|bob|{S2}|x|\n"
        "\n"
        f"| 後ろの表ではない | {S3} |\n"
    )
    assert values_of(text_hits(text)) == [(S1, "medium", [PW]), (S2, "medium", [PW])]


@pytest.mark.parametrize(
    "text",
    [
        # 区切りの行が無い
        f"| ID | PW |\n| alice | {S1} |",
        # 見出しの行と区切りの行の欄の数が合わない
        f"| ID | PW |\n|---|\n| alice | {S1} |",
        # 区切りの行に `|` が無い（見出しの下線）
        f"ID PW\n---\nalice {S1}",
        # 見出しの行が無い
        f"|---|---|\n| alice | {S1} |",
    ],
)
def test_not_markdown_tables(text):
    assert [h for h in text_hits(text) if h.rule.id in (PW, SECRET)] == []


def test_markdown_table_in_csv_field(tmp_path):
    path = tmp_path / "chat.csv"
    body = "アカウントです\n\n" + markdown(["ID", "PW"], ["alice", S1]) + "\n\n以上"
    write_table(path, [["user", "text"], ["bot", body]])
    assert rows_of(scan_table(path)) == [(2, 2, S1, "medium", [PW])]


# ---------------------------------------------------------------------------
# Row を直接渡す


def test_detect_row_uses_given_header():
    cells = [Unit("alice", "x.csv", "csv"), None, Unit(S1, "x.csv", "csv")]
    row = Row(cells, ["ID", "メモ", "PW"], False)
    assert values_of(table.detect_row(row, LABELS)) == [(S1, "medium", [PW])]
    assert table.detect_row(Row(cells, ["ID", "メモ", "PW"], True), LABELS) == []


# ---------------------------------------------------------------------------
# CLI


def test_cli_table_findings(tmp_path, scan):
    write_table(tmp_path / "accounts.csv", [["サービス", "ID", "PW"], ["db", "alice", S1]])
    (tmp_path / "list.md").write_text(markdown(["ID", "API キー"], ["bob", S2]) + "\n", "utf-8")
    run = scan("accounts.csv", "list.md")
    assert run.code == 1
    doc = run.findings
    got = sorted((f["confidence"], f["name"], f["kind"], f["rule_ids"]) for f in doc["findings"])
    assert got == [
        ("medium", "シークレット（表）", "表", [SECRET]),
        ("medium", "パスワード（表）", "表", [PW]),
    ]
    csv_location = next(f for f in doc["findings"] if f["rule_ids"] == [PW])["locations"][0]
    assert (csv_location["row"], csv_location["column_name"]) == (2, "PW")
    for value in (S1, S2):
        assert value not in run.report and value not in run.stdout + run.stderr


def test_cookie_column_is_low(tmp_path):
    path = tmp_path / "a.csv"
    write_table(path, [["ID", "Cookie"], ["alice", f"session={S1}"]])
    assert rows_of(scan_table(path)) == [(2, 2, f"session={S1}", "low", [SECRET])]


# ---------------------------------------------------------------------------
# 表の値が URL なら、URL の検出器に任せる


@pytest.mark.parametrize(
    "rows",
    [
        [["ID", "PW"], ["alice", "{url}"]],
        [["項目", "値"], ["パスワード", "{url}"]],
    ],
)
def test_url_in_table_is_left_to_url_detector(tmp_path, rows):
    zoom = F.mixed(32) + ".1"
    url = f"https://zoom.us/j/81234567890?pwd={zoom}"
    path = tmp_path / "a.csv"
    write_table(path, [[c.format(url=url) for c in r] for r in rows])
    assert values_of(scan_table(path)) == [(zoom, "low", ["meeting-passcode"])]
    assert scan_table(path, Policy(meeting_passcode="ignore")) == []


def test_url_password_in_table(tmp_path):
    path = tmp_path / "a.csv"
    write_table(path, [["ID", "PW"], ["alice", f"https://alice:{S1}@example.com/"]])
    assert values_of(scan_table(path)) == [(S1, "high", ["url-password"])]
    text = markdown(["ID", "PW"], ["alice", f"postgres://app:{S2}@db.example.com/app"])
    assert values_of(text_hits(text)) == [(S2, "high", ["url-password"])]


# ---------------------------------------------------------------------------
# Markdown の表の中のラベルの検出


@pytest.mark.parametrize(
    "text",
    [
        "| 項目 | 値 |\n|---|---|\n| PW | Username |",
        "|PW|Password|\n|---|---|",
        "|項目|値|\n|---|---|\n|PW|Token|",
        "| ID | PW |\n|---|---|\n| PW | ID |",
    ],
)
def test_markdown_label_words_are_not_values(text):
    assert text_hits(text) == []


def test_markdown_label_value_is_cut_at_cell():
    """空白の無い行（`|PW|<値>|`）でも、値は欄の区切りの手前まで。ラベルと表の検出は 1 件になる。"""
    text = f"|項目|値|\n|---|---|\n|PW|{S1}|"
    assert values_of(text_hits(text)) == [(S1, "high", ["label-password", PW])]
    # 切った値で確度を決め直す（`abcdefg|` は強いが、`abcdefg` は弱い）
    weak = F.mixed(7, (LOWER,))
    text = f"|項目|値|\n|---|---|\n|PW|{weak}|"
    assert values_of(text_hits(text)) == [(weak, "medium", ["label-password", PW])]


def test_markdown_weak_password_in_data_row_is_kept():
    text = "| 項目 | 値 |\n|---|---|\n| PW | password |"
    assert values_of(text_hits(text)) == [("password", "low", ["label-password", PW])]


# ---------------------------------------------------------------------------
# 前後の文脈（同じ行の欄）


def _contexts(run) -> list[str]:
    return [loc["context"] for f in run.findings["findings"] for loc in f["locations"]]


def test_csv_row_context_shows_other_cells(tmp_path, scan):
    """CSV の表の検出の文脈には、同じ行の欄を左から並べ、値らしい並びは伏せる。"""
    other = F.mixed(14)
    write_table(
        tmp_path / "a.csv",
        [
            ["サービス", "ID", "PW", "メモ"],
            ["本番DB", "admin2", S1, f"初期設定 {other} は変更済み"],
        ],
    )
    run = scan("a.csv")
    (context,) = _contexts(run)
    assert context == (
        "サービス: 本番DB / ID: •••（6 文字） / PW: •••（12 文字・英大／英小／数字） / "
        "メモ: 初期設定 •••（14 文字） は変更済み"
    )
    text = run.report + json.dumps(run.findings, ensure_ascii=False)
    for value in (S1, other, "admin2"):
        assert value not in text
    assert "本番DB" in run.report
    # 場所の表示は、欄の単位のまま
    (finding,) = run.findings["findings"]
    assert finding["locations"][0]["column_name"] == "PW"


def test_csv_row_context_uses_column_numbers_and_skips_blank_cells(tmp_path, scan):
    write_table(tmp_path / "a.csv", [["項目", "値", "", "x1"], ["パスワード", S1, "", "備考"]])
    run = scan("a.csv")
    (context,) = _contexts(run)
    # 見出しに数字を含む列は、列番号で示す。空の欄は並べない
    assert context == "項目: パスワード / 値: •••（12 文字・英大／英小／数字） / 4 列目: 備考"


def test_csv_row_context_is_limited(tmp_path, scan):
    """行全体の長さには上限があり、値の欄に近い欄から残す。長い欄は切る。"""
    header = [f"列{chr(0x30A2 + i)}" for i in range(30)] + ["PW"]
    row = ["あ" * 100 for _ in range(30)] + [S1]
    write_table(tmp_path / "a.csv", [header, row])
    run = scan("a.csv")
    (context,) = _contexts(run)
    parts = context.split(" / ")
    assert parts[0] == "…" and parts[-1].startswith("PW: •••（12 文字")
    assert all(p == "…" or p.endswith("…") or p.startswith("PW") for p in parts)
    assert len(context) <= 400


def test_csv_row_context_limit_includes_ellipsis(tmp_path, scan):
    """行の上限（400 文字）は、省略の `…` とその区切りを含めた長さで守る。"""
    header = ["甲"] * 8 + ["甲乙丙丁戊己庚辛", "PW"]
    row = ["あ" * 40] * 9 + [F.mixed(8)]
    write_table(tmp_path / "a.csv", [header, row])
    run = scan("a.csv")
    (context,) = _contexts(run)
    assert context.startswith("… / ") and context.endswith("（8 文字・英大／英小／数字）")
    assert len(context) <= 400


def test_markdown_table_context_is_unchanged():
    """Markdown の表の検出は、もとから行が文脈に入るので、欄の単位の文脈のまま。"""
    text = markdown(["サービス", "PW"], ["本番DB", S1])
    (hit,) = text_hits(text)
    assert hit.row is None
