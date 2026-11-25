"""CSV・TSV の読み込み、まとめ方と順序、引用符の崩れ。"""

from __future__ import annotations

import pytest
from fakes import FakeFactory

from secret_miner import sources
from secret_miner.sources import HEADER_CELL_MAX, HeaderTracker


def locations(run, rule_id):
    out = []
    for finding in run.findings["findings"]:
        if rule_id in finding["rule_ids"]:
            out.extend(finding["locations"])
    return out


def write(path, text, encoding="utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding))
    return path


def test_multiline_field_escaped_quotes_and_long_field(tmp_path, scan):
    f = FakeFactory()
    gh, stripe = f.github(), f.stripe()
    memo = '1行目\n2行目 ""引用"" ' + gh.value
    long_field = "a" * 200_000 + " " + stripe.value
    write(
        tmp_path / "data.csv",
        f'ID,メモ,備考\nalice,"{memo}",x\nbob,"{long_field}",y\n',
    )
    run = scan("data.csv")
    assert run.code == 1
    (loc,) = locations(run, "github-token")
    decoded = '1行目\n2行目 "引用" ' + gh.value
    assert loc["kind"] == "csv"
    assert loc["row"] == 2
    assert loc["column_name"] == "メモ"
    assert loc["char"] == decoded.index(gh.value) + 1
    assert loc["start_line"] == 2
    assert "2 行目・メモ 列・" in loc["display"]
    assert "（ファイルの 2 行目から）" in loc["display"]
    (loc,) = locations(run, "stripe-key")
    assert (loc["row"], loc["column_index"], loc["char"], loc["start_line"]) == (3, 2, 200_002, 4)
    files = run.findings["files"]
    assert files == []


def test_field_limit_boundary(tmp_path, scan):
    gh = FakeFactory().github()
    limit = int(0.25 * 1024 * 1024)
    write(tmp_path / "secret-miner.toml", "[scan]\nmax_csv_field_mb = 0.25\n")
    exact = "b" * (limit - len(gh.value) - 1) + " " + gh.value
    assert len(exact) == limit
    write(tmp_path / "data" / "ok.csv", f"ID,メモ\nalice,{exact}\n")
    run = scan("data")
    assert run.code == 1
    assert run.findings["files"] == []
    (loc,) = locations(run, "github-token")
    assert loc["kind"] == "csv"

    write(tmp_path / "data" / "ok.csv", f"ID,メモ\nalice,b{exact}\n")
    run = scan("data")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert entry["status"] == "partial"
    assert "欄が上限を超えた" in entry["reasons"][0]
    (loc,) = locations(run, "github-token")
    assert loc["kind"] == "text"  # テキストとして読み直した
    assert loc["line"] == 2


def test_title_row_then_header_on_third_line(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "list.csv",
        f"アカウントの一覧（共有）\n\nサービス,ID,パスワード\nfoo,alice,{gh.value}\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "github-token")
    assert loc["row"] == 4
    assert loc["column_name"] == "パスワード"


def test_data_row_after_header_is_not_a_header(tmp_path, scan):
    f = FakeFactory()
    gh, gl = f.github(), f.gitlab()
    write(
        tmp_path / "list.csv",
        f"ID,パスワード,種別\nuser,{gh.value},Password\nadmin,{gl.value},x\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "gitlab-pat")
    assert loc["column_name"] == "パスワード"
    (loc,) = locations(run, "github-token")
    assert loc["column_name"] == "パスワード"


def test_new_header_after_blank_row(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "list.csv",
        f"ID,パスワード\nalice,x\n\nトークン,ID\n{gh.value},y\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "github-token")
    assert loc["column_name"] == "トークン"


@pytest.mark.parametrize("suffix,delimiter", [("csv", ","), ("tsv", "\t")])
def test_reordered_header_without_blank_row(tmp_path, scan, suffix, delimiter):
    f = FakeFactory()
    pw, reference = f.mixed(12), f.mixed(12)
    rows = [["ID", "PW", "備考"], ["PW", "備考", "ID"], [pw, reference, "試験用"]]
    name = f"list.{suffix}"
    write(tmp_path / name, "".join(delimiter.join(row) + "\n" for row in rows))
    run = scan(name)
    (loc,) = locations(run, "table-password")
    assert (loc["row"], loc["column_index"], loc["column_name"]) == (3, 1, "PW")
    assert len(run.findings["findings"]) == 1
    assert "PW: •••" in loc["context"]
    assert "ID: 試験用" in loc["context"]


def test_reordered_header_after_data_row(tmp_path, scan):
    f = FakeFactory()
    first, second, first_reference, second_reference = [f.mixed(12) for _ in range(4)]
    write(
        tmp_path / "list.csv",
        f"ID,PW,備考\n試験用甲,{first},{first_reference}\n"
        f"PW,備考,ID\n{second},{second_reference},試験用乙\n",
    )
    run = scan("list.csv")
    assert [
        (loc["row"], loc["column_index"], loc["column_name"])
        for loc in locations(run, "table-password")
    ] == [(2, 2, "PW"), (4, 1, "PW")]
    assert len(run.findings["findings"]) == 2


def test_reordered_header_with_normalized_names_and_blank_cells(tmp_path, scan):
    pw = FakeFactory().mixed(12)
    write(
        tmp_path / "list.csv",
        f"ID,PW（必須）,備考,,\n備考,　,ｐｗ,ID\n試験メモ,,{pw},試験用\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "table-password")
    assert (loc["row"], loc["column_index"], loc["column_name"]) == (3, 3, "ｐｗ")
    assert run.findings["warnings"] == []


def test_reordered_header_can_restore_original_order(tmp_path, scan):
    f = FakeFactory()
    reordered, restored = f.mixed(12), f.mixed(12)
    write(
        tmp_path / "list.csv",
        f"ID,PW,備考\nPW,備考,ID\n{reordered},試験メモ,試験用甲\n"
        f"ID,PW,備考\n試験用乙,{restored},試験メモ\n",
    )
    run = scan("list.csv")
    assert [
        (loc["row"], loc["column_index"], loc["column_name"])
        for loc in locations(run, "table-password")
    ] == [(3, 1, "PW"), (5, 2, "PW")]


@pytest.mark.parametrize(
    "cells",
    [
        ["PW", "備考", "メモ", "ID"],
        ["PW", "備考", "備考", "ID", "メモ"],
        ["PW", "備考", "ID"],
        ["PW", "備考", "ID", "ID"],
    ],
)
def test_header_with_different_cells_is_not_a_reordered_header(cells):
    tracker = HeaderTracker(frozenset({"id", "pw"}))
    header = ["ID", "PW", "備考", "備考"]
    assert tracker.accept(header, 1) == (header, True)
    assert tracker.accept(cells, 2) == (header, False)


def test_reordered_cells_without_header_words_are_not_a_header():
    tracker = HeaderTracker(frozenset({"id", "pw"}))
    header = ["色", "形", "素材"]
    assert tracker.accept(header, 1) == (header, True)
    assert tracker.accept(["素材", "色", "形"], 2) == (header, False)


def test_reordered_header_respects_word_length_limit_and_keeps_searching():
    tracker = HeaderTracker(frozenset({"id", "pw"}))
    long_name = "PW※" + "注" * HEADER_CELL_MAX
    header = ["備考", long_name]
    reordered = ["PW", "備考"]
    later = ["ID", "PW"]
    assert tracker.accept(header, 1) == (header, True)
    assert tracker.accept([long_name, "備考"], 2) == (header, False)
    assert tracker.accept(reordered, 3) == (header, False)
    assert tracker.accept(later, 4) == (later, True)


@pytest.mark.parametrize(
    "header,cells",
    [
        (["role", "content"], ["user", "文" * (HEADER_CELL_MAX + 1)]),
        (["assistant", "文" * (HEADER_CELL_MAX + 1)], ["user", "了解"]),
    ],
)
def test_long_cells_are_not_normalized_for_header_comparison(monkeypatch, header, cells):
    header_key = sources.header_key

    def checked_header_key(cell):
        assert len(cell) <= HEADER_CELL_MAX
        return header_key(cell)

    monkeypatch.setattr(sources, "header_key", checked_header_key)
    tracker = HeaderTracker(frozenset({"user"}))
    assert tracker.accept(header, 1) == (header, True)
    assert tracker.accept(cells, 2) == (header, False)


def test_reordered_header_with_one_word(tmp_path, scan):
    f = FakeFactory()
    pw, reference = f.mixed(12), f.mixed(12)
    write(tmp_path / "list.csv", f"SSID,パスワード\nパスワード,SSID\n{pw},{reference}\n")
    run = scan("list.csv")
    (loc,) = locations(run, "table-password")
    assert (loc["row"], loc["column_index"], loc["column_name"]) == (3, 1, "パスワード")
    assert len(run.findings["findings"]) == 1


def test_reordered_header_after_blank_row_with_one_word(tmp_path, scan):
    f = FakeFactory()
    pw, reference = f.mixed(12), f.mixed(12)
    write(
        tmp_path / "list.csv",
        f"SSID,パスワード\n試験用,x\n\nパスワード,SSID\n{pw},{reference}\n",
    )
    run = scan("list.csv")
    locs = locations(run, "table-password")
    assert [(loc["row"], loc["column_index"], loc["column_name"]) for loc in locs] == [
        (5, 1, "パスワード")
    ]
    assert len(run.findings["findings"]) == 1


def test_same_normalized_order_is_not_a_reordered_header():
    tracker = HeaderTracker(frozenset({"id", "pw"}))
    first = ["ID", "PW（必須）", "備考", ""]
    reordered = ["PW", "備考", "ID"]
    assert tracker.accept(first, 1) == (first, True)
    assert tracker.accept(["ｉｄ", "ｐｗ", "備考"], 2) == (first, False)
    assert tracker.accept(reordered, 3) == (reordered, True)


def test_row_after_blank_with_one_word_is_not_a_header(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "list.csv",
        f"ID,パスワード\nalice,x\n\nuser,メモ\nbob,{gh.value}\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "github-token")
    assert loc["row"] == 5
    assert loc["column_name"] == "パスワード"


def test_first_row_is_header_even_without_words(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "chat.csv",
        f"role,content\nuser,こんにちは\nassistant,キーは {gh.value} です\n",
    )
    run = scan("chat.csv")
    (loc,) = locations(run, "github-token")
    assert (loc["row"], loc["column_index"], loc["column_name"]) == (3, 2, "content")
    assert "3 行目・content 列・" in loc["display"]


def test_header_search_stops_after_twenty_rows(tmp_path, scan):
    gh = FakeFactory().github()
    rows = ["role,content"]
    rows += [f"user,質問 {i}" if i % 2 else f"assistant,回答 {i}" for i in range(2, 25)]
    rows += ["user,パスワード", f"assistant,キーは {gh.value} です"]
    write(tmp_path / "chat.csv", "\n".join(rows) + "\n")
    run = scan("chat.csv")
    (loc,) = locations(run, "github-token")
    assert loc["row"] == 26
    assert loc["column_name"] == "content"


def test_title_row_header_search_is_limited_to_twenty_rows(tmp_path, scan):
    f = FakeFactory()
    gh, gl = f.github(), f.gitlab()
    near = (
        ["アカウントの一覧"] + ["メモ"] * 18 + ["サービス,ID,パスワード", f"foo,alice,{gh.value}"]
    )
    write(tmp_path / "near.csv", "\n".join(near) + "\n")
    far = ["アカウントの一覧"] + ["メモ"] * 19 + ["サービス,ID,パスワード", f"foo,alice,{gl.value}"]
    write(tmp_path / "far.csv", "\n".join(far) + "\n")
    run = scan("near.csv", "far.csv")
    (loc,) = locations(run, "github-token")
    assert (loc["row"], loc["column_name"]) == (21, "パスワード")  # 20 行目の見出し
    (loc,) = locations(run, "gitlab-pat")
    assert loc["row"] == 22
    assert loc["column_name"] is None  # 21 行目は探さないので、1 行目の見出しのまま


def test_header_with_note_and_parentheses(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "list.csv",
        f"表題\nサービス名,パスワード（必須）,ログインID ※社内\nfoo,{gh.value},alice\n",
    )
    run = scan("list.csv")
    (loc,) = locations(run, "github-token")
    assert loc["row"] == 3
    assert loc["column_name"] == "パスワード（必須）"


def test_headerless_csv_uses_column_numbers(tmp_path, scan):
    f = FakeFactory()
    gh = f.github()
    write(tmp_path / "raw.csv", f"{f.undetected()},{gh.value}\nfoo,bar\n")
    run = scan("raw.csv")
    (loc,) = locations(run, "github-token")
    assert loc["row"] == 1
    assert loc["column_name"] is None
    assert loc["column_index"] == 2
    assert "2 列目" in loc["display"]


def test_delimiter_tie_prefers_comma(tmp_path, scan):
    gh = FakeFactory().github()
    lines = [f"k{i},v{i}\tw{i}" for i in range(5)] + [f"k,v\t{gh.value}"]
    write(tmp_path / "tie.csv", "\n".join(lines) + "\n")
    run = scan("tie.csv")
    (loc,) = locations(run, "github-token")
    # カンマで読むと 2 列目が「v<TAB><値>」になる
    assert (loc["column_index"], loc["char"]) == (2, 3)


def test_semicolon_delimiter(tmp_path, scan):
    gh = FakeFactory().github()
    lines = [f"a{i};b{i};c{i}" for i in range(5)] + [f"a;b;{gh.value}"]
    write(tmp_path / "semi.csv", "\n".join(lines) + "\n")
    run = scan("semi.csv")
    (loc,) = locations(run, "github-token")
    assert (loc["column_index"], loc["char"]) == (3, 1)


def test_single_column_csv(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "one.csv", f"メモ\nfoo\n設定は {gh.value} です\nbar\n")
    run = scan("one.csv")
    (loc,) = locations(run, "github-token")
    assert (loc["row"], loc["column_index"], loc["char"]) == (3, 1, 5)
    assert run.findings["warnings"] == []


def test_tsv_uses_tab(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "a.tsv", f"ID\tパスワード\nalice,x\t{gh.value}\n")
    run = scan("a.tsv")
    (loc,) = locations(run, "github-token")
    assert (loc["column_index"], loc["column_name"], loc["char"]) == (2, "パスワード", 1)


def test_broken_quotes_reread_as_text(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "bad.csv", f'ID,メモ\nalice,"abc"def,{gh.value}\n')
    run = scan("bad.csv")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert entry["status"] == "partial"
    assert "引用符が崩れている" in entry["reasons"][0]
    (loc,) = locations(run, "github-token")
    assert (loc["kind"], loc["line"]) == ("text", 2)
    assert "一部のみ検査" in run.stderr


def test_broken_quotes_over_text_limit_keeps_earlier_rows(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "secret-miner.toml", "[scan]\nmax_text_mb = 0.001\n")
    body = "".join(f"r{i},xxxxxxxxxx\n" for i in range(200))
    write(tmp_path / "bad.csv", f'ID,メモ\nalice,{gh.value}\n{body}bob,"x"y\n')
    run = scan("bad.csv")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert entry["status"] == "partial"
    assert "テキストの上限も超える" in entry["reasons"][0]
    (loc,) = locations(run, "github-token")
    assert loc["kind"] == "csv"


def test_column_count_warning_does_not_change_exit_code(tmp_path, scan):
    write(tmp_path / "w.csv", "ID,パスワード,メモ\nalice,x\nbob,y,z\ncarol\n")
    run = scan("w.csv")
    assert run.code == 0
    assert run.findings["warnings"] == [
        {"path": "w.csv", "message": "列の数が見出しの行と合わない行が 2 件ある"}
    ]
    assert "警告: w.csv: 列の数が見出しの行と合わない行が 2 件ある" in run.stderr


def test_same_value_in_multiple_csv_files_is_one_finding(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "a.csv", f"ID,トークン\nalice,{gh.value}\n")
    write(tmp_path / "d" / "b.csv", f"メモ\n値は {gh.value}\n")
    write(tmp_path / "d" / "c.txt", f"キーは{gh.value}です\n")
    run = scan("a.csv", "d")
    assert run.code == 1
    (finding,) = run.findings["findings"]
    paths = [loc["path"] for loc in finding["locations"]]
    assert paths == ["a.csv", "d/b.csv", "d/c.txt"]
    assert "ほかの場所（2 か所）" in run.report


def test_input_order_does_not_change_counts(tmp_path, scan):
    f = FakeFactory()
    gh, aws, jwt = f.github(), f.aws(), f.jwt()
    write(tmp_path / "a.csv", f"ID,トークン\nalice,{gh.value}\nbob,{aws.value}\n")
    write(tmp_path / "d" / "b.csv", f"メモ\n{jwt.value}\n{gh.value}\n")
    write(tmp_path / "d" / "c.md", f"キーは{aws.value}です\n")
    write(tmp_path / "e.txt", "検出なし\n")
    first = scan("a.csv", "d", "e.txt", "d/c.md")
    second = scan("d/c.md", "e.txt", "d", "a.csv")
    for run in (first, second):
        assert run.code == 1
    keys = ("files_inspected", "findings", "by_confidence")
    assert {k: first.findings["summary"][k] for k in keys} == {
        k: second.findings["summary"][k] for k in keys
    }
    assert first.findings["summary"]["files_inspected"] == 4
    assert first.findings["summary"]["by_confidence"] == {"high": 1, "medium": 2, "low": 0}
