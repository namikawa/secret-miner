"""補助のスクリプト scripts/sweep_candidates.py（検出しなかった候補の一覧）の試験。"""

from __future__ import annotations

import importlib.util
import os
import stat
import sys
from importlib import resources
from pathlib import Path

import pytest
from fakes import DIGITS, LOWER, FakeFactory
from html_helpers import html_text
from test_html_report import assert_safe, section, tree
from test_leak import assert_no_fragments
from xlsx_builder import Sheet, cell, hyperlink, row, write_book

from secret_miner import cli, review
from secret_miner.detectors import label
from secret_miner.filters import Policy
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, Location, ScanSettings, Unit

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sweep_candidates.py"
SPEC = importlib.util.spec_from_file_location("sweep_candidates", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
sweep = importlib.util.module_from_spec(SPEC)
sys.modules["sweep_candidates"] = sweep
SPEC.loader.exec_module(sweep)

LABELS = load_labels()
RULES = load_known_rules()
WARNING = "警告: 値をそのまま含む一覧を書き出しました。共有せず、確認が済んだら消してください"
CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


class Result:
    def __init__(self, code: int, stdout: str, stderr: str, out: Path) -> None:
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.out = out

    @property
    def html(self) -> str:
        return self.out.read_text(encoding="utf-8")

    @property
    def root(self):
        return tree(self.html)

    def values(self, section_id: str) -> dict[str, int]:
        """1 か 3 の値と回数。"""
        return {value: count for value, count, _ in self.rows(section_id)}

    def rows(self, section_id: str) -> list[tuple[str, int, object]]:
        out = []
        for tr in section(self.root, section_id).all("tr")[1:]:
            value_cell, count_cell, places = tr.all("td")[:3]
            value = value_cell.text.rsplit("（", 1)[0]
            out.append((value, int(count_cell.text.removesuffix(" 回").replace(",", "")), places))
        return out

    def discards(self) -> list[tuple[str, str, object]]:
        out = []
        for tr in section(self.root, "discarded").all("tr")[1:]:
            reason, where, context = tr.all("td")[:3]
            out.append((reason.text, where.text, context))
        return out


@pytest.fixture
def run(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    counter = 0

    def call(*args: str, out: Path | None = None) -> Result:
        nonlocal counter
        if out is None:
            counter += 1
            out = tmp_path / f"sweep-{counter}.html"
        code = sweep.main([*args, "--out", str(out)])
        captured = capsys.readouterr()
        return Result(code, captured.out, captured.err, out)

    return call


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def detected_values(path: Path) -> set[str]:
    """secret-miner scan と同じ扱いで、1 つの CSV のレポートに出る検出の値。"""
    settings = ScanSettings(header_words=LABELS.header_words)
    entry = Entry(str(path), str(path), path.name, "csv")
    record = FileRecord(str(path), "csv")
    hits, _ = cli.scan_entry(entry, settings, record, RULES, LABELS, Policy())
    return {hit.value for hit in hits}


def alpha(f: FakeFactory, n: int = 6) -> str:
    return f.mixed(n, (LOWER,))


def digits(f: FakeFactory, n: int = 4) -> str:
    return f.mixed(n, (DIGITS,))


# ---------------------------------------------------------------------------
# 1. 語に頼らない候補


def test_free_candidates_grouped_counted_and_ordered(tmp_path, run):
    f = FakeFactory(9101)
    once, thrice, four = f.mixed(12), f.mixed(12), f.mixed(12)
    write(
        tmp_path / "a.txt",
        f"メモ {four} です\n"
        f"予定 {thrice}\n"
        f"{once} の件\n"
        f"{four}\n"
        f"{thrice} と {four}\n"
        f"再掲 {thrice}\n"
        f"最後 {four}\n",
    )
    result = run("a.txt")
    assert result.code == 0
    rows = result.rows("free")
    # 回数の少ない順
    assert [(value, count) for value, count, _ in rows] == [(once, 1), (thrice, 3), (four, 4)]
    places = {value: cell for value, _, cell in rows}
    # 同じ値は 1 つにまとまり、場所の順に最初の 3 か所を示す
    assert [p.text for p in places[thrice].all(cls="pos")] == [
        "2 行目・4 桁目",
        "5 行目・1 桁目",
        "6 行目・4 桁目",
    ]
    assert [p.text for p in places[four].all(cls="pos")] == [
        "1 行目・4 桁目",
        "4 行目・1 桁目",
        "5 行目・16 桁目",
    ]
    assert "ほか 1 か所" in places[four].text
    assert "ほか" not in places[thrice].text
    # 文脈は伏せず、候補を目立たせる
    marks = [m.text for m in places[thrice].all("mark", "hit")]
    assert marks == [thrice] * 3
    assert result.values("following") == {}
    assert result.stdout.splitlines() == [
        "検査したファイル: 1 件",
        "1. 語に頼らない候補: 値 3 件（出てきた回数 8 回）",
        "2. ラベルの直後でも捨てた値: 0 か所",
        "3. 語の後ろのメッセージ: 値 0 件（出てきた回数 0 回）",
    ]
    assert result.stderr.splitlines() == [WARNING]


# ---------------------------------------------------------------------------
# 2. ラベルの直後でも捨てた値


def test_discarded_label_values_with_reasons(tmp_path, run):
    f = FakeFactory(9201)
    short, secret_short = alpha(f, 3), f.mixed(6)
    write(tmp_path / "a.txt", f"api_key: {secret_short}\nメモ\nパスワード：{short}\n")
    # 2 には値での除外（許可リストの値）を当てない
    write(
        tmp_path / "config.toml",
        f'[allowlist]\nvalues = ["^{short}$", "^{secret_short}$"]\n',
    )
    result = run("a.txt", "--config", "config.toml")
    assert result.code == 0
    rows = result.discards()
    # 理由の順（短すぎる、シークレット系の短い値）で、場所の順より先に並ぶ
    assert [reason for reason, _, _ in rows] == [
        "短すぎる",
        "シークレット系のラベルの短い値・数字だけの値",
    ]
    (_, where1, context1), (_, where2, context2) = rows
    assert where1.endswith("3 行目・1 桁目") and where2.endswith("1 行目・1 桁目")
    assert [m.text for m in context1.all("mark", "hit")] == ["パスワード"]
    assert context1.text.endswith(f"パスワード：{short}⏎")
    assert [m.text for m in context2.all("mark", "hit")] == ["api_key"]
    assert f"api_key: {secret_short}" in context2.text
    assert "2. ラベルの直後でも捨てた値: 2 か所" in result.stdout


def test_discarded_context_is_label_minus_20_plus_40(tmp_path, run):
    write(tmp_path / "a.txt", "あ" * 30 + "パスワード：abc" + "い" * 60)
    result = run("a.txt")
    ((_, _, context),) = result.discards()
    assert context.text == "…" + "あ" * 20 + "パスワード" + "：abc" + "い" * 36 + "…"


# ---------------------------------------------------------------------------
# 3. 語の後ろのメッセージ


def message_rows(f: FakeFactory):
    word_only, near, numbers, far = alpha(f), alpha(f), digits(f), alpha(f)
    ten = digits(f, 10)
    rows = [
        "パスワード送ります",  # 語を含む件
        near,  # 1 件後ろ
        f"{ten} 10:30 12:34:56",  # 2 件後ろ（時刻と 10 桁の数字）
        numbers,  # 3 件後ろ
        far,  # 4 件後ろ
    ]
    return word_only, near, numbers, far, ten, rows


def test_following_csv_messages(tmp_path, run):
    f = FakeFactory(9301)
    _, near, numbers, far, ten, messages = message_rows(f)
    write(
        tmp_path / "chat.csv",
        "名前,本文\n" + "".join(f"山田,{text}\n" for text in messages),
    )
    result = run("chat.csv")
    assert result.code == 0
    assert result.values("following") == {near: 1, numbers: 1}
    ((_, _, places), _) = result.rows("following")
    assert "直前の語:" in places.text and "パスワード" in places.text
    assert "2 行目・本文 列" in places.all(cls="sub")[0].text
    assert far not in result.values("following") and ten not in result.values("following")

    narrow = run("chat.csv", "--after", "1")
    assert narrow.values("following") == {near: 1}


def test_following_text_lines(tmp_path, run):
    f = FakeFactory(9302)
    _, near, numbers, far, _, messages = message_rows(f)
    write(tmp_path / "chat.txt", "前置き\n" + "\n".join(messages) + "\n")
    result = run("chat.txt")
    assert result.values("following") == {near: 1, numbers: 1}
    assert run("chat.txt", "--after", "1").values("following") == {near: 1}
    assert run("chat.txt", "--after", "4").values("following") == {near: 1, numbers: 1, far: 1}
    # 改行の種類（\r\n・\r・U+2028）でも同じに数える
    write(tmp_path / "crlf.txt", "前置き\r\n" + "\r".join(messages[:2]) + "\u2028" + messages[3])
    assert run("crlf.txt", "--after", "2").values("following") == {near: 1, numbers: 1}
    assert run("crlf.txt", "--after", "1").values("following") == {near: 1}


def test_after_must_be_positive_integer(tmp_path, run):
    write(tmp_path / "a.txt", "本文")
    for value in ("0", "-1", "x"):
        result = run("a.txt", "--after", value)
        assert result.code == 2
        assert result.stderr == (
            "エラー: --after は 1 以上の整数で指定してください。"
            "`--help` で使い方を確かめてください\n"
        )
        assert not result.out.exists()


def test_excel_following_stays_in_sheet_counts_row_numbers_and_ignores_parts(tmp_path, run):
    f = FakeFactory(9303)
    near, gap, after_formula, after_link, other_sheet = (alpha(f) for _ in range(5))
    first = Sheet(
        row([cell("パスワード送ります", "A2")], 2)
        + row([cell(near, "A3")], 3)
        + row([cell(gap, "A20")], 20)
        + row(
            [cell("メモ", "A30", "str", formula='"パスワード "&"https://example.test/"')],
            30,
        )
        + row([cell(after_formula, "A31")], 31)
        + row([cell("リンク", "A40")], 40)
        + row([cell(after_link, "A41")], 41),
        links=hyperlink("A40", "r1", "パスワード送ります"),
        relations=[("r1", "hyperlink", "https://example.test/")],
    )
    second = Sheet(row([cell(other_sheet, "A3")], 3), name="別")
    # 試験の前提: 数式とリンク先には、URL の外に認証を示す語がある
    for text in (
        '"パスワード "&"https://example.test/"',
        "https://example.test/#パスワード送ります",
    ):
        unit = Unit(text, "book.xlsx", "xlsx", row=1, column_index=1, part="link")
        urls = review.url_intervals(unit.norm)
        assert review.word_spans(unit.norm, label.scan(unit, LABELS), LABELS, urls)
    write_book(tmp_path / "book.xlsx", [first, second])
    result = run("book.xlsx")
    assert result.code == 0
    assert result.values("following") == {near: 1}
    ((_, _, places),) = result.rows("following")
    assert "シート「一覧」・A3 セル" in places.all(cls="pos")[0].text
    assert "シート「一覧」・A2 セル" in places.all(cls="sub")[0].text
    # 行番号の差で数える（空の行も数に入る）
    assert run("book.xlsx", "--after", "18").values("following") == {near: 1, gap: 1}
    assert run("book.xlsx", "--after", "17").values("following") == {near: 1}


# ---------------------------------------------------------------------------
# 検出との関係


def test_detected_values_are_not_listed_even_elsewhere(tmp_path, run):
    f = FakeFactory(9401)
    labelled, aws, plain = f.mixed(12), f.aws().value, f.mixed(12)
    gh = f.github().value
    write(
        tmp_path / "a.txt",
        f"パスワード: {labelled}\n{labelled}\n{aws}\n{gh}\n{plain}\n",
    )
    write(tmp_path / "b.txt", f"別の場所 {labelled} {aws} {plain}\n")
    result = run("a.txt", "b.txt")
    free, following = result.values("free"), result.values("following")
    assert plain in free  # 検出されない値は出る
    for value in (labelled, aws, gh):
        assert value not in free and value not in following
    # 伏せない文脈の中に出るのはよい
    assert labelled in html_text(result.html)


def test_candidates_overlapping_detections_or_urls_are_not_listed(tmp_path, run):
    f = FakeFactory(9405)
    first, second, in_url = f.mixed(12), f.mixed(12), f.mixed(12)
    pair = f"ID,PW\n{first},{second}\n"
    # 試験の前提: 2 つの値を含む 1 つの区間が検出され、どちらの値もその区間の値と違う
    hits = cli.detect_unit(Unit(pair, "a.txt", "text"), RULES, LABELS)
    assert [hit.value for hit in hits] == [f"{first},{second}"]
    write(tmp_path / "a.txt", pair)
    link = f"参照 https://example.test/list?page={in_url}\n"
    assert cli.detect_unit(Unit(link, "b.txt", "text"), RULES, LABELS) == []
    write(tmp_path / "b.txt", link)
    result = run("a.txt", "b.txt")
    assert result.values("free") == {} and result.values("following") == {}


def test_reread_csv_does_not_double_and_keeps_table_only_values(tmp_path, run):
    f = FakeFactory(9402)
    value, other = f.mixed(12), f.mixed(12)
    text = f'ID,PW,メモ\n{other},{value},連絡済み です\n"broken\n'
    write(tmp_path / "broken.csv", text)
    # 試験の前提: 読む前は表の列で検出され、読み直した後のテキストでは、値が検出されない
    row = f"{other},{value},連絡済み です"
    assert value in detected_values(write(tmp_path / "ok.csv", f"ID,PW,メモ\n{row}\n"))
    mask_only: list = []
    reread = cli.detect_unit(
        Unit(text, "broken.csv", "text"), RULES, LABELS, mask_only_hits=mask_only
    )
    assert reread == [] and mask_only == []
    result = run("broken.csv")
    assert result.code == 2
    assert result.values("free") == {other: 1, value: 1}
    assert "一部のみ検査" in section(result.root, "files").text
    assert "エラー: 検査が欠けたファイルがあります" in result.stderr


def test_title_row_then_header_row_values_are_detected(tmp_path, run):
    f = FakeFactory(9403)
    value = f.mixed(12)
    write(tmp_path / "list.csv", f"表題\nID,password\nalice,{value}\n")
    result = run("list.csv")
    assert value not in result.values("free")
    assert value not in result.values("following")
    # 試験の前提: 見出しの行として読まなければ、この値は 1 の候補になる
    write(tmp_path / "plain.csv", f"表題\nID,メモ\nalice,{value}\n")
    assert value in run("plain.csv").values("free")


def test_allowlist_paths_and_values(tmp_path, run):
    f = FakeFactory(9404)
    allowed_value, kept, hidden = f.mixed(12), f.mixed(12), f.mixed(12)
    (tmp_path / "skip").mkdir()
    write(tmp_path / "skip" / "x.txt", f"{hidden}\nパスワード：ab\n")
    write(tmp_path / "a.txt", f"{allowed_value} {kept}\nパスワード送ります\n{allowed_value}\n")
    write(
        tmp_path / "config.toml",
        f'[allowlist]\nvalues = ["^{allowed_value}$"]\npaths = ["skip/**"]\n',
    )
    result = run("a.txt", "skip", "--config", "config.toml")
    assert result.values("free") == {kept: 1}
    assert result.values("following") == {}
    assert result.discards() == []
    assert hidden not in result.html


# ---------------------------------------------------------------------------
# 端末への出力と書き出し


def test_terminal_shows_only_counts(tmp_path, run):
    f = FakeFactory(9501)
    free_value, short, word_after, number = f.mixed(12), alpha(f, 3), alpha(f), digits(f)
    (tmp_path / "in").mkdir()
    write(
        tmp_path / "in" / "a.txt",
        f"メモ {free_value}\nパスワード：{short}\nパスワード送ります\n{word_after}\n{number}\n",
    )
    out = tmp_path / f"out-{free_value}.html"
    result = run("in", out=out)
    assert result.code == 0
    text = html_text(result.html)
    for value in (free_value, short, word_after, number):
        assert value in text  # 一覧には出る
    outputs = {"stdout": result.stdout, "stderr": result.stderr}
    assert_no_fragments([(free_value, 0), (word_after, 0), (number, 0)], outputs)
    for name, stream in outputs.items():
        assert short not in stream, name
        for path in ("a.txt", "in/", str(tmp_path), str(out), out.name, "out-"):
            assert path not in stream, (name, path)
    assert result.stderr.splitlines() == [WARNING]


def test_rule_file_error_does_not_show_rule_id(tmp_path, run):
    rid = FakeFactory(9505).mixed(12, (LOWER, DIGITS))
    write(tmp_path / "a.txt", "本文")
    write(tmp_path / "rules.toml", f'[[rules]]\nid = "{rid}"\n')
    write(tmp_path / "config.toml", '[rules]\nfiles = ["rules.toml"]\n')
    # 試験の前提: secret-miner の誤りの文言には、この規則の ID が入る
    with pytest.raises(sweep.RuleFileError, match=rid):
        sweep.load_user_rules(cli.load_config("config.toml").rule_files, RULES, LABELS)
    result = run("a.txt", "--config", "config.toml")
    assert result.code == 2 and result.stdout == ""
    assert result.stderr == (
        "エラー: 利用者の規則ファイルを読めません"
        "（どの規則かは、同じ設定で secret-miner scan を実行すると分かります）\n"
    )
    assert_no_fragments([(rid, 0)], {"stderr": result.stderr})
    assert not result.out.exists()


def test_no_inspected_files_is_an_error(tmp_path, run):
    (tmp_path / "empty").mkdir()
    result = run("empty")
    assert result.code == 2
    assert result.stdout.splitlines()[0] == "検査したファイル: 0 件"
    assert result.stderr.splitlines() == [WARNING, "エラー: 検査したファイルが 0 件です"]
    assert result.out.exists()


def test_output_permission_and_no_overwrite(tmp_path, run):
    write(tmp_path / "a.txt", FakeFactory(9502).mixed(12))
    result = run("a.txt")
    assert stat.S_IMODE(result.out.stat().st_mode) == 0o600

    existing = write(tmp_path / "existing.html", "元の中身")
    again = run("a.txt", out=existing)
    assert again.code == 2 and again.stdout == ""
    assert again.stderr == "エラー: 出力のファイルが既にあります（上書きしません）\n"
    assert existing.read_text(encoding="utf-8") == "元の中身"

    missing = run("a.txt", out=tmp_path / "missing" / "x.html")
    assert missing.code == 2
    assert missing.stderr == "エラー: 出力のファイルを置くディレクトリがありません\n"


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_write_failure_removes_partial_file(tmp_path, run, monkeypatch, cleanup_fails):
    value = FakeFactory(9503).mixed(12)
    write(tmp_path / "a.txt", f"メモ {value}")
    out = tmp_path / f"out-{value}.html"
    original_open, original_fdopen, original_unlink = os.open, os.fdopen, os.unlink
    private_fd = None

    def open_file(path, *args, **kwargs):
        nonlocal private_fd
        fd = original_open(path, *args, **kwargs)
        if str(path) == str(out):
            private_fd = fd
        return fd

    class BrokenFile:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def write(self, text):
            self.file.write(text[:200])
            self.file.flush()
            raise OSError(value)

        def __exit__(self, *args):
            self.file.close()

    def fdopen(fd, *args, **kwargs):
        file = original_fdopen(fd, *args, **kwargs)
        return BrokenFile(file) if fd == private_fd else file

    def unlink(path, *args, **kwargs):
        if cleanup_fails and str(path) == str(out):
            raise OSError(value)
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", open_file)
    monkeypatch.setattr(os, "fdopen", fdopen)
    monkeypatch.setattr(os, "unlink", unlink)
    result = run("a.txt", out=out)
    assert result.code == 2 and result.stdout == ""
    assert out.exists() == cleanup_fails
    lines = result.stderr.splitlines()
    assert "エラー: 一覧を書き出せません（OSError）" in lines
    assert ("エラー: 書きかけの一覧が残っています。手で消してください" in lines) == cleanup_fails
    assert WARNING not in lines
    assert_no_fragments([(value, 0)], {"stderr": result.stderr})
    assert str(out) not in result.stderr and "out-" not in result.stderr


def test_same_input_gives_same_output(tmp_path, run):
    f = FakeFactory(9504)
    shared = f.mixed(12)
    write(tmp_path / "a.txt", f"{shared}\nパスワード送ります\n{alpha(f)}\nパスワード：ab\n")
    write(
        tmp_path / "b.csv", f"名前,本文\n山田,{shared}\n山田,パスワード送ります\n山田,{alpha(f)}\n"
    )
    first = run("a.txt", "b.csv")
    second = run("b.csv", "a.txt")
    assert first.out.read_bytes() == second.out.read_bytes()
    assert first.stdout == second.stdout
    assert first.values("free") == {shared: 2}


# ---------------------------------------------------------------------------
# HTML の安全


PAYLOADS = ["<script>alert(1)</script>", "<style>.note{display:none}</style>", "</style>"]


def build_result(text: str) -> object:
    location = Location(
        path=text,
        kind="xlsx",
        row=2,
        column_index=1,
        column_name=text,
        char=5,
        sheet=text,
        sheet_index=1,
        part="cell",
    )
    context = sweep.excerpt("前の文 " + text + " 後ろの文", 4, 4 + len(text))
    word = sweep.Word(location, context)
    return sweep.SweepResult(
        records=[FileRecord(text, "xlsx", status="partial", reasons=[text])],
        after=3,
        free=[(text, 4, [sweep.Place(location, context)])],
        discards=[sweep.Discard("too_short", location, context)],
        following=[(text, 1, [sweep.Place(location, context, word)])],
    )


@pytest.mark.parametrize("payload", PAYLOADS)
def test_html_boundaries_and_exact_static_elements(payload):
    document = sweep.render_html(build_result(payload))
    expected = sweep.render_html(build_result("通常の文字"))
    assert assert_safe(document) == assert_safe(expected)
    root = tree(document)
    assert len(root.all("style")) == len(root.all("title")) == 1
    assert (
        root.all("style")[0].text.strip()
        == resources.files("secret_miner").joinpath("data/report.css").read_text().strip()
    )
    csp = [n for n in root.all("meta") if n.attrs.get("http-equiv") == "Content-Security-Policy"]
    assert len(csp) == 1 and csp[0].attrs["content"] == CSP
    assert root.all("div")[0].attrs["class"] == "wrap unmasked"
    for section_id in ("free", "discarded", "following"):
        part = section(root, section_id)
        assert part.all(cls="path")[0].text == payload
        assert f"シート「{payload}」" in part.all(cls="pos")[0].text
        assert part.all("mark", "hit")[0].text == payload
    for section_id in ("free", "following"):
        assert section(root, section_id).all(cls="mono")[0].text.startswith(payload)
    assert payload in section(root, "files").text
    assert root.all(cls="unmasked-warning")[0].text == (
        "このファイルは、見つけた値をそのまま含む。"
        "共有しない。同期フォルダに置かない。確認が済んだら消す。"
    )


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payloads_in_workbook_stay_text(tmp_path, run, payload):
    value = FakeFactory(9601).mixed(12)
    write_book(
        tmp_path / "book.xlsx",
        [Sheet(row([cell(f"{payload} {value}", "A1")], 1), name=payload)],
    )
    write(tmp_path / f"{payload.replace('/', '_')}.txt", f"{payload} {value}\n")
    result = run(".")
    assert_safe(result.html)
    root = result.root
    part = section(root, "free")
    assert result.values("free") == {value: 2}
    contexts = [c.text for c in part.all(cls="ctx")]
    assert len(contexts) == 2 and all(f"{payload} {value}" in c for c in contexts)
    assert any(f"シート「{payload}」" in p.text for p in part.all(cls="pos"))
    assert len(root.all("style")) == 1 and len(root.all("script")) == 0
