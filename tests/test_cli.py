"""CLI の流れ、終了コード、エラーの文言、出力先、設定。"""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

import pytest
from fakes import FakeFactory, fragments

from secret_miner import cli


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 終了コード（8 章の表）


def test_exit_0_when_nothing_found(tmp_path, scan):
    write(tmp_path / "a.txt", "パスワードは別途お送りします\n")
    run = scan("a.txt")
    assert run.code == 0
    assert run.stdout.splitlines()[0] == "検出: 0 件（高 0・中 0・低 0）"
    assert run.stdout.splitlines()[1].startswith("レポート: ")
    assert "検出はありません。" in run.report


def test_exit_1_when_finding_at_or_above_fail_on(tmp_path, scan):
    aws = FakeFactory().aws()  # 確度「中」
    write(tmp_path / "a.txt", f"キーは{aws.value}です\n")
    assert scan("a.txt").code == 1
    assert scan("a.txt", extra=("--fail-on", "low")).code == 1
    assert scan("a.txt", extra=("--fail-on", "high")).code == 0


def test_fail_on_from_config_and_cli_override(tmp_path, scan):
    aws = FakeFactory().aws()
    write(tmp_path / "a.txt", f"キーは{aws.value}です\n")
    write(tmp_path / "secret-miner.toml", '[output]\nfail_on = "high"\n')
    assert scan("a.txt").code == 0
    assert scan("a.txt", extra=("--fail-on", "medium")).code == 1


def test_exit_2_when_text_over_limit(tmp_path, scan):
    write(tmp_path / "secret-miner.toml", "[scan]\nmax_text_mb = 0.001\n")
    write(tmp_path / "big.txt", "あ" * 1000)
    write(tmp_path / "small.txt", "ok\n")
    run = scan("big.txt", "small.txt")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert (entry["status"], entry["reasons"]) == ("unscanned", ["テキストの上限を超えている"])
    assert "警告: big.txt: 未検査（テキストの上限を超えている）" in run.stderr


def test_exit_2_takes_priority_over_findings(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "a.txt", gh.value)
    (tmp_path / "b.txt").write_bytes(("あ" * 2000).encode() + b"\xff")
    run = scan("a.txt", "b.txt")
    assert run.code == 2
    assert run.findings["exit_code"] == 2
    assert "終了コード 2" in run.report


def test_exit_2_when_no_file_inspected(tmp_path, scan):
    (tmp_path / "empty").mkdir()
    run = scan("empty")
    assert run.code == 2
    assert "検査したファイルが 0 件です" in run.stderr


def test_exit_2_when_only_binary(tmp_path, scan):
    (tmp_path / "a.bin").write_bytes(b"\x00\x01\x02")
    assert scan("a.bin").code == 2


def test_exit_2_when_path_missing(tmp_path, scan):
    write(tmp_path / "a.txt", "x")
    run = scan("a.txt", "nothing-here")
    assert run.code == 2
    assert "入力のパスが見つかりません（2 番目の入力）" in run.stderr
    assert "nothing-here" not in run.stderr
    assert run.run_dir is None


# ---------------------------------------------------------------------------
# 複数の入力と出力先


def test_files_and_directories_in_one_report(tmp_path, scan):
    f = FakeFactory()
    gh, gl = f.github(), f.gitlab()
    write(tmp_path / "docs" / "ops" / "a.md", f"キー: {gh.value}\n")
    write(tmp_path / "docs" / "b.md", "なし\n")
    write(tmp_path / "c.csv", f"ID,トークン\nalice,{gl.value}\n")
    run = scan("docs/", "c.csv")
    assert run.code == 1
    assert run.findings["summary"]["files_inspected"] == 3
    paths = sorted(loc["path"] for f in run.findings["findings"] for loc in f["locations"])
    assert paths == ["c.csv", "docs/ops/a.md"]  # 引数に書いたパスを先頭に付ける
    assert len(list((tmp_path / "out").iterdir())) == 1


def test_same_file_twice_is_scanned_once(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "d" / "a.txt", gh.value)
    run = scan("d", "d/a.txt", "./d/a.txt")
    assert run.findings["summary"]["files_inspected"] == 1
    (finding,) = run.findings["findings"]
    assert len(finding["locations"]) == 1


def test_output_under_input_is_not_scanned(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "a.txt", gh.value)
    first = scan(".", out_dir=None)
    assert first.code == 1
    reports = tmp_path / "secret-miner-reports"
    assert reports.is_dir()
    # 既定の出力先は入力（カレントディレクトリ）の下にあるが、検査しない
    second = scan(".", out_dir=None)
    assert second.code == 1
    runs = sorted(reports.iterdir())
    assert len(runs) == 2
    doc = json.loads((runs[-1] / "findings.json").read_text(encoding="utf-8"))
    assert doc["summary"]["files_inspected"] == 1


def test_output_given_as_input_is_rejected(tmp_path, scan):
    write(tmp_path / "a.txt", "x")
    (tmp_path / "out" / "old").mkdir(parents=True)
    run = scan("a.txt", "out")
    assert run.code == 2
    assert "出力先かその中が入力に指定されています（2 番目の入力）" in run.stderr
    run = scan("out/old")
    assert run.code == 2


def test_symlinks_are_not_followed(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "outside" / "s.txt", gh.value)
    write(tmp_path / "d" / "a.txt", "なし\n")
    os.symlink(tmp_path / "outside", tmp_path / "d" / "link")
    run = scan("d")
    assert run.code == 0
    (entry,) = run.findings["files"]
    assert entry["status"] == "excluded"
    assert "シンボリックリンク" in entry["reasons"][0]


def test_include_and_exclude(tmp_path, scan):
    f = FakeFactory()
    write(tmp_path / "d" / "a.md", f.github().value)
    write(tmp_path / "d" / "archive" / "b.md", f.github().value)
    write(tmp_path / "d" / "c.txt", f.github().value)
    write(
        tmp_path / "secret-miner.toml",
        '[scan]\ninclude = ["**/*.md"]\nexclude = ["archive/**"]\n',
    )
    run = scan("d")
    assert run.findings["summary"]["files_inspected"] == 1
    assert run.findings["findings"][0]["locations"][0]["path"] == "d/a.md"


# ---------------------------------------------------------------------------
# 引数と設定の誤り（入力した値を出さない）


SECRET = "Zx9" + "Qw7Ty5Ui3Op1"


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "a.txt", "--fail-on", SECRET],
        ["scan", "a.txt", f"--{SECRET}"],
        ["scan", "a.txt", "--out"],
        [SECRET],
        [],
    ],
)
def test_argument_errors_do_not_echo_input(tmp_path, capsys, monkeypatch, argv):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "a.txt", "x")
    code = cli.main(argv)
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.startswith("エラー: ")
    assert captured.out == ""
    for text in (captured.err, captured.out):
        assert not fragments(SECRET) & fragments(text)


@pytest.mark.parametrize(
    "toml,expected",
    [
        (f'[scan]\n{SECRET} = "x"\n', "エラー: 設定の [scan] の中に使えないキーがあります\n"),
        (f"[output]\n{SECRET} = 1\n", "エラー: 設定の [output] の中に使えないキーがあります\n"),
        (f'{SECRET} = "x"\n', "エラー: 設定に使えない表かキーがあります\n"),
        (f'[detect]\nmeeting_passcode = "{SECRET}"\n', "detect.meeting_passcode"),
        (f"[detect]\n{SECRET} = 1\n", "エラー: 設定の [detect] の中に使えないキーがあります\n"),
        (f'[allowlist]\nvalues = "{SECRET}"\n', "allowlist.values"),
        (f'[allowlist]\nvalues = ["({SECRET}"]\n', "設定の正規表現を読めません: allowlist.values"),
        (f'[allowlist]\nvalues = ["[[:alpha:]]{SECRET}"]\n', "POSIX の文字クラス"),
        (f'[allowlist]\nvalues = ["{SECRET}(?i)x"]\n', "式の途中に置いた全体のフラグ"),
        (f'[allowlist]\npaths = "{SECRET}"\n', "allowlist.paths"),
        ('[allowlist]\npaths = [""]\n', "allowlist.paths"),
        (
            f"[allowlist]\n{SECRET} = 1\n",
            "エラー: 設定の [allowlist] の中に使えないキーがあります\n",
        ),
        (f'[output]\nfail_on = "{SECRET}"\n', "output.fail_on"),
        (f'[output]\nfail_on = ["{SECRET}"]\n', "output.fail_on"),
        (f'[output]\ndir = ["{SECRET}"]\n', "output.dir"),
        (f'[scan]\nmax_text_mb = "{SECRET}"\n', "scan.max_text_mb"),
        (f'[scan]\nencoding = {{ "{SECRET}/**" = "{SECRET}" }}\n', "scan.encoding"),
        (f'[scan]\ninclude = "{SECRET}"\n', "scan.include"),
        (f'[scan]\nx = "{SECRET}\n', "TOML として読めません"),
        (f'["{SECRET} あ"]\nx = 1\n', "設定に使えない表かキーがあります"),
    ],
)
def test_config_errors_do_not_echo_values(tmp_path, scan, toml, expected):
    write(tmp_path / "secret-miner.toml", toml)
    write(tmp_path / "a.txt", "x")
    run = scan("a.txt")
    assert run.code == 2
    assert expected in run.stderr
    assert run.run_dir is None
    # 知らないキーの名前も、値も出さない
    assert not fragments(SECRET) & fragments(run.stderr + run.stdout)


def test_unknown_key_with_token_is_not_echoed(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "secret-miner.toml", f"[scan]\n{gh.value} = true\n[{gh.value}]\nx = 1\n")
    write(tmp_path / "a.txt", "x")
    run = scan("a.txt")
    assert run.code == 2
    assert not fragments(gh.value[4:]) & fragments(run.stderr + run.stdout)


def test_config_file_option(tmp_path, scan):
    aws = FakeFactory().aws()
    write(tmp_path / "a.txt", aws.value)
    write(tmp_path / "conf" / "x.toml", '[output]\nfail_on = "high"\n')
    assert scan("a.txt", extra=("--config", "conf/x.toml")).code == 0
    run = scan("a.txt", extra=("--config", f"conf/{SECRET}.toml"))
    assert run.code == 2
    assert "設定ファイルが見つかりません（--config）" in run.stderr
    assert SECRET not in run.stderr


def test_output_dir_from_config(tmp_path, scan):
    write(tmp_path / "a.txt", "x")
    write(tmp_path / "secret-miner.toml", '[output]\ndir = "reports"\n')
    run = scan("a.txt", out_dir=None)
    assert run.code == 0
    assert (tmp_path / "reports").is_dir()
    assert "レポート: reports/" in run.stdout


def test_unexpected_exception_shows_class_name_only(tmp_path, scan, monkeypatch):
    write(tmp_path / "a.txt", "x")

    def boom(*args, **kwargs):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(cli, "group_findings", boom)
    run = scan("a.txt")
    assert run.code == 2
    assert run.stderr == "エラー: 想定外のエラーで止まりました（RuntimeError）\n"


def test_help_and_version(capsys):
    # 版は pyproject.toml と __init__.py の 2 か所に書く。ずれたらここで落ちる
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    version = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out == f"secret-miner {version}\n"
    assert cli.main(["scan", "--help"]) == 0
    assert "--fail-on" in capsys.readouterr().out


def test_stdout_has_only_counts_and_report_location(tmp_path, scan):
    gh = FakeFactory().github()
    write(tmp_path / "docs" / "a.txt", gh.value)
    run = scan("docs")
    lines = run.stdout.splitlines()
    assert len(lines) == 2
    assert lines[0] == "検出: 1 件（高 1・中 0・低 0）"
    assert "docs" not in run.stdout


def test_text_limit_is_checked_before_encoding_detection(tmp_path, scan, monkeypatch):
    from secret_miner import sources

    write(tmp_path / "secret-miner.toml", "[scan]\nmax_text_mb = 0.001\n")
    write(tmp_path / "big.txt", "あ" * 1000)
    (tmp_path / "big.bin").write_bytes(b"\x00" * 5000)
    write(tmp_path / "small.txt", "ok\n")
    real = sources.decide_encoding
    seen = []

    def spy(path, head, configured):
        seen.append(os.path.basename(path))
        return real(path, head, configured)

    monkeypatch.setattr(sources, "decide_encoding", spy)
    run = scan("big.txt", "big.bin", "small.txt")
    assert seen == ["small.txt"]  # 上限を超えたテキストとバイナリは、ファイル全体を読まない
    assert run.code == 2
    statuses = {e["path"]: (e["status"], e["reasons"]) for e in run.findings["files"]}
    assert statuses == {
        "big.bin": ("excluded", ["バイナリ（先頭 8 KB に NUL を含む）"]),
        "big.txt": ("unscanned", ["テキストの上限を超えている"]),
    }


def _summary(run):
    locs = [
        (loc["display"], loc["confidence"])
        for f in run.findings["findings"]
        for loc in f["locations"]
    ]
    statuses = sorted((e["path"], e["status"]) for e in run.findings["files"])
    keys = ("files_inspected", "findings", "by_confidence")
    return run.code, {k: run.findings["summary"][k] for k in keys}, sorted(locs), statuses


def test_same_file_via_file_and_directory_does_not_depend_on_order(tmp_path, scan):
    gh = FakeFactory().github()
    nested = tmp_path / "data" / "nested"
    nested.mkdir(parents=True)
    (nested / "a.txt").write_bytes(f"キーは{gh.value}です\n".encode("utf-16-le"))
    write(tmp_path / "data" / "b.txt", "なし\n")
    write(tmp_path / "secret-miner.toml", '[scan]\nencoding = { "a.txt" = "utf-16-le" }\n')
    first = scan("data", "data/nested/a.txt")
    second = scan("data/nested/a.txt", "data")
    assert _summary(first) == _summary(second)
    # 直接指定したファイルの経路（相対パスは a.txt）が優先され、設定の文字コードが効く
    assert first.code == 1
    (finding,) = first.findings["findings"]
    assert finding["locations"][0]["display"] == "data/nested/a.txt  1 行目・4 桁目"


def test_overlapping_directories_do_not_depend_on_order(tmp_path, scan):
    gh = FakeFactory().github()
    nested = tmp_path / "data" / "nested"
    nested.mkdir(parents=True)
    (nested / "a.txt").write_bytes(f"キーは{gh.value}です\n".encode("utf-16-le"))
    write(nested / "c.txt", f"{gh.value}\n")
    write(tmp_path / "secret-miner.toml", '[scan]\nencoding = { "a.txt" = "utf-16-le" }\n')
    first = scan("data", "data/nested")
    second = scan("data/nested", "data")
    assert _summary(first) == _summary(second)


def test_input_error_position_is_the_written_order(tmp_path, scan):
    write(tmp_path / "d" / "a.txt", "x")
    write(tmp_path / "b.txt", "x")
    run = scan("d", "b.txt", "missing")
    assert "入力のパスが見つかりません（3 番目の入力）" in run.stderr


def test_huge_csv_field_limit_is_clamped(tmp_path, scan):
    gh = FakeFactory().github()
    write(
        tmp_path / "secret-miner.toml",
        "[scan]\nmax_csv_field_mb = 8796093022208\nmax_text_mb = 1e308\n",
    )
    write(tmp_path / "a.csv", f"ID,メモ\nalice,{gh.value}\n")
    write(tmp_path / "b.txt", f"{gh.value}\n")
    run = scan("a.csv", "b.txt")
    assert run.code == 1, run.stderr
    assert run.findings["files"] == []
    (finding,) = run.findings["findings"]
    assert len(finding["locations"]) == 2


@pytest.mark.parametrize("key", ["max_text_mb", "max_csv_field_mb"])
@pytest.mark.parametrize("value", ["inf", "-inf", "nan", "0", "-1"])
def test_non_finite_limits_are_config_errors(tmp_path, scan, key, value):
    write(tmp_path / "secret-miner.toml", f"[scan]\n{key} = {value}\n")
    write(tmp_path / "a.csv", "ID,メモ\nalice,x\n")
    run = scan("a.csv")
    assert run.code == 2
    assert run.stderr == f"エラー: 設定の値が正しくありません（正の有限の数）: scan.{key}\n"
    assert run.run_dir is None
