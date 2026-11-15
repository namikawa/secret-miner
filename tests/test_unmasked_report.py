"""PR 8 の受け入れ基準 1〜7: 明示的な出力、表示、安全、漏れ防止、後始末。"""

from __future__ import annotations

import csv
import os
import stat
from dataclasses import replace
from datetime import datetime
from importlib import resources
from pathlib import Path

import pytest
from fakes import FakeFactory
from html_helpers import html_text
from test_html_report import PAYLOADS, assert_safe, section, tree
from test_leak import assert_no_fragments
from xlsx_builder import Sheet, rows, write_book

from secret_miner import cli
from secret_miner.detectors import Hit, label
from secret_miner.filters import Policy, merge_hits
from secret_miner.mask import Masker, char_classes, literal
from secret_miner.report import (
    ScanResult,
    group_findings,
    render_html,
    render_json,
    render_unmasked_html,
)
from secret_miner.review import Review
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import FileRecord, Row, Unit

NOW = datetime(2026, 11, 15, 12, 34, 56)
LABELS = load_labels()
RULES = load_known_rules()
WARNING = "警告: 値をそのまま含むレポートを書き出しました。共有せず、確認が済んだら消してください"


def unmasked(run):
    return (run.run_dir / "report-unmasked.html").read_text(encoding="utf-8")


def make_result(hits, review=None, records=None):
    review = review or Review()
    masker = Masker(hits, LABELS.all_words, extra_values=review.selected_values())
    result = ScanResult(
        group_findings(hits, masker, retain_hits=True),
        records or [FileRecord(hits[0].unit.path)],
        "medium",
        1,
        NOW,
        review=review.summarize(masker),
    )
    return result, masker, review


def test_opt_in_unchanged_outputs_permissions_warnings_and_repeatability(
    tmp_path, scan, monkeypatch
):
    class Clock(datetime):
        @classmethod
        def now(cls):
            return NOW

    monkeypatch.setattr(cli, "datetime", Clock)
    f = FakeFactory(801)
    value, selected = f.github().value, f.mixed(14)
    (tmp_path / "a.txt").write_text(
        f"{value}\nパスワードを {selected} に変更します", encoding="utf-8"
    )
    ordinary = scan("a.txt")
    assert not (ordinary.run_dir / "report-unmasked.html").exists()
    enabled = scan("a.txt", extra=("--unmasked-report",))
    repeated = scan("a.txt", extra=("--unmasked-report",))
    assert ordinary.code == enabled.code == repeated.code == 1
    for name in ("report.html", "findings.json"):
        assert (ordinary.run_dir / name).read_bytes() == (enabled.run_dir / name).read_bytes()
    assert unmasked(enabled) == unmasked(repeated)
    assert {p.name for p in enabled.run_dir.iterdir()} == {
        "report.html",
        "findings.json",
        "report-unmasked.html",
    }
    assert stat.S_IMODE((enabled.run_dir / "report-unmasked.html").stat().st_mode) == 0o600
    assert enabled.stdout.splitlines()[-2:] == [
        f"レポート: {enabled.run_dir}/report.html",
        f"レポート（伏せ字なし）: {enabled.run_dir}/report-unmasked.html",
    ]
    assert enabled.stderr.splitlines() == [WARNING]
    root = tree(unmasked(enabled))
    assert root.all("h1")[0].text.endswith("（伏せ字なし）")
    note = root.all(cls="unmasked-warning")[0].text
    for text in ("値をそのまま含む", "共有しない", "同期フォルダに置かない", "確認が済んだら消す"):
        assert text in note
    assert value in html_text(unmasked(enabled)) and selected in html_text(unmasked(enabled))
    assert_no_fragments(
        [(value, 4), (selected, 0)],
        {
            "report.html": enabled.html,
            "json": (enabled.run_dir / "findings.json").read_text(),
            "stdout": enabled.stdout,
            "stderr": enabled.stderr,
        },
    )


@pytest.mark.parametrize("table", ["", "scan", "output", "detect", "allowlist", "rules"])
def test_configuration_cannot_enable_unmasked(tmp_path, scan, table):
    (tmp_path / "a.txt").write_text("本文", encoding="utf-8")
    (tmp_path / "config.toml").write_text(
        (f"[{table}]\n" if table else "") + "unmasked_report = true\n", encoding="utf-8"
    )
    run = scan("a.txt", extra=("--config", "config.toml", "--unmasked-report"))
    assert run.code == 2 and run.run_dir is None
    assert "使えない" in run.stderr


def test_option_help(tmp_path, scan):
    run = scan("--help")
    assert run.code == 0
    assert "--unmasked-report" in run.stdout and "共有しない" in run.stdout


def test_all_places_review_metadata_order_and_sections(tmp_path, scan):
    f = FakeFactory(802)
    first, second, selected = f.github().value, f.gitlab().value, f.mixed(14)
    filename = f"memo-{first}.txt"
    (tmp_path / filename).write_text(
        f"前の文 {first} 隣の値 {second}\nパスワードを {selected} に変更します", encoding="utf-8"
    )
    header = "番号9-" + second
    with (tmp_path / "a.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([[header], [first], [f"パスワードを {selected} に変更します"]])
    write_book(
        tmp_path / "a.xlsx",
        [
            Sheet(
                rows(
                    [
                        [header],
                        [first],
                        [f"パスワードを {selected} に変更します"],
                    ]
                ),
                name=selected,
            )
        ],
    )
    run = scan(filename, "a.csv", "a.xlsx", extra=("--unmasked-report",))
    masked, raw = tree(run.html), tree(unmasked(run))
    assert [s.attrs["id"] for s in raw.all("section")] == [
        s.attrs["id"] for s in masked.all("section")
    ]
    assert section(raw, "stats").text == section(masked, "stats").text
    assert section(raw, "limits").text == section(masked, "limits").text
    articles = raw.all("article")
    assert [a.attrs["id"] for a in articles] == [a.attrs["id"] for a in masked.all("article")]
    assert [a.all(cls="num")[0].text for a in articles] == [
        f["id"] for f in run.findings["findings"]
    ]
    for article, finding in zip(articles, run.findings["findings"], strict=True):
        contexts = article.all(cls="ctx")
        assert len(contexts) == len(finding["locations"])
        value = article.all(cls="value")[0].text.split("（")[0]
        for context in contexts:
            assert [m.text for m in context.all("mark", "hit")] == [value]
        # 同じ場所順のまま、値が含まれるパス・シート名・列名を復元する。
        for path, loc in zip(article.all(cls="path"), finding["locations"], strict=True):
            assert path.text in (filename, "a.csv", "a.xlsx")
            if loc["kind"] == "csv":
                assert header[:40] in article.text
    known_article = next(a for a in articles if a.all(cls="value")[0].text.startswith(first))
    assert any(second in ctx.text for ctx in known_article.all(cls="ctx"))
    review = section(raw, "review")
    assert [h.text for h in review.all("th")][:3] == ["場所", "値", "前後の文脈"]
    review_rows = review.all("tr")[1:]
    expected = [i for k in run.findings["review"]["kinds"] for i in k["items"]]
    assert len(review_rows) == len(expected) == 3
    for row, item in zip(review_rows, expected, strict=True):
        assert (
            row.all(cls="path")[0].text
            == {"text": filename, "csv": "a.csv", "xlsx": "a.xlsx"}[item["kind"]]
        )
        assert selected in row.all("td")[1].text
        assert row.all("mark", "hit")[0].text == selected
        assert f"{len(selected)} 文字・{char_classes(selected)}" in row.text
    assert any(f"シート「{selected}」" in pos.text for pos in raw.all(cls="pos"))


@pytest.mark.parametrize("long_value", [False, True])
def test_table_context_uses_unmasked_lengths_and_keeps_value_cell(tmp_path, scan, long_value):
    f = FakeFactory(803)
    value = f.mixed(480 if long_value else 14)
    headers = [f"列{i}" for i in range(15)]
    headers[7] = "PW"
    cells = [f"欄{i}=" + f.mixed(65) for i in range(15)]
    cells[7] = value
    with (tmp_path / "a.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([headers, cells])
    run = scan("a.csv", extra=("--unmasked-report",))
    article = tree(unmasked(run)).all("article")[0]
    context = article.all(cls="ctx")[0]
    assert context.all("mark", "hit")[0].text == value
    kept = [i for i in range(15) if f"{headers[i]}: " in context.text]
    if long_value:
        assert kept == [7] and len(context.text) > 400
    else:
        assert len(context.text) <= 400
        # 左右同距離では左を先に選び、欄の中身は先頭 40 文字だけを出す。
        assert kept == [3, 4, 5, 6, 7, 8, 9, 10]
        for i in kept:
            if i != 7:
                assert cells[i][:40] + "…" in context.text
                assert cells[i][40:] not in context.text
    assert (
        len(context.text) > len(tree(run.html).all("article")[0].all(cls="ctx")[0].text)
        or not long_value
    )


@pytest.mark.parametrize("payload", [*PAYLOADS, "<style>.note{display:none}</style>"])
def test_html_boundaries_and_exact_static_elements(payload):
    def render(text, value):
        unit = Unit(
            "前の文 " + value + " 後ろの文",
            text,
            "xlsx",
            sheet=text,
            sheet_index=1,
            row=2,
            column_index=1,
            column_name=text,
            part="cell",
        )
        row = Row([unit], [text], False)
        hit = Hit(
            unit, 4, 4 + len(value), label.PASSWORD_RULE, "medium", ["label-password"], row=row
        )
        result, masker, review = make_result(
            [hit],
            records=[FileRecord(text, "xlsx", status="partial", reasons=[text], warnings=[text])],
        )
        return result, masker, review

    value = FakeFactory(804).github().value
    result, masker, review = render(payload, value)
    masked = render_html(result, masker)
    raw_result, raw_masker, raw_review = render(payload, payload)
    raw = render_unmasked_html(raw_result, raw_masker, raw_review)
    baseline, base_masker, base_review = render("通常の文字", value)
    for document, expected in (
        (masked, render_html(baseline, base_masker)),
        (raw, render_unmasked_html(baseline, base_masker, base_review)),
    ):
        assert assert_safe(document) == assert_safe(expected)
        root = tree(document)
        assert len(root.all("style")) == len(root.all("title")) == 1
        assert (
            root.all("style")[0].text.strip()
            == resources.files("secret_miner").joinpath("data/report.css").read_text().strip()
        )
        csp = [
            n for n in root.all("meta") if n.attrs.get("http-equiv") == "Content-Security-Policy"
        ]
        assert len(csp) == 1
        assert (
            csp[0].attrs["content"]
            == "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
        )
        assert root.all(cls="path")[0].text == payload
        assert f"シート「{payload}」" in root.all(cls="pos")[0].text
    raw_tree = tree(raw)
    assert raw_tree.all(cls="value")[0].text.startswith(payload)
    context = raw_tree.all(cls="ctx")[0]
    assert context.all("mark", "hit")[0].text == payload
    assert payload + ": 前の文 " in context.text  # 列名
    assert payload in section(raw_tree, "files").text


def test_raw_render_does_not_mutate_shared_results_and_context_windows():
    f = FakeFactory(805)
    value, other, selected = f.github().value, f.gitlab().value, f.mixed(14)
    unit = Unit("あ" * 60 + value + " " + other + "い" * 60, "x.txt", "text")
    hits = merge_hits(cli.detect_unit(unit, RULES, LABELS))
    review_unit = Unit(
        "う" * 200 + f"パスワードを {selected} に変更します" + "え" * 200, "r.txt", "text"
    )
    review = Review()
    review.add(review_unit, label.scan(review_unit, LABELS), LABELS, [], Policy())
    result, masker, review = make_result(hits, review)
    before = render_html(result, masker), render_json(result, masker)
    raw = tree(render_unmasked_html(result, masker, review))
    assert before == (render_html(result, masker), render_json(result, masker))
    for article, finding in zip(raw.all("article"), result.findings, strict=True):
        hit = finding.places[0].hit
        expected = "…" + literal(unit.text[hit.start - 40 : hit.end + 40]) + "…"
        assert article.all(cls="ctx")[0].text == expected
        assert [m.text for m in article.all("mark")] == [hit.value]
    context = section(raw, "review").all(cls="ctx")[0]
    start = review_unit.text.index(selected)
    assert context.text == "…" + review_unit.text[start - 40 : start + len(selected) + 40] + "…"
    assert context.all("mark")[0].text == selected
    assert ".unmasked .value" in raw.all("style")[0].text
    assert ".unmasked table.grid td.mono" in raw.all("style")[0].text


def test_user_metadata_and_control_characters():
    value = FakeFactory(806).mixed(14) + "\r\n\t\x01"
    unit = Unit(value, value, "text")
    rule = replace(label.PASSWORD_RULE, id=value, name=value, kind=value, user_defined=True)
    hit = Hit(unit, 0, len(value), rule, "medium", [value])
    result, masker, review = make_result([hit])
    raw = tree(render_unmasked_html(result, masker, review))
    article = raw.all("article")[0]
    for cls in ("value", "f-title", "kind", "rule", "path"):
        assert literal(value) in article.all(cls=cls)[0].text
    assert article.all("mark")[0].text == literal(value)
    assert f"{len(value)} 文字・{char_classes(value)}" in article.all(cls="value")[0].text


@pytest.mark.parametrize("failure", [OSError, KeyboardInterrupt])
@pytest.mark.parametrize("stage", ["write", "close"])
@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_failed_write_or_close_removes_only_new_private_file(
    tmp_path, scan, monkeypatch, failure, stage, cleanup_fails
):
    value = FakeFactory(807).github().value
    (tmp_path / "a.txt").write_text(value, encoding="utf-8")
    original_fdopen = os.fdopen
    original_unlink = os.unlink
    original_open = os.open
    private_fd = None

    def open_file(path, *args, **kwargs):
        nonlocal private_fd
        fd = original_open(path, *args, **kwargs)
        if str(path).endswith("report-unmasked.html"):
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
            if stage == "write":
                raise failure(value)

        def __exit__(self, *args):
            self.file.close()
            if stage == "close":
                raise failure(value)

    def fdopen(fd, *args, **kwargs):
        file = original_fdopen(fd, *args, **kwargs)
        return BrokenFile(file) if fd == private_fd else file

    def unlink(path, *args, **kwargs):
        if cleanup_fails and str(path).endswith("report-unmasked.html"):
            raise OSError(value)
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", open_file)
    monkeypatch.setattr(os, "fdopen", fdopen)
    monkeypatch.setattr(os, "unlink", unlink)
    run = scan("a.txt", out_dir=tmp_path / f"out-{value}", extra=("--unmasked-report",))
    assert run.code == 2 and run.stdout == ""
    assert (run.run_dir / "report-unmasked.html").exists() == cleanup_fails
    assert (run.run_dir / "report.html").exists() and (run.run_dir / "findings.json").exists()
    error = (
        "エラー: 中断しました"
        if failure is KeyboardInterrupt
        else "エラー: 伏せ字なしのレポートを書き出せません（OSError）"
    )
    assert error in run.stderr
    if cleanup_fails:
        assert "書きかけの伏せ字なしのレポートが残っています。手で消してください: " in run.stderr
        assert "report-unmasked.html" in run.stderr
        assert masker_path(value, run.run_dir) in run.stderr
    assert WARNING not in run.stderr
    assert_no_fragments([(value, 4)], {"stderr": run.stderr})


def masker_path(value, path):
    return str(path).replace(value, f"{value[:4]}…（{len(value)} 文字）") + "/report-unmasked.html"


def test_open_failure_preserves_existing_file(tmp_path, scan, monkeypatch):
    (tmp_path / "a.txt").write_text(FakeFactory(808).github().value, encoding="utf-8")
    original = cli.create_run_dir

    def create(*args):
        run_dir = original(*args)
        (Path(run_dir) / "report-unmasked.html").write_text("既存のファイル", encoding="utf-8")
        return run_dir

    monkeypatch.setattr(cli, "create_run_dir", create)
    run = scan("a.txt", extra=("--unmasked-report",))
    assert run.code == 2 and run.stdout == ""
    assert unmasked(run) == "既存のファイル"
    assert run.stderr == "エラー: 伏せ字なしのレポートを書き出せません（FileExistsError）\n"


def test_unmasked_build_only_after_masked_files_are_written(tmp_path, scan, monkeypatch):
    (tmp_path / "a.txt").write_text("本文", encoding="utf-8")
    original = cli.render_unmasked_html
    calls = []

    def render(*args):
        run_dirs = list((tmp_path / "out").iterdir())
        assert (run_dirs[-1] / "report.html").exists()
        assert (run_dirs[-1] / "findings.json").exists()
        calls.append(True)
        return original(*args)

    monkeypatch.setattr(cli, "render_unmasked_html", render)
    assert scan("a.txt").code == 0
    assert calls == []
    assert scan("a.txt", extra=("--unmasked-report",)).code == 0
    assert calls == [True]


@pytest.mark.parametrize("payload", [*PAYLOADS, "<style>.note{display:none}</style>"])
def test_review_preserves_input_as_text(payload):
    value = FakeFactory(809).mixed(14)
    unit = Unit(
        f"{payload} パスワードを {value} {payload}",
        payload,
        "xlsx",
        sheet=payload,
        sheet_index=1,
        row=2,
        column_index=1,
        column_name=payload,
        part="cell",
    )
    review = Review()
    review.add(unit, label.scan(unit, LABELS), LABELS, [], Policy())
    assert list(review.selected_values()) == [value]
    result, masker, review = make_result([], review, [FileRecord(payload, "xlsx")])
    raw = render_unmasked_html(result, masker, review)
    assert_safe(raw)
    review_section = section(tree(raw), "review")
    assert review_section.all(cls="path")[0].text == payload
    assert f"シート「{payload}」" in review_section.all(cls="pos")[0].text
    assert payload in review_section.all(cls="ctx")[0].text
    assert review_section.all("mark")[0].text == value


@pytest.mark.parametrize("blank", ["", " 　 "])
def test_blank_column_name_falls_back_to_column_number(tmp_path, scan, blank):
    f = FakeFactory(811)
    token, password = f.github().value, f.mixed(14)
    with (tmp_path / "a.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["PW", blank], [password, "メモ"], ["メモ", token]])
    run = scan("a.csv", extra=("--unmasked-report",))
    raw, masked = tree(unmasked(run)).all("article"), tree(run.html).all("article")
    # 見出しが空の列の場所は、report.html と同じく列番号で示す
    for r, m in zip(raw, masked, strict=True):
        assert r.all(cls="pos")[0].text == m.all(cls="pos")[0].text
    assert any("2 列目" in a.all(cls="pos")[0].text for a in raw)
    # 表の行の文脈でも、見出しが空の欄は列番号で並べる
    assert any("2 列目: メモ" in ctx.text for a in raw for ctx in a.all(cls="ctx"))


def test_default_grouping_does_not_retain_raw_hits():
    value = FakeFactory(810).github().value
    unit = Unit(value, "a.txt", "text")
    hits = cli.detect_unit(unit, RULES, LABELS)
    findings = group_findings(hits, Masker(hits, LABELS.all_words))
    assert all(place.hit is None for finding in findings for place in finding.places)
