"""PR 4b: 選んだ値の断片を、文脈・場所・接頭辞を含むすべての出力で伏せる。"""

import csv

import pytest
from fakes import FakeFactory, fullwidth
from html_helpers import ReportParser, html_text
from test_leak import USER_RULES, assert_no_fragments, json_strings
from xlsx_builder import Sheet, rows, write_book

from secret_miner.detectors import Hit, label
from secret_miner.filters import Policy
from secret_miner.mask import Masker, context_text
from secret_miner.review import Review
from secret_miner.rules import load_labels
from secret_miner.sources import Unit


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("wide", [False, True])
def test_selected_values_never_leak_in_any_output(tmp_path, scan, wide):
    f = FakeFactory(481)
    values = [f.mixed(14) for _ in range(6)]
    if wide:
        values = [fullwidth(v) for v in values]
    snippets = [
        f"パスワードを {values[0]} に変更しました",
        f"トークンは、さきほどの {values[1]} を使います",
        f"{values[2]} でログインできます",
        f'connect("db01", "{values[3]}")  # password',
        f"パスワードを変更します\nこちらの {values[4]} を使います",
        f"ログインできます\nこちらの {values[5]} を使います",
    ]
    text_name = f"memo-{values[0]}.txt"
    csv_name = f"memo-{values[1]}.csv"
    xlsx_name = f"memo-{values[2]}.xlsx"
    (tmp_path / text_name).write_text("\n説明\n".join(snippets), encoding="utf-8")
    with (tmp_path / csv_name).open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["メモ"]] + [[s] for s in snippets])
    write_book(
        tmp_path / xlsx_name, [Sheet(rows([["メモ"]] + [[s] for s in snippets]), name=values[3])]
    )
    # 警告と標準出力のパスも、選んだ値を伏せる。
    broken = f"broken-{values[4]}.csv"
    (tmp_path / broken).write_text('ID,メモ\nfoo,"bad\n', encoding="utf-8")
    run = scan(text_name, csv_name, xlsx_name, broken, out_dir=tmp_path / f"out-{values[5]}")
    assert run.code == 2
    doc = run.findings
    assert not doc["findings"]
    assert sum(k["count"] for k in doc["review"]["kinds"]) == 18
    assert all(len(k["items"]) == k["count"] for k in doc["review"]["kinds"])
    outputs = {
        p.name: p.read_text(encoding="utf-8")
        for p in run.run_dir.iterdir()
        if p.name != "report-unmasked.html"
    }
    outputs.update(
        {
            "json strings": "\0".join(json_strings(doc)),
            "stdout": run.stdout,
            "stderr": run.stderr,
            "html text": html_text(run.html),
        }
    )
    assert_no_fragments([(v, 0) for v in values], outputs)
    items = [i for k in doc["review"]["kinds"] for i in k["items"]]
    assert {i["kind"] for i in items} == {"text", "csv", "xlsx"}
    for item in items:
        assert item["masked_value"] == "•••（14 文字・英大／英小／数字）"
        assert item["masked_value"] in item["context"]


@pytest.mark.usefixtures("unmasked_reports")
def test_selected_value_hides_prefix_and_locations(tmp_path, scan):
    f = FakeFactory(482)
    prefix_value = "acme" + "2026"
    known = prefix_value + "_" + f.mixed(16)
    # 設計書 7.1・受け入れ基準 4: 接頭辞に選んだ値を含む場合は接頭辞も伏せる。
    user_rules = USER_RULES.split('[[rules]]\nid = "orbit-pass"')[0]
    user_rules = (
        user_rules.replace("acme_", "acme2026_")
        .replace("{32}", "{16}")
        .replace(":32", ":16")
        .replace("show_prefix = 5", "show_prefix = 9")
    )
    (tmp_path / "rules.toml").write_text(user_rules, encoding="utf-8")
    (tmp_path / "config.toml").write_text('[rules]\nfiles = ["rules.toml"]\n', encoding="utf-8")
    path = f"memo-{prefix_value}.txt"
    (tmp_path / path).write_text(
        known + f"\n説明\nパスワードを {prefix_value} に変更しました\n説明\n"
        f"パスワードを {prefix_value}XY に変更しました",
        encoding="utf-8",
    )
    write_book(tmp_path / "data.xlsx", [Sheet(rows([["メモ"], [known]]), name=prefix_value)])
    zero = scan(path, "data.xlsx", extra=("--config", "config.toml", "--review", "0"))
    default = scan(path, "data.xlsx", extra=("--config", "config.toml"))
    assert zero.code == default.code == 1
    assert zero.findings["summary"] == default.findings["summary"]
    assert zero.findings["findings"][0]["masked_value"].startswith(prefix_value + "_")
    (item,) = default.findings["findings"]
    assert item["masked_value"].startswith("•••")
    assert item["confidence"] == zero.findings["findings"][0]["confidence"]
    assert item["rule_ids"] == zero.findings["findings"][0]["rule_ids"]
    assert prefix_value not in default.html
    assert prefix_value not in str(default.findings)
    assert prefix_value not in default.stdout + default.stderr


def test_unselected_values_not_added_to_masker():
    f = FakeFactory(483)
    first, second = f.mixed(14), f.mixed(14)
    labels = load_labels()
    unit = Unit(f"パスワードを {first} と {second} に変更しました", "a.txt", "text")
    review = Review(1)
    review.add(unit, label.scan(unit, labels), labels, [], Policy())
    (selected,) = list(review.selected_values())
    unselected = second if selected == first else first
    masker = Masker([], labels.all_words, extra_values=review.selected_values())
    assert masker.mask_text(selected) != selected
    assert masker.mask_text(unselected) == unselected


def test_review_context_never_uses_word_value_exception():
    labels = load_labels()
    value = FakeFactory(484).mixed(14)
    detected = Unit("password=password", "detected.txt", "text")
    hit = Hit(detected, 9, 17, label.PASSWORD_RULE, "low", [])
    masker = Masker([hit], labels.all_words, extra_values=[value])
    text = f"password を変更します。パスワードを {value} に変更しました"
    start = text.index(value)
    parts = masker.review_context_parts(
        text, start, start + len(value), cut_head=False, cut_tail=False
    )
    assert "password" not in context_text(parts)
    assert [p.text for p in parts if p.kind == "hit"] == [masker.mask_value(value, 0)]
    assert "password" in masker.context(detected, hit)


def test_context_edges_and_long_overlapping_values_are_masked():
    f = FakeFactory(485)
    value = f.mixed(14)
    long_value = f.mixed(400) + "password" + f.mixed(400)
    labels = load_labels()
    masker = Masker([], labels.all_words, extra_values=[value, long_value])
    text = long_value[-104:] + f" パスワードを {value} に変更しました " + long_value[:104]
    start = text.index(value)
    parts = masker.review_context_parts(
        text, start, start + len(value), cut_head=True, cut_tail=True
    )
    assert_no_fragments([(value, 0), (long_value, 0)], {"context": context_text(parts)})
    assert context_text(parts).startswith("…") and context_text(parts).endswith("…")


@pytest.mark.usefixtures("unmasked_reports")
def test_input_stays_html_text_in_review(tmp_path, scan):
    value = FakeFactory(486).mixed(14)
    path = 'メモ<&".txt'
    (tmp_path / path).write_text(
        f"パスワードを {value} に変更しました。<script>alert(1)</script> &amp;", encoding="utf-8"
    )
    run = scan(path)
    parser = ReportParser()
    parser.feed(run.html)
    for tag, attrs in parser.elements:
        assert tag not in {"script", "img", "iframe", "object", "embed", "link", "form"}
        assert not any(a.startswith("on") for a in attrs)
    assert "メモ&lt;&amp;&quot;.txt" in run.html
    assert '<mark class="hit">•••（14 文字・英大／英小／数字）</mark>' in run.html


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("side", ["before", "after"])
def test_clipped_detected_value_spans_never_leak(tmp_path, scan, side):
    f = FakeFactory(498)
    body = f.chars("alnum", 160)
    selected = f.mixed(12)
    # 全角記号で ASCII の並びが切れ、残りが語の例外になる値。
    value = body + "＋ｐａｓｓｗｏｒｄ" if side == "before" else "ｐａｓｓｗｏｒｄ＋" + body
    detected_line = f"パスワード：{value}\n"
    review_line = f"パスワードを {selected} に変更しました\n"
    text = detected_line + review_line if side == "before" else review_line + detected_line
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    run = scan("a.txt")
    assert run.code == 1
    (finding,) = run.findings["findings"]
    assert finding["rule_ids"] == ["label-password"]
    assert finding["length"] == len(value) == 169
    (group, _, _) = run.findings["review"]["kinds"]
    assert group["count"] == len(group["items"]) == 1
    outputs = {
        p.name: p.read_text(encoding="utf-8")
        for p in run.run_dir.iterdir()
        if p.name != "report-unmasked.html"
    }
    outputs.update(
        {
            "json strings": "\0".join(json_strings(run.findings)),
            "html text": html_text(run.html),
            "stdout": run.stdout,
            "stderr": run.stderr,
        }
    )
    assert_no_fragments([(value, 0), (selected, 0)], outputs)


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("word_side", ["head", "tail"])
def test_clipped_value_detected_in_another_file_never_leaks(tmp_path, scan, side, word_side):
    f = FakeFactory(499)
    body = f.chars("alnum", 160)
    value = body + "＋ｐａｓｓｗｏｒｄ" if word_side == "tail" else "ｐａｓｓｗｏｒｄ＋" + body
    selected = f.mixed(8)
    (tmp_path / "a.txt").write_text(f"パスワード：{value}\n", encoding="utf-8")
    review_line = f"パスワードを {selected} に変更します\n"
    text = value + "\n" + review_line if side == "before" else review_line + value + "\n"
    (tmp_path / "b.txt").write_text(text, encoding="utf-8")
    run = scan("a.txt", "b.txt")
    assert run.code == 1
    (finding,) = run.findings["findings"]
    assert [p["path"] for p in finding["locations"]] == ["a.txt"]
    (group, _, _) = run.findings["review"]["kinds"]
    assert group["count"] == len(group["items"]) == 1
    assert group["items"][0]["path"] == "b.txt"
    outputs = {
        p.name: p.read_text(encoding="utf-8")
        for p in run.run_dir.iterdir()
        if p.name != "report-unmasked.html"
    }
    outputs.update(
        {
            "json strings": "\0".join(json_strings(run.findings)),
            "html text": html_text(run.html),
            "stdout": run.stdout,
            "stderr": run.stderr,
        }
    )
    assert_no_fragments([(value, 0), (selected, 0)], outputs)


@pytest.mark.usefixtures("unmasked_reports")
def test_review_snapshot_edges_keep_japanese_text(tmp_path, scan):
    value = FakeFactory(500).mixed(12)
    (tmp_path / "a.txt").write_text(
        "前の日本語の文" * 40 + f"パスワードを {value} に変更します" + "後ろの日本語の文" * 40,
        encoding="utf-8",
    )
    run = scan("a.txt")
    (item,) = run.findings["review"]["kinds"][0]["items"]
    assert "前の日本語の文" in item["context"]
    assert "後ろの日本語の文" in item["context"]
    assert item["context"].count("•••") == 1
