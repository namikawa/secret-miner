"""新しい検出の値とその断片が、すべての出力に残らないこと（12.2）。"""

import csv
import json

import pytest
from fakes import FakeFactory
from test_leak import assert_no_fragments, format_fragments, json_strings
from xlsx_builder import Sheet, rows, write_book

PAIR = '{{"name":"DB_PASSWORD","value":"{v}"}}'
CLI = "--parameters ParameterKey=DBPassword,ParameterValue={v}"


@pytest.mark.usefixtures("unmasked_reports")
def test_no_structure_fragments_in_any_output(tmp_path, scan):
    f = FakeFactory(419)
    values = [f.mixed(14) for _ in range(8)]
    values[-1] = f.mixed(8) + "\\" + '"' + f.mixed(9)
    templates = [
        "認証 alice {v}",
        "FTP\nalice / {v}",
        "PW\n{v}",
        "トークン\n```\n{v}\n```",
        "パスワード「{v}」で入れます",
        "初期パスワード（{v}）を入力",
        '\\"api_key\\": \\"{v}\\"',
        ("\\" * 3 + '"password' + "\\" * 3 + '":' + "\\" * 3 + '"{v}' + "\\" * 3 + '"'),
    ]
    for template in (PAIR, CLI):
        values.append(f.mixed(14))
        templates.append(template)
    snippets = [t.format(v=v) for t, v in zip(templates, values, strict=True)]
    (tmp_path / "notes.md").write_text("\n説明\n".join(snippets), encoding="utf-8")
    with (tmp_path / "cells.csv").open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["メモ"]] + [[s] for s in snippets])
    write_book(
        tmp_path / "cells.xlsx", [Sheet(rows([["メモ"]] + [[s] for s in snippets]), name=values[0])]
    )
    # 同じ値を場所の表示にも置く。表示するパス自体での構造の検出は行わない。
    (tmp_path / f"memo-{values[0]}.txt").write_text("本文", encoding="utf-8")
    run = scan("notes.md", "cells.csv", "cells.xlsx", f"memo-{values[0]}.txt")
    assert run.code == 1
    doc = run.findings
    assert len(doc["findings"]) == len(values)
    assert {rid for item in doc["findings"] for rid in item["rule_ids"]} >= {
        "proximity-password",
        "nextline-password",
        "nextline-secret",
        "label-password",
        "label-secret",
        "pair-password",
    }
    outputs = {
        p.name: p.read_text(encoding="utf-8")
        for p in run.run_dir.iterdir()
        if p.is_file() and p.name != "report-unmasked.html"
    }
    outputs.update(stdout=run.stdout, stderr=run.stderr, decoded="\0".join(json_strings(doc)))
    assert_no_fragments([(v, 0) for v in values], outputs, format_fragments())
    assert json.loads(outputs["findings.json"]) == doc


@pytest.mark.usefixtures("unmasked_reports")
@pytest.mark.parametrize("where", ["text", "csv", "xlsx", "broken_csv"])
@pytest.mark.parametrize(
    "template,rule_id,reset_kinds",
    [
        ("認証 alice {v}", "proximity-password", {"csv", "text"}),
        ("パスワード\n{v}", "nextline-password", {"csv", "text"}),
        (PAIR, "pair-password", {"csv"}),
    ],
)
def test_dropped_structure_value_is_still_masked(
    tmp_path, scan, where, template, rule_id, reset_kinds
):
    from secret_miner import cli
    from secret_miner.filters import Policy
    from secret_miner.rules import load_known_rules, load_labels
    from secret_miner.sources import Entry, FileRecord, ScanSettings

    f = FakeFactory(449)
    fake = f.github()
    value = f.mixed(3) + "!" + fake.value + "!" + f.mixed(3)
    assert len(value) == 48
    body = template.format(v=value)
    suffix = {"text": "txt", "csv": "csv", "xlsx": "xlsx", "broken_csv": "csv"}[where]
    path = tmp_path / f"memo-{value}.{suffix}"
    if where == "text":
        path.write_text(body, encoding="utf-8")
    elif where == "xlsx":
        write_book(path, [Sheet(rows([["メモ"], [body]]))])
    else:
        with path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["メモ"], [body]])
            if where == "broken_csv":
                fh.write('"unterminated\n')

    labels = load_labels()
    kind = "xlsx" if where == "xlsx" else ("csv" if where in ("csv", "broken_csv") else None)
    record = FileRecord(str(path))
    hits, raw = cli.scan_entry(
        Entry(str(path), str(path), path.name, kind),
        ScanSettings(header_words=labels.header_words),
        record,
        load_known_rules(),
        labels,
        Policy(),
    )
    assert [(h.value, h.rule_ids) for h in hits] == [(fake.value, [fake.rule_id])]
    mask_only = [h for h in raw if h.rule.id == rule_id]
    assert mask_only and all(h.value == value for h in mask_only)
    if where == "broken_csv":
        # テキストとして読み直すと、組のキーの引用符が二重のまま残る。
        assert {h.unit.kind for h in mask_only} == reset_kinds

    run = scan(path.name)
    assert run.code == (2 if where == "broken_csv" else 1)
    doc = run.findings
    (finding,) = doc["findings"]
    assert (finding["length"], finding["rule_ids"]) == (len(fake.value), [fake.rule_id])
    assert {place["kind"] for place in finding["locations"]} >= {"path"}
    outputs = {
        p.name: p.read_text(encoding="utf-8")
        for p in run.run_dir.iterdir()
        if p.is_file() and p.name != "report-unmasked.html"
    }
    outputs.update(stdout=run.stdout, stderr=run.stderr, decoded="\0".join(json_strings(doc)))
    assert_no_fragments([(value, 0)], outputs, format_fragments())
