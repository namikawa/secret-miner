"""Excel で保存した実物のブック（tests/data/excel-sample.xlsx）を読む試験。

ブックは、Excel で偽の値を入れて保存したものから、作成者・最終更新者・コメントの作成者・
保存先のパスだけを消した写し（ほかの部品は Excel が書いたまま）。ほかの試験のブックは
試験の実行時に組み立てるが、実物の Excel が書く形（互換用の要素、編集の履歴の ID、
リンク先の `#` 以降を分けた `location`、コメントと描画の部品など）を読めることを、この 1 つで
確かめる。値は試験のコードに書かず、検出の場所と規則で確かめる。
"""

from __future__ import annotations

import shutil
from pathlib import Path

from test_leak import assert_no_fragments, format_fragments, json_strings

from secret_miner import cli
from secret_miner.filters import Policy
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, ScanSettings

SAMPLE = Path(__file__).parent / "data" / "excel-sample.xlsx"

# 検出の場所（シート、番地、部分）と、規則の ID・確度。A2 のメモ（コメント）の値は読まない。
# 「退避」は非表示のシート
EXPECTED = {
    ("本番", "C2", "cell", ("table-password",), "medium"),
    ("本番", "D2", "cell", ("table-password",), "low"),
    ("本番", "A4", "cell", ("label-password",), "high"),
    ("本番", "A5", "cell", ("url-credential",), "high"),
    ("本番", "A5", "link", ("url-credential",), "high"),
    ("本番", "A6", "link", ("url-credential",), "high"),
    ("本番", "A7", "formula", ("url-credential",), "high"),
    ("退避", "A1", "cell", ("label-password",), "high"),
}


def test_real_excel_workbook_locations(tmp_path, scan):
    shutil.copy(SAMPLE, tmp_path / SAMPLE.name)
    result = scan(SAMPLE.name)
    assert result.code == 1
    assert result.findings["files"] == []
    assert result.findings["summary"]["findings"] == 7
    got = {
        (loc["sheet"], loc["cell"], loc["part"], tuple(loc["rule_ids"]), loc["confidence"])
        for finding in result.findings["findings"]
        for loc in finding["locations"]
    }
    assert got == EXPECTED


def test_real_excel_workbook_values_do_not_leak(tmp_path, scan):
    labels = load_labels()
    hits, _raw = cli.scan_entry(
        Entry(str(SAMPLE), str(SAMPLE), SAMPLE.name, "xlsx"),
        ScanSettings(header_words=labels.header_words),
        FileRecord(str(SAMPLE)),
        load_known_rules(),
        labels,
        Policy(),
    )
    values = sorted({hit.value for hit in hits})
    assert len(values) == 7
    shutil.copy(SAMPLE, tmp_path / SAMPLE.name)
    result = scan(SAMPLE.name)
    outputs = {
        "report": result.report,
        "json": "\0".join(json_strings(result.findings)),
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    # 数字だけの値（暗証番号の列）の 4 文字の断片は、出力の日時などと偶然に重なりうるので、
    # 値そのものを探す
    digits = [value for value in values if value.isdigit()]
    assert digits
    assert [v for v in digits for text in outputs.values() if v in text] == []
    others = [(value, 0) for value in values if not value.isdigit()]
    assert_no_fragments(others, outputs, format_fragments())
