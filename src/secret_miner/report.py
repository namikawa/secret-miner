"""同じ値のまとめ（7.3）、場所の示し方（7.2）、report.md と findings.json（8 章）、
取りこぼしの集計の表示（12.1）。

値の平文と、値から作ったハッシュは、どの出力にも書かない。出力する文字列は、すべて
Masker を通してから書く。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime

from . import __version__
from .detectors import Hit
from .mask import Masker, literal
from .rules import CONFIDENCE_LABEL, CONFIDENCE_RANK, Rule
from .sources import FileRecord, Location
from .stats import (
    DISCARD_REASONS,
    OUTCOME_LABEL,
    OUTCOMES,
    PATTERN_TOP,
    PATTERN_WIDTH,
    StatsSummary,
)
from .xlsx import column_letters

STATUS_LABEL = {
    "scanned": "検査済み",
    "partial": "一部のみ検査",
    "unscanned": "未検査",
    "excluded": "除外",
}

COLUMN_NAME_MAX = 40
# 表の検出の前後の文脈（同じ行の欄を並べたもの）: 値の欄でない欄から見せる文字数、行全体の長さの
# 上限、欄の区切り
ROW_CELL_WIDTH = 40
ROW_CONTEXT_MAX = 400
ROW_SEPARATOR = " / "
_COLUMN_NAME_SYMBOLS = set("_- ()（）\u3000")

LIMITATIONS = [
    "「検出なし」は、認証情報が無いことの証明ではない。",
    "このバージョンは、既知の形式（サービスごとに決まった接頭辞・形式を持つ値）、"
    "ラベルと値（`パスワード：…` の形など）、URL の中の認証情報（ユーザー情報のパスワードと"
    "クエリの値）、表の列と横の並び（CSV・TSV・Excel と Markdown の表）、"
    "近接の語の後ろに並ぶ ID と値、ラベルの次の行の値を探す。",
    "ラベルと値の間に言葉が挟まる形（`パスワードを…に変更`）は拾わない。CSV の別の行に"
    "分かれた値と、区切りの行（`|---|`）の無い表の列も拾わない。",
    "近接は、語の後ろに ID と値の 2 つだけが並ぶ行しか拾わない。文の中に書かれた値は拾わない。",
    "LLM を使わないので、文脈全体を読んで判断することはしない。決まった手がかり"
    "（形式、ラベル、表の構造、近くの語）の無い書き方は拾えない。",
    "日本語の値は、「合言葉」などのラベルに続く短いものしか拾わない。",
    "見出しの無い CSV やシートでは、列の見出しを手がかりにした検出が効かない。",
    "画像、添付ファイル、Word・PowerPoint・PDF の中身は見ない"
    "（テキストか CSV に変換して渡したものだけを見る）。",
    "Excel は xlsx・xlsm のワークシートの欄の値、リンク先、`://` を含む数式だけを見る。"
    "コメント（メモ）、図形やグラフの中の文字、マクロなどは見ない。数値は保存された形で読み、"
    "表示形式で付けた先頭の 0 などは値に入らない。数式の結果は保存されているものだけを読む。"
    "古い形式（xls）、バイナリ形式（xlsb）、暗号化したブックは読めない。",
    "JSON の `\\uXXXX` で書かれた日本語は、ラベルとして読めない。",
    "JSON の文字列の中の JSON では、エスケープを戻さず元の表記で値を採る。"
    "値がバックスラッシュで終わると、閉じの引用符を見分けられず、値の範囲が後ろに延びることがある。",
    "値を分割したり符号化したりして書いたもの（間に空白を挟む、Base64 にする）は拾わない"
    "（`Authorization: Basic` の形を除く）。",
    "取りこぼしの集計は、ラベルの語が当たった箇所だけを数える。ラベルの無い書き方で拾えなかった値は、"
    "集計に現れない。",
    "伏せ字は、検出しなかった英単語だけの値や日本語の値を伏せきれず、文脈や列名に残ることがある。"
    "ファイル名やディレクトリ名に書かれた値は、検出できたものだけを伏せ、"
    "検出できなかったものは場所の表示にそのまま出る。シート名は検出にかけず、"
    "ほかの場所で検出した値と同じ文字列だけを伏せる。",
    "EUC-JP と BOM の無い UTF-16 は自動では判定しない（設定で文字コードを指定する）。",
    "CSV は 1 件ずつ読むが、1 件の大きさに比例したメモリを使う。Excel はシートを 1 行ずつ読むが、"
    "共有文字列の全体をメモリに持つ。値の見つかったテキストのファイルと CSV の件・Excel の行は、"
    "レポートを作り終えるまでメモリに持つので、大きなファイルや検出の多い入力はメモリを多く使う。",
    "版の履歴や、削除済みの内容は見ない。データから消した値も、無効化するまでは有効なまま。",
]


@dataclass
class Place:
    location: Location
    confidence: str
    rule_ids: list[str]
    context: str


@dataclass
class Finding:
    number: int
    confidence: str
    rule: Rule
    rule_ids: list[str]
    masked: str
    length: int
    places: list[Place] = field(default_factory=list)


@dataclass
class ScanResult:
    findings: list[Finding]
    records: list[FileRecord]
    fail_on: str
    exit_code: int
    started_at: datetime
    label_stats: StatsSummary | None = None


def group_findings(hits: list[Hit], masker: Masker) -> list[Finding]:
    """同じ値（元の文字列から切り出した値）を 1 件にまとめ、確度の高い順に番号を付ける。"""
    groups: dict[str, list[tuple[Place, Hit]]] = {}
    for hit in hits:
        place = Place(
            location=hit.unit.location(hit.start),
            confidence=hit.confidence,
            rule_ids=list(hit.rule_ids),
            context=row_context(hit, masker)
            if hit.row is not None
            else masker.context(hit.unit, hit),
        )
        groups.setdefault(hit.value, []).append((place, hit))

    findings: list[Finding] = []
    for value, members in groups.items():
        members.sort(key=lambda m: m[0].location.sort_key())
        top_place, top_hit = max(members, key=lambda m: CONFIDENCE_RANK[m[0].confidence])
        rule_ids: list[str] = []
        for place, _ in members:
            for rid in place.rule_ids:
                if rid not in rule_ids:
                    rule_ids.append(rid)
        findings.append(
            Finding(
                number=0,
                confidence=top_place.confidence,
                rule=top_hit.rule,
                rule_ids=rule_ids,
                masked=masker.mask_value(value, top_hit.rule.show_prefix),
                length=len(value),
                places=[m[0] for m in members],
            )
        )
    findings.sort(
        key=lambda f: (
            -CONFIDENCE_RANK[f.confidence],
            f.rule.id,
            f.places[0].location.sort_key(),
            f.masked,
        )
    )
    for number, finding in enumerate(findings, 1):
        finding.number = number
    return findings


# ---------------------------------------------------------------------------
# 場所と列名


def column_name(location: Location, masker: Masker) -> str | None:
    """列名を出してよければ名前を、それ以外は None を返す（7.1 の列名の規則）。"""
    name = location.column_name
    # 両端の空白を含む値も照らせるよう、空白を除く前の名前でも、検出した値を含むかを見る
    if name is None or masker.mask_text(name) != name:
        return None
    name = name.strip()
    ok = (
        0 < len(name) <= COLUMN_NAME_MAX
        and not any(c.isdigit() for c in name)
        and all(c.isalpha() or c in _COLUMN_NAME_SYMBOLS for c in name)
        and masker.mask_text(name) == name
    )
    return name if ok else None


def row_context(hit: Hit, masker: Masker) -> str:
    """CSV・TSV・Excel の表の検出の前後の文脈。

    同じ行の欄を左から「<列名>: <欄の文脈>」の形で並べる。

    列名は 7.1 の列名の規則で出し（出せなければ列番号）、欄の中身は前後の文脈と同じ伏せ方で
    伏せる。値の欄は値の前後 40 文字、ほかの欄は先頭の 40 文字までを見せる。空の欄は並べない。
    行全体が上限を超えるときは、値の欄に近い欄から残し、省いたところに `…` を置く。
    """
    row = hit.row
    assert row is not None
    parts: list[str] = []
    hit_index: int | None = None
    for cell in row.cells:
        if cell is None or not cell.text.strip():
            continue
        if cell is hit.unit:
            content = masker.context(cell, hit)
            hit_index = len(parts)
        else:
            content = masker.excerpt(cell, 0, min(len(cell.text), ROW_CELL_WIDTH))
        name = column_name(cell.location(0), masker)
        label = (
            name
            if name is not None
            else (
                f"{column_letters(cell.column_index)} 列"
                if cell.kind == "xlsx"
                else f"{cell.column_index} 列目"
            )
        )
        parts.append(f"{label}: {content}")
    if hit_index is None:
        return masker.context(hit.unit, hit)
    keep = {hit_index}
    for i in sorted(range(len(parts)), key=lambda i: (abs(i - hit_index), i)):
        if i == hit_index:
            continue
        # 省略の `…` とその区切りを含めた、最後の長さで判定する
        if len(_join_row(parts, keep | {i})) > ROW_CONTEXT_MAX:
            break
        keep.add(i)
    return _join_row(parts, keep)


def _join_row(parts: list[str], keep: set[int]) -> str:
    """残す欄を並べ、省いた欄の続きを 1 つの `…` にしてつなぐ。"""
    out: list[str] = []
    for i, part in enumerate(parts):
        if i in keep:
            out.append(part)
        elif not out or out[-1] != "…":
            out.append("…")
    return ROW_SEPARATOR.join(out)


def column_label(location: Location, masker: Masker) -> str:
    """列名を出してよければ「<名前> 列」、それ以外は「<番号> 列目」。"""
    name = column_name(location, masker)
    if name is not None:
        return f"{name} 列"
    return f"{location.column_index} 列目"


def sheet_name(location: Location, masker: Masker) -> str:
    name = masker.mask_text(location.sheet or "")
    return name[:40] + "…" if len(name) > 40 else name


def format_location(location: Location, masker: Masker) -> str:
    path = masker.mask_text(location.path)
    if location.kind == "xlsx":
        part = {"cell": "セル", "link": "セルのリンク先", "formula": "セルの数式"}[location.part]
        cell = f"{column_letters(location.column_index)}{location.row}"
        return (
            f"{path}  シート「{sheet_name(location, masker)}」・{cell} {part}・"
            f"{location.char:,} 文字目"
        )
    if location.kind == "csv":
        return (
            f"{path}  {location.row:,} 行目・{column_label(location, masker)}・"
            f"{location.char:,} 文字目（ファイルの {location.start_line:,} 行目から）"
        )
    if location.kind == "path":
        return f"{path}  （ファイルのパスの {location.char:,} 文字目）"
    return f"{path}  {location.line:,} 行目・{location.column:,} 桁目"


def file_messages(records: list[FileRecord], masker: Masker) -> list[str]:
    """標準エラーに出す警告（一部のみ検査・未検査のファイルと、ファイルごとの警告）。"""
    lines = []
    for rec in records:
        path = masker.mask_text(rec.path)
        if rec.status in ("partial", "unscanned"):
            reasons = "、".join(rec.reasons)
            lines.append(f"警告: {path}: {STATUS_LABEL[rec.status]}（{reasons}）")
        for warning in rec.warnings:
            lines.append(f"警告: {path}: {warning}")
    return lines


# ---------------------------------------------------------------------------
# Markdown


_MD_SPECIAL = "\\`*_[]<>|~&"


def md_escape(text: str) -> str:
    """Markdown の記号をエスケープし、1 行にする（表の欄と箇条書きに使う）。"""
    text = literal(text)
    return "".join("\\" + c if c in _MD_SPECIAL else c for c in text)


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.confidence] += 1
    return counts


def render_markdown(result: ScanResult, masker: Masker) -> str:
    findings = result.findings
    records = result.records
    counts = _counts(findings)
    inspected = [r for r in records if r.inspected]
    partial = [r for r in records if r.status == "partial"]
    unscanned = [r for r in records if r.status == "unscanned"]
    excluded = [r for r in records if r.status == "excluded"]
    warnings = [(r, w) for r in records for w in r.warnings]
    total_bytes = sum(r.size for r in inspected)
    threshold = CONFIDENCE_RANK[result.fail_on]
    over = sum(1 for f in findings if CONFIDENCE_RANK[f.confidence] >= threshold)

    lines = [
        "# secret-miner のレポート",
        "",
        f"- 実行日時: {result.started_at.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- secret-miner の版: {__version__}",
        f"- 基準（--fail-on）: {CONFIDENCE_LABEL[result.fail_on]} 以上",
        f"- 終了コード: {result.exit_code}",
        "",
        "## 概要",
        "",
        f"- 検査したファイル: {len(inspected):,} 件"
        f"（うち一部のみ検査 {len(partial):,} 件）、計 {total_bytes:,} バイト",
        f"- 未検査のファイル: {len(unscanned):,} 件"
        f"（このほか、バイナリなど想定内の除外 {len(excluded):,} 件）",
        f"- 検出: {len(findings):,} 件（高 {counts['high']:,} 件・中 {counts['medium']:,} 件・"
        f"低 {counts['low']:,} 件）。同じ値は 1 件にまとめている",
        f"- 基準以上の確度の検出: {over:,} 件",
        f"- 警告: {len(warnings):,} 件",
        "",
        "## 検出の一覧（確度の高い順）",
        "",
    ]
    if findings:
        lines += [
            "| 番号 | 確度 | 種類 | 値（伏せ字） | 場所 | 前後の文脈 |",
            "|---|---|---|---|---|---|",
        ]
        for f in findings:
            first = f.places[0]
            where = format_location(first.location, masker)
            if len(f.places) > 1:
                where += f" ほか {len(f.places) - 1:,} か所"
            cells = [
                f"#{f.number}",
                CONFIDENCE_LABEL[f.confidence],
                f.rule.name,
                f.masked,
                where,
                first.context,
            ]
            lines.append("| " + " | ".join(md_escape(masker.mask_text(c)) for c in cells) + " |")
        lines += ["", "### 場所の一覧", ""]
        for f in findings:
            title = f"#{f.number} {f.rule.name}（{CONFIDENCE_LABEL[f.confidence]}）"
            lines += [f"#### {md_escape(masker.mask_text(title))}", ""]
            for place in f.places:
                where = format_location(place.location, masker)
                rules = "・".join(place.rule_ids)
                head = f"{where}（{CONFIDENCE_LABEL[place.confidence]}・{rules}）"
                lines.append(f"- {md_escape(masker.mask_text(head))}")
                lines.append(f"  - 文脈: {md_escape(masker.mask_text(place.context))}")
            lines.append("")
    else:
        lines += ["検出はありません。", ""]

    lines += ["## 未検査・一部のみ検査のファイルと警告", ""]
    listed = [r for r in records if r.status != "scanned"]
    if listed:
        lines += ["| ファイル | 状態 | 理由 | 終了コードへの影響 |", "|---|---|---|---|"]
        for rec in sorted(listed, key=lambda r: (r.status, r.path)):
            affects = "なし" if rec.status == "excluded" else "あり（2）"
            cells = [rec.path, STATUS_LABEL[rec.status], "、".join(rec.reasons), affects]
            lines.append("| " + " | ".join(md_escape(masker.mask_text(c)) for c in cells) + " |")
        lines.append("")
    else:
        lines += ["未検査・一部のみ検査のファイルはありません。", ""]
    lines += ["### 警告", ""]
    if warnings:
        for rec, warning in warnings:
            lines.append(f"- {md_escape(masker.mask_text(f'{rec.path}: {warning}'))}")
    else:
        lines.append("警告はありません。")
    lines += [""]
    lines += _stats_markdown(result.label_stats)
    lines += ["## この検査で分からないこと", ""]
    lines += [f"- {item}" for item in LIMITATIONS]
    lines.append("")
    # 規則の名前・ID や決まった文言も含め、組み立て終えた文書の全体から、検出した値を伏せる
    return masker.mask_text("\n".join(lines))


def _pattern_display(pattern: str) -> str:
    """型の表示（report.md）。空白を `␣` にする（表の欄の前後の空白が消えないように）。"""
    if not pattern:
        return "（後ろに文字なし）"
    return pattern.replace(" ", "␣")


def _stats_markdown(stats: StatsSummary | None) -> list[str]:
    lines = ["## 取りこぼしの集計", ""]
    lines.append(
        "ラベルと値の検出で、ラベルの語が当たった箇所ごとの結果。表と URL の検出、ファイルのパスは"
        "数えない。表の見出しの欄やラベルだけの欄は、値を表の検出器が見るので、別に数える。"
        "値を採れなかった書き方を見つけるために使う。"
    )
    lines.append("")
    if stats is None or stats.total == 0:
        lines += ["ラベルが当たった箇所はありません。", ""]
        return lines
    outcomes = stats.outcomes
    lines += [
        f"- ラベルが当たった箇所: {stats.total:,} 件",
        f"- {OUTCOME_LABEL['taken']}: {outcomes['taken']:,} 件",
        f"- {OUTCOME_LABEL['table_label']}: {outcomes['table_label']:,} 件",
        f"- {OUTCOME_LABEL['no_value']}: {outcomes['no_value']:,} 件",
        f"- 値を捨てた: {stats.discarded:,} 件",
    ]
    for key in DISCARD_REASONS:
        if outcomes[key]:
            lines.append(f"  - {OUTCOME_LABEL[key]}: {outcomes[key]:,} 件")
    lines += [
        "",
        f"### 値を採れなかった箇所の、ラベルの後ろ {PATTERN_WIDTH} 文字の型"
        f"（件数の多い順に上位 {PATTERN_TOP}）",
        "",
    ]
    if not stats.patterns:
        lines += ["値を採れなかった箇所はありません。", ""]
        return lines
    lines += [
        "値を採れなかった箇所（捨てた、値が無かった）の型だけを並べる（値を採った件数は、"
        "上の件数で示す）。3 文字以上の ASCII の英数字・記号の並び（ラベルの語を除く）と、"
        "検出した値は `•••` にしてある。改行は `⏎`、タブは `⇥`、空白は `␣` で示す。"
        f"値を採れなかった箇所の型は、全部で {stats.pattern_kinds:,} 種類。",
        "",
        "| 番号 | 型 | 件数 | 内訳 |",
        "|---|---|---|---|",
    ]
    for number, item in enumerate(stats.patterns, 1):
        breakdown = "・".join(
            f"{OUTCOME_LABEL[key]} {count:,}" for key, count in item.outcomes.items()
        )
        cells = [str(number), _pattern_display(item.pattern), f"{item.count:,}", breakdown]
        lines.append("| " + " | ".join(md_escape(c) for c in cells) + " |")
    lines.append("")
    return lines


def _stats_json(stats: StatsSummary | None) -> dict:
    if stats is None:
        stats = StatsSummary(0, dict.fromkeys(OUTCOMES, 0), [], 0)
    return {
        "labels": stats.total,
        "taken": stats.outcomes["taken"],
        "table_label": stats.outcomes["table_label"],
        "no_value": stats.outcomes["no_value"],
        "discarded": stats.discarded,
        "by_outcome": dict(stats.outcomes),
        "pattern_width": PATTERN_WIDTH,
        "pattern_kinds": stats.pattern_kinds,
        "patterns": [
            {"pattern": item.pattern, "count": item.count, "by_outcome": dict(item.outcomes)}
            for item in stats.patterns
        ],
    }


# ---------------------------------------------------------------------------
# JSON


def _location_json(location: Location, masker: Masker) -> dict:
    data: dict = {"path": masker.mask_text(location.path), "kind": location.kind}
    if location.kind == "text":
        data.update(line=location.line, column=location.column)
    elif location.kind == "xlsx":
        data.update(
            sheet=sheet_name(location, masker),
            sheet_index=location.sheet_index,
            cell=f"{column_letters(location.column_index)}{location.row}",
            row=location.row,
            column_index=location.column_index,
            column_name=column_name(location, masker) if location.part == "cell" else None,
            part=location.part,
            char=location.char,
        )
    elif location.kind == "csv":
        data.update(
            row=location.row,
            column_index=location.column_index,
            column_name=column_name(location, masker),
            char=location.char,
            start_line=location.start_line,
        )
    else:
        data.update(char=location.char)
    data["display"] = format_location(location, masker)
    return data


def render_json(result: ScanResult, masker: Masker) -> str:
    findings = result.findings
    records = result.records
    counts = _counts(findings)
    doc = {
        "tool": "secret-miner",
        "version": __version__,
        "started_at": result.started_at.isoformat(timespec="seconds"),
        "fail_on": result.fail_on,
        "exit_code": result.exit_code,
        "summary": {
            "files_inspected": sum(1 for r in records if r.inspected),
            "files_partial": sum(1 for r in records if r.status == "partial"),
            "files_unscanned": sum(1 for r in records if r.status == "unscanned"),
            "files_excluded": sum(1 for r in records if r.status == "excluded"),
            "bytes_inspected": sum(r.size for r in records if r.inspected),
            "findings": len(findings),
            "by_confidence": counts,
            "warnings": sum(len(r.warnings) for r in records),
        },
        "findings": [
            {
                "id": f"#{f.number}",
                "confidence": f.confidence,
                "kind": f.rule.kind,
                "name": f.rule.name,
                "rule_ids": f.rule_ids,
                "masked_value": masker.mask_text(f.masked),
                "length": f.length,
                "locations": [
                    {
                        **_location_json(p.location, masker),
                        "confidence": p.confidence,
                        "rule_ids": p.rule_ids,
                        "context": masker.mask_text(p.context),
                    }
                    for p in f.places
                ],
            }
            for f in findings
        ],
        "files": [
            {
                "path": masker.mask_text(r.path),
                "status": r.status,
                "reasons": [masker.mask_text(x) for x in r.reasons],
                "affects_exit_code": r.status in ("partial", "unscanned"),
            }
            for r in sorted(records, key=lambda r: (r.status, r.path))
            if r.status != "scanned"
        ],
        "warnings": [
            {"path": masker.mask_text(r.path), "message": masker.mask_text(w)}
            for r in records
            for w in r.warnings
        ],
        "label_stats": _stats_json(result.label_stats),
    }
    return json.dumps(_mask_values(doc, masker), ensure_ascii=False, indent=2) + "\n"


def _mask_values(node: object, masker: Masker) -> object:
    """辞書の値と配列の要素の文字列を、すべて Masker に通す（辞書のキーは通さない）。"""
    if isinstance(node, dict):
        return {key: _mask_values(value, masker) for key, value in node.items()}
    if isinstance(node, list):
        return [_mask_values(value, masker) for value in node]
    if isinstance(node, str):
        return masker.mask_text(node)
    return node


# ---------------------------------------------------------------------------
# 書き出し


def create_run_dir(out_dir: str, now: datetime) -> str:
    """出力先の下に、日時の名前のディレクトリを権限 700 で作る。同じ名前があれば番号を付ける。"""
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, mode=0o700)
        os.chmod(out_dir, 0o700)
    base = os.path.join(out_dir, now.strftime("%Y%m%d-%H%M%S"))
    path = base
    suffix = 1
    while True:
        try:
            os.mkdir(path, 0o700)
            break
        except FileExistsError:
            suffix += 1
            path = f"{base}-{suffix}"
    os.chmod(path, 0o700)
    return path


def write_private(path: str, text: str) -> None:
    """ファイルを umask によらず権限 600 で作って書く。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            fd = -1
            f.write(text)
    finally:
        if fd != -1:
            os.close(fd)
