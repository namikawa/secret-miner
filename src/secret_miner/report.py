"""同じ値のまとめ（7.3）、場所の示し方（7.2）、report.html と findings.json（8 章）、
取りこぼしの集計（12.1）と見落としの確認（12.3）の表示。

値の平文は、明示して作る report-unmasked.html だけに書く。値から作ったハッシュは
出力しない。通常の出力は Masker を通し、文脈は区間の並びとして保持する。
"""

from __future__ import annotations

import html
import json
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources

from . import __version__
from .detectors import Hit
from .mask import CONTEXT_WIDTH, ContextPart, Masker, char_classes, context_text, literal
from .review import KIND_LABELS, Review, ReviewSummary
from .rules import CONFIDENCE_LABEL, CONFIDENCE_RANK, Rule
from .sources import FileRecord, Location, Unit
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
    "ラベルと値（`パスワード：…` の形など）、URL の中の認証情報（ユーザー情報のパスワードと、"
    "クエリと断片の値）、表の列と横の並び（CSV・TSV・Excel と Markdown の表）、"
    "近接の語の後ろに並ぶ ID と値、ラベルの次の行の値、名前と値の組を探す。",
    "ラベルと値の間に言葉が挟まる形（`パスワードを…に変更`）は拾わない。CSV の別の行に"
    "分かれた値と、区切りの行（`|---|`）の無い表の列も拾わない。",
    "近接は、語の後ろに ID と値の 2 つだけが並ぶ行しか拾わない。文の中に書かれた値は拾わない。",
    "名前と値の組は、値が先にある形、項目の間が 200 文字を超える形、XML の属性には対応しない。"
    "波括弧の中で引用符の無い名前のキーを拾うのは `{` か `,` の直後だけ"
    "（空白・改行を挟んでもよい）。"
    "Terraform で改行だけで区切った項目の 2 番目以降にある、引用符の無い `name` は拾えない。"
    "括弧書きや飾りを外しても空白が残る名前は、全体がラベルの語のときだけ拾う"
    "（`DB Password` は拾えない）。"
    "設定の値を認証情報として拾うこともある。",
    "LLM を使わないので、文脈全体を読んで判断することはしない。決まった手がかり"
    "（形式、ラベル、表の構造、近くの語）の無い書き方は拾えない。",
    "見落としの確認は、検出ではない。対象にするのは、認証を示す語と同じ行か次の行にある、"
    "英字と数字の両方を含む 8 文字以上の並びだけで、英字だけ・数字だけの値、日本語の値、"
    "語から離れた値は出ない。出すのは、語の種類ごとに選んだ数までで、"
    "対象の大半は認証情報でない文字列になる。",
    "日本語の値は、「合言葉」などのラベルに続く短いものしか拾わない。",
    "見出しの無い CSV やシートでは、列の見出しを手がかりにした検出が効かない。",
    "画像、添付ファイル、Word・PowerPoint・PDF の中身は見ない"
    "（テキストか CSV に変換して渡したものだけを見る）。",
    "Excel は xlsx・xlsm のワークシートの欄の値、リンク先、`://` を含む数式だけを見る。"
    "コメント（メモ）、図形やグラフの中の文字、マクロなどは見ない。数値は保存された形で読み、"
    "表示形式で付けた先頭の 0 などは値に入らない。数式の結果は保存されているものだけを読む。"
    "古い形式（xls）、バイナリ形式（xlsb）、暗号化したブックは読めない。",
    "JSON の `\\uXXXX` で書かれた日本語は、ラベルとして読めない。",
    "JSON の文字列の中の JSON や、名前と値の組で引用符に包まれた値は、"
    "エスケープを戻さず元の表記で採る。"
    "値だけ、またはラベルと値を引用符で囲んだときに、値がバックスラッシュで終わると、"
    "閉じの引用符を見分けられず、値を見落としたり範囲が後ろに延びたりすることがある。",
    "分割して書いた値をつなぎ合わせたり、Base64 などの符号化を戻したりはしない。"
    "`Authorization: Basic` と名前と値の組の `Basic <値>` では、符号化したままの値を拾う。",
    "取りこぼしの集計は、ラベルの語が当たった箇所だけを数える。ラベルの無い書き方で拾えなかった値は、"
    "集計に現れない。",
    "伏せ字は、検出しなかった英単語だけの値や日本語の値を伏せきれず、文脈や列名に残ることがある。"
    "ファイル名やディレクトリ名に書かれた値は、検出できたものだけを伏せ、"
    "検出できなかったものは場所の表示にそのまま出る。シート名は検出にかけず、"
    "ほかの場所で検出した値と同じ文字列だけを伏せる。",
    "見落としの確認で選んだ箇所の値も、パス・シート名を含む出力のすべての出現を伏せる。"
    "選ばなかった対象の値は、伏せる値に追加しない。",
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
    context_parts: list[ContextPart]
    # 明示した実行でだけ保持する。通常の HTML と JSON は参照しない。
    hit: Hit | None = field(default=None, repr=False, compare=False)

    @property
    def context(self) -> str:
        return context_text(self.context_parts)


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
    review: ReviewSummary | None = None


def group_findings(hits: list[Hit], masker: Masker, *, retain_hits: bool = False) -> list[Finding]:
    """同じ値（元の文字列から切り出した値）を 1 件にまとめ、確度の高い順に番号を付ける。"""
    groups: dict[str, list[tuple[Place, Hit]]] = {}
    for hit in hits:
        place = Place(
            location=hit.unit.location(hit.start),
            confidence=hit.confidence,
            rule_ids=list(hit.rule_ids),
            context_parts=row_context_parts(hit, masker)
            if hit.row is not None
            else masker.context_parts(hit.unit, hit),
            hit=hit if retain_hits else None,
        )
        groups.setdefault(hit.value, []).append((place, hit))

    findings: list[Finding] = []
    for value, members in groups.items():
        members.sort(key=lambda m: m[0].location.sort_key())
        top_place, top_hit = max(members, key=lambda m: CONFIDENCE_RANK[m[0].confidence])
        rule_ids = list(dict.fromkeys(rid for place, _ in members for rid in place.rule_ids))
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
    if isinstance(masker, _UnmaskedDisplay):
        # 名前の条件はかけないが、空の名前は列番号で示す
        name = name.strip() if name is not None else ""
        return literal(name[:COLUMN_NAME_MAX]) if name else None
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
    return _input_text(name, masker) if ok else None


def row_context(hit: Hit, masker: Masker) -> str:
    return context_text(row_context_parts(hit, masker))


def row_context_parts(hit: Hit, masker: Masker) -> list[ContextPart]:
    """CSV・TSV・Excel の表の検出の前後の文脈。

    同じ行の欄を左から「<列名>: <欄の文脈>」の形で並べる。

    列名は 7.1 の列名の規則で出し（出せなければ列番号）、欄の中身は前後の文脈と同じ伏せ方で
    伏せる。値の欄は値の前後 40 文字、ほかの欄は先頭の 40 文字までを見せる。空の欄は並べない。
    行全体が上限を超えるときは、値の欄に近い欄から残し、省いたところに `…` を置く。
    """
    row = hit.row
    assert row is not None
    parts: list[list[ContextPart]] = []
    hit_index: int | None = None
    for cell in row.cells:
        if cell is None or not cell.text.strip():
            continue
        if cell is hit.unit:
            content = masker.context_parts(cell, hit)
            hit_index = len(parts)
        else:
            content = masker.excerpt_parts(cell, 0, min(len(cell.text), ROW_CELL_WIDTH))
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
        parts.append([ContextPart(f"{label}: "), *content])
    if hit_index is None:
        return masker.context_parts(hit.unit, hit)
    keep = {hit_index}
    for i in sorted(range(len(parts)), key=lambda i: (abs(i - hit_index), i)):
        if i == hit_index:
            continue
        # 省略の `…` とその区切りを含めた、最後の長さで判定する
        if len(context_text(_join_row(parts, keep | {i}))) > ROW_CONTEXT_MAX:
            break
        keep.add(i)
    return _join_row(parts, keep)


def _join_row(parts: list[list[ContextPart]], keep: set[int]) -> list[ContextPart]:
    """残す欄と省略記号を、区間の種類を保ったままつなぐ。"""
    out: list[ContextPart] = []
    skipped = False
    for i, part in enumerate(parts):
        if i not in keep and skipped:
            continue
        if out:
            out.append(ContextPart(ROW_SEPARATOR))
        out.extend(part if i in keep else [ContextPart("…")])
        skipped = i not in keep
    return out


def column_label(location: Location, masker: Masker) -> str:
    """列名を出してよければ「<名前> 列」、それ以外は「<番号> 列目」。"""
    name = column_name(location, masker)
    if name is not None:
        return f"{name} 列"
    return f"{location.column_index} 列目"


def sheet_name(location: Location, masker: Masker) -> str:
    name = _input_text(location.sheet or "", masker)
    return name[:40] + "…" if len(name) > 40 else name


def format_location(location: Location, masker: Masker) -> str:
    path = _input_text(location.path, masker)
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
# HTML


def _input_text(text: str, masker: Masker) -> str:
    return masker.mask_text(literal(text))


def _text(text: object, masker: Masker | None = None) -> str:
    """HTML のテキストを書く唯一の境界。入力由来なら制御文字を可視化し、通常版は値も伏せる。"""
    value = str(text)
    if masker is not None:
        value = _input_text(value, masker)
    return html.escape(value, quote=True)


def _rule_text(text: str, rule: Rule, masker: Masker) -> str:
    return _input_text(text, masker) if rule.user_defined else text


def _rule_ids(ids: list[str], masker: Masker) -> list[str]:
    return [
        _input_text(rid, masker)
        if rid in masker.user_rule_ids or isinstance(masker, _UnmaskedDisplay)
        else rid
        for rid in ids
    ]


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.confidence] += 1
    return counts


_LEVELS = ("high", "medium", "low")
_CSS_LEVEL = {"high": "high", "medium": "med", "low": "low"}


def _bar(counts: dict[str, int], maximum: int) -> str:
    return (
        '<div class="bar">'
        + "".join(
            f'<span class="s-{_CSS_LEVEL[level]}" '
            f'style="width:{100 * counts.get(level, 0) / maximum if maximum else 0:.1f}%"></span>'
            for level in _LEVELS
        )
        + "</div>"
    )


def _badge(confidence: str) -> str:
    return (
        f'<span class="badge b-{_CSS_LEVEL[confidence]}">'
        f"{_text(CONFIDENCE_LABEL[confidence])}</span>"
    )


def _context_html(parts: list[ContextPart]) -> str:
    out = []
    for part in parts:
        escaped = _text(part.text)
        if part.kind == "hit":
            out.append(f'<mark class="hit">{escaped}</mark>')
        elif part.kind == "mask":
            out.append(f'<span class="m">{escaped}</span>')
        else:
            out.append(escaped.replace("⏎", '<span class="nl">⏎</span>'))
    return '<div class="ctx">' + "".join(out) + "</div>"


def _where_html(location: Location, masker: Masker) -> str:
    # 各入力項目を伏せた後に組み立てた表示には、再度の伏せ字をかけない。
    display = format_location(location, masker)
    path = _input_text(location.path, masker)
    return (
        f'<span class="path">{_text(path)}</span><span class="pos">'
        f"{_text(display[len(path) :].lstrip())}</span>"
    )


def _breakdown_html(title: str, counts: dict[str, Counter[str]], labels: dict[str, str]) -> str:
    ranked = sorted(counts, key=lambda key: (-counts[key].total(), key))
    maximum = max((counts[key].total() for key in ranked), default=0)
    rows = "".join(
        f'<tr><td>{labels[key]}</td><td class="b">{_bar(counts[key], maximum)}</td>'
        f'<td class="n">{counts[key].total():,}</td></tr>'
        for key in ranked
    )
    body = f'<table class="mini">{rows}</table>' if rows else "<p>検出はありません。</p>"
    return f'<div class="panel"><h3>{_text(title)}</h3>{body}</div>'


class _UnmaskedDisplay:
    """伏せ字なしの HTML の内部だけで使う表示。共有の Masker には渡さない。"""

    user_rule_ids: frozenset[str] = frozenset()

    @staticmethod
    def mask_text(text: str) -> str:
        return literal(text)

    @staticmethod
    def mask_value(value: str, show_prefix: int) -> str:
        return f"{literal(value)}（{len(value):,} 文字・{char_classes(value)}）"

    @staticmethod
    def window_parts(
        text: str, start: int, end: int, *, cut_head: bool = False, cut_tail: bool = False
    ) -> list[ContextPart]:
        ws, we = max(0, start - CONTEXT_WIDTH), min(len(text), end + CONTEXT_WIDTH)
        parts = [ContextPart("…")] if ws > 0 or cut_head else []
        parts.extend(
            [
                ContextPart(literal(text[ws:start])),
                ContextPart(literal(text[start:end]), "hit"),
                ContextPart(literal(text[end:we])),
            ]
        )
        if we < len(text) or cut_tail:
            parts.append(ContextPart("…"))
        return parts

    def context_parts(self, unit: Unit, hit: Hit) -> list[ContextPart]:
        return self.window_parts(unit.text, hit.start, hit.end)

    @staticmethod
    def excerpt_parts(unit: Unit, ws: int, we: int) -> list[ContextPart]:
        return [
            ContextPart(
                ("…" if ws > 0 else "")
                + literal(unit.text[ws:we])
                + ("…" if we < len(unit.text) else "")
            )
        ]

    def finding_value(self, finding: Finding) -> str:
        hit = finding.places[0].hit
        assert hit is not None
        return self.mask_value(hit.value, 0)

    def place_context(self, place: Place) -> list[ContextPart]:
        hit = place.hit
        assert hit is not None
        return (
            row_context_parts(hit, self)
            if hit.row is not None
            else self.context_parts(hit.unit, hit)
        )


def render_html(result: ScanResult, masker: Masker) -> str:
    """スタイルを埋め込んだ、スクリプトと外部の読み込みの無いレポート。"""
    return _render_html(result, masker, masker)


def render_unmasked_html(result: ScanResult, masker: Masker, review: Review) -> str:
    """同じ番号・場所順を使い、共有の結果を書き換えず、最後の出力だけを組み立てる。"""
    return _render_html(result, _UnmaskedDisplay(), masker, review)


def _render_html(
    result: ScanResult,
    masker: Masker | _UnmaskedDisplay,
    stats_masker: Masker,
    raw_review: Review | None = None,
) -> str:
    unmasked = isinstance(masker, _UnmaskedDisplay)
    title = "secret-miner のレポート" + ("（伏せ字なし）" if unmasked else "")
    findings, records = result.findings, result.records
    counts = _counts(findings)
    inspected = [r for r in records if r.inspected]
    partial = sum(r.status == "partial" for r in records)
    unscanned = sum(r.status == "unscanned" for r in records)
    excluded = sum(r.status == "excluded" for r in records)
    warnings = [(r, w) for r in records for w in r.warnings]
    kinds = Counter(r.kind for r in inspected)
    size = sum(r.size for r in inspected)
    over = sum(CONFIDENCE_RANK[f.confidence] >= CONFIDENCE_RANK[result.fail_on] for f in findings)
    threshold = CONFIDENCE_LABEL[result.fail_on]
    css = resources.files("secret_miner").joinpath("data/report.css").read_text(encoding="utf-8")
    lines = [
        '<!doctype html><html lang="ja"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-sr'
        "c 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action"
        " 'none'\">",
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{title} {_text(result.started_at.strftime('%Y-%m-%d %H:%M:%S'))}</title>",
        f"<style>\n{css}</style></head><body>"
        + ('<div class="wrap unmasked"><header>' if unmasked else '<div class="wrap"><header>'),
        f'<h1>{title}</h1><dl class="meta">',
    ]
    for label, value in (
        ("実行日時", result.started_at.strftime("%Y-%m-%d %H:%M:%S")),
        ("版", __version__),
        ("基準（--fail-on）", f"{threshold} 以上"),
        ("終了コード", result.exit_code),
    ):
        lines.append(f"<div><dt>{_text(label)}</dt><dd>{_text(value)}</dd></div>")
    lines.append('</dl><ul class="nav">')
    for anchor, label in (
        ("summary", "概要"),
        ("findings", "検出の一覧"),
        ("review", "見落としの確認"),
        ("files", "未検査のファイルと警告"),
        ("stats", "取りこぼしの集計"),
        ("limits", "この検査で分からないこと"),
    ):
        lines.append(f'<li><a href="#{anchor}">{_text(label)}</a></li>')
    lines += [
        (
            '</ul><p class="note unmasked-warning">このファイルは、見つけた値をそのまま含む。'
            "共有しない。同期フォルダに置かない。確認が済んだら消す。</p></header>"
            if unmasked
            else '</ul><p class="note">このレポートは、値を伏せ字にしていますが、'
            "ファイルのパスと前後の文を含みます。共有は、"
            "確かめる担当者の範囲にとどめてください。</p></header>"
        ),
        '<section id="summary"><h2>概要</h2>',
    ]
    if over:
        lines.append(
            '<div class="verdict v-found"><strong>'
            f"基準（{_text(threshold)}）以上の検出が {over:,} 件あります"
            "</strong><span>値を確かめ、本物なら無効化・変更してください。"
            "</span></div>"
        )
    else:
        lines.append(
            '<div class="verdict v-clean"><strong>'
            f"基準（{_text(threshold)}）以上の検出はありません</strong></div>"
        )
    if partial or unscanned or not inspected:
        message = (
            f"検査が欠けたファイルが {partial + unscanned:,} 件あります"
            if partial or unscanned
            else "検査したファイルが 0 件です"
        )
        lines.append(
            f'<div class="verdict v-gap"><strong>{_text(message)}</strong>'
            f"<span>未検査 {unscanned:,} 件・一部のみ検査 {partial:,} 件。"
            '<a href="#files">理由を見る</a></span></div>'
        )
    lines += [
        '<div class="tiles"><div class="tile"><h3>検出（同じ値は 1 件にまとめている）</h3>',
        f'<div class="big">{len(findings):,}<small>件</small></div>',
        _bar(counts, len(findings)),
        '<div class="legend">',
    ]
    for level in _LEVELS:
        lines.append(
            f'<span><span class="dot s-{_CSS_LEVEL[level]}"></span>'
            f"{_text(CONFIDENCE_LABEL[level])} {counts[level]:,}</span>"
        )
    lines += [
        '</div></div><div class="tile"><h3>検査したファイル</h3>',
        f'<div class="big">{len(inspected):,}<small>件</small></div>',
        f'<div class="sub">{size / 1048576:.1f} MB（{size:,} バイト）<br>'
        f"テキスト {kinds['text']:,}・CSV・TSV {kinds['csv'] + kinds['tsv']:,}・Excel "
        f"{kinds['xlsx']:,}</div></div>",
        '<div class="tile"><h3>検査が欠けたファイル</h3>',
        f'<div class="big">{partial + unscanned:,}<small>件</small></div>',
        f'<div class="sub">未検査 {unscanned:,}・一部のみ検査 {partial:,}'
        f"<br>このほか、想定内の除外 {excluded:,}</div></div>",
        f'<div class="tile"><h3>警告</h3><div class="big">{len(warnings):,}'
        '<small>件</small></div><div class="sub">列の数が合わない行など'
        "</div></div></div>",
        '<div class="cols">',
    ]
    by_kind: dict[str, Counter[str]] = {}
    kind_labels: dict[str, str] = {}
    by_file: dict[str, Counter[str]] = {}
    for f in findings:
        by_kind.setdefault(f.rule.kind, Counter())[f.confidence] += 1
        kind_labels[f.rule.kind] = _text(_rule_text(f.rule.kind, f.rule, masker))
        for path in sorted({p.location.path for p in f.places}):
            by_file.setdefault(path, Counter())[f.confidence] += 1
    top_files = sorted(by_file, key=lambda path: (-by_file[path].total(), path))[:10]
    lines += [
        _breakdown_html("種類ごとの検出", by_kind, kind_labels),
        _breakdown_html(
            "検出の多いファイル（上位 10）",
            {p: by_file[p] for p in top_files},
            {p: f'<span class="path">{_text(p, masker)}</span>' for p in top_files},
        ),
        '</div><div class="panel how"><h3>このレポートの読み方</h3><ul>',
        "<li>確度は、値の形と書かれ方から付けた見込み。"
        + _badge("high")
        + " と "
        + _badge("medium")
        + " は本物の見込みが高く、"
        + _badge("low")
        + " は弱いパスワードや会議のパスコードなど、確かめる優先度が低いもの。</li>",
        (
            "<li>値は元の文字列のまま示し、長さと文字の種類を添える。"
            "前後の文脈も伏せずに示し、その箇所の値を強調する。</li>"
            if unmasked
            else "<li>値そのものは、このレポートに書いていない。"
            '<span class="value">•••（12 文字・英大／英小／数字）</span>'
            " は検出した値の伏せ字で、長さと文字の種類だけを示す。"
            '<span class="m">•••（7 文字）</span> は、'
            "前後の文脈にある英数字の並びを伏せたもの。</li>"
        ),
        "<li>値を確かめるときは、「場所」から元のデータを開く。本物なら、"
        "値を無効化・変更してから、元のデータを直す。</li></ul></div>"
        "</section>",
        '<section id="findings"><h2>検出の一覧<small>確度の高い順</small>'
        '</h2><span class="flt-label">確度で絞り込む</span>',
    ]
    for level in _LEVELS:
        cls = _CSS_LEVEL[level]
        lines.append(
            f'<input type="checkbox" class="flt" id="f-{cls}" checked>'
            f'<label for="f-{cls}"><span class="dot s-{cls}"></span>'
            f"{_text(CONFIDENCE_LABEL[level])} {counts[level]:,}</label>"
        )
    lines.append(
        '<input type="checkbox" class="flt" id="open-all">'
        '<label for="open-all">ほかの場所をすべて開く</label>'
        '<div class="list">'
    )
    if not findings:
        lines.append("<p>検出はありません。</p>")
    for f in findings:
        first = f.places[0]
        value = masker.finding_value(f) if unmasked else f.masked
        parts = masker.place_context(first) if unmasked else first.context_parts
        lines += [
            f'<article class="finding c-{_CSS_LEVEL[f.confidence]}" id="f{f.number}">',
            f'<div class="f-head"><span class="num">#{f.number}</span>'
            f'{_badge(f.confidence)}<span class="f-title">'
            f"{_text(_rule_text(f.rule.name, f.rule, masker))}</span>"
            '<span class="kind">'
            f"{_text(_rule_text(f.rule.kind, f.rule, masker))}</span>"
            f'<span class="count">{len(f.places):,} か所</span></div>',
            f'<dl class="f-body"><dt>値</dt><dd><span class="value">{_text(value)}</span></dd>',
            f"<dt>場所</dt><dd>{_where_html(first.location, masker)}</dd>",
            f"<dt>文脈</dt><dd>{_context_html(parts)}</dd>",
            '<dt>根拠</dt><dd><span class="rule">'
            f"{_text('・'.join(_rule_ids(first.rule_ids, masker)))}</span></dd>"
            "</dl>",
        ]
        if len(f.places) > 1:
            lines.append(
                f'<input type="checkbox" class="toggle" id="t{f.number}">'
                f'<label for="t{f.number}">ほかの場所（{len(f.places) - 1:,} か所）'
                '</label><ol class="more">'
            )
            for place in f.places[1:]:
                parts = masker.place_context(place) if unmasked else place.context_parts
                lines.append(
                    "<li>"
                    f"{_where_html(place.location, masker)} {_badge(place.confidence)} "
                    '<span class="rule">'
                    f"{_text('・'.join(_rule_ids(place.rule_ids, masker)))}</span>"
                    f"{_context_html(parts)}</li>"
                )
            lines.append("</ol>")
        lines.append("</article>")
    lines += [
        "</div></section>",
        _review_html(result.review, masker, raw_review),
        '<section id="files"><h2>未検査・一部のみ検査のファイルと警告</h2>',
    ]
    listed = sorted((r for r in records if r.status != "scanned"), key=lambda r: (r.status, r.path))
    if listed:
        lines.append(
            '<table class="grid"><tr><th>ファイル</th><th>状態</th><th>理由'
            "</th><th>終了コードへの影響</th></tr>"
        )
        for rec in listed:
            affects = "なし" if rec.status == "excluded" else "あり（2）"
            lines.append(
                f'<tr><td class="path">{_text(rec.path, masker)}</td><td>'
                f'<span class="st st-{rec.status}">'
                f"{_text(STATUS_LABEL[rec.status])}</span></td><td>"
                f"{_text('、'.join(rec.reasons), masker)}</td><td>{_text(affects)}"
                "</td></tr>"
            )
        lines.append("</table>")
    else:
        lines.append("<p>未検査・一部のみ検査のファイルはありません。</p>")
    lines.append('<p class="group">警告</p>')
    if warnings:
        lines.append('<table class="grid"><tr><th>ファイル</th><th>内容</th></tr>')
        for rec, warning in sorted(warnings, key=lambda item: (item[0].path, item[1])):
            lines.append(
                f'<tr><td class="path">{_text(rec.path, masker)}</td><td>'
                f"{_text(warning, masker)}</td></tr>"
            )
        lines.append("</table>")
    else:
        lines.append("<p>警告はありません。</p>")
    lines += [
        "</section>",
        _stats_html(result.label_stats, stats_masker),
        '<section id="limits"><h2>この検査で分からないこと</h2><ul class="limits">',
    ]
    lines += [f"<li>{_text(item)}</li>" for item in LIMITATIONS]
    lines.append(
        f"</ul></section><footer>secret-miner {_text(__version__)} が作成。"
        "このファイルは、スクリプトと外部の読み込みを含まない。</footer>"
        "</div></body></html>"
    )
    return "\n".join(lines) + "\n"


def _review_html(
    review: ReviewSummary | None,
    masker: Masker | _UnmaskedDisplay,
    raw_review: Review | None = None,
) -> str:
    if review is None:
        review = Review().summarize(masker)
    lines = [
        '<section id="review"><h2>見落としの確認<small>'
        "検出しなかった、パスワードらしい文字列（検出の件数と終了コードには入れていない）"
        "</small></h2>",
        "<p>認証を示す語と同じ行か次の行にあって、検出しなかった、"
        "英字と数字の両方を含む 8〜64 文字の並びを、"
        f"語の種類ごとに最大 {review.limit:,} 件まで選んで並べている。"
        "大半は ID や製品名などなので、文脈を見て怪しいものだけ、"
        "元のデータを開いて確かめる。</p>",
    ]
    for label, group in zip(KIND_LABELS, review.kinds, strict=True):
        suffix = ""
        if group.count and review.limit:
            suffix = (
                "（すべて表示）"
                if group.count == len(group.items)
                else f"（うち {len(group.items):,} 件を表示）"
            )
        lines.append(
            f'<p class="group">{_text(label)}<small>'
            f"候補 {group.count:,} 件{_text(suffix)}</small></p>"
        )
        if review.limit == 0:
            lines.append("<p>箇所は出していません（選ぶ数が 0）</p>")
        elif not group.items:
            lines.append("<p>候補はありません。</p>")
        else:
            lines.append(
                '<table class="grid"><tr><th>場所</th><th>'
                + ("値" if raw_review is not None else "伏せ字")
                + "</th><th>前後の文脈</th></tr>"
            )
            samples = (
                sorted(raw_review.samples(group.kind), key=lambda s: s.location.sort_key())
                if raw_review is not None
                else [None] * len(group.items)
            )
            for item, sample in zip(group.items, samples, strict=True):
                value = item.masked_value
                parts = item.context_parts
                if sample is not None:
                    value = _UnmaskedDisplay.mask_value(sample.value, 0)
                    parts = _UnmaskedDisplay.window_parts(
                        sample.text,
                        sample.start,
                        sample.end,
                        cut_head=sample.cut_head,
                        cut_tail=sample.cut_tail,
                    )
                lines.append(
                    f"<tr><td>{_where_html(item.location, masker)}</td>"
                    f'<td class="mono">{_text(value)}</td>'
                    f"<td>{_context_html(parts)}</td></tr>"
                )
            lines.append("</table>")
    lines.append("</section>")
    return "\n".join(lines)


def _review_json(review: ReviewSummary | None, masker: Masker) -> dict:
    if review is None:
        review = Review().summarize(masker)
    return {
        "limit": review.limit,
        "kinds": [
            {
                "kind": group.kind,
                "count": group.count,
                "items": [
                    {
                        **_location_json(item.location, masker),
                        "masked_value": item.masked_value,
                        "length": item.length,
                        "context": item.context,
                    }
                    for item in group.items
                ],
            }
            for group in review.kinds
        ],
    }


def _pattern_display(pattern: str) -> str:
    return pattern.replace(" ", "␣") if pattern else "（後ろに文字なし）"


def _stats_html(stats: StatsSummary | None, masker: Masker) -> str:
    lines = [
        '<section id="stats"><h2>取りこぼしの集計<small>'
        "ラベルの語が当たった箇所ごとの結果</small></h2>"
        '<div class="panel">'
    ]
    total = stats.total if stats else 0
    taken = stats.outcomes["taken"] if stats else 0
    lines += [
        '<input type="checkbox" class="toggle" id="t-stats">'
        '<label for="t-stats">'
        f"集計を開く（ラベルが当たった箇所 {total:,} 件・値を採った "
        f'{taken:,} 件）</label><div class="more">',
        "<p>ラベルと値の検出で、ラベルの語が当たった箇所ごとの結果。"
        "表と URL の検出、ファイルのパスは数えない。"
        "表の見出しの欄やラベルだけの欄は、値を表の検出器が見るので、"
        "別に数える。値を採れなかった書き方を見つけるために使う。</p>",
    ]
    if stats is None or not stats.total:
        lines.append("<p>ラベルが当たった箇所はありません。</p>")
    else:
        lines.append('<table class="mini">')
        for label, count in [
            ("ラベルが当たった箇所", stats.total),
            *[(OUTCOME_LABEL[k], stats.outcomes[k]) for k in ("taken", "table_label", "no_value")],
            ("値を捨てた", stats.discarded),
            *[(OUTCOME_LABEL[k], stats.outcomes[k]) for k in DISCARD_REASONS if stats.outcomes[k]],
        ]:
            lines.append(f'<tr><td>{_text(label)}</td><td class="n">{count:,} 件</td></tr>')
        lines += [
            "</table>",
            "<h3>値を採れなかった箇所の、"
            f"ラベルの後ろ {PATTERN_WIDTH} 文字の型（件数の多い順に上位 "
            f"{PATTERN_TOP}）</h3>",
        ]
        if not stats.patterns:
            lines.append("<p>値を採れなかった箇所はありません。</p>")
        else:
            lines += [
                "<p>値を採れなかった箇所（捨てた、"
                "値が無かった）の型だけを並べる（値を採った件数は、"
                "上の件数で示す）。"
                "3 文字以上の ASCII の英数字・記号の並び（ラベルの語を除く）と、"
                "検出した値は `•••` にしてある。改行は `⏎`、タブは `⇥`、"
                "空白は `␣` で示す。"
                + f"値を採れなかった箇所の型は、全部で {stats.pattern_kinds:,} 種類。</p>",
                '<table class="grid"><tr><th>番号</th><th>型</th><th>件数</th><th>内訳</th></tr>',
            ]
            for number, item in enumerate(stats.patterns, 1):
                breakdown = "・".join(
                    f"{OUTCOME_LABEL[k]} {item.outcomes[k]:,}"
                    for k in OUTCOMES
                    if item.outcomes.get(k)
                )
                lines.append(
                    f"<tr><td>{number}</td><td>"
                    f"{_text(_pattern_display(_input_text(item.pattern, masker)))}</td><td>"
                    f"{item.count:,}</td><td>{_text(breakdown)}</td></tr>"
                )
            lines.append("</table>")
    lines.append("</div></div></section>")
    return "\n".join(lines)


def _stats_json(stats: StatsSummary | None, masker: Masker) -> dict:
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
            {
                "pattern": _input_text(item.pattern, masker),
                "count": item.count,
                "by_outcome": dict(item.outcomes),
            }
            for item in stats.patterns
        ],
    }


# ---------------------------------------------------------------------------
# JSON


def _location_json(location: Location, masker: Masker) -> dict:
    data: dict = {"path": _input_text(location.path, masker), "kind": location.kind}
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
                "kind": _rule_text(f.rule.kind, f.rule, masker),
                "name": _rule_text(f.rule.name, f.rule, masker),
                "rule_ids": _rule_ids(f.rule_ids, masker),
                "masked_value": f.masked,
                "length": f.length,
                "locations": [
                    {
                        **_location_json(p.location, masker),
                        "confidence": p.confidence,
                        "rule_ids": _rule_ids(p.rule_ids, masker),
                        "context": p.context,
                    }
                    for p in f.places
                ],
            }
            for f in findings
        ],
        "files": [
            {
                "path": _input_text(r.path, masker),
                "status": r.status,
                "reasons": [_input_text(x, masker) for x in r.reasons],
                "affects_exit_code": r.status in ("partial", "unscanned"),
            }
            for r in sorted(records, key=lambda r: (r.status, r.path))
            if r.status != "scanned"
        ],
        "warnings": [
            {"path": _input_text(r.path, masker), "message": _input_text(w, masker)}
            for r in records
            for w in r.warnings
        ],
        "label_stats": _stats_json(result.label_stats, masker),
        "review": _review_json(result.review, masker),
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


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


def write_unmasked_private(path: str, text: str, cleanup_error: Callable[[str], None]) -> None:
    """権限 600 で新規作成し、作成後の失敗・中断では書きかけを消す。

    open が失敗した場合は、既存のファイルには触れない。
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                fd = -1
                f.write(text)
        finally:
            if fd != -1:
                os.close(fd)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            cleanup_error(path)
        raise
