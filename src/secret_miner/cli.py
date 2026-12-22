"""引数、設定、全体の流れ、終了コード、エラーの文言。

エラーと警告は、決まった文言と、ファイルの表示パス・行番号・規則の ID・設定のキーの名前
だけで書く。入力の中身、入力された値、例外の文字列は出さない。
"""

from __future__ import annotations

import argparse
import codecs
import math
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from datetime import datetime

from . import __version__
from .detectors import Hit, known, label, pair, structure, table, url
from .filters import MEETING_IGNORE, MEETING_REPORT, Policy, apply_policy, merge_hits
from .mask import Masker
from .report import (
    ScanResult,
    create_run_dir,
    file_messages,
    group_findings,
    render_html,
    render_json,
    render_unmasked_html,
    write_private,
    write_unmasked_private,
)
from .review import DEFAULT_LIMIT, Review
from .rules import (
    CONFIDENCE_LABEL,
    CONFIDENCE_RANK,
    Labels,
    Rule,
    RuleFileError,
    load_known_rules,
    load_labels,
    load_user_rules,
    unsupported_syntax,
)
from .sources import (
    RESET,
    Entry,
    FileRecord,
    InputError,
    Row,
    ScanSettings,
    Unit,
    collect_files,
    glob_to_regex,
    path_matches,
    read_units,
)
from .stats import LabelStats
from .values import Reason

DEFAULT_OUT = "secret-miner-reports"
DEFAULT_FAIL_ON = "medium"
DEFAULT_CONFIG = "secret-miner.toml"
MB = 1024 * 1024


class UsageError(Exception):
    """引数の誤り。"""


class ConfigError(Exception):
    """設定の誤り。メッセージにはキーの名前だけを入れ、値は入れない。"""


# ---------------------------------------------------------------------------
# 引数

_ARGPARSE_MESSAGES = (
    ("the following arguments are required", "必要な引数がありません"),
    ("unrecognized arguments", "知らない引数があります"),
    ("invalid choice", "選べない値が指定されています"),
    ("expected one argument", "値が必要な引数に値がありません"),
    ("ambiguous option", "引数の名前が複数に当てはまります"),
)


class _Parser(argparse.ArgumentParser):
    """誤りの文言を、入力された値を含まない決まった文言に置き換える。"""

    def error(self, message: str) -> None:  # type: ignore[override]
        for pattern, text in _ARGPARSE_MESSAGES:
            if pattern in message:
                raise UsageError(text)
        raise UsageError("引数が正しくありません")


def _review_limit(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise UsageError("--review は 0 以上の整数で指定してください") from None
    if number < 0:
        raise UsageError("--review は 0 以上の整数で指定してください")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="secret-miner",
        description=(
            "テキスト・CSV・Excel のファイル群から認証情報らしい値を探し、伏せ字の一覧を出す"
        ),
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"secret-miner {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan = sub.add_parser(
        "scan",
        help="ファイルとディレクトリを検査してレポートを出す",
        description="ファイルとディレクトリを検査し、伏せ字のレポートを出す",
        allow_abbrev=False,
    )
    scan.add_argument("paths", nargs="+", metavar="PATH", help="検査するファイルかディレクトリ")
    scan.add_argument("--config", metavar="FILE", help="設定ファイル（既定: ./secret-miner.toml）")
    scan.add_argument("--out", metavar="DIR", help=f"出力先（既定: {DEFAULT_OUT}）")
    scan.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        help="終了コード 1 にする確度の基準（既定: medium）",
    )
    scan.add_argument(
        "--review",
        metavar="N",
        type=_review_limit,
        help="見落としの確認で語の種類ごとに選ぶ数（既定: 20）",
    )
    scan.add_argument(
        "--unmasked-report",
        action="store_true",
        help="値を伏せないレポート report-unmasked.html も出す（管理者が確かめる用。共有しない）",
    )
    return parser


# ---------------------------------------------------------------------------
# 設定

_TABLES = ("scan", "detect", "output", "allowlist", "rules")
_SCAN_KEYS = {"include", "exclude", "max_text_mb", "max_csv_field_mb", "max_xlsx_mb", "encoding"}
_DETECT_KEYS = {"meeting_passcode"}
_OUTPUT_KEYS = {"dir", "fail_on", "review"}
_ALLOWLIST_KEYS = {"values", "paths"}
_RULES_KEYS = {"files"}


@dataclass
class Config:
    scan: ScanSettings
    out_dir: str | None = None
    fail_on: str | None = None
    review: int = DEFAULT_LIMIT
    policy: Policy = Policy()
    # 利用者の規則ファイルのパス（設定ファイルのあるディレクトリを起点にした後のもの）
    rule_files: list[str] = field(default_factory=list)


def _unknown_key(table: str | None) -> ConfigError:
    # 知らないキーの名前は出さない（秘密の値を誤ってキーとして書くことがあるため）。
    # 出すのは、このツールが決めた表の名前だけ
    if table is None:
        return ConfigError("設定に使えない表かキーがあります")
    return ConfigError(f"設定の [{table}] の中に使えないキーがあります")


def _megabytes(value: object, key: str) -> int:
    """MB で書いた上限を、1 MB を 1,048,576 として数えた整数にする。

    正の有限の数だけを受け付ける（inf・nan は誤り）。扱える最大の値（sys.maxsize）を
    超える値は、誤りにせず sys.maxsize に丸める。
    """
    ok = (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and value > 0
    )
    if not ok:
        raise ConfigError(f"設定の値が正しくありません（正の有限の数）: {key}")
    if isinstance(value, int):
        amount = value * MB
    else:
        product = value * MB
        amount = int(product) if math.isfinite(product) else sys.maxsize
    return max(1, min(amount, sys.maxsize))


def _glob_list(value: object, key: str) -> list[re.Pattern[str]]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"設定の値が正しくありません（文字列の配列）: {key}")
    return [glob_to_regex(v) for v in value]


def _regex_list(value: object, key: str) -> tuple[re.Pattern[str], ...]:
    """正規表現の配列を読む。

    規則と同じく re.ASCII で使い、Python で意味が変わる記法は誤りにする。
    """
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"設定の値が正しくありません（正規表現の配列）: {key}")
    patterns = []
    for source in value:
        kind = unsupported_syntax(source)
        if kind is not None:
            raise ConfigError(
                f"設定の正規表現に、Python で意味が変わる記法があります（{kind}）: {key}"
            )
        try:
            patterns.append(re.compile(source, re.ASCII))
        except (re.error, OverflowError, RecursionError):
            raise ConfigError(f"設定の正規表現を読めません: {key}") from None
    return tuple(patterns)


def parse_config(doc: dict, base_dir: str = "") -> Config:
    """設定を読んだ辞書から Config を作る。

    base_dir は設定ファイルのあるディレクトリ。`[rules]` の `files` の相対パスの起点にする
    （空ならカレントディレクトリ）。絶対パスはそのまま使い、`~` は展開しない。
    """
    settings = ScanSettings()
    config = Config(scan=settings)
    for key in doc:
        if key not in _TABLES:
            raise _unknown_key(None)
        if not isinstance(doc[key], dict):
            raise ConfigError(f"設定の値が正しくありません（表）: {key}")

    scan = doc.get("scan", {})
    for key in scan:
        if key not in _SCAN_KEYS:
            raise _unknown_key("scan")
    if "include" in scan:
        settings.include = _glob_list(scan["include"], "scan.include")
    if "exclude" in scan:
        settings.exclude = _glob_list(scan["exclude"], "scan.exclude")
    if "max_text_mb" in scan:
        settings.max_text_bytes = _megabytes(scan["max_text_mb"], "scan.max_text_mb")
    if "max_xlsx_mb" in scan:
        settings.max_xlsx_bytes = _megabytes(scan["max_xlsx_mb"], "scan.max_xlsx_mb")
    if "max_csv_field_mb" in scan:
        # csv.field_size_limit は C の long を超える値を受け付けないので、sys.maxsize に丸める
        settings.max_csv_field_chars = _megabytes(scan["max_csv_field_mb"], "scan.max_csv_field_mb")
    if "encoding" in scan:
        table = scan["encoding"]
        if not isinstance(table, dict) or not all(
            isinstance(k, str) and k and isinstance(v, str) for k, v in table.items()
        ):
            raise ConfigError(
                "設定の値が正しくありません（glob と文字コードの名前の表）: scan.encoding"
            )
        for pattern, name in table.items():
            try:
                info = codecs.lookup(name)
            except LookupError:
                raise ConfigError(
                    "設定の文字コードの名前が正しくありません: scan.encoding"
                ) from None
            if not getattr(info, "_is_text_encoding", True):
                raise ConfigError("設定の文字コードの名前が正しくありません: scan.encoding")
            settings.encodings.append((glob_to_regex(pattern), info.name))

    output = doc.get("output", {})
    for key in output:
        if key not in _OUTPUT_KEYS:
            raise _unknown_key("output")
    if "dir" in output:
        if not isinstance(output["dir"], str) or not output["dir"]:
            raise ConfigError("設定の値が正しくありません（文字列）: output.dir")
        config.out_dir = output["dir"]
    if "fail_on" in output:
        if not isinstance(output["fail_on"], str) or output["fail_on"] not in CONFIDENCE_RANK:
            raise ConfigError(
                "設定の値が正しくありません（high・medium・low のどれか）: output.fail_on"
            )
        config.fail_on = output["fail_on"]

    if "review" in output:
        value = output["review"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ConfigError("設定の値が正しくありません（0 以上の整数）: output.review")
        config.review = value

    detect = doc.get("detect", {})
    for key in detect:
        if key not in _DETECT_KEYS:
            raise _unknown_key("detect")
    meeting = MEETING_REPORT
    if "meeting_passcode" in detect:
        if detect["meeting_passcode"] not in (MEETING_REPORT, MEETING_IGNORE):
            raise ConfigError(
                "設定の値が正しくありません（report・ignore のどちらか）: detect.meeting_passcode"
            )
        meeting = detect["meeting_passcode"]

    allowlist = doc.get("allowlist", {})
    for key in allowlist:
        if key not in _ALLOWLIST_KEYS:
            raise _unknown_key("allowlist")
    allow_values: tuple[re.Pattern[str], ...] = ()
    allow_paths: tuple[re.Pattern[str], ...] = ()
    if "values" in allowlist:
        allow_values = _regex_list(allowlist["values"], "allowlist.values")
    if "paths" in allowlist:
        allow_paths = tuple(_glob_list(allowlist["paths"], "allowlist.paths"))
    config.policy = Policy(meeting, allow_values, allow_paths)

    rules = doc.get("rules", {})
    for key in rules:
        if key not in _RULES_KEYS:
            raise _unknown_key("rules")
    if "files" in rules:
        files = rules["files"]
        if not isinstance(files, list) or not all(isinstance(v, str) and v for v in files):
            raise ConfigError("設定の値が正しくありません（文字列の配列）: rules.files")
        config.rule_files = [os.path.join(base_dir, v) for v in files]
    return config


def load_config(path: str | None) -> Config:
    """設定を読む。path が無く、カレントディレクトリに secret-miner.toml があればそれを読む。"""
    if path is None:
        if not os.path.isfile(DEFAULT_CONFIG):
            return Config(scan=ScanSettings())
        path = DEFAULT_CONFIG
        where = DEFAULT_CONFIG
    else:
        where = "--config"
        if not os.path.isfile(path):
            raise ConfigError("設定ファイルが見つかりません（--config）")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        raise ConfigError(f"設定ファイルを読めません（{where}・{type(exc).__name__}）") from None
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        raise ConfigError(f"設定ファイルを UTF-8 の TOML として読めません（{where}）") from None
    return parse_config(doc, os.path.dirname(path))


# ---------------------------------------------------------------------------
# 検査


def _err(message: str) -> None:
    print(f"エラー: {message}", file=sys.stderr)


def detect_unit(
    unit: Unit,
    rules: list[Rule],
    labels: Labels,
    stats: LabelStats | None = None,
    *,
    mask_only_hits: list[Hit] | None = None,
    review_results: list[label.LabelResult] | None = None,
) -> list[Hit]:
    """既知形式、ラベルと値、URL、Markdown の表、近接、次の行、名前と値の組を調べる。

    Markdown の表の見出しの行で、ラベルの語を値にしたラベルの検出（`| PW | Password |`）は捨てる。
    表示するパス（kind が path）には、表と構造・近接の検出器をかけない。
    stats があれば、ラベルが当たった箇所の結果を足す（取りこぼしの集計）。
    包含の守りで捨てた候補は mask_only_hits に足し、伏せる値の一覧へ渡す。
    review_results があれば、同じラベル走査の結果を見落としの確認にも渡す。
    """
    results = label.scan(unit, labels)
    if review_results is not None:
        review_results.extend(results)
    label_hits = [r.hit for r in results if r.hit is not None]
    found = known.detect(unit, rules) + url.detect(unit)
    if unit.kind == "path":
        return found + label_hits
    tables = table.detect_markdown(unit, labels)
    header_drops: set[int] = set()
    kept = table.drop_header_words(label_hits, tables, labels, header_drops)
    flags = table.table_label_results(unit, results, header_drops, tables, labels)
    others = found + kept + tables.hits
    pairs = pair.detect(unit, labels)
    pair_candidates = [p.hit for p in pairs if p.hit is not None]
    pair_hits = structure.drop_containing(
        pair_candidates, others, [], mask_only_hits=mask_only_hits
    )
    kept = structure.drop_containing(kept, pair_candidates, [], mask_only_hits=mask_only_hits)
    # 値を除外した組でも、名前の末尾のラベルから次の行の値は探さない。
    names = {p.name[1]: p for p in pairs}
    paired_labels = {
        i
        for i, result in enumerate(results)
        if result.reason is Reason.NO_VALUE
        and (item := names.get(result.end)) is not None
        and item.name[0] <= result.start
    }
    structure_hits = structure.detect(
        unit, labels, results, table_labels=flags, paired_labels=frozenset(paired_labels)
    )
    structure_hits = structure.drop_containing(
        structure_hits, others + pair_candidates, results, mask_only_hits=mask_only_hits
    )
    # もともと値が無かったラベルに、表示に残る組の値を反映する。
    retained = {id(hit) for hit in pair_hits}
    for i in paired_labels:
        result = results[i]
        hit = names[result.end].hit
        if id(hit) in retained:
            result.hit, result.reason = hit, None
    if stats is not None:
        # 表のラベルの欄（値は表の検出器が見る）は、集計で「値が無かった」と数えない
        stats.add(unit, results, flags)
    return found + kept + tables.hits + pair_hits + structure_hits


def _settle(found: list[Hit], policy: Policy, allowed_path: bool) -> list[Hit]:
    """重なりをまとめ、会議のパスコードの扱いと許可リストをかけた検出を返す（6.8）。"""
    if not found or allowed_path:
        return []
    return apply_policy(found, merge_hits(found), policy)


def scan_entry(
    entry: Entry,
    settings: ScanSettings,
    record: FileRecord,
    rules: list[Rule],
    labels: Labels,
    policy: Policy,
    stats: LabelStats | None = None,
    reset_hits: list[Hit] | None = None,
    review: Review | None = None,
) -> tuple[list[Hit], list[Hit]]:
    """1 つのファイルを検査し、表示に使う検出と、伏せる値の一覧を返す。

    CSV・TSV の 1 件、Excel の 1 行では、欄の検出と表の検出を Row を受け取ってからまとめる（同じ欄の
    同じ値を、ラベルと表の両方が拾ったときに 1 つにまとめるため）。許可リストのパスに当たる
    ファイルも検査し、検出は伏せる値の一覧にだけ入れる。stats があれば、ラベルが当たった箇所の
    結果を足す（許可リストのパスに当たるファイルは、検出を出さないので足さない）。
    包含の守りで捨てた候補も raw_hits に残す。行の確定や RESET によって表示用の検出を
    捨てるときも、伏せる値の一覧は消さない。
    review は行の表の検出後に数え、ファイルごとに集める。RESET では読み直し前の分を捨てる。
    """
    allowed_path = path_matches(policy.allow_paths, entry.display, entry.rel)
    hits: list[Hit] = []
    raw_hits: list[Hit] = []
    pending: list[Hit] = []
    # 読み直し（RESET）で捨てられるよう、ファイルごとに集めてから stats に足す
    file_stats = LabelStats() if stats is not None and not allowed_path else None
    file_review = Review(review.limit) if review is not None and not allowed_path else None
    pending_review: list[tuple[Unit, list[label.LabelResult]]] = []
    pending_mask_only: list[Hit] = []

    def finish_review() -> None:
        if file_review is not None:
            by_unit: dict[int, list[Hit]] = {}
            for hit in [*pending, *pending_mask_only]:
                by_unit.setdefault(id(hit.unit), []).append(hit)
            for unit, results in pending_review:
                file_review.add(unit, results, labels, by_unit.get(id(unit), []), policy)
        pending_review.clear()
        pending_mask_only.clear()

    for item in read_units(entry, settings, record):
        if item is RESET:
            # 読み直す前に見つけた値（表の列だけで見つかる値を含む）は、伏せる値の一覧に残す
            raw_hits.extend(pending)
            if reset_hits is not None:
                reset_hits.extend(raw_hits)
            hits = []
            pending = []
            pending_review.clear()
            pending_mask_only.clear()
            if file_review is not None:
                file_review = Review(file_review.limit)
            if file_stats is not None:
                file_stats = LabelStats()
            continue
        if isinstance(item, Row):
            pending.extend(table.detect_row(item, labels))
        else:
            assert isinstance(item, Unit)
            results: list[label.LabelResult] = []
            mask_only: list[Hit] = []
            found = detect_unit(
                item,
                rules,
                labels,
                file_stats,
                mask_only_hits=mask_only,
                review_results=results if file_review is not None else None,
            )
            raw_hits.extend(mask_only)
            if item.is_row_cell:
                pending.extend(found)
                if file_review is not None:
                    pending_review.append((item, results))
                    pending_mask_only.extend(mask_only)
            else:
                if file_review is not None:
                    file_review.add(item, results, labels, found + mask_only, policy)
                raw_hits.extend(found)
                hits.extend(_settle(found, policy, allowed_path))
            continue
        finish_review()
        raw_hits.extend(pending)
        hits.extend(_settle(pending, policy, allowed_path))
        pending = []
    finish_review()
    raw_hits.extend(pending)
    hits.extend(_settle(pending, policy, allowed_path))
    if stats is not None and file_stats is not None:
        stats.extend(file_stats)
    if review is not None and file_review is not None:
        review.extend(file_review)
    return hits, raw_hits


def run_scan(args: argparse.Namespace) -> int:
    started_at = datetime.now()
    try:
        config = load_config(args.config)
        rules, labels = load_user_rules(config.rule_files, load_known_rules(), load_labels())
    except (ConfigError, RuleFileError) as exc:
        _err(str(exc))
        return 2
    settings = config.scan
    settings.header_words = labels.header_words
    policy = config.policy
    out_dir = args.out or config.out_dir or DEFAULT_OUT
    fail_on = args.fail_on or config.fail_on or DEFAULT_FAIL_ON

    try:
        entries, records = collect_files(args.paths, out_dir, settings)
    except InputError as exc:
        _err(str(exc))
        return 2

    # hits は重なりをまとめ、会議のパスコードの扱いと許可リストをかけた後の検出（表示・件数・
    # 番号付けに使う）。raw_hits はまとめる前の検出で、他の検出に含まれてまとめられた値と、
    # 包含の守りや許可リストで消した候補も、伏せる値の一覧に入れるために使う
    hits: list[Hit] = []
    raw_hits: list[Hit] = []
    rels: dict[str, str] = {}
    # 取りこぼしの集計（12.1）。型は、すべての検出が終わってから作る
    stats = LabelStats()
    reset_hits: list[Hit] = []
    review = Review(args.review if args.review is not None else config.review)
    for entry in entries:
        rels[entry.display] = entry.rel
        record = FileRecord(path=entry.display, kind=entry.table or "text")
        file_hits, file_raw_hits = scan_entry(
            entry, settings, record, rules, labels, policy, stats, reset_hits, review
        )
        hits.extend(file_hits)
        raw_hits.extend(file_raw_hits)
        records.append(record)

    # 表示するパスも検査の単位にする（5.1）
    for record in records:
        path_unit = Unit(record.path, record.path, "path")
        found = detect_unit(path_unit, rules, labels, mask_only_hits=raw_hits)
        raw_hits.extend(found)
        allowed_path = path_matches(policy.allow_paths, record.path, rels.get(record.path))
        hits.extend(_settle(found, policy, allowed_path))

    masker = Masker(hits, labels.all_words, raw_hits, reset_hits, review.selected_values())
    findings = group_findings(hits, masker, retain_hits=args.unmasked_report)

    inspected = sum(1 for r in records if r.inspected)
    incomplete = any(r.status in ("partial", "unscanned") for r in records)
    threshold = CONFIDENCE_RANK[fail_on]
    over = sum(1 for f in findings if CONFIDENCE_RANK[f.confidence] >= threshold)
    if inspected == 0 or incomplete:
        exit_code = 2
    elif over:
        exit_code = 1
    else:
        exit_code = 0

    result = ScanResult(
        findings,
        records,
        fail_on,
        exit_code,
        started_at,
        stats.summarize(masker),
        review.summarize(masker),
    )

    # 標準出力・標準エラーは、検出した値と見落としの確認で選んだ値を必ず伏せる
    def say(message: str, stream=sys.stdout) -> None:
        print(masker.mask_text(message), file=stream)

    try:
        run_dir = create_run_dir(out_dir, started_at)
        write_private(os.path.join(run_dir, "report.html"), render_html(result, masker))
        write_private(os.path.join(run_dir, "findings.json"), render_json(result, masker))
    except OSError as exc:
        say(f"エラー: レポートを書き出せません（{type(exc).__name__}）", sys.stderr)
        return 2

    if args.unmasked_report:
        unmasked_path = os.path.join(run_dir, "report-unmasked.html")
        try:
            write_unmasked_private(
                unmasked_path,
                render_unmasked_html(result, masker, review),
                lambda path: say(
                    "エラー: 書きかけの伏せ字なしのレポートが残っています。手で消してください: "
                    + path,
                    sys.stderr,
                ),
            )
        except OSError as exc:
            say(f"エラー: 伏せ字なしのレポートを書き出せません（{type(exc).__name__}）", sys.stderr)
            return 2
        say(
            "警告: 値をそのまま含むレポートを書き出しました。"
            "共有せず、確認が済んだら消してください",
            sys.stderr,
        )

    for line in file_messages(records, masker):
        say(line, sys.stderr)
    if inspected == 0:
        say("エラー: 検査したファイルが 0 件です", sys.stderr)
    elif incomplete:
        say("エラー: 検査が欠けたファイルがあります（詳しくはレポートを見てください）", sys.stderr)

    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.confidence] += 1
    summary = "・".join(f"{CONFIDENCE_LABEL[k]} {counts[k]:,}" for k in ("high", "medium", "low"))
    say(f"検出: {len(findings):,} 件（{summary}）")
    say(f"レポート: {os.path.join(run_dir, 'report.html')}")
    if args.unmasked_report:
        say(f"レポート（伏せ字なし）: {unmasked_path}")
    return exit_code


def _main(argv: list[str] | None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except UsageError as exc:
        _err(f"{exc}。`secret-miner scan --help` で使い方を確かめてください")
        return 2
    if args.command != "scan":
        _err("サブコマンドを指定してください。`secret-miner --help` で使い方を確かめてください")
        return 2
    return run_scan(args)


def main(argv: list[str] | None = None) -> int:
    """コマンドの入口。想定外の例外は、例外のクラス名だけを添えた決まった文言にする。"""
    try:
        return _main(argv)
    except SystemExit as exc:  # --help と --version
        return exc.code if isinstance(exc.code, int) else 0
    except KeyboardInterrupt:
        _err("中断しました")
        return 2
    except Exception as exc:  # トレースバックと例外の文字列を出さないため
        _err(f"想定外のエラーで止まりました（{type(exc).__name__}）")
        return 2
