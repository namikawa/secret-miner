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
from .detectors import Hit, known, label
from .filters import merge_hits
from .mask import Masker
from .report import (
    ScanResult,
    create_run_dir,
    file_messages,
    group_findings,
    render_json,
    render_markdown,
    write_private,
)
from .rules import (
    CONFIDENCE_LABEL,
    CONFIDENCE_RANK,
    RuleFileError,
    load_known_rules,
    load_labels,
    load_user_rules,
)
from .sources import (
    RESET,
    FileRecord,
    InputError,
    ScanSettings,
    Unit,
    collect_files,
    glob_to_regex,
    read_units,
)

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


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="secret-miner",
        description="テキストと CSV のファイル群から認証情報らしい値を探し、伏せ字の一覧を出す",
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
    return parser


# ---------------------------------------------------------------------------
# 設定

_SCAN_KEYS = {"include", "exclude", "max_text_mb", "max_csv_field_mb", "encoding"}
_OUTPUT_KEYS = {"dir", "fail_on"}
_RULES_KEYS = {"files"}


@dataclass
class Config:
    scan: ScanSettings
    out_dir: str | None = None
    fail_on: str | None = None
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


def parse_config(doc: dict, base_dir: str = "") -> Config:
    """設定を読んだ辞書から Config を作る。

    base_dir は設定ファイルのあるディレクトリ。`[rules]` の `files` の相対パスの起点にする
    （空ならカレントディレクトリ）。絶対パスはそのまま使い、`~` は展開しない。
    """
    settings = ScanSettings()
    config = Config(scan=settings)
    for key in doc:
        if key not in ("scan", "output", "rules"):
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
    out_dir = args.out or config.out_dir or DEFAULT_OUT
    fail_on = args.fail_on or config.fail_on or DEFAULT_FAIL_ON

    try:
        entries, records = collect_files(args.paths, out_dir, settings)
    except InputError as exc:
        _err(str(exc))
        return 2

    # hits は重なりをまとめた後の検出（表示・件数・番号付けに使う）。raw_hits はまとめる前の
    # 検出で、他の検出に含まれてまとめられた値も、伏せる値の一覧に入れるために使う
    hits: list[Hit] = []
    raw_hits: list[Hit] = []
    for entry in entries:
        record = FileRecord(path=entry.display, kind=entry.table or "text")
        file_hits: list[Hit] = []
        file_raw_hits: list[Hit] = []
        for unit in read_units(entry, settings, record):
            if unit is RESET:
                file_hits = []
                file_raw_hits = []
                continue
            assert isinstance(unit, Unit)
            found = known.detect(unit, rules) + label.detect(unit, labels)
            if found:
                file_raw_hits.extend(found)
                file_hits.extend(merge_hits(found))
        hits.extend(file_hits)
        raw_hits.extend(file_raw_hits)
        records.append(record)

    # 表示するパスも検査の単位にする（5.1）
    for record in records:
        path_unit = Unit(record.path, record.path, "path")
        found = known.detect(path_unit, rules) + label.detect(path_unit, labels)
        raw_hits.extend(found)
        hits.extend(merge_hits(found))

    masker = Masker(hits, labels.all_words, raw_hits)
    findings = group_findings(hits, masker)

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

    result = ScanResult(findings, records, fail_on, exit_code, started_at)

    # ここから後に出す文字列は、すべて検出した値を伏せてから出す
    def say(message: str, stream=sys.stdout) -> None:
        print(masker.mask_text(message), file=stream)

    try:
        run_dir = create_run_dir(out_dir, started_at)
        write_private(os.path.join(run_dir, "report.md"), render_markdown(result, masker))
        write_private(os.path.join(run_dir, "findings.json"), render_json(result, masker))
    except OSError as exc:
        say(f"エラー: レポートを書き出せません（{type(exc).__name__}）", sys.stderr)
        return 2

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
    say(f"レポート: {os.path.join(run_dir, 'report.md')}")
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
