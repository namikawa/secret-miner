"""所要時間の試験（12.2）。検出器ごとの所要時間と、
検出した値の数に対する書き出しの所要時間。

すべての検出器（既知形式、ラベルと値、URL、表、構造と近接）をかけて、改行の無い 100 万字の
CSV の欄（英数字と記号が混ざり、規則の前置きのキーワード、ラベルの語と区切り記号、URL、
表の区切りの `|` を含むもの）の
所要時間が、10 万字のときの 10 倍程度に収まる（式によって急に遅くならない）ことを確かめる。時間の
揺れで不安定にならないよう、比の上限は 20 倍にし、何回か測った最短の時間で比べる。
時間は、実時間でなくプロセスの CPU 時間で測る（ほかの作業に CPU を取られて待つ時間を含めないため）。
取りこぼしの集計（ラベルの結果の写しを集め、伏せてから型を作るところまで）も時間に含める。
"""

from __future__ import annotations

import csv
import json
import random
import time

import pytest
from fakes import FakeFactory

from secret_miner import cli
from secret_miner.detectors import known, label, pair, table, url
from secret_miner.filters import merge_hits
from secret_miner.mask import Masker
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, Row, ScanSettings, Unit, read_units
from secret_miner.stats import LabelStats

RULES = load_known_rules()
LABELS = load_labels()
RATIO_LIMIT = 20

_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~ \"'"
# 規則の正規表現の途中まで当たる書き方（前置きのキーワードの後ろで、式がしばらく進むもの）
_NEAR_MISSES = [
    "-----BEGIN RSA PRIVATE KEY-----",
    "curl -u ",
    "curl --user ",
    "mysql -u root -p",
    "sshpass -p ",
    "otpauth://totp/x?",
    "Authorization: Bearer ",
    "eyJ",
    "$2b$12$",
    "$argon2id$v=19$m=1,t=1,p=1$",
    "123456-234567-",
    "AccountKey=",
    "aws_secret_access_key=",
    "https://hooks.slack.com/services/",
    "https://discord.com/api/webhooks/",
    "https://chat.googleapis.com/v1/spaces/",
    "1//0",
    "ya29.",
]
# ラベルの語と区切り記号（値の切り出し、包みの記号、注記、`key=value` の切れ目も通す）
_LABEL_PIECES = [
    "パスワード：",
    "パスワードは",
    "PW: ",
    "PW・・・",
    "【暗証番号】",
    "パスワード（初期）：",
    "**パスワード**：「",
    "ID/PW：",
    "DB_PASSWORD=",
    '"password": "',
    "token=",
    "&secret=",
    "合言葉：",
    "password is ",
    "ﾊﾟｽﾜｰﾄﾞ:",
    "パス：",
    "https://example.com/?pw=",
]
# URL と表の区切り（ユーザー情報、クエリの名前と `&amp;`、会議の URL、Markdown の表の欄）
_URL_TABLE_PIECES = [
    "https://alice:",
    "@db.example.com/",
    "postgres://app:",
    "https://example.com/cb?token=",
    "&amp;pwd=",
    "&sig=",
    "?X-Amz-Signature=",
    "&session=",
    "?key=",
    "https://us02web.zoom.us/j/81234567890?pwd=",
    "| PW | ",
    " | パスワード | ",
    "|---|---|",
    " | ",
    "|",
]


def build_text(n: int, seed: int = 20261113) -> str:
    rng = random.Random(seed)
    keywords = sorted({k for rule in RULES for k in rule.keywords})
    out: list[str] = []
    size = 0
    while size < n:
        r = rng.random()
        if r < 0.15:
            piece = rng.choice(keywords)
            piece = piece.upper() if rng.random() < 0.5 else piece
        elif r < 0.25:
            piece = rng.choice(_NEAR_MISSES)
        elif r < 0.27:
            # AWS のアクセスキー ID の形（組の相手を探す処理も通す）
            piece = (
                "AK"
                + "IA"
                + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ234567") for _ in range(16))
            )
        elif r < 0.32:
            piece = rng.choice(_LABEL_PIECES)
        elif r < 0.37:
            piece = rng.choice(_URL_TABLE_PIECES)
        elif r < 0.7:
            piece = "".join(rng.choice(_ALNUM) for _ in range(rng.randint(1, 80)))
        else:
            piece = "".join(rng.choice(_SYMBOLS) for _ in range(rng.randint(1, 4)))
        out.append(piece)
        size += len(piece)
    return "".join(out)[:n]


def csv_field(tmp_path, name: str, text: str) -> Unit:
    path = tmp_path / name
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerow(["メモ", text])
    entry = Entry(str(path), str(path), name, "csv")
    units = [
        u
        for u in read_units(entry, ScanSettings(), FileRecord(path=str(path)))
        if isinstance(u, Unit)
    ]
    (field,) = [u for u in units if u.column_index == 2]
    assert field.text == text
    return field


def detect_all(unit: Unit) -> tuple[list, int]:
    """すべての検出器をかける。欄の単位の検出に加え、その欄を「パスワード」の列の欄とした表の検出も。

    取りこぼしの集計も作り、まとめた検出と、集計の型の種類の数を返す。
    """
    stats = LabelStats()
    found = cli.detect_unit(unit, RULES, LABELS, stats)
    found += table.detect_row(Row([unit], ["パスワード"], False), LABELS)
    merged = merge_hits(found)
    summary = stats.summarize(Masker(merged, LABELS.all_words, found))
    return merged, summary.pattern_kinds


def best_time(unit: Unit, repeat: int) -> tuple[float, int]:
    best = float("inf")
    count = 0
    for _ in range(repeat):
        started = time.process_time()
        merged, _kinds = detect_all(unit)
        count = len(merged)
        best = min(best, time.process_time() - started)
    return best, count


def test_million_chars_scale_linearly(tmp_path):
    big = build_text(1_000_000)
    small = big[:100_000]
    assert "\n" not in big and "\r" not in big
    # 試験の前提: すべての規則の前置きのキーワードが、10 万字の側にもある
    lower = small.lower()
    assert all(any(k in lower for k in rule.keywords) for rule in RULES)

    small_unit = csv_field(tmp_path, "small.csv", small)
    big_unit = csv_field(tmp_path, "big.csv", big)
    # 試験の前提: ラベルの検出器も値を拾い、値を捨てる経路も通る
    results = label.scan(small_unit, LABELS)
    assert any(r.hit for r in results) and any(r.reason for r in results)
    # 試験の前提: URL の検出器も値を拾う
    assert {h.rule.id for h in url.detect(small_unit)} >= {"url-credential", "meeting-passcode"}
    # 試験の前提: 取りこぼしの集計の型ができる
    assert detect_all(small_unit)[1] > 20
    small_time, small_hits = best_time(small_unit, 5)
    big_time, big_hits = best_time(big_unit, 2)
    assert small_hits > 0 and big_hits > small_hits
    assert big_time <= small_time * RATIO_LIMIT, (small_time, big_time)


# ---------------------------------------------------------------------------
# 検出した値の数と、前後の文脈・伏せ字・書き出しの所要時間

REPORT_RATIO_LIMIT = 30


def _values_csv(path, n: int) -> None:
    f = FakeFactory(n)
    makers = [f.github, f.stripe, f.google, f.slack_token, f.gitlab, f.jwt]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ID", "メモ"])
        for i in range(n):
            fake = makers[i % len(makers)]()
            writer.writerow([f"user{i}", f"設定のキーは{fake.text}です。隣は {f.undetected()}"])


def _scan_time(tmp_path, n: int, repeat: int) -> float:
    data = tmp_path / f"in{n}"
    data.mkdir()
    _values_csv(data / "values.csv", n)
    best = float("inf")
    for i in range(repeat):
        started = time.process_time()
        code = cli.main(["scan", str(data), "--out", str(tmp_path / f"out{n}-{i}")])
        best = min(best, time.process_time() - started)
        assert code == 1
    return best


def test_report_time_scales_with_number_of_values(tmp_path, monkeypatch, capsys):
    """異なる値 5,000 個の CSV の検査から書き出しまでが、500 個のときの 10 倍程度に収まる。

    値の数の 2 乗で遅くなる作り（出力する文字列ごとに、すべての値を探す）なら、100 倍近くになる。
    比の上限は、時間の揺れを見込んで 30 倍にする。
    """
    monkeypatch.chdir(tmp_path)
    small = _scan_time(tmp_path, 500, 3)
    large = _scan_time(tmp_path, 5000, 1)
    capsys.readouterr()
    assert large <= small * REPORT_RATIO_LIMIT, (small, large)


# ---------------------------------------------------------------------------
# AWS のアクセスキー ID と組の相手が、改行の無い欄に交互に並ぶとき


def build_aws_pairs(n: int, seed: int = 20261113) -> str:
    f = FakeFactory(seed)
    out: list[str] = []
    size = 0
    while size < n:
        piece = "AK" + "IA" + f.chars("base32", 16) + " " + f.chars("alnum", 40) + " "
        out.append(piece)
        size += len(piece)
    return "".join(out)[:n]


def test_aws_pairs_on_one_line_scale_linearly(tmp_path):
    big = build_aws_pairs(1_000_000)
    small = big[:100_000]
    assert "\n" not in big
    small_unit = csv_field(tmp_path, "small.csv", small)
    big_unit = csv_field(tmp_path, "big.csv", big)
    # 試験の前提: ID と組の相手を、すべて「高」で拾う
    hits = merge_hits(known.detect(small_unit, RULES))
    assert len(hits) > 1000 and {h.confidence for h in hits} == {"high"}
    small_time, _ = best_time(small_unit, 5)
    big_time, _ = best_time(big_unit, 2)
    assert big_time <= small_time * RATIO_LIMIT, (small_time, big_time)


# ---------------------------------------------------------------------------
# 空白の無い長い 1 行に、検出が密に並ぶとき（圧縮した JSON など）


def _json_line(n: int, seed: int = 20261113) -> str:
    f = FakeFactory(seed)
    records: list[str] = []
    size = 0
    while size < n:
        record = f'{{"user":"u{len(records)}","password":"{f.mixed(11)}"}}'
        records.append(record)
        size += len(record) + 1
    return "[" + ",".join(records) + "]"


def _json_scan_time(tmp_path, n: int, repeat: int) -> tuple[float, int]:
    data = tmp_path / f"json{n}"
    data.mkdir()
    (data / "a.json").write_text(_json_line(n), encoding="utf-8")
    best = float("inf")
    count = 0
    for i in range(repeat):
        out = tmp_path / f"jout{n}-{i}"
        started = time.process_time()
        code = cli.main(["scan", str(data), "--out", str(out)])
        best = min(best, time.process_time() - started)
        assert code == 1
        (run_dir,) = list(out.iterdir())
        count = len(json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))["findings"])
    return best, count


def test_dense_findings_on_one_long_line_scale_linearly(tmp_path, monkeypatch, capsys):
    """1 行の JSON の検査から書き出しまでが、長さを 10 倍にしても 20 倍以内に収まる。

    前後の文脈を作るたびに、空白の無い並びの全体を調べ直す作りなら、検出の数と並びの長さの
    積で遅くなり、100 倍近くになる。
    """
    monkeypatch.chdir(tmp_path)
    small_time, small_count = _json_scan_time(tmp_path, 10_000, 3)
    big_time, big_count = _json_scan_time(tmp_path, 100_000, 1)
    capsys.readouterr()
    # 試験の前提: パスワードの値をすべて拾っている
    assert small_count > 200 and big_count > 9 * small_count
    assert big_time <= small_time * RATIO_LIMIT, (small_time, big_time)


# ---------------------------------------------------------------------------
# Excel のシートの流し読みと、表の検出までの所要時間


def _xlsx_sheet(path, count: int, *, text: bool = False):
    from xlsx_builder import Sheet, cell, row, write_book

    header = row([cell("ID"), cell("メモ")], 1) if text else ""
    body = header + "".join(
        row([cell(str(i), kind="n")] + ([cell("通常の本文")] if text else []), i + bool(text))
        for i in range(1, count + 1)
    )
    return write_book(path, [Sheet(body)])


def test_xlsx_streaming_memory_and_time(tmp_path):
    import gc
    import tracemalloc

    from secret_miner.filters import Policy

    def peak(path):
        gc.collect()
        tracemalloc.start()
        record = FileRecord(str(path))
        count = 0
        try:
            for item in read_units(
                Entry(str(path), str(path), path.name, "xlsx"), ScanSettings(), record
            ):
                if isinstance(item, Row):
                    count += 1
            _, maximum = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert record.status == "scanned"
        return maximum, count

    # ZIP の作成時のメモリは、読み込みの測定に含めない。
    small_path = _xlsx_sheet(tmp_path / "small.xlsx", 10_000)
    big_path = _xlsx_sheet(tmp_path / "big.xlsx", 100_000)
    small_peak, small_count = peak(small_path)
    big_peak, big_count = peak(big_path)
    assert (small_count, big_count) == (10_000, 100_000)
    print(f"Excel メモリの山: 1 万行 {small_peak:,} bytes / 10 万行 {big_peak:,} bytes")
    assert big_peak <= small_peak * 2, (small_peak, big_peak)

    text_path = _xlsx_sheet(tmp_path / "text.xlsx", 100_000, text=True)
    record = FileRecord(str(text_path))
    started = time.process_time()
    hits, raw = cli.scan_entry(
        Entry(str(text_path), str(text_path), text_path.name, "xlsx"),
        ScanSettings(header_words=LABELS.header_words),
        record,
        RULES,
        LABELS,
        Policy(),
        LabelStats(),
    )
    elapsed = time.process_time() - started
    assert record.status == "scanned" and not hits and not raw
    print(f"Excel 文字列を含む 10 万行（表の検出まで）: {elapsed:.3f} 秒")


# 近接の語・ラベルが密に並ぶ行でも、語の数と行の長さの積で遅くならない。
@pytest.mark.parametrize(
    "piece",
    [
        "認証 alice / ",
        "ログイン情報 ID:alice PW: ",
        "PW ",
        "PW パスワード ",
        '"credentials":{"token":{"password":"',
        'PW:"pw: ',
        '認証 \\"password\\":\\"',
        "認証 DB_SECRET=arn:aws:secretsmanager:*:*:secret:app,PW=",
    ],
)
def test_dense_structure_words_scale_linearly(tmp_path, piece):
    from secret_miner.detectors import structure

    value = FakeFactory(421).mixed(12)
    seed = piece + value + " "
    big = (seed * (1_000_000 // len(seed) + 1))[:1_000_000]
    small_unit = csv_field(tmp_path, "small.csv", big[:100_000])
    big_unit = csv_field(tmp_path, "big.csv", big)

    def measure(unit, repeats):
        best = float("inf")
        for _ in range(repeats):
            started = time.process_time()
            results = label.scan(unit, LABELS)
            structure.detect(unit, LABELS, results)
            best = min(best, time.process_time() - started)
        return best

    # 語を大量に置く経路を通したうえで、100 万字と 10 万字の比を測る。
    small = measure(small_unit, 3)
    big_time = measure(big_unit, 2)
    assert big_time <= small * RATIO_LIMIT, (small, big_time)


def test_text_without_structure_clues_is_cheaper_than_label_scan():
    """語もラベルも無い 60 万行では、構造の検出がラベル走査の 3/4 以下に収まる。"""
    from secret_miner.detectors import structure

    line = "2026-11-15 01:00:00 INFO request handled path=/api/v1/items status=200 took=12ms\n"
    unit = Unit(line * 600_000, "log.txt", "text")
    # 語の照合器の初期化と単位の正規化は、どちらの計測にも含めない。
    warmup = Unit(line, "warmup.txt", "text")
    assert label.scan(warmup, LABELS) == []
    assert structure.detect(warmup, LABELS, []) == []

    def measure(scan):
        best = float("inf")
        for _ in range(3):
            started = time.process_time()
            found = scan()
            best = min(best, time.process_time() - started)
            assert found == []
        return best

    label_time = measure(lambda: label.scan(unit, LABELS))
    structure_time = measure(lambda: structure.detect(unit, LABELS, []))
    print(f"手がかりの無い 60 万行: ラベル {label_time:.3f} 秒 / 構造 {structure_time:.3f} 秒")
    assert structure_time <= label_time * 0.75, (label_time, structure_time)


@pytest.mark.parametrize(
    "piece", ["パスワードを {v} に変更しました ", 'connect("db01","{v}")#password;']
)
def test_review_including_selection_scales_linearly(piece):
    """候補の探索・選択・文脈の作成を含め、100 万字が 10 万字の 20 倍以内に収まる。"""
    from secret_miner.filters import Policy
    from secret_miner.review import Review

    value = FakeFactory(491).mixed(14)
    seed = piece.format(v=value)
    big = (seed * (1_000_000 // len(seed) + 1))[:1_000_000]

    def measure(text, repeats):
        unit = Unit(text, "a.txt", "text")
        best = float("inf")
        for _ in range(repeats):
            review = Review()
            results = []
            mask_only = []
            started = time.process_time()
            found = cli.detect_unit(
                unit, RULES, LABELS, mask_only_hits=mask_only, review_results=results
            )
            review.add(unit, results, LABELS, found + mask_only, Policy())
            masker = Masker(
                found, LABELS.all_words, mask_only, extra_values=review.selected_values()
            )
            summary = review.summarize(masker)
            best = min(best, time.process_time() - started)
            assert summary.kinds[0].count > 1000
            assert len(summary.kinds[0].items) == 20
        return best

    small = measure(big[:100_000], 3)
    large = measure(big, 2)
    assert large <= small * RATIO_LIMIT, (small, large)


@pytest.mark.parametrize(
    "template,tail,has_pairs",
    [
        ('{{"name":"DB_PASSWORD","value":"{v}"}},', "", True),
        ('{{"name":"DB_PASSWORD","valueFrom":"{v}"}},', "", False),
        (
            '{{[[{{[[{{"name":"DB_PASSWORD","valueFrom":"{v}\\',
            ' {"name":"DB_PASSWORD","value":"',
            False,
        ),
        ("- name: DB_PASSWORD\n  value: {v}\n", "", True),
        ("ParameterKey=DBPassword,ParameterValue={v} ", "", True),
        (
            '+    # {{\n+    #   "name": "DB_PASSWORD",\n+    #   "value": "{v}"\n+    # }}\n',
            "",
            True,
        ),
    ],
    ids=["dense", "names-only", "unclosed", "yaml", "cli", "line-marks"],
)
def test_name_value_pairs_scale_linearly(template, tail, has_pairs):
    f = FakeFactory(497)
    pieces = []
    size = 0
    while size < 1_000_000:
        value = f.mixed(12) + str(len(pieces))
        piece = template.format(v=value)
        pieces.append(piece)
        size += len(piece)
    text = "".join(pieces)

    def measure(length, repeats):
        unit = Unit(text[: length - len(tail)] + tail, "settings.txt", "text")
        best = float("inf")
        for _ in range(repeats):
            started = time.process_time()
            found = cli.detect_unit(unit, RULES, LABELS)
            best = min(best, time.process_time() - started)
            pairs = [h.value for h in found if h.rule.id == "pair-password"]
            assert (len(pairs) > length // 100) if has_pairs else not pairs
            assert len(set(pairs)) == len(pairs)
        return best

    small = measure(100_000, 3)
    large = measure(1_000_000, 2)
    assert large <= small * RATIO_LIMIT, (small, large)


def test_unclosed_pair_value_quotes_scale_linearly():
    """同じ閉じが無い値が並んでも、値ごとに行末まで探さない。"""

    def build(length):
        f = FakeFactory(498)
        pieces = []
        # 値の後ろには、バックスラッシュの無い引用符だけを並べる。
        for count in range(1, length // 5000 + 1):
            opening = "\\" * count + '"'
            pieces.append(f'{{"name":"DB_PASSWORD","value":{opening}{f.mixed(12)}}},')
        prefix = "".join(pieces)
        rest = length - len(prefix)
        quoted = f'"{f.mixed(24)}" '
        return prefix + (quoted * (rest // len(quoted) + 1))[:rest]

    def measure(length, repeats):
        unit = Unit(build(length), "settings.txt", "text")
        best = float("inf")
        for _ in range(repeats):
            started = time.process_time()
            assert pair.detect(unit, LABELS) == []
            best = min(best, time.process_time() - started)
        return best

    small = measure(100_000, 3)
    large = measure(1_000_000, 2)
    assert large <= small * RATIO_LIMIT, (small, large)


def test_dense_quoted_labels_scale_linearly():
    value = FakeFactory(499).mixed(12)
    piece = f'{{"note":"PW: {value}","host":"db01"}},'

    def measure(length, repeats):
        count = length // len(piece)
        unit = Unit((piece * (count + 1))[:length], "log.txt", "text")
        best = float("inf")
        for _ in range(repeats):
            started = time.process_time()
            found = label.detect(unit, LABELS)
            best = min(best, time.process_time() - started)
            assert sum(h.value == value for h in found) >= count
        return best

    small = measure(100_000, 3)
    large = measure(1_000_000, 2)
    print(f"引用符とラベルの多い 1 行: 10 万字 {small:.3f} 秒 / 100 万字 {large:.3f} 秒")
    assert large <= small * RATIO_LIMIT, (small, large)


@pytest.mark.parametrize(
    "original, variant",
    [
        pytest.param("PW:(a<b);", "PW:(a<b;", id="unclosed"),
        pytest.param('{"PW":"AB12<cd34"},', r"{\"PW\":\"AB12<cd34\"},", id="escaped-json"),
        pytest.param('PW:"' + "x" * 3000 + " ", 'PW:"' + "\\" * 3000 + "x ", id="backslashes"),
    ],
)
def test_wrapped_value_closing_search_time(original, variant):
    def measure(piece):
        length = 200_000
        unit = Unit((piece * (length // len(piece) + 1))[:length], "log.txt", "text")
        best = float("inf")
        for _ in range(3):
            started = time.process_time()
            label.scan(unit, LABELS)
            best = min(best, time.process_time() - started)
        return best

    original_time = measure(original)
    variant_time = measure(variant)
    print(f"閉じを探す所要時間: {original_time:.4f} 秒 → {variant_time:.4f} 秒")
    assert variant_time <= 3 * original_time, (original_time, variant_time)


def test_sparse_quoted_labels_do_not_keep_all_quotes():
    import tracemalloc

    value = FakeFactory(500).mixed(12)
    piece = '{"msg":"request done","host":"db01"},'
    tail = f'{{"note":"PW {value}","host":"db01"}}'

    def peak(length):
        text = "[" + piece * (length // len(piece)) + tail + "]"
        unit = Unit(text, "log.txt", "text")
        # 入力と正規化した写しは、測定を始める前に用意する。
        tracemalloc.start()
        try:
            found = label.detect(unit, LABELS)
            _, maximum = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert [h.value for h in found] == [value]
        return maximum

    assert label.detect(Unit(tail, "log.txt", "text"), LABELS)
    small, large = peak(100_000), peak(1_000_000)
    print(f"ラベルが少ない 1 行のメモリの山: 10 万字 {small:,} bytes / 100 万字 {large:,} bytes")
    assert large <= small * 2, (small, large)
