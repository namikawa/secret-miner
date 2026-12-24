"""見落としの確認（12.3）: 対象の決め方、選ぶ数、再現性、検出との独立性、保持量。"""

import csv
import re

import pytest
from fakes import FakeFactory, fullwidth
from xlsx_builder import Sheet, rows, write_book

from secret_miner import cli
from secret_miner.detectors import Hit, label
from secret_miner.filters import Policy
from secret_miner.review import KINDS, Review, candidates
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import RESET, Entry, FileRecord, ScanSettings, Unit

LABELS = load_labels()
RULES = load_known_rules()


def collect(text, *, limit=20, policy=None, kind="text"):
    unit = Unit(text, "a.txt", kind)
    results = []
    raw = []
    found = cli.detect_unit(unit, RULES, LABELS, mask_only_hits=raw, review_results=results)
    review = Review(limit)
    review.add(unit, results, LABELS, found + raw, policy or Policy())
    return review, found


@pytest.mark.parametrize(
    "template,kind",
    [
        ("パスワードを {v} に変更しました", "password"),
        ("トークンは、さきほどの {v} を使います", "secret"),
        ("{v} でログインできます", "proximity"),
        ("パスワードを変更します\nこちらの {v} を使います", "password"),
        ("トークンは後述\nこちらの {v} を使います", "secret"),
        ("ログインできます\nこちらの {v} を使います", "proximity"),
        ('connect("db01", "{v}")  # password', "password"),
        ('connect("db01","{v}")#password', "password"),
        ("パスワードを name={v}; に変更しました", "password"),
    ],
)
@pytest.mark.parametrize("wide", [False, True])
def test_candidates_and_kinds(template, kind, wide):
    value = FakeFactory(451).mixed(14)
    text = template.format(v=value)
    if wide:
        text, value = fullwidth(text), fullwidth(value)
    review, found = collect(text)
    assert not found
    assert review.counts == {k: int(k == kind) for k in KINDS}
    (sample,) = review.samples(kind)
    assert sample.value == value
    assert sample.text[sample.start : sample.end] == value


@pytest.mark.parametrize("break_", ["\r\n", "\r", "\n", "\u2028", "\u2029"])
def test_only_same_or_next_line_and_kind_priority(break_):
    f = FakeFactory(452)
    first, second, too_far = [f.mixed(14) for _ in range(3)]
    review, _ = collect(
        break_.join(
            [
                f"トークンは後述。パスワードを {first} に変更します。ログインできます",
                f"トークンはこの {second} を使います",
                "説明",
                f"こちらの {too_far} を使います",
            ]
        )
    )
    assert review.counts == {"password": 2, "secret": 0, "proximity": 0}
    assert {s.value for s in review.samples("password")} == {first, second}


@pytest.mark.parametrize(
    "example",
    [
        "https://example.com/path/{v}",
        "user@example.com",
        "file2026.txt",
        "/srv/archive2026",
        "./archive2026",
        "C:\\archive2026",
        "$BUILD2026",
        '"$BUILD2026"',
        '"/srv/archive2026"',
        "${BUILD2026}",
        "%BUILD2026%",
        "{{BUILD2026}}",
        "getToken(BUILD2026)",
        "os.getenv(SECRET2026);",
        "snake_case2026",
        "2026-11-15",
        "2026-11-15T10:22:33Z",
        "v2026.11.15",
        "abcdefghijk",
        "123456789012",
        "xxxxxxxx",
        "your-token2026",
        "00000000-aaaa-4aaa-8aaa-000000000000",
    ],
)
def test_exclusions_before_and_after_splitting(example):
    value = FakeFactory(453).mixed(14)
    review, _ = collect("パスワードを " + example.replace("{v}", value) + " に変更します")
    assert sum(review.counts.values()) == 0


@pytest.mark.parametrize(
    "template", ["DB_SECRET={arn} を {v} に変更", "シークレットの控え\n{arn}<br>{v}"]
)
def test_arn_parts_are_not_candidates(template):
    """ARN の中の並びは候補にせず、外の並びは候補のまま残す。"""
    value = FakeFactory(452).mixed(14)
    arn = "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:prod/db1-Xy12Zw"
    review, found = collect(template.format(arn=arn, v=value))
    assert not found
    assert review.counts == {k: int(k == "secret") for k in KINDS}
    (sample,) = review.samples("secret")
    assert sample.value == value


def test_detected_spans_allowlist_and_path_units():
    value = FakeFactory(454).mixed(14)
    review, found = collect(f"パスワード：{value}")
    assert found and not sum(review.counts.values())
    review, _ = collect(
        f"パスワードを {value} に変更しました",
        policy=Policy(allow_values=(re.compile(re.escape(value)),)),
    )
    assert not sum(review.counts.values())
    review, _ = collect(f"パスワードを {value} に変更しました", kind="path")
    assert not sum(review.counts.values())


def test_all_raw_spans_excluded_even_if_mask_only():
    value = FakeFactory(455).mixed(14)
    unit = Unit(f"パスワードを {value} に変更しました", "a.txt", "text")
    start = unit.text.index(value)
    # 表示しない検出が値の一部に重なる場合も、その並び全体を外す。
    hit = Hit(unit, start + 3, start + 7, label.PASSWORD_RULE, "low", [])
    assert not list(candidates(unit, label.scan(unit, LABELS), LABELS, [hit], Policy()))


@pytest.mark.parametrize("kind", ["csv", "tsv", "xlsx"])
def test_table_detection_finishes_before_review(tmp_path, scan, kind):
    value = FakeFactory(456).mixed(14)
    content = [["ID", "パスワード"], ["alice", f"{value} # password"]]
    name = f"data.{kind}"
    if kind == "xlsx":
        write_book(tmp_path / name, [Sheet(rows(content))])
    else:
        with (tmp_path / name).open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, delimiter="\t" if kind == "tsv" else ",").writerows(content)
    run = scan(name)
    assert run.code == 1
    assert len(run.findings["findings"]) == 1
    assert "table-password" in run.findings["findings"][0]["rule_ids"]
    assert sum(k["count"] for k in run.findings["review"]["kinds"]) == 0


def test_allowed_path_not_counted(tmp_path, scan):
    value = FakeFactory(457).mixed(14)
    (tmp_path / "a.txt").write_text(f"パスワードを {value} に変更しました", encoding="utf-8")
    (tmp_path / "config.toml").write_text('[allowlist]\npaths = ["a.txt"]\n', encoding="utf-8")
    run = scan("a.txt", extra=("--config", "config.toml"))
    assert sum(k["count"] for k in run.findings["review"]["kinds"]) == 0


def test_duplicate_occurrences_counted_separately():
    value = FakeFactory(458).mixed(14)
    review, _ = collect(f"パスワードを {value} と {value} に変更しました")
    assert review.counts["password"] == 2
    assert len({s.location.sort_key() for s in review.samples("password")}) == 2


def identities(review):
    return {
        k["kind"]: {(i["path"], i.get("line"), i.get("column")) for i in k["items"]}
        for k in review["kinds"]
    }


def test_limits_config_cli_reproducibility_and_growth(tmp_path, scan):
    f = FakeFactory(459)
    templates = [
        "パスワードを {v} に変更しました",
        "トークンは、さきほどの {v} を使います",
        "{v} でログインできます",
    ]
    for name in ("a.txt", "b.txt"):
        (tmp_path / name).write_text(
            "\n説明\n".join(t.format(v=f.mixed(14)) for t in templates for _ in range(30)),
            encoding="utf-8",
        )
    default = scan("a.txt", "b.txt")
    repeated = scan("a.txt", "b.txt")
    reversed_ = scan("b.txt", "a.txt")
    assert default.findings["review"] == repeated.findings["review"] == reversed_.findings["review"]
    assert [k["count"] for k in default.findings["review"]["kinds"]] == [60] * 3
    assert [len(k["items"]) for k in default.findings["review"]["kinds"]] == [20] * 3
    assert list(default.findings)[-2:] == ["label_stats", "review"]
    (tmp_path / "config.toml").write_text("[output]\nreview = 3\n", encoding="utf-8")
    small = scan("a.txt", "b.txt", extra=("--config", "config.toml"))
    large = scan("a.txt", "b.txt", extra=("--config", "config.toml", "--review", "8"))
    zero = scan("a.txt", "b.txt", extra=("--config", "config.toml", "--review", "0"))
    for kind in KINDS:
        assert len(identities(small.findings["review"])[kind]) == 3
        assert len(identities(large.findings["review"])[kind]) == 8
        assert (
            identities(small.findings["review"])[kind] <= identities(large.findings["review"])[kind]
        )
        assert (
            identities(large.findings["review"])[kind]
            <= identities(default.findings["review"])[kind]
        )
        assert not identities(zero.findings["review"])[kind]
    assert [k["count"] for k in zero.findings["review"]["kinds"]] == [60] * 3
    assert "箇所は出していません（選ぶ数が 0）" in zero.report
    section = default.html.split('<section id="review">')[1].split("</section>")[0]
    assert section.count('<table class="grid">') == 3
    assert section.count('<mark class="hit">') == 60
    assert 'href="#review"' in default.html
    assert "候補 60 件（うち 20 件を表示）" in default.report
    for run in (default, small, large, zero):
        assert run.code == 0
        assert run.findings["summary"]["findings"] == 0
        for group in run.findings["review"]["kinds"]:
            assert group["items"] == sorted(
                group["items"], key=lambda i: (i["path"], i["line"], i["column"])
            )
            for item in group["items"]:
                assert item["masked_value"] in item["context"]
                assert item["length"] == 14
                assert "display" in item


def test_empty_groups_and_all_displayed(tmp_path, scan):
    value = FakeFactory(460).mixed(14)
    (tmp_path / "a.txt").write_text(f"パスワードを {value} に変更しました", encoding="utf-8")
    run = scan("a.txt")
    section = run.html.split('<section id="review">')[1].split("</section>")[0]
    assert "候補 1 件（すべて表示）" in section
    assert section.count("候補 0 件") == 2
    assert section.count("候補はありません。") == 2


@pytest.mark.parametrize("value", [-1, True, False, 1.2, "secret", None])
def test_invalid_config_review(value):
    with pytest.raises(
        cli.ConfigError, match=r"^設定の値が正しくありません（0 以上の整数）: output.review$"
    ):
        cli.parse_config({"output": {"review": value}})


@pytest.mark.parametrize("value", ["-1", "1.2", "true", "VALUE"])
def test_invalid_review_option_does_not_echo_value(tmp_path, scan, value):
    (tmp_path / "a.txt").write_text("本文", encoding="utf-8")
    run = scan("a.txt", extra=("--review", value))
    assert run.code == 2
    assert (
        run.stderr == "エラー: --review は 0 以上の整数で指定してください。"
        "`secret-miner scan --help` で使い方を確かめてください\n"
    )


def test_csv_reset_counts_only_reread(tmp_path, scan):
    f = FakeFactory(461)
    value, other = f.mixed(14), f.mixed(14)
    # 先頭の行は CSV として一度読まれる。後ろの崩れた引用符でテキストに戻る。
    content = (
        "ID,メモ\n"
        + "".join(f"user{i},パスワードを {value} に変更しました\n" for i in range(25))
        + f'bad,"パスワードを {other} に変更しました\n'
    )
    (tmp_path / "broken.csv").write_text(content, encoding="utf-8")
    run = scan("broken.csv", extra=("--review", "50"))
    assert run.code == 2
    (password, _, _) = run.findings["review"]["kinds"]
    assert password["count"] == 26
    assert len(password["items"]) == 26
    assert {i["kind"] for i in password["items"]} == {"text"}


def test_reset_discards_file_choices_before_global_merge(monkeypatch):
    f = FakeFactory(462)
    first = Unit(f"パスワードを {f.mixed(14)} に変更しました", "a.csv", "text")
    second = Unit(f"トークンは、さきほどの {f.mixed(14)} を使います", "a.csv", "text")
    monkeypatch.setattr(cli, "read_units", lambda *_: iter([first, RESET, second]))
    review = Review()
    cli.scan_entry(
        Entry("a.csv", "a.csv", "a.csv", "csv"),
        ScanSettings(),
        FileRecord("a.csv"),
        RULES,
        LABELS,
        Policy(),
        review=review,
    )
    assert review.counts == {"password": 0, "secret": 1, "proximity": 0}


def test_detections_summary_and_exit_code_unchanged(tmp_path, scan):
    f = FakeFactory(463)
    (tmp_path / "a.txt").write_text(
        f"パスワード：{f.mixed(14)}\n説明\nパスワードを {f.mixed(14)} に変更しました",
        encoding="utf-8",
    )
    zero = scan("a.txt", extra=("--review", "0"))
    default = scan("a.txt")
    assert zero.code == default.code == 1
    assert zero.findings["findings"] == default.findings["findings"]
    assert zero.findings["summary"] == default.findings["summary"]


def test_location_only_sampling_and_no_unit_retained():
    first, _ = collect("パスワードを " + FakeFactory(464).mixed(14) + " に変更しました")
    second, _ = collect("パスワードを " + FakeFactory(465).mixed(14) + " に変更しました")
    assert first._choices["password"][0].rank == second._choices["password"][0].rank
    sample = first.samples("password")[0]
    assert all(not isinstance(v, Unit) for v in vars(sample).values())
    long, _ = collect(
        "あ" * 500 + "パスワードを " + FakeFactory(466).mixed(14) + " に変更しました" + "あ" * 500
    )
    sample = long.samples("password")[0]
    assert len(sample.text) == 14 + 2 * (40 + 64)
    assert sample.cut_head and sample.cut_tail


@pytest.mark.parametrize(
    "kind,clue",
    [
        ("password", "パスワードを変更しました"),
        ("secret", "トークンは後述"),
        ("proximity", "ログインできます"),
    ],
)
def test_hundred_thousand_candidates_keep_at_most_twice_limit(kind, clue):
    f = FakeFactory(467)
    value = f.mixed(14)
    # 単位の全体でなく、候補を流して集める。全体とファイルの分を同時に検査する。
    text = (f"こちらの {value} を使います " * 100_000) + " " + clue
    unit = Unit(text, "a.txt", "text")
    results = label.scan(unit, LABELS)
    total = Review(7)
    file_review = Review(7)
    total.extend(collect(f"こちらの {f.mixed(14)} を使います " + clue, limit=7)[0])
    file_review.add(unit, results, LABELS, [], Policy())
    assert file_review.counts[kind] == 100_000
    for group in KINDS:
        assert len(total.samples(group)) + len(file_review.samples(group)) <= 14
    total.extend(file_review)
    assert total.counts[kind] == 100_001
    assert len(total.samples(kind)) == 7


def test_label_scan_called_once_per_unit(tmp_path, monkeypatch):
    original = label.scan
    calls = []

    def tracked(unit, labels):
        calls.append(unit)
        return original(unit, labels)

    monkeypatch.setattr(label, "scan", tracked)
    path = tmp_path / "a.txt"
    path.write_text(
        "パスワードを " + FakeFactory(468).mixed(14) + " に変更しました", encoding="utf-8"
    )
    cli.scan_entry(
        Entry("a.txt", str(path), "a.txt", None),
        ScanSettings(),
        FileRecord("a.txt"),
        RULES,
        LABELS,
        Policy(),
        review=Review(),
    )
    assert len(calls) == 1


def test_no_words_returns_before_building_lines(monkeypatch):
    from secret_miner import review as module

    class NoLines:
        def finditer(self, _):
            raise AssertionError("語の無い単位では行を作らない")

    monkeypatch.setattr(module, "_BREAK", NoLines())
    review, _ = collect("通常の本文\n" * 1000)
    assert not sum(review.counts.values())
    review, _ = collect("https://example.com/SSH/alice/" + FakeFactory(492).mixed(14))
    assert not sum(review.counts.values())


@pytest.mark.parametrize("limit", [0, 2, 40])
def test_config_review_limit_without_option(tmp_path, scan, limit):
    f = FakeFactory(493)
    (tmp_path / "a.txt").write_text(
        "\n説明\n".join(f"パスワードを {f.mixed(14)} に変更しました" for _ in range(25)),
        encoding="utf-8",
    )
    (tmp_path / "config.toml").write_text(f"[output]\nreview = {limit}\n", encoding="utf-8")
    run = scan("a.txt", extra=("--config", "config.toml"))
    review = run.findings["review"]
    assert review["limit"] == limit
    assert review["kinds"][0]["count"] == 25
    assert len(review["kinds"][0]["items"]) == min(limit, 25)


def test_collecting_and_merging_in_different_orders_selects_same_places():
    f = FakeFactory(494)
    units = [
        Unit(f"パスワードを {f.mixed(14)} に変更しました", f"{i}.txt", "text") for i in range(80)
    ]
    outputs = []
    for ordered in (units, units[::-1]):
        total = Review(5)
        for unit in ordered:
            file_review = Review(5)
            file_review.add(unit, label.scan(unit, LABELS), LABELS, [], Policy())
            total.extend(file_review)
        outputs.append(sorted(s.location.sort_key() for s in total.samples("password")))
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize("length", [7, 8, 64, 65])
def test_candidate_length_boundaries(length):
    value = FakeFactory(495).mixed(length)
    review, _ = collect(f"パスワードを {value} に変更しました")
    assert review.counts["password"] == int(8 <= length <= 64)


@pytest.mark.parametrize("between", [" ", "\t", "\u00a0", "日本語"])
def test_ascii_runs_split_at_spaces_or_non_ascii(between):
    f = FakeFactory(496)
    first, second = f.mixed(14), f.mixed(14)
    review, _ = collect(f"パスワードを {first}{between}{second} に変更しました")
    assert {s.value for s in review.samples("password")} == {first, second}


@pytest.mark.parametrize(
    "text",
    [
        'パスワードを "C:\\archive2026" に変更します',
        'パスワードを "2026-11-15T10:22:33Z" に変更します',
        '{"password": "x", "updated": "2026-11-15T10:22:33Z"}',
    ],
)
def test_quoted_paths_and_dates_do_not_leave_candidates(text):
    review, _ = collect(text)
    assert sum(review.counts.values()) == 0


@pytest.mark.parametrize(
    "wrappers", [('"', '"'), ("'", "'"), ("`", "`"), ("(", ")"), ("[", "]"), ("{", "}")]
)
@pytest.mark.parametrize(
    "value",
    ["C:\\archive2026", "2026-11-15T10:22:33Z", "$BUILD2026", "/srv/archive2026", "{BUILD2026}"],
)
def test_wrapped_non_values_excluded_before_splitting(wrappers, value):
    opening, closing = wrappers
    review, _ = collect(f"パスワードを {opening}{value}{closing} に変更します")
    assert sum(review.counts.values()) == 0


@pytest.mark.parametrize(
    "template", ['connect("db01", "{v}")  # password', 'パスワードを "{v}" に変更します']
)
def test_quoted_realistic_values_remain_candidates(template):
    value = FakeFactory(497).mixed(14)
    review, found = collect(template.format(v=value))
    assert not found
    assert review.counts["password"] == 1
    assert [s.value for s in review.samples("password")] == [value]


@pytest.mark.parametrize("separator", [",", ";", "|"])
@pytest.mark.parametrize("opening,closing", [("[", "]"), ("(", ")"), ("", "")])
@pytest.mark.parametrize(
    "excluded", ["C:\\archive2026", "C:\\[archive2026", "2026-11-15T10:22:33Z", "$BUILD2026"]
)
def test_array_elements_excluded_individually(separator, opening, closing, excluded):
    value = FakeFactory(501).mixed(8)
    text = f'パスワードを {opening}"{excluded}"{separator}"{value}"{closing} に変更します'
    review, _ = collect(text)
    assert review.counts == {"password": 1, "secret": 0, "proximity": 0}
    assert [s.value for s in review.samples("password")] == [value]
