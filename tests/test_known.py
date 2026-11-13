"""既知形式の検出器（PR 1 の代表 12 種）の正例と負例。PR 1 の受け入れ基準 2。

PR 2 で足した規則を含むすべての規則の試験は test_known_rules.py にある。
"""

from __future__ import annotations

import csv
import json
import re

import pytest
from fakes import FakeFactory, fullwidth

from secret_miner.detectors import known
from secret_miner.filters import merge_hits
from secret_miner.rules import RuleFileError, load_known_rules, parse_rules
from secret_miner.sources import Entry, FileRecord, ScanSettings, Unit, read_units

RULES = load_known_rules()

MAKERS = [
    "private_key",
    "aws",
    "github",
    "github_fine_grained",
    "gitlab",
    "slack_token",
    "slack_webhook",
    "google",
    "openai",
    "anthropic",
    "stripe",
    "jwt",
    "bearer",
    "basic",
]

AROUND = [
    ("", ""),
    ("キーは", "です"),  # 前後が日本語（空白なし）
    ("「", "」を使う"),
    ("値：", "。"),
    ("(", ")"),
    ('"', '"'),
]


def detect(text: str):
    return merge_hits(known.detect(Unit(text, "x.txt", "text"), RULES))


def spans(text: str) -> set[tuple[int, int, str]]:
    return {(h.start, h.end, rid) for h in detect(text) for rid in h.rule_ids}


def make(name: str):
    return getattr(FakeFactory(), name)()


def test_representative_rules_and_confidence():
    conf = {r.id: r.confidence for r in RULES}
    representative = {name for name in (make(m).rule_id for m in MAKERS)}
    assert len(representative) == 12
    assert representative <= set(conf)
    assert conf["jwt"] == "medium"
    assert conf["aws-access-key-id"] == "medium"
    assert all(conf[rid] == "high" for rid in representative - {"jwt", "aws-access-key-id"})


@pytest.mark.parametrize("name", MAKERS)
@pytest.mark.parametrize("before,after", AROUND)
def test_positive_with_surroundings(name, before, after):
    fake = make(name)
    text = before + fake.text + after
    start = len(before) + fake.text.index(fake.value)
    assert (start, start + len(fake.value), fake.rule_id) in spans(text)


@pytest.mark.parametrize("name", MAKERS)
def test_positive_fullwidth(name):
    fake = make(name)
    before = "設定のキーは"
    text = before + fullwidth(fake.text) + "です"
    start = len(before) + fake.text.index(fake.value)
    end = start + len(fake.value)
    hits = [h for h in detect(text) if fake.rule_id in h.rule_ids]
    assert [(h.start, h.end) for h in hits] == [(start, end)]
    # 値は元の文字列（全角）から切り出す
    assert hits[0].value == fullwidth(fake.value)


@pytest.mark.parametrize("name", MAKERS)
def test_positive_in_json_string(name):
    fake = make(name)
    text = json.dumps({"note": "設定の値", "secret": fake.text}, ensure_ascii=False)
    encoded = json.dumps(fake.value)[1:-1]
    start = text.index(encoded)
    assert (start, start + len(encoded), fake.rule_id) in spans(text)


def test_private_key_with_escaped_newlines_in_json():
    fake = FakeFactory().private_key(json_escaped=True)
    text = '{"type": "service_account", "private_key": "' + fake.value + '", "x": 1}'
    start = text.index(fake.value)
    assert (start, start + len(fake.value), "private-key") in spans(text)


@pytest.mark.parametrize("name", MAKERS)
def test_positive_in_csv_field(tmp_path, name):
    fake = make(name)
    path = tmp_path / "data.csv"
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "メモ"])
        writer.writerow(["alice", "前の行\n設定は" + fake.text + "です"])
    entry = Entry(str(path), str(path), "data.csv", "csv")
    record = FileRecord(path=str(path))
    units = [u for u in read_units(entry, ScanSettings(), record) if isinstance(u, Unit)]
    field = [u for u in units if u.row == 2 and u.column_index == 2][0]
    hits = [h for h in merge_hits(known.detect(field, RULES)) if fake.rule_id in h.rule_ids]
    start = field.text.index(fake.value)
    assert [(h.start, h.end) for h in hits] == [(start, start + len(fake.value))]
    location = field.location(start)
    assert (location.row, location.column_index, location.char, location.start_line) == (
        2,
        2,
        start + 1,
        2,
    )
    assert record.status == "scanned"


# 固定長の規則は、直前・直後に ASCII の英数字が続くと拾わない
FIXED = ["aws", "github", "google", "openai"]


@pytest.mark.parametrize("name", FIXED)
def test_negative_alnum_neighbors(name):
    fake = make(name)
    assert not [h for h in detect("x" + fake.value) if fake.rule_id in h.rule_ids]
    assert not [h for h in detect(fake.value + "9") if fake.rule_id in h.rule_ids]
    assert not [h for h in detect(fake.value[:-3]) if fake.rule_id in h.rule_ids]


@pytest.mark.parametrize(
    "name",
    ["gitlab", "slack_token", "anthropic", "stripe", "jwt", "github_fine_grained"],
)
def test_negative_alnum_before(name):
    fake = make(name)
    assert not [h for h in detect("a1" + fake.value) if fake.rule_id in h.rule_ids]


def test_negatives():
    f = FakeFactory()
    m = f.mixed
    texts = [
        "gh" + "x_" + m(36),  # 違う接頭辞
        "gh" + "p_" + m(20),  # 短い
        "AK" + "IA" + m(16).lower(),  # 小文字
        "gl" + "pat-" + m(10),
        "xo" + "xb-" + m(5),
        "AI" + "za" + m(20),
        "sk_" + "live_" + m(5),
        "ey" + "J" + m(10) + ".ey" + m(10),
        "Authorization: " + "Bearer abc",
        "Authorization: " + "Bearer",
        "-----BEGIN PUBLIC KEY-----\n" + m(64) + "\n-----END PUBLIC KEY-----",
        "https://hooks." + "slack.com/services/" + m(10),
        "sk-" + "proj-" + m(40),
        "パスワードは別途お送りします。max_tokens: 4096",
    ]
    for text in texts:
        assert detect(text) == [], text


def test_same_position_is_merged():
    jwt = FakeFactory().jwt()
    text = "Authorization: " + "Bearer " + jwt.value
    hits = detect(text)
    assert len(hits) == 1
    assert sorted(hits[0].rule_ids) == ["authorization-header", "jwt"]
    assert hits[0].confidence == "high"


def test_keyword_gate_is_case_insensitive():
    fake = FakeFactory().github()
    # 前置きのキーワードは小文字で照らす（全角でも同じ）
    assert detect(fullwidth(fake.value))


def _strip_classes(source: str) -> str:
    out = []
    i = 0
    while i < len(source):
        c = source[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            j = i + 1
            if j < len(source) and source[j] == "]":
                j += 1
            while j < len(source) and source[j] != "]":
                j += 2 if source[j] == "\\" else 1
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_quantifiers_are_bounded(rule):
    body = _strip_classes(rule.pattern.pattern)
    # (?i: や (?: の ? は量指定子ではないので除く
    body = re.sub(r"\(\?(?:[aiLmsux]+:|:|!|=|<=|<!)?", "(", body)
    assert "*" not in body and "+" not in body, rule.id
    assert not re.search(r"\{\d+,\}", body), rule.id
    assert rule.pattern.flags & re.ASCII


def _rule(**over):
    item = {
        "id": "x-rule",
        "name": "x",
        "kind": "x",
        "confidence": "high",
        "keywords": ["abc"],
        "regex": "abc",
        "group": 0,
        "show_prefix": 0,
        "source": "secret-miner",
        "source_version": "-",
        "example": "abc{alnum:4}",
    }
    item.update(over)
    return item


@pytest.mark.parametrize(
    "item",
    [
        _rule(regex="(abc"),
        _rule(group=2),
        _rule(confidence="max"),
        _rule(keywords=["ABC"]),
        _rule(extra=1),
    ],
)
def test_rule_file_errors_name_the_rule(item):
    with pytest.raises(RuleFileError) as exc:
        parse_rules({"rules": [item]})
    assert "x-rule" in str(exc.value)
