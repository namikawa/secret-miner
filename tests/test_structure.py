"""構造と近接（6.6）の検出、集計と重なり。"""

from dataclasses import replace

import pytest
from fakes import DIGITS, LOWER, FakeFactory
from test_variants import Doc, scan_doc

from secret_miner import cli
from secret_miner.detectors import Hit, known, label, structure
from secret_miner.filters import merge_hits
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Unit
from secret_miner.values import Reason

LABELS = load_labels()
F = FakeFactory(401)
STRONG = F.mixed(12)
WEAK = F.mixed(6, (LOWER, DIGITS))
PROX = "proximity-password"
NEXT = "nextline-password"
SECRET = "nextline-secret"
ARN = "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:prod/db-Xy12Zw"
PROXIMITY_POSITIVES = [
    ("■ステージング環境の認証　alice　{v}", STRONG, "medium", PROX),
    ("ログイン情報：alice@example.com / {v}", STRONG, "medium", PROX),
    ("【管理画面】https://admin.example.com/　admin　{v}", STRONG, "medium", PROX),
    ("認証 ID:arn:aws:iam::123456789012:user/alice / {v}", STRONG, "medium", PROX),
    ("共有アカウント　alice/{v}", STRONG, "medium", PROX),
    ("■本番 FTP\nalice / {v}", STRONG, "medium", PROX),
    ("認証　alice　{v}", WEAK, "low", PROX),
]
NEXTLINE_POSITIVES = [
    ("パスワード\n{v}", STRONG, "medium", NEXT),
    ("■パスワード：\n{v}", STRONG, "medium", NEXT),
    ("PW\n\n{v}", STRONG, "medium", NEXT),
    ("トークン\n```\n{v}\n```", STRONG, "medium", SECRET),
    ("Access Token Secret\n{v}", STRONG, "medium", SECRET),
    ("ID/PW\nalice\n{v}", STRONG, "medium", NEXT),
    ("PW\n{v}", WEAK, "low", NEXT),
    ('PW\n"{v}"', STRONG[:2] + "<cd" + STRONG[2:], "medium", NEXT),
    ('PW\n"{v}"', STRONG[:2] + r"\"" + STRONG[2:], "medium", NEXT),
]
POSITIVES = PROXIMITY_POSITIVES + NEXTLINE_POSITIVES


def detect(text, labels=LABELS, kind="text"):
    unit = Unit(text, "notes.txt", kind)
    results = label.scan(unit, labels)
    return structure.detect(unit, labels, results), results


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,value,conf,rule_id", POSITIVES)
def test_positive(tmp_path, where, template, value, conf, rule_id):
    text = template.format(v=value)
    hits, _ = detect(text)
    start = text.index(value)
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in hits] == [
        (start, start + len(value), conf, [rule_id])
    ]
    doc = Doc("text", text=text) if where == "text" else Doc("csv", rows=(("メモ",), (text,)))
    found = scan_doc(tmp_path, doc)
    assert [(h.value, h.confidence, h.rule_ids) for h in found] == [(value, conf, [rule_id])]


PROXIMITY_NEGATIVES = [
    "ログイン画面で Chrome 120 を使うと Windows11 で崩れます",
    "SSH で ec2-user@10.0.0.1 に接続する",
    "ログイン　Chrome　120　Windows11",
    "管理画面 https://admin.example.com/login",
    f"ログイン情報: {ARN}",
    f"接続情報\n{ARN}",
    "認証 https://example.test/?arn=arn:aws:secretsmanager:<region>:*:secret:prod/db-Xy12Zw",
    "認証 OAuth2.0",
    "SSH 接続\nssh user@host01",
    f"https://example.com/SSH/alice/{STRONG}",
    f"認証　alice　{STRONG}です",
    f"xSSH alice {STRONG}",
    f"SSH2 alice {STRONG}",
    f"認証 ab {STRONG}",
]


@pytest.mark.parametrize("text", PROXIMITY_NEGATIVES)
def test_proximity_negative(text):
    assert detect(text)[0] == []


@pytest.mark.parametrize(
    "text",
    [
        "## パスワード\nパスワードは 8 文字以上にします。",
        "パスワード\nhttps://example.com/abc12345",
        "API キー\ngcloud auth login",
        f"PW\n{STRONG}です",
        f"PW\n一行目\n二行目\n三行目\n{STRONG}",
        f"パス\n{STRONG}",
        f"DBPW\n{STRONG}",
        f"パスワードを変更\n{STRONG}",
        "PW\npassword",
        "PW\n12345678",
        "PW\n$BUILD2026",
        "PW\n/srv/archive2026",
        "トークン\na2b3c4",
        "PW Password**\nbuild2026",
        "**PW** Password**\nbuild2026",
        "credentials: token\nhost2026",
        "credentials: token \nhost2026",
        "credentials: `token`.\nhost2026",
    ],
)
def test_nextline_negative(text):
    assert detect(text)[0] == []


@pytest.mark.parametrize(
    "leader", ["-", "*", "+", "・", "●", "■", "□", "◆", "※", "1.", "12)", ">", "> -"]
)
@pytest.mark.parametrize("template", ["PW\n{leader} {v}", "FTP\n{leader} alice / {v}"])
def test_line_leaders(leader, template):
    assert [h.value for h in detect(template.format(leader=leader, v=STRONG))[0]] == [STRONG]


@pytest.mark.parametrize(
    "opening,closing",
    [
        ("「", "」"),
        ("『", "』"),
        ("【", "】"),
        ("（", "）"),
        ("(", ")"),
        ('"', '"'),
        ("'", "'"),
        ("`", "`"),
        ("**", "**"),
    ],
)
def test_nextline_wrappers(opening, closing):
    assert [h.value for h in detect(f"PW\n{opening}{STRONG}{closing}")[0]] == [STRONG]


def test_nextline_three_significant_lines_and_first_match():
    text = f"PW\n\n```text\n日本語\n\n```\n説明\n{STRONG}\n{F.mixed(12)}"
    assert [h.value for h in detect(text)[0]] == [STRONG]


def test_nextline_low_label_and_stats(tmp_path, scan):
    (tmp_path / "a.txt").write_text(f"Cookie\n{STRONG}", encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["confidence"], finding["rule_ids"]) == ("low", [SECRET])
    (tmp_path / "b.txt").write_text(f"パスワード：\n{STRONG}", encoding="utf-8")
    doc = scan("b.txt").findings
    assert doc["label_stats"]["taken"] == 1
    assert doc["label_stats"]["no_value"] == 0
    assert doc["label_stats"]["patterns"] == []
    hits, results = detect(f"PW\n{STRONG}")
    assert results[0].hit == hits[0] and results[0].reason is None
    assert label.scan(Unit("PW", "a", "text"), LABELS)[0].reason is Reason.NO_VALUE


@pytest.mark.parametrize(
    "template",
    [
        "ログイン情報\nID：alice　PW：{v}",
        "ID/PW：alice / {v}",
        "SSID：Network2026　パスワード：{v}",
        "ログイン ID/PW：alice/{v}",
        "ログインID/PW：alice/{v}",
        "認証 alice **PW**:{v}",
        "認証 alice PW**:{v}",
        '認証 alice "PW":{v}',
    ],
)
def test_same_span_merges_with_label(tmp_path, scan, template):
    text = template.format(v=STRONG)
    unit = Unit(text, "a.txt", "text")
    (baseline,) = label.detect(unit, LABELS)
    merged = merge_hits(cli.detect_unit(unit, [], LABELS))
    assert len(merged) == 1
    assert (merged[0].start, merged[0].end) == (baseline.start, baseline.end)
    assert set(merged[0].rule_ids) == {"label-password", PROX}
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert finding["length"] == baseline.end - baseline.start
    assert set(finding["rule_ids"]) == {"label-password", PROX}


def test_custom_proximity_and_id_words():
    labels = replace(
        LABELS, proximity=LABELS.proximity | {"入室", "sftp"}, id=LABELS.id | {"担当者"}
    )
    for word in ("入室", "ＳＦＴＰ", "S F T P"):
        text = f"{word}\n担当者：alice パスワード：{STRONG}"
        assert [h.value for h in detect(text, labels)[0]] == [STRONG]
    assert detect(f"入室 alice {STRONG}")[0] == []


def test_duplicate_proximity_and_path():
    assert len(detect(f"認証 ログイン情報 alice {STRONG}")[0]) == 1
    for text in (f"認証 alice {STRONG}", f"PW\n{STRONG}"):
        assert detect(text, kind="path")[0] == []


@pytest.mark.parametrize(
    "text",
    [
        f"管理画面 https://admin.example.com/\nalice {STRONG}",
        f"認証　alice　{STRONG}カタカナ",
        f"認証　alice　{STRONG}漢字",
        f"認証　alice　{STRONG}é",
    ],
)
def test_proximity_rejects_remaining_letters_and_url_only_heading(text):
    assert detect(text)[0] == []


@pytest.mark.parametrize(
    "template",
    [
        "認証　alice　{v}。",
        "認証　alice　{v}、",
        "認証：alice / {v}",
        "認証 ID:alice PW:{v}",
        "認証 (ID:alice) (PW:{v})",
        "認証 **ユーザー名**：alice **パスワード**：{v}",
        "認証 <https://example.com/> alice {v}",
        "パスワードは\n{v}",
    ],
)
def test_structure_punctuation_and_label_prefixes(template):
    assert [h.value for h in detect(template.format(v=STRONG))[0]] == [STRONG]


def test_proximity_weak_all_forms():
    for template, _value, _conf, _rule in PROXIMITY_POSITIVES:
        assert [(h.value, h.confidence) for h in detect(template.format(v=WEAK))[0]] == [
            (WEAK, "low")
        ]


def test_multiple_nextline_labels_keep_highest_confidence():
    assert [(h.value, h.confidence) for h in detect(f"API キー\nCookie\n{STRONG}")[0]] == [
        (STRONG, "medium")
    ]


def test_custom_proximity_rule_file(tmp_path, scan):
    (tmp_path / "secret-miner.toml").write_text('[rules]\nfiles=["extra.toml"]\n', encoding="utf-8")
    (tmp_path / "extra.toml").write_text(
        '[proximity]\nwords=["入室"]\n[id]\nwords=["担当者コード"]\n', encoding="utf-8"
    )
    (tmp_path / "a.txt").write_text(f"入室\n担当者コード：alice　PW：{STRONG}", encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert finding["length"] == len(STRONG)
    assert set(finding["rule_ids"]) == {PROX, "label-password"}


@pytest.mark.parametrize("template,value,conf,rule_id", POSITIVES)
def test_positive_findings_json(tmp_path, scan, template, value, conf, rule_id):
    (tmp_path / "a.txt").write_text(template.format(v=value), encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["confidence"], finding["rule_ids"]) == (
        len(value),
        conf,
        [rule_id],
    )


@pytest.mark.parametrize("separator", ["\n", "\r", "\r\n", "\u2028", "\u2029"])
def test_line_breaks(separator):
    for template in ("PW{sep}{v}", "FTP{sep}alice / {v}"):
        assert [h.value for h in detect(template.format(sep=separator, v=STRONG))[0]] == [STRONG]


@pytest.mark.parametrize("prefix", ["-", "+", "*", "1.", "1)"])
def test_nextline_keeps_prefix_without_space(tmp_path, scan, prefix):
    value = prefix + FakeFactory(425).mixed(12)
    text = f"パスワード\n{value}"
    hits, _ = detect(text)
    assert [(h.start, h.end, h.value) for h in hits] == [(text.index(value), len(text), value)]
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["rule_ids"]) == (len(value), [NEXT])


@pytest.mark.parametrize("leader", ["-", "+", "*", "1.", "12)"])
@pytest.mark.parametrize("space", [" ", "\t", "\u00a0"])
@pytest.mark.parametrize("template", ["PW\n{leader}{space}{v}", "FTP\n{leader}{space}alice / {v}"])
def test_ascii_bullets_require_space(leader, space, template):
    assert [h.value for h in detect(template.format(leader=leader, space=space, v=STRONG))[0]] == [
        STRONG
    ]


@pytest.mark.parametrize("leader", ["・", "●", "■", "□", "◆", "※", ">"])
@pytest.mark.parametrize("template", ["PW\n{leader}{v}", "FTP\n{leader}alice / {v}"])
def test_non_ascii_bullets_and_quote_without_space(leader, template):
    assert [h.value for h in detect(template.format(leader=leader, v=STRONG))[0]] == [STRONG]


@pytest.mark.parametrize("prefix", ["-", "+", "1.", "1)"])
def test_proximity_keeps_id_prefix_without_space(prefix):
    # 記号を含めて 3 文字以上の ID。記号を読み飛ばすと短すぎる ID になり、検出できない。
    assert [h.value for h in detect(f"FTP\n{prefix}ab / {STRONG}")[0]] == [STRONG]


@pytest.mark.parametrize("word", ["/PW", "PW/", "/ID", "ID/"])
def test_proximity_ignores_slash_wrapped_header_words(word):
    assert [h.value for h in detect(f"ログイン {word} alice / {STRONG}")[0]] == [STRONG]


def test_proximity_does_not_strip_slash_from_path():
    assert detect("認証 alice /home/alice2026")[0] == []


@pytest.mark.parametrize("table_label", [False, True])
def test_no_candidates_skip_line_index(monkeypatch, table_label):
    def unexpected_lines(_norm):
        pytest.fail("候補の無い単位で行の一覧を作った")

    unit = Unit("PW" if table_label else "通常の本文", "a.txt", "text")
    results = label.scan(unit, LABELS)
    flags = frozenset({0}) if table_label else frozenset()
    monkeypatch.setattr(structure, "_lines", unexpected_lines)
    assert structure.detect(unit, LABELS, results, table_labels=flags) == []


@pytest.mark.parametrize("template", ["認証 alice/{v}", "認証 alice {v}"])
def test_proximity_keeps_word_inside_value(tmp_path, scan, template):
    f = FakeFactory(431)
    value = f.mixed(6) + "-SSH-" + f.mixed(6) + "!"
    text = template.format(v=value)
    hits, _ = detect(text)
    assert [(h.start, h.end, h.value) for h in hits] == [
        (text.index(value), text.index(value) + len(value), value)
    ]
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["rule_ids"]) == (len(value), [PROX])


@pytest.mark.parametrize(
    "template",
    [
        "認証 vpn-user01 {v}",
        "SSH/FTP alice {v}",
        "FTP:alice {v}",
    ],
)
def test_proximity_delimiters_and_word_inside_id(template):
    assert [h.value for h in detect(template.format(v=STRONG))[0]] == [STRONG]


@pytest.mark.parametrize("symbol", ["-", "_", ".", "@", "!"])
@pytest.mark.parametrize("template", ["web01{symbol}ssh alice {v}", "SSH{symbol}web01 alice {v}"])
def test_proximity_word_rejects_value_symbols(symbol, template):
    assert detect(template.format(symbol=symbol, v=STRONG))[0] == []


@pytest.mark.parametrize(
    "text",
    [
        "認証 alice <BUILD2026>",
        "認証 alice {BUILD2026}",
        "認証 alice ${BUILD2026}",
        "認証 alice %PW%",
        '認証 alice os.environ["PASSWORD"]',
        "認証 alice ****",
    ],
)
def test_proximity_templates_are_not_values(tmp_path, scan, text):
    assert detect(text)[0] == []
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    assert scan("a.txt").findings["findings"] == []


@pytest.mark.parametrize(
    "template,suffix",
    [
        ('認証 alice "{v};"', ";"),
        ("認証 alice ({v})", ""),
        ("認証 alice {v},", ""),
        ("認証 alice/{v},", ""),
        ("認証 alice/`{v};`", ";"),
        ("認証 alice 「{v};」", ";"),
    ],
)
def test_proximity_wrappers_preserve_inner_symbols(tmp_path, scan, template, suffix):
    value = STRONG + suffix
    text = template.format(v=STRONG)
    hits, _ = detect(text)
    assert [(h.start, h.end, h.value) for h in hits] == [
        (text.index(value), text.index(value) + len(value), value)
    ]
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["rule_ids"]) == (len(value), [PROX])


@pytest.mark.parametrize("template", ["認証 alice {v}", "パスワード\n{v}"])
@pytest.mark.parametrize("prefix,suffix", [("+", "!"), ("+", ""), ("", "!")])
def test_structure_does_not_enclose_known_value(tmp_path, scan, template, prefix, suffix):
    fake = FakeFactory(433).github()
    text = template.format(v=prefix + fake.value + suffix)
    unit = Unit(text, "a.txt", "text")
    (baseline,) = known.detect(unit, load_known_rules())
    results = label.scan(unit, LABELS)
    candidates = structure.detect(unit, LABELS, results)
    assert len(candidates) == 1  # 守りを当てる前は、既知形式の値を含む候補がある。
    assert structure.drop_containing(candidates, [baseline], results) == []
    if template.startswith("パスワード"):
        assert results[0].hit is None and results[0].reason is Reason.NO_VALUE
    found = merge_hits(cli.detect_unit(unit, load_known_rules(), LABELS))
    assert [(h.start, h.end, h.rule_ids) for h in found] == [
        (baseline.start, baseline.end, [fake.rule_id])
    ]
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    doc = scan("a.txt").findings
    (finding,) = doc["findings"]
    assert (finding["length"], finding["rule_ids"]) == (len(fake.value), [fake.rule_id])
    if template.startswith("パスワード"):
        assert (doc["label_stats"]["taken"], doc["label_stats"]["no_value"]) == (0, 1)
        assert doc["label_stats"]["pattern_kinds"] == 1


@pytest.mark.parametrize("has_table", [True, False])
def test_nextline_does_not_take_markdown_rows(tmp_path, scan, has_table):
    body = f"| ID | PW |\n| --- | --- |\n|alice|{STRONG}|" if has_table else "|---|---|"
    text = f"## パスワード\n{body}"
    assert detect(text)[0] == []
    unit = Unit(text, "a.md", "text")
    found = merge_hits(cli.detect_unit(unit, [], LABELS))
    assert [(h.value, h.rule_ids) for h in found] == (
        [(STRONG, ["table-password"])] if has_table else []
    )
    (tmp_path / "a.md").write_text(text, encoding="utf-8")
    doc = scan("a.md").findings
    assert [(h["length"], h["rule_ids"]) for h in doc["findings"]] == (
        [(len(STRONG), ["table-password"])] if has_table else []
    )
    assert doc["label_stats"]["taken"] == 0


@pytest.mark.parametrize(
    "start,end,drop",
    [
        (1, 5, False),
        (1, 4, True),
        (2, 5, True),
        (2, 4, True),
        (0, 5, False),
        (1, 6, False),
        (0, 2, False),
        (4, 6, False),
    ],
)
def test_containment_guard_only_rejects_strict_containment(start, end, drop):
    unit = Unit(FakeFactory(437).mixed(12), "a.txt", "text")
    candidate = Hit(unit, 1, 5, structure.PROXIMITY_RULE, "medium", [PROX])
    other = Hit(unit, start, end, label.PASSWORD_RULE, "high", ["label-password"])
    assert structure.drop_containing([candidate], [other], []) == ([] if drop else [candidate])
    # 別の単位の同じ位置は、包含の判定に使わない。
    other.unit = Unit(unit.text, "b.txt", "text")
    assert structure.drop_containing([candidate], [other], []) == [candidate]


@pytest.mark.parametrize(
    "template",
    [
        "認証 youri {v}",
        "共有アカウント youri/{v}",
        "認証 app.admin {v}",
        "認証 system.admin {v}",
    ],
)
def test_proximity_does_not_apply_value_templates_to_id(tmp_path, scan, template):
    value = FakeFactory(443).mixed(12) + "!"
    text = template.format(v=value)
    hits, _ = detect(text)
    assert [(h.start, h.end, h.value, h.confidence) for h in hits] == [
        (text.index(value), text.index(value) + len(value), value, "medium")
    ]
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["confidence"], finding["rule_ids"]) == (
        len(value),
        "medium",
        [PROX],
    )


@pytest.mark.parametrize("template", ["認証 youri/{v}", "認証 system.admin {v}"])
@pytest.mark.parametrize("value", ["<BUILD2026>", "{BUILD2026}", "${BUILD2026}", "%PW%", "****"])
def test_proximity_value_templates_are_still_rejected(template, value):
    assert detect(template.format(v=value))[0] == []


@pytest.mark.parametrize(
    "text",
    [
        "認証 alice {ID:BUILD2026}",
        "認証 alice <ID:BUILD2026>",
        "認証 alice/<ID:BUILD2026>",
    ],
)
def test_proximity_checks_template_before_removing_label(tmp_path, scan, text):
    assert detect(text)[0] == []
    unit = Unit(text, "a.txt", "text")
    assert cli.detect_unit(unit, load_known_rules(), LABELS) == []
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    run = scan("a.txt")
    assert run.code == 0 and run.findings["findings"] == []


@pytest.mark.parametrize(
    "template,rule_ids,conf",
    [
        ("認証 alice **PW**:{v}", {PROX, "label-password"}, "high"),
        ('認証 alice "PW":{v}', {PROX, "label-password"}, "high"),
        ("認証 user=alice pass={v}", {PROX, "label-password"}, "high"),
        ("認証 alice user=alice pass={v}", {"label-password"}, "high"),
        ("認証 youri {v}", {PROX}, "medium"),
        ("認証 app.admin {v}", {PROX}, "medium"),
    ],
)
def test_proximity_label_prefixes_and_ids_remain_detected(tmp_path, scan, template, rule_ids, conf):
    value = FakeFactory(457).mixed(12)
    text = template.format(v=value)
    unit = Unit(text, "a.txt", "text")
    (hit,) = merge_hits(cli.detect_unit(unit, [], LABELS))
    assert (hit.start, hit.end, hit.value, hit.confidence) == (
        text.index(value),
        text.index(value) + len(value),
        value,
        conf,
    )
    assert set(hit.rule_ids) == rule_ids
    (tmp_path / "a.txt").write_text(text, encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["confidence"]) == (len(value), conf)
    assert set(finding["rule_ids"]) == rule_ids
