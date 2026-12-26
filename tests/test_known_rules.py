"""既知形式の規則の試験。

- すべての規則が出典・版・試験用の値の型を持ち、型から作った値を、前後が日本語・
  全角・JSON の文字列の中・CSV の欄の中で、期待どおりの規則・位置・確度で検出する。規則ごとの負例
- Python で意味が変わる記法を使う規則は、規則の ID を示して読み込み時に誤りになる
- AWS のアクセスキー ID は、単独なら「中」、前後 3 行以内の 40 文字の値と
  組なら両方「高」
- コマンドの引数の正例と、変数の参照・ひな形を外すこと。含む区間のまとめ方
"""

from __future__ import annotations

import csv
import json
import re

import pytest
from fakes import FakeFactory, fullwidth

from secret_miner import cli
from secret_miner.detectors import Hit, known
from secret_miner.filters import merge_contained, merge_hits
from secret_miner.rules import (
    EXAMPLE_CLASSES,
    Rule,
    RuleFileError,
    load_known_rules,
    load_labels,
    parse_example,
    parse_rules,
    unsupported_syntax,
)
from secret_miner.sources import Entry, FileRecord, ScanSettings, Unit, read_units

RULES = load_known_rules()
BY_ID = {r.id: r for r in RULES}
SOURCE_VERSIONS = {"gitleaks": "v8.30.1", "betterleaks": "v1.10.1"}
FREE_FORM = {"authorization-header", "curl-user", "mysql-password", "sshpass-password"}


def detect(text: str) -> list[Hit]:
    return merge_hits(known.detect(Unit(text, "x.txt", "text"), RULES))


def hits_of(text: str, rule_id: str) -> list[Hit]:
    return [h for h in detect(text) if rule_id in h.rule_ids]


def make(rule: Rule, seed: int = 20261113):
    return FakeFactory(seed).for_rule(rule)


def assert_found(hits: list[Hit], rule: Rule, start: int, end: int) -> None:
    found = [(h.start, h.end, h.confidence) for h in hits if rule.id in h.rule_ids]
    assert (start, end, rule.confidence) in found, (rule.id, found)


# ---------------------------------------------------------------------------
# 規則の項目


def test_rule_set():
    assert 35 <= len(RULES) <= 45
    conf = {r.id: r.confidence for r in RULES}
    assert conf["jwt"] == "medium"
    assert conf["aws-access-key-id"] == "medium"
    assert conf["bcrypt-hash"] == conf["argon2-hash"] == "low"
    others = set(conf) - {"jwt", "aws-access-key-id", "bcrypt-hash", "argon2-hash"}
    assert {conf[rid] for rid in others} == {"high"}


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_has_source_version_and_example(rule):
    if rule.source == "secret-miner":
        assert rule.source_version == "-"
    else:
        tool, names = rule.source.split(":", 1)
        assert rule.source_version == SOURCE_VERSIONS[tool]
        assert all(re.fullmatch(r"[a-z0-9-]+", name) for name in names.split(","))
    parts = parse_example(rule.example)
    assert any(isinstance(p, tuple) for p in parts)
    assert rule.free_form == (rule.id in FREE_FORM)


def test_example_classes_are_documented():
    from importlib import resources

    toml = resources.files("secret_miner").joinpath("data", "known.toml").read_text("utf-8")
    header = toml.split("[[rules]]", 1)[0]
    for name in EXAMPLE_CLASSES:
        assert re.search(rf"\b{name}\b", header), name


# ---------------------------------------------------------------------------
# 型から作った値を、4 つの書き方の中で検出する


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_example_alone(rule):
    fake = make(rule)
    start = fake.text.index(fake.value)
    assert_found(detect(fake.text), rule, start, start + len(fake.value))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_example_between_japanese(rule):
    fake = make(rule)
    before = "設定のキーは"
    text = before + fake.text + "です。次の行"
    start = len(before) + fake.text.index(fake.value)
    assert_found(detect(text), rule, start, start + len(fake.value))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_example_fullwidth(rule):
    fake = make(rule)
    before = "全角のキーは"
    text = before + fullwidth(fake.text) + "です"
    start = len(before) + fake.text.index(fake.value)
    end = start + len(fake.value)
    hits = [h for h in detect(text) if rule.id in h.rule_ids]
    assert_found(hits, rule, start, end)
    # 値は元の文字列（全角）から切り出す
    assert [h.value for h in hits if (h.start, h.end) == (start, end)] == [fullwidth(fake.value)]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_example_in_json_string(rule):
    fake = make(rule)
    text = json.dumps({"note": "設定の値", "secret": fake.text, "n": 1}, ensure_ascii=False)
    encoded_text = json.dumps(fake.text, ensure_ascii=False)[1:-1]
    encoded_value = json.dumps(fake.value, ensure_ascii=False)[1:-1]
    start = text.index(encoded_text) + encoded_text.index(encoded_value)
    assert_found(detect(text), rule, start, start + len(encoded_value))


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_example_in_csv_field(tmp_path, rule):
    fake = make(rule)
    path = tmp_path / "data.csv"
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ID", "メモ"])
        writer.writerow(["alice", "前の行\n設定は" + fake.text + "です"])
    entry = Entry(str(path), str(path), "data.csv", "csv")
    record = FileRecord(path=str(path))
    units = [u for u in read_units(entry, ScanSettings(), record) if isinstance(u, Unit)]
    (field,) = [u for u in units if u.row == 2 and u.column_index == 2]
    start = field.text.index(fake.text) + fake.text.index(fake.value)
    hits = merge_hits(known.detect(field, RULES))
    assert_found(hits, rule, start, start + len(fake.value))
    assert record.status == "scanned"


# ---------------------------------------------------------------------------
# 規則ごとの負例（前後が英数字につながる、長さが足りない、形が違う、など）

NEGATIVES: dict[str, list[str]] = {
    "private-key": [
        "-----BEGIN PUBLIC KEY-----\n{base64:400}\n-----END PUBLIC KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\n{base64:20}\n-----END RSA PRIVATE KEY-----",
    ],
    "aws-access-key-id": ["xAKIA{base32:16}", "AKIA{base32:15}", "AKIA{base32:16}9"],
    "aws-secret-access-key": [
        "aws_secret_access_key = {base64:39}",
        "aws_secret_access_key = {base64:41}",
        "my_secret_access_key = {base64:40}",
    ],
    "azure-storage-account-key": ["AccountKey={base64:40}==", "AccountKey={base64:86}"],
    "azure-ad-client-secret": ["a{alnum:3}8Q~{base64url:34}", "{alnum:3}8Q~{alnum:20}"],
    "google-api-key": ["xAIza{base64url:35}", "AIza{base64url:20}"],
    "google-oauth-client-secret": ["GOCSPX-{base64url:20}", "GOCSPX-{alnum:29}"],
    "google-oauth-access-token": ["ya29.{base64url:10}", "xya29.{base64url:120}"],
    "google-oauth-refresh-token": ["1//0{base64url:20}", "a1//0{base64url:100}"],
    "github-token": ["ghx_{alnum:36}", "ghp_{alnum:20}", "xghp_{alnum:36}"],
    "gitlab-pat": ["glpat-{alnum:10}", "a1glpat-{alnum:20}"],
    "npm-access-token": ["npm_{alnum:20}", "npm_{alnum:37}"],
    "pypi-upload-token": ["pypi-AgEIcHlwaS5vcmc{base64url:20}", "pypi-{alnum:70}"],
    "dockerhub-pat": ["dckr_pat_{alnum:20}", "dckr_pat_{alnum:28}"],
    "atlassian-api-token": ["ATATT3{alnum:100}", "ATATT3{alnum:187}"],
    "huggingface-access-token": ["hf_{alpha:20}", "hf_{alnum:34}"],
    "slack-token": ["xoxb-{alnum:5}", "xoxz-{alnum:20}"],
    "slack-app-token": ["xapp-{alnum:20}", "axapp-1-{upper:11}-{digit:13}-{hex:64}"],
    "notion-api-token": ["ntn_{alpha:46}", "ntn_{digit:11}{alnum:20}"],
    "notion-integration-secret": ["secret_{alnum:20}", "client_secret_{alnum:43}"],
    "figma-pat": ["figd_{alnum:20}", "figd_{alnum:50}"],
    "shopify-token": ["shpat_{upper:32}", "shpat_{hex:20}"],
    "meta-access-token": ["EAA{alnum:50}", "xEAA{alnum:180}"],
    "stripe-key": ["sk_live_{alnum:5}", "sk_xyz_{alnum:24}"],
    "sendgrid-api-key": ["SG.{base64url:30}", "SG.{alnum:70}"],
    "openai-api-key": ["sk-proj-{base64url:40}", "sk-{alnum:48}"],
    "anthropic-api-key": ["sk-ant-api03-{base64url:20}", "sk-ant-{alnum:93}"],
    "slack-webhook-url": ["https://hooks.slack.com/services/{alnum:10}"],
    "discord-webhook-url": [
        "https://discord.com/api/webhooks/{digit:18}/{base64url:20}",
        "https://discord.com/api/webhooks/{alpha:18}/{base64url:68}",
    ],
    "google-chat-webhook-url": [
        "https://chat.googleapis.com/v1/spaces/{alnum:11}/messages?key=AIza{base64url:35}",
        "https://chat.googleapis.com/v1/spaces/{alnum:11}/messages?key=AIza{base64url:35}"
        "&token={alnum:5}",
    ],
    "teams-webhook-url": ["https://{lower:8}.webhook.office.com/webhookb2/{hex:8}"],
    "authorization-header": ["Authorization: Bearer {alnum:5}", "Authorization: {alnum:40}"],
    "jwt": ["eyJ{alnum:10}.ey{alnum:10}", "xeyJ{alnum:30}.eyJ{alnum:40}.{alnum:43}"],
    "otpauth-secret": [
        "otpauth://totp/{lower:8}?issuer={lower:8}",
        "otpauth://totp/{lower:8}?secret={base32:8}",
        "otpauth://totp/{lower:8}?secret={digit:32}",
    ],
    "bitlocker-recovery-key": [
        "{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}",
        "{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}-{digit:6}",
        "{digit:6}-{digit:6}-{digit:6}-{digit:5}-{digit:6}-{digit:6}-{digit:6}-{digit:6}",
    ],
    "curl-user": [
        "curl -u {lower:6} https://example.com",
        "curl --user-agent={lower:5}:{alnum:16}",
        "wget -u {lower:6}:{alnum:16}",
    ],
    "mysql-password": [
        "mysql -u {lower:4} -p {lower:6}",
        "mysql -u {lower:4} -P {digit:4}",
        "mysqlx -u {lower:4} -p{alnum:16}",
    ],
    "sshpass-password": [
        "sshpass -f {lower:6} ssh -p {digit:4} host",
        "sshpass -e ssh -p {digit:4} host",
        "sshpass -P {lower:6} -f {lower:6} ssh -p {digit:4} host",
    ],
    "bcrypt-hash": ["$2b$12${alnum:20}", "$2x$12${alnum:53}", "a$2b$12${alnum:53}"],
    "argon2-hash": ["$argon2id$v=19$m=65536,t=3,p=4${base64:22}"],
}


def test_every_rule_has_negatives():
    assert set(NEGATIVES) == set(BY_ID)


@pytest.mark.parametrize("rule_id", sorted(NEGATIVES))
def test_negatives(rule_id):
    f = FakeFactory(7)
    for example in NEGATIVES[rule_id]:
        text = f.example(example)
        assert hits_of(text, rule_id) == [], (rule_id, example)
        assert hits_of(f"設定は{text}です", rule_id) == [], (rule_id, example)


# ---------------------------------------------------------------------------
# コマンドの引数と認証ヘッダ: 正例と、変数の参照・ひな形を外すこと

COMMAND_POSITIVES = [
    ("curl-user", "curl -u {lower:6}:", "{alnum:16}", " https://example.com/api"),
    ("curl-user", "curl -s --user {lower:6}:", "{alnum:16}", " https://example.com/api"),
    ("curl-user", "curl -X POST --user={lower:6}:", "{alnum:16}", ""),
    ("curl-user", 'curl -u "{lower:6}:', "{alnum:16}", '" https://example.com'),
    ("curl-user", "curl -u{lower:6}:", "{alnum:16}", ""),
    ("mysql-password", "mysql -h db -u {lower:6} -p", "{alnum:16}", " app"),
    ("mysql-password", "mysqldump --user={lower:6} --password=", "{alnum:16}", " app"),
    ("mysql-password", "mysql -u {lower:6} -p'", "{alnum:16}", "'"),
    ("sshpass-password", "sshpass -p ", "{alnum:16}", " ssh user@host"),
    ("sshpass-password", "sshpass -v -p", "{alnum:16}", " ssh -p 2222 host"),
    ("sshpass-password", "sshpass -P assword: -p '", "{alnum:16}", "' ssh host"),
    ("authorization-header", "Authorization: Basic ", "{base64:24}", ""),
]


@pytest.mark.parametrize("rule_id,head,value,tail", COMMAND_POSITIVES)
def test_command_positives(rule_id, head, value, tail):
    f = FakeFactory(3)
    head_text = f.example(head) if "{" in head else head
    value_text = f.example(value)
    text = "手順: " + head_text + value_text + tail + " を実行"
    start = text.index(head_text) + len(head_text)
    hits = hits_of(text, rule_id)
    assert [(h.start, h.end, h.confidence) for h in hits] == [
        (start, start + len(value_text), "high")
    ]


PLACEHOLDERS = ["$PASSWORD", "${PASSWORD}", "<password>", "{password}", "%PASSWORD%", "$(cat pw)"]
PLACEHOLDER_FORMS = [
    ("curl-user", "curl -u alice:{}"),
    ("curl-user", 'curl -u "alice:{}" https://example.com'),
    ("curl-user", "curl --user alice:{}"),
    ("mysql-password", "mysql -u root -p{} app"),
    ("mysql-password", "mysql -u root --password={}"),
    ("mysql-password", 'mysql -u root -p"{}"'),
    ("sshpass-password", "sshpass -p {} ssh host"),
    ("sshpass-password", "sshpass -p '{}' ssh -p 2222 host"),
    ("authorization-header", "Authorization: Bearer {}"),
]


@pytest.mark.parametrize("placeholder", PLACEHOLDERS)
@pytest.mark.parametrize("rule_id,form", PLACEHOLDER_FORMS)
def test_placeholders_are_not_values(rule_id, form, placeholder):
    text = form.replace("{}", placeholder)
    assert hits_of(text, rule_id) == []


# ---------------------------------------------------------------------------
# AWS の組と、公開例の除外


def aws_id(f: FakeFactory) -> str:
    return "AK" + "IA" + f.chars("base32", 16)


def aws_secret(f: FakeFactory) -> str:
    return f.chars("base64", 40)


def confidences(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for h in detect(text):
        out.setdefault(h.value, []).append(h.confidence)
    return out


def test_aws_id_alone_is_medium():
    f = FakeFactory(1)
    key = aws_id(f)
    assert confidences(f"アクセスキー ID は{key}です") == {key: ["medium"]}


@pytest.mark.parametrize("distance", [0, 1, 3, -1, -3])
def test_aws_pair_within_three_lines(distance):
    f = FakeFactory(2)
    key, secret = aws_id(f), aws_secret(f)
    if distance == 0:
        text = f"キー: {key} / {secret}\n"
    else:
        filler = "\n".join(["間の行"] * (abs(distance) - 1))
        first, second = (key, secret) if distance > 0 else (secret, key)
        text = f"ID は{first}です\n" + (filler + "\n" if filler else "") + f"値は{second}です\n"
    assert confidences(text) == {key: ["high"], secret: ["high"]}
    secret_hit = [h for h in detect(text) if h.value == secret][0]
    assert secret_hit.rule.id == "aws-secret-access-key"


@pytest.mark.parametrize("distance", [4, -4, 10])
def test_aws_no_pair_four_lines_apart(distance):
    f = FakeFactory(4)
    key, secret = aws_id(f), aws_secret(f)
    filler = "\n".join(["間の行"] * (abs(distance) - 1))
    first, second = (key, secret) if distance > 0 else (secret, key)
    text = f"{first}\n{filler}\n{second}\n"
    assert confidences(text) == {key: ["medium"]}


def test_aws_pairs_with_several_ids_and_candidates():
    f = FakeFactory(15)
    ids = [aws_id(f) for _ in range(4)]
    secrets = [aws_secret(f) for _ in range(6)]
    lines = ["行"] * 40
    lines[0] = ids[0]
    lines[3] = secrets[0]  # ids[0] から 3 行: 組
    lines[10] = ids[1]
    lines[14] = secrets[1]  # ids[1] から 4 行: 組にしない
    lines[20] = f"{ids[2]} {secrets[2]}"  # 同じ行: 組
    lines[27] = secrets[3]  # ids[3] から 3 行前: 組
    lines[30] = ids[3]
    lines[33] = secrets[4]  # ids[3] から 3 行後: 組
    lines[39] = secrets[5]  # ids[3] から 9 行: 組にしない
    got = confidences("\n".join(lines))
    assert got == {
        ids[0]: ["high"],
        secrets[0]: ["high"],
        ids[1]: ["medium"],
        ids[2]: ["high"],
        secrets[2]: ["high"],
        secrets[3]: ["high"],
        ids[3]: ["high"],
        secrets[4]: ["high"],
    }


def test_aws_ids_on_the_same_line_share_candidates():
    f = FakeFactory(16)
    a, b, c = aws_id(f), aws_id(f), aws_id(f)
    s1, s2 = aws_secret(f), aws_secret(f)
    text = f"{a} {s1} {b} {s2}\n間\n間\n間\n{c}\n"
    assert confidences(text) == {
        a: ["high"],
        b: ["high"],
        s1: ["high"],
        s2: ["high"],
        c: ["medium"],  # 4 行離れている
    }


def test_aws_secret_alone_is_not_picked():
    f = FakeFactory(5)
    secret = aws_secret(f)
    assert detect(f"値は {secret} です") == []


def test_aws_secret_must_stand_alone():
    f = FakeFactory(6)
    key = aws_id(f)
    longer = f.chars("base64", 41)
    assert confidences(f"{key}\n{longer}\n/{f.chars('base64', 40)}\n") == {key: ["medium"]}


def test_aws_pair_in_csv_field_only_within_the_field(tmp_path):
    f = FakeFactory(8)
    key, secret = aws_id(f), aws_secret(f)
    path = tmp_path / "keys.csv"
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["メモ", "メモ2"])
        writer.writerow([f"ID\n{key}\n値\n{secret}", "x"])
        writer.writerow([key, secret])  # 別の欄の組は、表の検出器が扱う
    entry = Entry(str(path), str(path), "keys.csv", "csv")
    record = FileRecord(path=str(path))
    found = {}
    for unit in read_units(entry, ScanSettings(), record):
        if isinstance(unit, Unit):
            for h in merge_hits(known.detect(unit, RULES)):
                found[(unit.row, unit.column_index, h.value)] = h.confidence
    assert found == {
        (2, 1, key): "high",
        (2, 1, secret): "high",
        (3, 1, key): "medium",
    }


def test_aws_commit_sha_is_not_a_pair():
    f = FakeFactory(11)
    key = aws_id(f)
    sha = f.chars("hex", 40)
    assert re.fullmatch(r"[0-9a-f]{40}", sha)
    text = f"キー ID: {key}\n修正のコミット: {sha}\n"
    assert confidences(text) == {key: ["medium"]}


def test_aws_upper_and_digits_only_is_not_a_pair():
    f = FakeFactory(12)
    key = aws_id(f)
    upper_digits = "".join(f.rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(40))
    lower_digits = upper_digits.lower()
    assert confidences(f"{key}\n{upper_digits}\n{lower_digits}\n") == {key: ["medium"]}


def test_aws_mixed_case_is_still_a_pair():
    f = FakeFactory(13)
    key = aws_id(f)
    mixed = f.chars("alnum", 40)  # 英大文字・英小文字・数字が混ざる（記号なし）
    assert confidences(f"{key}\n{mixed}\n") == {key: ["high"], mixed: ["high"]}


def test_aws_labeled_secret_needs_no_mixed_case():
    f = FakeFactory(14)
    lower = f.chars("hex", 40)
    # ラベルで秘密と分かるので、小文字と数字だけでも拾う
    assert confidences(f"aws_secret_access_key = {lower}") == {lower: ["high"]}


def test_aws_public_examples_are_dropped():
    f = FakeFactory(9)
    example_id = "AK" + "IA" + f.chars("base32", 9) + "EXAM" + "PLE"
    example_secret = f.chars("base64", 30) + "EXAMP" + "LEKEY"
    key, secret = aws_id(f), aws_secret(f)
    # 公開例の ID は拾わず、組の相手にもしない
    assert detect(f"{example_id}\n{secret}\n") == []
    # 公開例のシークレットは拾わず、組の相手にもしない
    assert confidences(f"{key}\n{example_secret}\n") == {key: ["medium"]}
    # ラベル付きの公開例のシークレットも拾わない
    assert detect(f"aws_secret_access_key = {example_secret}") == []


def test_aws_labeled_secret_is_high_and_merges_with_pair():
    f = FakeFactory(10)
    key, secret = aws_id(f), aws_secret(f)
    text = f"AWS_ACCESS_KEY_ID={key}\nAWS_SECRET_ACCESS_KEY={secret}\n"
    hits = detect(text)
    assert {h.value: h.confidence for h in hits} == {key: "high", secret: "high"}
    (secret_hit,) = [h for h in hits if h.value == secret]
    assert secret_hit.rule_ids == ["aws-secret-access-key"]
    # ID が無くても、ラベル付きなら「高」
    assert confidences(f'"SecretAccessKey": "{secret}"') == {secret: ["high"]}


# ---------------------------------------------------------------------------
# 検出区間の重なり


def test_contained_value_is_merged_into_the_longer():
    fake = make(BY_ID["google-chat-webhook-url"])
    text = f"通知先は{fake.text}です"
    hits = detect(text)
    assert len(hits) == 1
    (hit,) = hits
    assert hit.value == fake.value
    assert hit.rule.id == "google-chat-webhook-url"
    assert hit.rule_ids == ["google-chat-webhook-url", "google-api-key"]
    assert hit.confidence == "high"


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(
            '接続文字列: "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={v};'
            'EndpointSuffix=core.windows.net"',
            id="connection-string",
        ),
        pytest.param(r'{"credentials":"[\"AccountKey={v};\"]"}', id="quoted-array"),
    ],
)
def test_account_key_keeps_its_span_in_wrapped_items(template):
    value = FakeFactory(15).chars("base64", 86) + "=="
    text = template.replace("{v}", value)
    unit = Unit(text, "x.txt", "text")
    (hit,) = [
        h for h in merge_hits(cli.detect_unit(unit, RULES, load_labels())) if value in h.value
    ]
    start = text.index(value)
    assert (hit.start, hit.end, hit.value) == (start, start + len(value), value)
    assert "azure-storage-account-key" in hit.rule_ids


@pytest.mark.parametrize(
    "template",
    [
        pytest.param('{"Secret keys":"{v}"}', id="json-key"),
        pytest.param("Secret keys:{v}", id="colon"),
        pytest.param("PW dev/{v}", id="slash"),
        pytest.param("Secret keys[{v}]", id="bracket"),
    ],
)
def test_known_key_keeps_its_span_when_reading_shorter_label(template):
    value = FakeFactory(16).aws().value
    text = template.replace("{v}", value)
    unit = Unit(text, "x.txt", "text")
    (hit,) = merge_hits(cli.detect_unit(unit, RULES, load_labels()))
    start = text.index(value)
    assert (hit.start, hit.end, hit.value) == (start, start + len(value), value)
    assert "aws-access-key-id" in hit.rule_ids


def _rule(rid: str, confidence: str, show_prefix: int = 0) -> Rule:
    return Rule(rid, rid, "x", confidence, ("x",), re.compile("x"), 0, show_prefix)


def test_containment_takes_higher_confidence_and_keeps_outer_rule():
    unit = Unit("x" * 100, "x.txt", "text")
    outer = Hit(unit, 10, 60, _rule("outer", "low", 5), "low", ["outer"])
    inner = Hit(unit, 20, 30, _rule("inner", "high", 8), "high", ["inner"])
    nested = Hit(unit, 22, 25, _rule("nested", "medium"), "medium", ["nested"])
    (merged,) = merge_contained([inner, nested, outer])
    assert (merged.start, merged.end, merged.confidence) == (10, 60, "high")
    assert merged.rule.id == "outer"
    assert merged.rule_ids == ["outer", "inner", "nested"]


def test_partial_overlap_keeps_both():
    unit = Unit("x" * 100, "x.txt", "text")
    a = Hit(unit, 10, 40, _rule("a", "high"), "high", ["a"])
    b = Hit(unit, 30, 70, _rule("b", "medium"), "medium", ["b"])
    c = Hit(unit, 35, 65, _rule("c", "low"), "low", ["c"])  # b に含まれる
    merged = merge_contained([a, b, c])
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in merged] == [
        (10, 40, "high", ["a"]),
        (30, 70, "medium", ["b", "c"]),
    ]


def test_containment_is_per_unit():
    u1, u2 = Unit("x" * 50, "a.txt", "text"), Unit("x" * 50, "b.txt", "text")
    a = Hit(u1, 0, 40, _rule("a", "high"), "high", ["a"])
    b = Hit(u2, 10, 20, _rule("b", "high"), "high", ["b"])
    assert len(merge_contained([a, b])) == 2


def test_same_position_still_merged_with_higher_confidence():
    jwt = make(BY_ID["jwt"])
    text = "Authorization: " + "Bearer " + jwt.value
    (hit,) = detect(text)
    assert sorted(hit.rule_ids) == ["authorization-header", "jwt"]
    assert hit.confidence == "high"


# ---------------------------------------------------------------------------
# Python で意味が変わる記法は、規則の ID を示して誤りにする


def _item(**over):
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


SECRET_LOOKING = "ghp" + "_SECRETPART"
UNSUPPORTED = [
    ("[[:alpha:]]{8}" + SECRET_LOOKING, "POSIX"),
    ("[[:^digit:][:space:]]" + SECRET_LOOKING, "POSIX"),
    ("abc" + SECRET_LOOKING + "(?i)def", "全体のフラグ"),
    ("abc(?s)" + SECRET_LOOKING, "全体のフラグ"),
    (SECRET_LOOKING + r"\z", "\\z"),
    (r"\Qa.b\E" + SECRET_LOOKING, "\\Q"),
    (r"\p{Greek}" + SECRET_LOOKING, "\\p"),
    (r"\x{41}" + SECRET_LOOKING, "\\x{"),
    ("(?U)a+" + SECRET_LOOKING, "(?U)"),
    ("a{,3}" + SECRET_LOOKING, "x{,n}"),
    ("a{,1000000}" + SECRET_LOOKING, "x{,n}"),
    ("a{,}" + SECRET_LOOKING, "x{,}"),
]


@pytest.mark.parametrize("regex,kind", UNSUPPORTED)
def test_unsupported_syntax_is_an_error_naming_the_rule(regex, kind):
    with pytest.raises(RuleFileError) as exc:
        parse_rules({"rules": [_item(regex=regex)]})
    message = str(exc.value)
    assert "x-rule" in message
    assert "Python で意味が変わる記法" in message
    assert kind in message
    # 式の中身は出さない
    assert SECRET_LOOKING not in message and "SECRET" not in message


def test_unsupported_syntax_in_ignore_values_is_an_error():
    with pytest.raises(RuleFileError) as exc:
        parse_rules({"rules": [_item(ignore_values=["[[:upper:]]EXAMPLE"])]})
    assert "x-rule" in str(exc.value)
    assert "EXAMPLE" not in str(exc.value)


def test_unreadable_id_is_shown_as_a_number():
    with pytest.raises(RuleFileError) as exc:
        parse_rules({"rules": [_item(), _item(id="BAD ID!", regex="a(?i)b")]})
    assert "2 番目の規則" in str(exc.value)


@pytest.mark.parametrize(
    "regex",
    [
        r"(?i)abc",  # 先頭の全体のフラグ
        r"(?i:abc)(?-i:DEF)",  # 範囲を限ったフラグ
        r"[\[:alpha:\]]",  # エスケープした括弧
        r"\\z",  # エスケープした \ の後の z
        r"a\{,\}",  # エスケープした括弧
        r"[{,}]",  # 文字クラスの中
        r"a{1,3}(?P<name>b)",
        r"[a-z]{0,5}",
    ],
)
def test_supported_syntax_is_accepted(regex):
    assert unsupported_syntax(regex) is None
    parse_rules({"rules": [_item(regex=regex)]})


@pytest.mark.parametrize(
    "item",
    [
        _item(source=""),
        _item(source_version=""),
        _item(example="abc"),  # 文字の種類の指定が無い
        _item(example="abc{nope:4}"),
        _item(example="abc{alnum:4"),
        _item(example="abc{alnum:0}"),
        _item(example="{alnum:5000}"),
        _item(ignore_values="EXAMPLE"),
        _item(ignore_values=["(abc"]),
        _item(free_form="yes"),
        _item(group=True),
    ],
)
def test_rule_file_errors_name_the_rule(item):
    with pytest.raises(RuleFileError) as exc:
        parse_rules({"rules": [item]})
    assert "x-rule" in str(exc.value)


@pytest.mark.parametrize("missing", ["source", "source_version", "example"])
def test_required_fields(missing):
    item = _item()
    del item[missing]
    with pytest.raises(RuleFileError):
        parse_rules({"rules": [item]})


def test_optional_fields():
    (rule,) = parse_rules({"rules": [_item(ignore_values=["EXAMPLE$", "^abc"], free_form=True)]})
    assert rule.free_form
    assert rule.ignored("abcEXAMPLE") and rule.ignored("abcx") and not rule.ignored("xabc")
