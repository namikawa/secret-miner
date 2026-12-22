"""URL の中の認証情報の検出器（6.4・6.7）。

正例と負例、URL の中の既知形式。

正例と負例は、テキストの中と CSV の欄の中の両方で確かめる。値は試験の実行時に作る。
"""

from __future__ import annotations

import csv

import pytest
from fakes import DIGITS, LOWER, UPPER, FakeFactory

from secret_miner.cli import detect_unit
from secret_miner.detectors import Hit, label, url
from secret_miner.filters import Policy, apply_policy, merge_hits
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, ScanSettings, Unit, read_units

RULES = load_known_rules()
LABELS = load_labels()
DEFAULT_POLICY = Policy()

F = FakeFactory(seed=53)
STRONG = F.mixed(12)
# 弱い値（英小・数字の 6 文字）
WEAK = F.mixed(6, (LOWER, DIGITS))
# Zoom の会議の URL のパスコードの形（32 文字と `.1`）
ZOOM = F.mixed(32) + ".1"
# 署名の形（16 進数の 64 文字、base64url の 43 文字）
HEX64 = F.chars("hex", 64)
SIG43 = F.chars("base64url", 43)
# 名前が曖昧なクエリの、検出用の値らしい 24 文字の値
AMBIGUOUS = F.mixed(24)

PASSWORD, CREDENTIAL, SIGNATURE = "url-password", "url-credential", "url-signature"
AMBIG, MEETING = "url-ambiguous", "meeting-passcode"


def text_unit(text: str) -> Unit:
    return Unit(text, "x.txt", "text")


@pytest.fixture
def unit_of(tmp_path):
    """文字列を、テキストの単位か、CSV の欄の単位にする。"""

    def make(text: str, where: str) -> Unit:
        if where == "text":
            return text_unit(text)
        path = tmp_path / "x.csv"
        with open(path, "w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows([["ID", "メモ"], ["alice", text]])
        entry = Entry(str(path), str(path), "x.csv", "csv")
        units = read_units(entry, ScanSettings(), FileRecord(path=str(path)))
        (unit,) = [u for u in units if isinstance(u, Unit) and u.text == text]
        assert unit.kind == "csv"
        return unit

    return make


def hits(unit: Unit, policy: Policy = DEFAULT_POLICY) -> list[Hit]:
    found = detect_unit(unit, RULES, LABELS)
    return apply_policy(found, merge_hits(found), policy)


# ---------------------------------------------------------------------------
# 正例と確度（テキストと CSV の欄）

POSITIVES = [
    # ユーザー情報のパスワード（データベースの接続文字列を含む）
    ("https://alice:{v}@example.com/app", STRONG, "high", PASSWORD),
    ("接続先：postgres://app:{v}@db.example.com:5432/app", STRONG, "high", PASSWORD),
    ("mongodb+srv://app:{v}@cluster0.example.net/?retryWrites=true", STRONG, "high", PASSWORD),
    ("redis://:{v}@cache.example.com:6379/0", STRONG, "high", PASSWORD),
    ("https://alice:{v}@example.com/", WEAK, "medium", PASSWORD),
    ("https://alice:{v}@example.com/", "changeme", "low", PASSWORD),
    # 名前が認証情報を示すクエリ
    ("https://example.com/callback?token={v}", STRONG, "high", CREDENTIAL),
    ("https://example.com/callback?state=1&token={v}#top", STRONG, "high", CREDENTIAL),
    ('<a href="https://example.com/login?user=alice&amp;pwd={v}">', STRONG, "high", CREDENTIAL),
    ("[リンク](https://example.com/?pwd={v})", STRONG, "high", CREDENTIAL),
    ("https://api.example.com/v1/items?apiKey={v}", STRONG, "high", CREDENTIAL),
    ("https://example.com/oauth?client_secret={v}&grant_type=x", STRONG, "high", CREDENTIAL),
    ("https://example.com/?password={v}", WEAK, "medium", CREDENTIAL),
    ("https://example.com/?password={v}", "admin", "low", CREDENTIAL),
    ("URLはhttps://example.com/?access_token={v}です", STRONG, "high", CREDENTIAL),
    # 断片の `#` の直後の名前（クエリと同じ規則）
    ("https://example.com/cb#access_token={v}&token_type=bearer", STRONG, "high", CREDENTIAL),
    ("https://example.com#access_token={v}", STRONG, "high", CREDENTIAL),
    ("https://example.com/#/cb#access_token={v}", STRONG, "high", CREDENTIAL),
    ("https://example.com/cb?state=1#password={v}", WEAK, "medium", CREDENTIAL),
    ("https://example.com/cb#code={v}&state=1", AMBIGUOUS, "low", AMBIG),
    # 署名付き URL の署名（Microsoft Teams の Workflows の URL の `sig=` を含む）
    (
        "https://bucket.s3.amazonaws.com/a.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Expires=3600&X-Amz-Signature={v}",
        HEX64,
        "medium",
        SIGNATURE,
    ),
    ("https://storage.googleapis.com/b/o?X-Goog-Signature={v}", HEX64, "medium", SIGNATURE),
    (
        "https://prod-00.japaneast.logic.azure.com:443/workflows/"
        + F.chars("hex", 32)
        + "/triggers/manual/paths/invoke?api-version=2016-06-01"
        "&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig={v}",
        SIG43,
        "medium",
        SIGNATURE,
    ),
    # 名前が曖昧なクエリ（検出用の値らしい 20 文字以上の値だけ）
    ("https://example.com/app?session={v}", AMBIGUOUS, "low", AMBIG),
    ("https://example.com/auth?code={v}&state=1", AMBIGUOUS, "low", AMBIG),
    # 会議の参加用パスコード
    ("https://us02web.zoom.us/j/81234567890?pwd={v}", ZOOM, "low", MEETING),
    ("[会議](https://zoom.us/j/81234567890?pwd={v})", ZOOM, "low", MEETING),
    ("https://example.zoom.us/j/81234567890?uname=a&amp;pwd={v}#success", ZOOM, "low", MEETING),
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "template,value,conf,rule_id",
    POSITIVES,
    ids=[f"{i}-{p[3]}" for i, p in enumerate(POSITIVES)],
)
def test_positive(unit_of, where, template, value, conf, rule_id):
    text = template.format(v=value)
    unit = unit_of(text, where)
    start = text.index(value)
    found = [(h.start, h.end, h.confidence, h.rule_ids, h.value) for h in hits(unit)]
    assert found == [(start, start + len(value), conf, [rule_id], value)]


def test_amp_entity_keeps_original_position():
    """HTML の `&amp;` は `&` に戻さず区切りとして読み、値は元の位置のまま伏せる。"""
    text = f"<a href='https://example.com/l?a=1&amp;b=2&amp;pwd={STRONG}&amp;x=3'>"
    (hit,) = hits(text_unit(text))
    assert text[hit.start : hit.end] == STRONG
    assert hit.start == text.index(STRONG)


def test_markdown_link_excludes_closing_paren():
    text = f"[ログイン](https://example.com/login?pwd={STRONG}) を開く"
    (hit,) = hits(text_unit(text))
    assert hit.value == STRONG
    assert text[hit.end] == ")"


def test_percent_encoding_is_kept():
    """パーセントエンコードは戻さず、元の文字列のままの値を拾う。"""
    value = F.mixed(8) + "%2B" + F.mixed(8) + "%3D"
    (hit,) = hits(text_unit(f"https://example.com/?token={value}"))
    assert hit.value == value


def test_fullwidth_url():
    """全角の英数字で書いた URL も、半角と同じ規則で拾い、元の位置で伏せる。"""
    wide = "".join(chr(ord(c) + 0xFEE0) for c in STRONG)
    text = f"ｈｔｔｐｓ://example.com/?token={wide}　次"
    (hit,) = hits(text_unit(text))
    assert (hit.value, hit.confidence, hit.rule_ids) == (wide, "high", [CREDENTIAL])


def test_two_values_in_one_url():
    other = F.mixed(14)
    text = f"https://alice:{STRONG}@example.com/?token={other}&sig={HEX64}"
    found = [(h.value, h.rule_ids) for h in hits(text_unit(text))]
    assert found == [(STRONG, [PASSWORD]), (other, [CREDENTIAL]), (HEX64, [SIGNATURE])]


def test_fragment_first_and_following_names():
    """断片の先頭の値と、`&` の後ろの値を両方拾う。"""
    other = F.mixed(14)
    text = f"https://example.com/cb#access_token={STRONG}&state=1&refresh_token={other}"
    found = [(h.value, h.rule_ids) for h in hits(text_unit(text))]
    assert found == [(STRONG, [CREDENTIAL]), (other, [CREDENTIAL])]


@pytest.mark.parametrize("fragment", ["route=/cb?token={v}", "/cb?token={v}"])
def test_query_inside_fragment(fragment):
    """断片の中の `?` より後ろの値も拾う。先頭の `<名前>=` が、後ろの値を隠さない。"""
    text = "https://example.com/#" + fragment.format(v=STRONG)
    (hit,) = hits(text_unit(text))
    assert (hit.value, hit.confidence, hit.rule_ids) == (STRONG, "high", [CREDENTIAL])


def test_meeting_passcode_only_on_meeting_hosts():
    """会議のホストでない URL の `pwd=` は、名前が認証情報を示すクエリとして拾う。"""
    (hit,) = hits(text_unit(f"https://example.com/j/1?pwd={ZOOM}"))
    assert (hit.confidence, hit.rule_ids) == ("high", [CREDENTIAL])
    (hit,) = hits(text_unit(f"https://zoom.us.example.com/j/1?pwd={ZOOM}"))
    assert hit.rule_ids == [CREDENTIAL]


# ---------------------------------------------------------------------------
# 負例（内部 ID や UUID を含む URL など）

UUID = "550e8400-e29b-41d4-a716-446655440000"
NEGATIVES = [
    "https://example.atlassian.net/browse/PRJ-1234",
    f"https://app.example.com/items/{UUID}/edit",
    f"https://example.com/app?session={UUID}",
    f"https://example.com/app?code={UUID.upper()}",
    "https://example.com/app?code=PRJ-2024-000123-000456",
    "https://example.com/app?key=ticket20240101000123456",
    f"https://docs.google.com/spreadsheets/d/{F.chars('base64url', 44)}/edit#gid=0",
    f"https://example.com/items?id={F.mixed(24)}&page=2",
    f"https://example.com/watch?v={F.mixed(11)}",
    "https://example.com/app?code=abc123",
    f"https://example.com/app?key={F.mixed(24, (LOWER,))}",
    f"https://example.com/app?key={F.mixed(70)}",
    "https://example.com/?token=${TOKEN}",
    "https://example.com/?token={token}",
    "https://example.com/?token=YOUR_TOKEN",
    "https://example.com/?token=xxxxxxxx",
    "https://example.com/?token=12345678",
    "https://example.com/?token=Ab3",
    "https://example.com/?pwd=",
    "https://example.com/?pwd=&token=",
    f"https://example.com/docs#section={F.mixed(24)}",
    f"https://example.com/app#code={UUID}",
    "https://example.com/docs#access_token",
    "https://example.com/cb#access_token=&state=1",
    "https://example.com/cb#access_token={token}",
    "https://example.com/cb#token=Ab3",
    "https://example.com:8443/path?x=1",
    "https://alice@example.com/",
    "https://alice:@example.com/",
    "https://example.com/@alice/posts",
    "https://user:{password}@example.com/",
    "https://user:<password>@example.com/",
    "例: postgres://user:<password>@localhost/db",
    "mysql://root:<PASSWORD>@127.0.0.1:3306/app",
    "postgres://user:<your-password>@localhost/db",
    "redis://:<パスワード>@cache:6379/0",
    "postgres://app:${DB_PASSWORD}@db/app",
    f"https://example.com/?redirect={UPPER[:3]}&next=/home",
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("text", NEGATIVES)
def test_negative(unit_of, where, text):
    assert hits(unit_of(text, where)) == []


def test_uuid_and_internal_id_forms():
    assert url.is_uuid(UUID) and url.is_uuid(UUID.upper())
    assert not url.is_uuid(UUID.replace("-", ""))
    assert url.is_internal_id("PRJ-2024-000123")
    assert url.is_internal_id("ticket20240101000123")
    assert not url.is_internal_id(AMBIGUOUS)


# ---------------------------------------------------------------------------
# URL の中のラベルと既知形式


def test_label_detector_stays_off_inside_url():
    text = f"URL: https://example.com/?token={STRONG}"
    assert label.detect(text_unit(text), LABELS) == []
    assert [h.rule_ids for h in hits(text_unit(text))] == [[CREDENTIAL]]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_known_rule_inside_url(unit_of, where):
    webhook = F.slack_webhook()
    text = f"通知先：{webhook.text}?token={STRONG}"
    found = [(h.value, h.confidence, h.rule_ids) for h in hits(unit_of(text, where))]
    assert found == [(webhook.value, "high", ["slack-webhook-url"]), (STRONG, "high", [CREDENTIAL])]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_known_webhook_absorbs_query_values(unit_of, where):
    """既知形式の Webhook の URL の中のクエリの値は、URL の 1 件にまとまる。

    クエリの値の規則の ID は、根拠に載る。
    """
    key = F.google().value
    webhook = (
        "https://chat."
        + "googleapis.com/v1/spaces/"
        + F.chars("base64url", 11)
        + "/messages?key="
        + key
        + "&token="
        + F.chars("base64url", 43)
    )
    (hit,) = hits(unit_of(f"通知先: {webhook}", where))
    assert hit.value == webhook
    assert hit.rule.id == "google-chat-webhook-url"
    assert hit.rule_ids == ["google-chat-webhook-url", "google-api-key", AMBIG, CREDENTIAL]


def test_known_rule_and_url_password_same_position():
    token = F.github()
    (hit,) = hits(text_unit(f"https://x-access-token:{token.value}@github.com/o/r.git"))
    assert (hit.value, hit.rule.id, hit.rule_ids) == (
        token.value,
        "github-token",
        ["github-token", PASSWORD],
    )


@pytest.mark.parametrize("lead", ["?", "#"])
def test_known_rule_and_url_name_same_position(lead):
    """単独では「中」の JWT も、クエリか断片の `access_token` の値なら「高」にする。"""
    token = F.jwt()
    (hit,) = hits(text_unit(f"https://example.com/cb{lead}access_token={token.value}"))
    assert (hit.value, hit.confidence, hit.rule.id, hit.rule_ids) == (
        token.value,
        "high",
        "jwt",
        ["jwt", CREDENTIAL],
    )


# ---------------------------------------------------------------------------
# CLI


def test_cli_same_meeting_value_is_one_finding(tmp_path, scan):
    meeting = f"https://us02web.zoom.us/j/81234567890?pwd={ZOOM}"
    (tmp_path / "a.md").write_text(f"定例: {meeting}\n", encoding="utf-8")
    (tmp_path / "b.md").write_text(f"定例（再掲）: [会議]({meeting})\n", encoding="utf-8")
    run = scan("a.md", "b.md")
    assert run.code == 0  # 「低」は既定の基準（中）に届かない
    (finding,) = run.findings["findings"]
    assert (finding["confidence"], finding["rule_ids"], finding["name"]) == (
        "low",
        [MEETING],
        "会議のパスコード",
    )
    assert len(finding["locations"]) == 2
    assert ZOOM not in run.report and ZOOM not in run.stdout + run.stderr


def test_cli_url_findings(tmp_path, scan):
    other = F.mixed(14)
    (tmp_path / "notes.md").write_text(
        f"DB: postgres://app:{STRONG}@db.example.com/app\n"
        f"API: https://api.example.com/v1?api_key={other}\n",
        encoding="utf-8",
    )
    run = scan("notes.md")
    assert run.code == 1
    got = sorted((f["confidence"], f["name"], f["rule_ids"]) for f in run.findings["findings"])
    assert got == [
        ("high", "URL のパスワード", [PASSWORD]),
        ("high", "URL の認証情報（クエリ）", [CREDENTIAL]),
    ]
    for value in (STRONG, other):
        assert value not in run.report


# ---------------------------------------------------------------------------
# パーセントエンコードで始まる値


@pytest.mark.parametrize(
    "template,rule_id,conf",
    [
        ("https://example.com/?sig={v}", SIGNATURE, "medium"),
        ("https://example.com/?token={v}&x=1", CREDENTIAL, "high"),
        ("https://alice:{v}@example.com/", PASSWORD, "high"),
    ],
)
def test_percent_encoded_head_is_a_value(template, rule_id, conf):
    value = "%2B" + F.mixed(16) + "%3D"
    found = [(h.value, h.confidence, h.rule_ids) for h in hits(text_unit(template.format(v=value)))]
    assert found == [(value, conf, [rule_id])]


@pytest.mark.parametrize(
    "text",
    [
        "https://example.com/?token=%PASSWORD%",
        "https://example.com/?token=%(password)s",
        "https://alice:%(password)s@example.com/",
        "PW: %(password)s",
        "PW: %DB_PASS%",
    ],
)
def test_percent_templates_are_dropped(text):
    assert hits(text_unit(text)) == []


def test_is_template_percent_forms():
    from secret_miner.values import is_template

    assert not is_template("%2BAbcdef1234567890%3D")
    assert not is_template("%2f" + STRONG)
    assert is_template("%PASSWORD%") and is_template("%ADMIN_PW%")
    assert is_template("%(password)s") and is_template("%s")
