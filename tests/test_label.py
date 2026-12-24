"""ラベルと値の検出器（6.2・6.3・6.7・6.8）。

正例と負例は、テキストの中と CSV の欄の中の両方で確かめる。値は試験の実行時に作る。
"""

from __future__ import annotations

import csv
import json
import random

import pytest
from fakes import DIGITS, LOWER, FakeFactory

from secret_miner.detectors import Hit, known, label
from secret_miner.extract import WRAPPERS, url_spans
from secret_miner.filters import merge_hits
from secret_miner.rules import Labels, load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, ScanSettings, Unit, read_units
from secret_miner.values import Reason

RULES = load_known_rules()
LABELS = load_labels()

F = FakeFactory(seed=31)
# 強い値（英大・英小・数字の 12 文字）
STRONG = F.mixed(12)
STRONG2 = F.mixed(14)
# 弱い値（英小・数字の 6 文字。検出用の値らしい文字列ではある）
WEAK = F.mixed(6, (LOWER, DIGITS))
# 1,000 文字の値（英数字と `+`・`/`）
LONG = F.chars("base64", 1000)
# 「合言葉」などに続く日本語の値（言及を示す語を含まない字から作る）
_KANA = "ぬゑゐぢづぴぷぺぽぱびぶべぼぎぐげござじずぜぞ"
PHRASE = "".join(random.Random(5).choice(_KANA) for _ in range(6))
PIN = "739"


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


def hits(unit: Unit, labels: Labels = LABELS) -> list[Hit]:
    return merge_hits(known.detect(unit, RULES) + label.detect(unit, labels))


def spans(unit: Unit) -> list[tuple[str, str, list[str]]]:
    return [(h.value, h.confidence, h.rule_ids) for h in hits(unit)]


def reasons(text: str) -> list[Reason | None]:
    return [r.reason for r in label.scan(text_unit(text), LABELS)]


def label_values(text: str) -> list[str]:
    return [h.value for h in label.detect(text_unit(text), LABELS)]


# ---------------------------------------------------------------------------
# 正例と確度（テキストと CSV の欄）

PW, SECRET = "label-password", "label-secret"
POSITIVES = [
    ("パスワード：{v}", STRONG, "high", PW),
    ("パスワードは{v}です", STRONG, "high", PW),
    ("PW：{v}（半角）", STRONG, "high", PW),
    ("パスワード：「{v}」", STRONG, "high", PW),
    ("**パスワード**：{v}", STRONG, "high", PW),
    ("パスワード（初期）：{v}", STRONG, "high", PW),
    ("PW・・・{v}", STRONG, "high", PW),
    ("【暗証番号】{v}", STRONG, "high", PW),
    ("ID/PW：alice/{v}", STRONG, "high", PW),
    ("DB_PASSWORD={v}", STRONG, "high", PW),
    ('"password": "{v}"', STRONG, "high", PW),
    ("合言葉：{v}", PHRASE, "low", PW),
    ("暗証番号：{v}", PIN, "low", PW),
    ("aws_session_token={v}", LONG, "high", SECRET),
    # 弱い値、空白だけの区切り、英語の is、既定値・弱いパスワード、Cookie
    ("パスワード：{v}", WEAK, "medium", PW),
    ("PW {v}", STRONG, "medium", PW),
    ("PW {v}", WEAK, "low", PW),
    ("password is {v}", STRONG, "medium", PW),
    ("パスワード：{v}", "changeme", "low", PW),
    ("暗証番号：{v}", "1234", "low", PW),
    ("Cookie: {v}", STRONG, "low", SECRET),
    ("api_key: {v}", STRONG, "high", SECRET),
    ("トークン：{v}", F.mixed(10, (LOWER,)), "medium", SECRET),
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "template,value,conf,rule_id",
    POSITIVES,
    ids=[f"{i}-{p[0][:12]}" for i, p in enumerate(POSITIVES)],
)
def test_positive(unit_of, where, template, value, conf, rule_id):
    text = template.format(v=value)
    unit = unit_of(text, where)
    start = text.index(value)
    found = [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit)]
    assert found == [(start, start + len(value), conf, [rule_id])]


# ---------------------------------------------------------------------------
# 負例

NEGATIVES = [
    "パスワードは別途お送りします",
    "パスワード：8文字以上",
    "PW: ****",
    "${PASSWORD}",
    "DB_PASSWORD=${PASSWORD}",
    "<your-token>",
    "token: <your-token>",
    "API_TOKEN=<your-token>",
    "ファイルパス: /usr/local",
    f"パスポート番号: {STRONG}",
    "max_tokens: 4096",
    "トークン数：1234",
    f"password_reset_url=https://example.com/reset?token={STRONG}",
    'os.environ["PASSWORD"]',
    'password = os.environ["PASSWORD"]',
    "合言葉：別途お知らせします",
    "Authorization: Bearer YOUR_ACCESS_TOKEN",
    "curl -u user:<password>",
    "PW は Slack で送ります",
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("text", NEGATIVES)
def test_negative(unit_of, where, text):
    assert hits(unit_of(text, where)) == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("パスワードは別途お送りします", [Reason.MENTION]),
        ("パスワード：8文字以上", [Reason.FOLLOWED]),
        ("PW: ****", [Reason.MASKED]),
        ("DB_PASSWORD=${PASSWORD}", [Reason.TEMPLATE]),
        ("token: <your-token>", [Reason.TEMPLATE]),
        ("トークン数：1234", [Reason.NO_VALUE]),
        ('password = os.environ["PASSWORD"]', [Reason.TEMPLATE]),
        ("合言葉：別途お知らせします", [Reason.MENTION]),
        ("PW は Slack で送ります", [Reason.FOLLOWED]),
        ("ファイルパス: /usr/local", []),
        (f"パスポート番号: {STRONG}", []),
        ("max_tokens: 4096", []),
        (f"password_reset_url={STRONG}", []),
    ],
)
def test_negative_reasons(text, expected):
    """捨てた箇所は、ラベルが当たった箇所として理由とともに返す（ラベルでない語は返さない）。"""
    assert reasons(text) == expected


# ---------------------------------------------------------------------------
# ラベルの見分け方（6.2）


@pytest.mark.parametrize(
    "text",
    [
        f"PWA: {STRONG}",
        f"passport: {STRONG}",
        f"bypass: {STRONG}",
        f"bypass {STRONG}",
        f"ファイルパス: {STRONG}",
        f"password_reset_url={STRONG}",
        f"password-reset: {STRONG}",
        f"max_tokens: {STRONG}",
        f"DBPW {STRONG}",
        f"DBPW: {WEAK}",
        f"<PW> {STRONG}",
        f"-p<password> --host={STRONG}",
        f"パスワード変更日：{STRONG}",
        f"パス {STRONG}",
    ],
)
def test_not_a_label(text):
    assert label_values(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD={v}",
        "aws_secret_access_key={v}",
        "spring.datasource.password={v}",
        "DBPW: {v}",
        "ZIPPW：{v}",
        "dbPassword: {v}",
        "パス：{v}",
        "初期PW：{v}",
        "ＰＷ：{v}",
        "Ｐ　Ｗ：{v}",
        "P/W: {v}",
        "ﾊﾟｽﾜｰﾄﾞ：{v}",
        "パスワ－ド：{v}",
        "パスワ―ド：{v}",
        "API キー：{v}",
        "api-key: {v}",
        "client secret: {v}",
        "Secret access key: {v}",
        "シークレットアクセスキー：{v}",
        "X-API-Key: {v}",
        "[PW] {v}",
        "<PW>{v}",
        "<PW>: {v}",
        "【パスワード】{v}",
        "「パスワード」：{v}",
        "`password`: {v}",
        "__PW__: {v}",
        "PW(共通) → {v}",
        "パスワード（※大文字小文字を区別）：{v}",
        "パスワード※半角英数：{v}",
        "- PW: {v}",
        "・PW：{v}",
        "> PW: {v}",
        "* パスワード：{v}",
        "1. PW: {v}",
        "ID/PW：alice/{v}",
        "ID / PW: alice / {v}",
        "ID/PW：alice {v}",
        "ユーザー名/パスワード：alice/{v}",
        "PW:{v}",
        "PW\t{v}",
        "| PW | {v} |",
        "PW = {v}",
        "PW -> {v}",
        "PW => {v}",
        "PW ⇒ {v}",
        "PW → {v}",
        "PW > {v}",
        "PW … {v}",
        "PW - {v}",
        "パスワードは {v} です",
    ],
)
def test_label_forms(text):
    """ラベルの書き方（表記ゆれ、飾り、注記、括弧、箇条書き、区切り記号）。区切り記号なら「高」。"""
    unit = text_unit(text.format(v=STRONG))
    found = label.detect(unit, LABELS)
    assert [(h.value, h.confidence) for h in found] == [(STRONG, "high")]


def test_id_pair_does_not_take_the_id():
    assert label_values("ID/PW：alice") == []
    assert reasons("ID/PW：alice") == [Reason.NO_VALUE]


def test_labels_made_with_replace_work():
    """load_labels の外で語を足して作り直した語の一覧でも、同じように照らす。"""
    from dataclasses import replace

    extended = replace(LABELS, password=LABELS.password | {"vaultcode", "合鍵"})
    unit = text_unit(f"VaultCode: {STRONG}\n合鍵：{STRONG2}\nｱｲｶｷﾞ: x")
    assert [h.value for h in label.detect(unit, extended)] == [STRONG, STRONG2]
    assert label.detect(unit, LABELS) == []


# ---------------------------------------------------------------------------
# 値の切り出し（6.3）


@pytest.mark.parametrize(
    "template",
    [
        "パスワード：「{v}」",
        "パスワード：『{v}』",
        'パスワード："{v}"',
        "パスワード：'{v}'",
        "パスワード：`{v}`",
        "パスワード：**{v}**",
        "パスワード：({v})",
        "パスワード：（{v}）",
        "パスワード：[{v}]",
        "パスワード：【{v}】",
        "パスワード：「 {v} 」",
        # 末尾の、元のデータで全角だった記号と、対応の取れない閉じ括弧・引用符
        "PW：{v}）",
        "PW：{v}，次の行",
        "PW：{v}。",
        "PW：{v}．",
        "PW: {v})",
        'PW: {v}"',
        "（PW：{v}）",
        # `&`・`;`・`<` で切る
        "password={v}&user=bob",
        "pwd={v}&amp;user=bob",
        "Server=db;Password={v};Database=app",
        "<td>PW: {v}</td>",
        "<p>パスワード：{v}<br>",
        # 日本語か空白で切る
        "PW：{v}　次",
        "PW: {v} 次",
        "PW：{v}を使う",
        "パスワード：{v}です。",
    ],
)
def test_extract(template):
    assert label_values(template.format(v=STRONG)) == [STRONG]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "value,symbol_conf,space_conf", [(STRONG, "high", "medium"), (WEAK, "medium", "low")]
)
@pytest.mark.parametrize(
    "template,separator",
    [
        ("**パスワード：** {v}", True),
        ("**パスワード：**`{v}`", True),
        ('**パスワード：** "{v}"', True),
        ("**パスワード：{v}**", True),
        ("**パスワード：{v}**:", True),
        ("**PW {v}**", False),
        ("**パスワード**：{v}", True),
        ("【暗証番号】**{v}**", True),
        ("**見出し** **パスワード：{v}**", True),
    ],
)
def test_bold_label_value(unit_of, where, value, symbol_conf, space_conf, template, separator):
    text = template.format(v=value)
    unit = unit_of(text, where)
    start = text.index(value)
    conf = symbol_conf if separator else space_conf
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit)] == [
        (start, start + len(value), conf, [PW])
    ]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_bold_label_before_weak_password_and_footnote(unit_of, where):
    text = "- **パスワード：** `password`[^https://example.com/p/note]"
    assert spans(unit_of(text, where)) == [("password", "low", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("bold", [False, True])
@pytest.mark.parametrize(
    "heading",
    [
        "Basic Tutorial",
        "API Key Rotation",
        "Access Token Lifetime",
        "Secret Manager",
        "Token Usage",
    ],
)
def test_bold_heading_is_not_a_value(unit_of, where, bold, heading):
    separator = ":" if heading == "Token Usage" else "："
    heading = f"**{heading}**" if bold else heading
    assert hits(unit_of(f"- {heading}{separator}説明", where)) == []


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "prefix",
    ["", "**見出し**", *["**見出し" + nl for nl in ("\n", "\r", "\r\n", "\u2028", "\u2029")]],
)
def test_bold_value_suffix_without_open_label(unit_of, where, prefix):
    value = F.example("Abc{digit:3}") + "**"
    text = prefix + f"PW: {value}"
    assert spans(unit_of(text, where)) == [(value, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template", ["**パスワード**：{v}", "**パスワード：** {v}"])
def test_bold_closed_near_separator_keeps_value_suffix(unit_of, where, template):
    value = STRONG + "**"
    assert spans(unit_of(template.format(v=value), where)) == [(value, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_bold_closed_inside_value_keeps_last_stars(unit_of, where):
    value = STRONG + "**" + WEAK + "**"
    assert spans(unit_of(f"**PW: {value}", where)) == [(value, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("opener,closer", WRAPPERS.items())
@pytest.mark.parametrize(
    "value,conf", [(STRONG + "**", "high"), (WEAK + "**", "high"), (F.mixed(2) + "**", "medium")]
)
def test_bold_preserves_closed_wrapper_value(unit_of, where, opener, closer, value, conf):
    baseline = f"PW: {opener}{value}{closer}"
    text = f"**{baseline}**"
    assert spans(unit_of(baseline, where)) == [(value, conf, [PW])]
    unit = unit_of(text, where)
    start = text.index(value)
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit)] == [
        (start, start + len(value), conf, [PW])
    ]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("opener", WRAPPERS)
def test_bold_unclosed_wrapper_still_removes_bold_tail(unit_of, where, opener):
    assert spans(unit_of(f"**PW: {opener}{STRONG}**", where)) == [(STRONG, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_bold_preserves_closed_wrapper_in_id_pair(unit_of, where):
    value = STRONG + "**"
    assert spans(unit_of(f"**ID/PW: alice/`{value}`**", where)) == [(value, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_bold_preserves_closed_wrapper_in_phrase(unit_of, where):
    value = PHRASE + "**"
    assert spans(unit_of(f"**合言葉：「{value}」**", where)) == [(value, "low", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("stars", [4, 5, 6, 7, 8])
@pytest.mark.parametrize("wrapped", [False, True])
def test_masked_stars_do_not_open_bold(unit_of, where, stars, wrapped):
    new_value = f"**{STRONG}**" if wrapped else STRONG + "**"
    expected = STRONG if wrapped else new_value
    text = f"旧 PW: {'*' * stars} / 新 PW: {new_value}"
    unit = unit_of(text, where)
    assert spans(unit) == [(expected, "high", [PW])]
    assert [r.reason for r in label.scan(unit, LABELS)] == [Reason.MASKED, None]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("stars", [4, 5, 6, 7, 8])
def test_long_star_run_is_not_a_bold_tail(unit_of, where, stars):
    value = STRONG + "*" * stars
    assert spans(unit_of(f"**PW: {value}", where)) == [(value, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_bold_and_italic_keep_single_trailing_star(unit_of, where):
    assert spans(unit_of(f"***PW: {STRONG}***", where)) == [(STRONG + "*", "high", [PW])]


@pytest.mark.parametrize(
    "text,reason",
    [
        ("パスワード：別途お送りします", Reason.MENTION),
        ("パスワード：「別途」", Reason.MENTION),
        ("PW: 後ほど", Reason.MENTION),
        ("パスワード：8文字以上", Reason.FOLLOWED),
        ("パスワード：12 桁", Reason.FOLLOWED),
        ("PW は Slack で送ります", Reason.FOLLOWED),
        (f"PW は {STRONG} を使う", Reason.FOLLOWED),
        (f"パスワードは{STRONG}で、", Reason.FOLLOWED),
        (f"PW {STRONG} から", Reason.FOLLOWED),
        (f"PW {STRONG} 参照", Reason.FOLLOWED),
        ("パスワード：", Reason.NO_VALUE),
        ("パスワード：\nabc", Reason.NO_VALUE),
        ('password: ""', Reason.NO_VALUE),
        ("パスワード", Reason.NO_VALUE),
        ("パスワードの変更", Reason.NO_VALUE),
    ],
)
def test_extract_reasons(text, reason):
    assert reasons(text) == [reason]


def test_particles_only_after_ha_or_space():
    """区切り記号（`:` など）の後ろの値は、助詞が続いても捨てない。"""
    assert label_values(f"PW: {STRONG} で入れます") == [STRONG]
    assert label_values(f"パスワードは{STRONG}です") == [STRONG]


# ---------------------------------------------------------------------------
# 除外と確度（6.7）


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "text",
    [
        'var token = props.getProperty("App_Token");',
        "token = config.token;",
        "const token = getToken();",
        "token = os.getenv(TOKEN_NAME)",
        "password = get_password()",
        'var token = PropertiesService.getScriptProperties().getProperty("TOKEN");',
        "api_key = settings.get(API_KEY_NAME);",
        "token = getenv(TOKEN_NAME);",
        "token = settings.get(key);",
        'token = a.b().c("X");',
        'token = settings.get(key)["TOKEN"].read();',
        "password = credentials[:password]",
        'password = config["auth"]["password"];',
    ],
)
def test_code_expression_is_template(unit_of, where, text):
    unit = unit_of(text, where)
    assert hits(unit) == []
    assert [r.reason for r in label.scan(unit, LABELS)] == [Reason.TEMPLATE]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "template,value",
    [
        ('token = "{v}";', STRONG),
        ("PW: {v}", STRONG + ";"),
        ("PW: {v}", F.example("Pass(word){digit:1}")),
        ("PW: {v}", F.example("{upper:1}{lower:2}({lower:3})")),
        ("PW: {v}", F.example("{upper:1}{lower:2}({lower:3});")),
        ("PW: {v}", "user." + STRONG),
        ("PW: {v}", "db." + STRONG + "pw"),
        ("PW: {v}", "db.mypassword"),
        ("PW: {v}", "db.DBPASSWORD"),
    ],
)
def test_code_like_real_value_is_kept(unit_of, where, template, value):
    text = template.format(v=value)
    unit = unit_of(text, where)
    start = text.index(value)
    rule_id = SECRET if template.startswith("token") else PW
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit)] == [
        (start, start + len(value), "high", [rule_id])
    ]


@pytest.mark.parametrize(
    "value,reason",
    [
        ("****", Reason.MASKED),
        ("xxxx", Reason.MASKED),
        ("●●●", Reason.MASKED),
        ("＊＊＊＊", Reason.MASKED),
        ("-", Reason.MASKED),
        ("N/A", Reason.MASKED),
        ("<password>", Reason.TEMPLATE),
        ("{token}", Reason.TEMPLATE),
        ("{{ secrets.X }}", Reason.TEMPLATE),
        ("${PASSWORD}", Reason.TEMPLATE),
        ("%PASSWORD%", Reason.TEMPLATE),
        ("$API_KEY", Reason.TEMPLATE),
        ("your-api-key", Reason.TEMPLATE),
        ("YOUR_PASSWORD", Reason.TEMPLATE),
        ("os.environ['PASSWORD']", Reason.TEMPLATE),
        ('getenv("PASSWORD")', Reason.TEMPLATE),
        ("process.env.DB_PASSWORD", Reason.TEMPLATE),
        ("config.password", Reason.TEMPLATE),
        ("form.passWord", Reason.TEMPLATE),
        ("form.api_kEy", Reason.TEMPLATE),
        ("db.root_password", Reason.TEMPLATE),
        ("res.data.accessToken", Reason.TEMPLATE),
        ("user.DBPassword", Reason.TEMPLATE),
        ("Constants.API_SECRET;", Reason.TEMPLATE),
        ("var.passwordless", Reason.TEMPLATE),
        ("local.db_host1", Reason.TEMPLATE),
        ("module.db.endpoint1", Reason.TEMPLATE),
        ("data.aws_ssm_parameter.db.value", Reason.TEMPLATE),
        ("each.value", Reason.TEMPLATE),
        ("string", Reason.TEMPLATE),
        ("null", Reason.TEMPLATE),
        ("sk-xxxxxxxxxxxx", Reason.TEMPLATE),
        ("required", Reason.DESCRIPTIVE),
        ("Optional", Reason.DESCRIPTIVE),
        ("none", Reason.DESCRIPTIVE),
        ("hidden", Reason.DESCRIPTIVE),
        ("same", Reason.DESCRIPTIVE),
        ("alice@example.com", Reason.NOT_VALUE),
        ("/usr/local/bin", Reason.NOT_VALUE),
        ("~/.ssh/id_rsa", Reason.NOT_VALUE),
        ("C:\\Users\\alice", Reason.NOT_VALUE),
        ("2024-01-31", Reason.NOT_VALUE),
        ("2024/1/31", Reason.NOT_VALUE),
        ("12:30", Reason.NOT_VALUE),
        ("v1.2.3", Reason.NOT_VALUE),
        ("10.0.1", Reason.NOT_VALUE),
        ("abc", Reason.TOO_SHORT),
        ("73", Reason.TOO_SHORT),
        ("Ab1" * 1366, Reason.TOO_LONG),
    ],
)
def test_exclusions(value, reason):
    assert reasons(f"パスワード：{value}") == [reason]


def test_length_bounds():
    assert label_values("パスワード：" + "Ab1" * 1365 + "C") == ["Ab1" * 1365 + "C"]  # 4,096 文字
    assert reasons("パスワード：Ab1") == [Reason.TOO_SHORT]
    assert label_values("パスワード：Ab1x") == ["Ab1x"]


@pytest.mark.parametrize(
    "text,reason",
    [
        ("token: 12345678", Reason.SECRET_SHORT),
        ("トークン：Ab3456", Reason.SECRET_SHORT),
        ("API キー：1234567890", Reason.SECRET_SHORT),
        (f"token: {PIN}", Reason.TOO_SHORT),
        ("PW sakura", Reason.NOT_VALUE_LIKE),
        ("password is valid.", Reason.NOT_VALUE_LIKE),
        ("PW my_password_here", Reason.NOT_VALUE_LIKE),
        ("PW case-sensitive", Reason.NOT_VALUE_LIKE),
        ("PW report.pdf", Reason.NOT_VALUE_LIKE),
        ("PW 2024-01-31", Reason.NOT_VALUE),
        (f"DBPW: {WEAK}", Reason.GLUED_WEAK),
        ("合言葉：あ", Reason.TOO_SHORT),
        ("合言葉：" + "ぬ" * 21, Reason.TOO_LONG),
        ("合言葉：なし", Reason.MENTION),
        ("合言葉：●●●●", Reason.MASKED),
        (f"パスワード：{PHRASE}", Reason.MENTION),
        (f"合言葉は{PHRASE}", Reason.MENTION),
        (f"パスワード：https://example.com/{STRONG}", Reason.IN_URL),
    ],
)
def test_exclusion_reasons(text, reason):
    assert reasons(text) == [reason]


@pytest.mark.parametrize(
    "text,value,conf",
    [
        ("PW: password", "password", "low"),
        ("PW: changeme", "changeme", "low"),
        ("PW: admin", "admin", "low"),
        ("PIN: 1234", "1234", "low"),
        ("パスワード：Sakura2024", "Sakura2024", "high"),
        ("合言葉：" + "ぬ" * 2, "ぬ" * 2, "low"),
        ("合言葉：" + "ぬ" * 20, "ぬ" * 20, "low"),
        (f"合言葉：「{PHRASE}」", PHRASE, "low"),
        (f"合言葉：{PHRASE}。次の文", PHRASE, "low"),
        (f"合言葉：{PHRASE}）", PHRASE, "low"),
        (f"パスフレーズ：{PHRASE}", PHRASE, "low"),
        (f"秘密の質問の答え：{PHRASE}", PHRASE, "low"),
        (f"合言葉：{STRONG}", STRONG, "high"),
        (f"暗証番号：{PIN}", PIN, "low"),
        (f"【暗証番号】{PIN}", PIN, "low"),
        (f"Cookie: session={STRONG}", f"session={STRONG}", "low"),
    ],
)
def test_confidence(text, value, conf):
    assert [(h.value, h.confidence) for h in label.detect(text_unit(text), LABELS)] == [
        (value, conf)
    ]


@pytest.mark.parametrize(
    "template",
    [
        "合言葉：【{v}】",
        "合言葉：（{v}）",
        "合言葉：({v})",
        '合言葉："{v}"',
        "合言葉：'{v}'",
        "合言葉：`{v}`",
        "合言葉：**{v}**",
        "合言葉：『{v}』",
        "合言葉：[{v}]",
        "合言葉：「 {v} 」",
    ],
)
def test_phrase_wrappers(template):
    """日本語の値も、包む記号を外して中身だけを値にする。"""
    assert label_values(template.format(v=PHRASE)) == [PHRASE]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "head,reason",
    [
        ("合言葉：別途　", Reason.MENTION),
        ("合言葉：" + "ぬ" * 21 + " ", Reason.TOO_LONG),
        ("合言葉：パスフレーズ\n", Reason.DESCRIPTIVE),
    ],
)
def test_label_after_discarded_phrase(unit_of, where, head, reason):
    """日本語の候補を捨てたときは、ラベルの直後から探し直し、後ろのラベルの値を拾う。"""
    text = f"{head}PW: {STRONG}"
    unit = unit_of(text, where)
    results = label.scan(unit, LABELS)
    assert results[0].reason == reason
    assert [h.value for h in label.detect(unit, LABELS)] == [STRONG]
    start = text.index(STRONG)
    assert [(h.start, h.end, h.confidence) for h in hits(unit)] == [
        (start, start + len(STRONG), "high")
    ]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_label_after_phrase_mention(unit_of, where):
    """言及を含む日本語の候補が、後ろのラベルと値まで続いていても、後ろの値を拾う。"""
    value = "Abcdef" + "12!x"
    unit = unit_of(f"合言葉：別途連絡　PW: {value}", where)
    assert [r.reason for r in label.scan(unit, LABELS)] == [Reason.MENTION, None]
    assert [(h.value, h.confidence) for h in hits(unit)] == [(value, "high")]


# ---------------------------------------------------------------------------
# 値の形が決まっていない既知形式の規則へのひな形の除外（6.7）


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer YOUR_ACCESS_TOKEN",
        "Authorization: Bearer xxxxxxxxxxxx",
        "Authorization: Basic ************",
        "curl -u user:<password> https://example.com",
        "curl -u user:your_password https://example.com",
        "curl -u user:xxxxxxxx https://example.com",
        "mysql -u root -p********",
        "mysql -u root -pyour_password",
        "sshpass -p your-password ssh host",
        "sshpass -p '$SSHPASS' ssh host",
        # 4 文字未満の値（値でない短い文字）
        "mysql -u root -p;",
        "mysql -p: ",
        "sshpass -p : x",
        "curl -u a:b ",
        "curl -u a:Abc https://example.com",
    ],
)
def test_free_form_rules_skip_templates(text):
    assert known.detect(text_unit(text), RULES) == []


@pytest.mark.parametrize(
    "text,rule_id",
    [
        (f"Authorization: Bearer {STRONG}", "authorization-header"),
        (f"curl -u user:{STRONG} https://example.com", "curl-user"),
        (f"mysql -u root -p{STRONG}", "mysql-password"),
        (f"sshpass -p {STRONG} ssh host", "sshpass-password"),
    ],
)
def test_free_form_rules_still_detect(text, rule_id):
    found = known.detect(text_unit(text), RULES)
    assert [(h.value, h.rule.id) for h in found] == [(STRONG, rule_id)]


@pytest.mark.parametrize(
    "text,value,rule_id",
    [
        ("curl -u a:Abcd https://example.com", "Abcd", "curl-user"),
        ("mysql -u root -pAb1x", "Ab1x", "mysql-password"),
        ("sshpass -p Ab1x ssh host", "Ab1x", "sshpass-password"),
    ],
)
def test_free_form_rules_detect_four_chars(text, value, rule_id):
    """値の形が決まっていない規則の、長さの下限（4 文字）ちょうどの値は拾う。"""
    found = known.detect(text_unit(text), RULES)
    assert [(h.value, h.rule.id) for h in found] == [(value, rule_id)]


# ---------------------------------------------------------------------------
# AWS の ARN（6.2、6.7）

ARN = "arn:aws:secretsmanager:ap-northeast-1:123456789012:secret:"
SSM_ARN = "arn:aws:ssm:ap-northeast-1:123456789012:parameter/prod/db/password"


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "text",
    [
        ARN + "app-AbCdEf",
        f"DB_SECRET={ARN}app-AbCdEf",
        f"secret_arn:{ARN}app-AbCdEf",
        f"db_password = {SSM_ARN}",
        # 名前とキーがラベルの形をしている
        f'"valueFrom": "{ARN}prod/db/password-Xy12Zw:password::"',
        ARN + "app/token:value1234::",
        ARN + "<secret-name>:password:AWSCURRENT:",
        ARN + "%s/$ENV:password:AWSCURRENT:",
        # ID と値の形に読める
        f"ID/PW: {ARN}prod/db1-Xy12Zw",
        f"ID/PW: `{ARN}prod/db1-Xy12Zw`",
        "ID/PW: arn:aws:ssm:ap-northeast-1:123456789012:parameter/prod/db1",
        # パーティション・リージョン・アカウントの、ほかの値と、変数・ひな形
        "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:app-AbCdEf",
        "arn:${AWS::Partition}:secretsmanager:${AWS::Region}:${AWS::AccountId}:secret:app-AbCdEf",
        "arn:aws:secretsmanager:${cfg:secret:region}:{{ account }}:secret:app-AbCdEf",
        "arn:aws:secretsmanager:${opt:region, 'us-east-1'}:123456789012:secret:app-AbCdEf",
        "arn:%s:secretsmanager:%s:%s:secret:app-AbCdEf",
        "arn:aws:secretsmanager:{region}:*:secret:{env}/app/token:value1234::",
        "arn:aws:secretsmanager:*:*:secret:${var.env}/app/token:value1234::",
        "https://example.test/?arn=arn:aws:secretsmanager:<region>:<account-id>:secret:app-AbCdEf",
    ],
)
def test_arn_is_not_value(unit_of, where, text):
    assert hits(unit_of(text, where)) == []


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "template,rule",
    [
        (ARN + "app-AbCdEf password={v}", PW),
        (ARN + "app-Secret password: {v}", PW),
        (ARN + "app-AbCdEf<br>password: {v}", PW),
        (ARN + "app-AbCdEf<div>password: {v}</div>", PW),
        (ARN + 'app-AbCdEf{"user":"admin","password":"{v}"}', PW),
        (ARN + "app-AbCdEf{ password: {v} }", PW),
        ('{"arn":"' + ARN + 'app-AbCdEf","password":"{v}"}', PW),
        ("Variables={DB_SECRET=" + ARN + "app-AbCdEf,DB_PASSWORD={v}}", PW),
        ("PARAM_PASSWORD=" + SSM_ARN + ",API_TOKEN={v}", SECRET),
        (SSM_ARN + ": {v}", PW),
        ('{"arn":"' + ARN + 'app-${Env}","password":"{v}"}', PW),
        # ARN の形をしていない
        ("service:secretsmanager:prod:secret: {v}", SECRET),
        ("warn:aws:secretsmanager:prod:secret: {v}", SECRET),
    ],
)
def test_value_next_to_arn_is_kept(unit_of, where, template, rule):
    unit = unit_of(template.replace("{v}", STRONG), where)
    assert spans(unit) == [(STRONG, "high", [rule])]


def test_long_value_after_arn_is_kept():
    """ARN と続きの代入を合わせると値の長さの上限を超えても、続きの値を拾う。"""
    value = F.mixed(4000)
    assert label_values(f"DB_SECRET={ARN}app-AbCdEf,API_TOKEN={value}") == [value]


# ---------------------------------------------------------------------------
# URL の範囲と、URL の中のラベル（6.4）


@pytest.mark.parametrize(
    "text,expected",
    [
        ("見て https://example.com/a.", ["https://example.com/a"]),
        ("https://example.com/a, 次", ["https://example.com/a"]),
        ("https://example.com/a;", ["https://example.com/a"]),
        ("[リンク](https://example.com/?pwd=abc)", ["https://example.com/?pwd=abc"]),
        ("https://example.com/a_(b)", ["https://example.com/a_(b)"]),
        ("(https://example.com/a_(b))", ["https://example.com/a_(b)"]),
        ("URLはhttps://example.com/aです", ["https://example.com/a"]),
        ('"https://example.com/a"', ["https://example.com/a"]),
        ("'https://example.com/a'", ["https://example.com/a"]),
        ("`https://example.com/a`", ["https://example.com/a"]),
        ("<https://example.com/a>", ["https://example.com/a"]),
        ("ＵＲＬ：ｈｔｔｐｓ://example.com/a　次", ["ｈｔｔｐｓ://example.com/a"]),
        ("postgres://user:pw@db/app のように", ["postgres://user:pw@db/app"]),
        ("a https://x.example/?a=1&amp;b=2 b", ["https://x.example/?a=1&amp;b=2"]),
        ("https://a.example/ https://b.example/", ["https://a.example/", "https://b.example/"]),
        ("://only と 1://x", []),
        # Markdown の太字で囲んだ URL は、閉じの `**` を含めない
        ("**https://example.com/?t=abcd** 次", ["https://example.com/?t=abcd"]),
        ("**https://example.com/a**。", ["https://example.com/a"]),
        ("**https://example.com/a**.", ["https://example.com/a"]),
        ("https://example.com/?t=ab** 次", ["https://example.com/?t=ab**"]),
        ("*https://example.com/a** 次", ["https://example.com/a**"]),
    ],
)
def test_url_spans(text, expected):
    norm = text_unit(text).norm
    assert [text[s:e] for s, e in url_spans(norm)] == expected


@pytest.mark.parametrize(
    "text",
    [
        f"https://example.com/login?password={STRONG}&pw={STRONG2}",
        f"URL: https://example.com/?token={STRONG}",
        f"[ログイン](https://example.com/?pw={STRONG})",
        f"https://user:{STRONG}@example.com/",
    ],
)
def test_no_label_inside_url(text):
    assert label.scan(text_unit(text), LABELS) == []
    assert hits(text_unit(text)) == []


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "text",
    [
        "例: postgres://user:<password>@localhost/db",
        "https://user:<password>@example.com/",
        "https://user:<PW>@example.com/ と書く",
        "postgres://user:<your-password>@localhost/db",
    ],
)
def test_no_label_in_template_right_after_url(unit_of, where, text):
    """URL の直後に続く `<…>` は URL の中のひな形とみなし、括弧で囲んだラベルと読まない。"""
    unit = unit_of(text, where)
    assert label.scan(unit, LABELS) == []
    assert hits(unit) == []


@pytest.mark.parametrize(
    "text",
    [
        "https://example.com/ <PW>{v}",
        "URL: https://example.com/login\n<PW>{v}",
        "<PW>{v} https://example.com/",
        "https://example.com/ を開き <PW>: {v}",
    ],
)
def test_bracket_label_not_after_url(text):
    """URL に続かない `<PW>` は、括弧で囲んだラベルとして読む。"""
    assert label_values(text.format(v=STRONG)) == [STRONG]


@pytest.mark.parametrize("where", ["text", "csv"])
def test_known_inside_url(unit_of, where):
    webhook = F.slack_webhook()
    text = f"通知の token: {webhook.text} を使う。PW: {STRONG}"
    unit = unit_of(text, where)
    assert [r.reason for r in label.scan(unit, LABELS)] == [Reason.IN_URL, None]
    assert spans(unit) == [
        (webhook.value, "high", ["slack-webhook-url"]),
        (STRONG, "high", [PW]),
    ]


# ---------------------------------------------------------------------------
# ラベルと既知形式の重なりのまとめ方（6.8）


def test_same_position_keeps_known_rule():
    token = F.github()
    found = hits(text_unit(f"token: {token.value}"))
    assert [(h.value, h.confidence, h.rule_ids, h.rule.id) for h in found] == [
        (token.value, "high", ["github-token", SECRET], "github-token")
    ]


@pytest.mark.parametrize("template,label_id", [("PW: {v}", PW), ("token: {v}", SECRET)])
def test_same_position_takes_higher_confidence_and_known_rule(template, label_id):
    """確度は高い方（ラベルの「高」）を採り、表示には既知形式の規則を使う。根拠はすべて残す。"""
    jwt = F.jwt()  # 既知形式の確度は「中」
    found = hits(text_unit(template.format(v=jwt.value)))
    assert [(h.value, h.confidence, h.rule_ids, h.rule.id) for h in found] == [
        (jwt.value, "high", ["jwt", label_id], "jwt")
    ]


def test_contained_known_value_merges_into_label_value():
    token = F.github()
    value = f"{token.value},{STRONG}"
    found = hits(text_unit(f"PW: {value}"))
    assert [(h.value, h.rule_ids) for h in found] == [(value, [PW, "github-token"])]


# ---------------------------------------------------------------------------
# CLI


def test_cli_reports_label_values(tmp_path, scan):
    (tmp_path / "notes.md").write_text(
        f"# 手順\n\nログイン情報\nID：alice　PW：{STRONG}\n合言葉：{PHRASE}\n"
        "パスワードは別途お送りします\n",
        encoding="utf-8",
    )
    with open(tmp_path / "list.csv", "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows([["サービス", "メモ"], ["db", f"DB_PASSWORD={STRONG2}"]])
    run = scan("notes.md", "list.csv")
    assert run.code == 1
    doc = run.findings
    got = sorted(
        (f["confidence"], f["name"], f["rule_ids"], f["masked_value"]) for f in doc["findings"]
    )
    assert got == [
        ("high", "パスワード（ラベル）", [PW], "•••（14 文字・英大／英小／数字）"),
        (
            "high",
            "パスワード（ラベル）",
            [PW, "proximity-password"],
            "•••（12 文字・英大／英小／数字）",
        ),
        ("low", "パスワード（ラベル）", [PW], "•••（6 文字・日本語など）"),
    ]
    kinds = {f["kind"] for f in doc["findings"]}
    assert kinds == {"ラベルと値"}
    raw = json.dumps(doc, ensure_ascii=False)
    for value in (STRONG, STRONG2, PHRASE):
        assert value not in raw and value not in run.report
    assert "PW：•••（12 文字・英大／英小／数字）" in run.report


def test_cli_label_in_path(tmp_path, scan):
    (tmp_path / f"memo-PW={STRONG}.txt").write_text("本文\n", encoding="utf-8")
    run = scan(".")
    (finding,) = run.findings["findings"]
    assert finding["rule_ids"] == [PW]
    assert finding["locations"][0]["kind"] == "path"
    assert STRONG not in run.stdout + run.stderr + run.report


# 直後の包みと JSON の文字列の中の JSON
IMMEDIATE_POSITIVES = [
    ("パスワード「{v}」で入れます", STRONG, "medium", PW),
    ("初期パスワード（{v}）を入力", STRONG, "medium", PW),
    ("パスワード({v})", STRONG, "medium", PW),
]
ESCAPED_POSITIVES = [
    ('{{\\"password\\":\\"{v}\\"}}', STRONG, "high", PW),
    ('\\"api_key\\": \\"{v}\\"', STRONG, "high", SECRET),
    (
        "{{" + "\\" * 3 + '"password' + "\\" * 3 + '":' + "\\" * 3 + '"{v}' + "\\" * 3 + '"}}',
        STRONG,
        "high",
        PW,
    ),
    ('\\"password\\":\\"{v}\\"', STRONG + "\\" * 3 + '"' + STRONG2, "high", PW),
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,value,conf,rule_id", IMMEDIATE_POSITIVES + ESCAPED_POSITIVES)
def test_structure_label_forms(unit_of, where, template, value, conf, rule_id):
    text = template.format(v=value)
    found = label.detect(unit_of(text, where), LABELS)
    start = text.index(value)
    assert [(h.start, h.end, h.confidence, h.rule_ids) for h in found] == [
        (start, start + len(value), conf, [rule_id])
    ]


@pytest.mark.parametrize(
    "text",
    [
        "パスワード（必須）",
        "パスワード（8文字以上）",
        "パスワード（PW）",
        "password(name1)",
        f"password({STRONG})",
        f"DBPW「{STRONG}」",
        f"パス「{STRONG}」",
        f"パスワード「{STRONG} {STRONG2}」",
        f"パスワード「{STRONG}",
        "パスワード「https://example.com/abc12345」",
    ],
)
def test_immediate_wrapper_negative(text):
    assert label_values(text) == []


@pytest.mark.parametrize(
    "opening,closing",
    [("『", "』"), ("【", "】"), ('"', '"'), ("'", "'"), ("`", "`"), ("（", "）")],
)
@pytest.mark.parametrize("value,conf", [(STRONG, "medium"), (WEAK, "low")])
def test_immediate_wrapper_variations(opening, closing, value, conf):
    assert [
        (h.value, h.confidence)
        for h in label.detect(text_unit(f"パスワード{opening}{value}{closing}"), LABELS)
    ] == [(value, conf)]


def test_immediate_note_still_uses_separator():
    assert spans(text_unit(f"パスワード（半角）：{STRONG}")) == [(STRONG, "high", [PW])]


@pytest.mark.parametrize("count", [1, 2, 3, 7])
@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("word,conf", [("password", "high"), ("Cookie", "low")])
def test_escaped_quotes_match_plain_confidence(count, quote, word, conf):
    wrapper = "\\" * count + quote
    text = f"{wrapper}{word}{wrapper}: {wrapper}{STRONG}{wrapper}"
    assert [(h.value, h.confidence) for h in label.detect(text_unit(text), LABELS)] == [
        (STRONG, conf)
    ]


def test_unclosed_escaped_quote_matches_plain_quote():
    assert label_values('password: \\"' + STRONG) == [STRONG]


@pytest.mark.parametrize("template,value,conf,rule_id", IMMEDIATE_POSITIVES + ESCAPED_POSITIVES)
def test_new_label_forms_findings_json(tmp_path, scan, template, value, conf, rule_id):
    (tmp_path / "a.txt").write_text(template.format(v=value), encoding="utf-8")
    (finding,) = scan("a.txt").findings["findings"]
    assert (finding["length"], finding["confidence"], finding["rule_ids"]) == (
        len(value),
        conf,
        [rule_id],
    )


@pytest.mark.parametrize("word", ["password", "api_key", "Cookie"])
@pytest.mark.parametrize(
    "value", [STRONG, WEAK, "****", "<password>", "${PASSWORD}", "required", "2026-11-15", "別途"]
)
@pytest.mark.parametrize("count", [1, 3])
def test_escaped_values_use_same_exclusions_as_plain(word, value, count):
    wrapper = "\\" * count + '"'
    plain = label.detect(text_unit(f'"{word}": "{value}"'), LABELS)
    escaped = label.detect(
        text_unit(f"{wrapper}{word}{wrapper}: {wrapper}{value}{wrapper}"), LABELS
    )
    assert [(h.value, h.confidence, h.rule_ids) for h in escaped] == [
        (h.value, h.confidence, h.rule_ids) for h in plain
    ]
