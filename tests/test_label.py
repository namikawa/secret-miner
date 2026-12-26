"""ラベルと値の検出器（6.2・6.3・6.7・6.8）。

正例と負例は、テキストの中と CSV の欄の中の両方で確かめる。値は試験の実行時に作る。
"""

from __future__ import annotations

import csv
import json
import random
from dataclasses import replace

import pytest
from fakes import DIGITS, LOWER, UPPER, FakeFactory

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
# 数字の無い値
LETTERS = FakeFactory(32).mixed(10, (UPPER, LOWER))
# 括弧を含む値
BRACKET = f"{STRONG[:4]}){STRONG[4:]}"
BRACKETS = f"{STRONG[:4]}({STRONG[4:8]}){STRONG[8:]}"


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
# ラベルが続く形と、入れ物の中のラベル（6.2）

# 書き方、値を持つラベルの語、確度、規則の ID
LONG_NAME = "AWS_RDS_PRODUCTION_DATABASE_READ_REPLICA_PASSWORD"
FOLLOWING = [
    # 値の候補が、別のラベルと区切り記号で始まる
    ("Access Token Secret: {v}", "Secret", "high", SECRET),
    ("ACCESS TOKEN SECRET={v}", "SECRET", "high", SECRET),
    ("Bearer Token: {v}", "Token", "high", SECRET),
    ("Secret API Key: {v}", "API Key", "high", SECRET),
    ("パスワード Password: {v}", "Password", "high", PW),
    ("パスワード Passwordは{v}", "Password", "high", PW),
    ("パスワード PW：{v}", "PW", "high", PW),
    ("パスワード\tPassword: {v}", "Password", "high", PW),
    ("【パスワード】PW：{v}", "PW", "high", PW),
    ("認証情報: password={v}", "password", "high", PW),
    ("認証情報: password = {v}", "password", "high", PW),
    ("認証情報: token=password={v}", "password", "high", PW),
    ("credentials: token: {v}", "token", "high", SECRET),
    ("資格情報: DB1-PW= {v}", "PW", "high", PW),
    ("資格情報: dbPw= {v}", "Pw", "high", PW),
    ("資格情報: Client-Secret: {v}", "Client-Secret", "high", SECRET),
    ("資格情報: __password__: {v}", "password", "high", PW),
    ("**資格情報：**    password={v}", "password", "high", PW),
    # 2 つのラベルを、まとめて囲む
    ('"Twitter Access Token Secret"："{v}"', "Secret", "high", SECRET),
    ("**`Access Token Secret`**：{v}", "Secret", "high", SECRET),
    ("【認証情報 PW】：{v}", "PW", "high", PW),
    ("【資格情報：Password】：{v}", "Password", "high", PW),
    # 値の候補がラベルの語だけで、空白の後ろに値が続く
    ("API Key Secret {v}", "Secret", "medium", SECRET),
    ("Secret API Key {v}", "API Key", "medium", SECRET),
    ("**API Key Secret** {v}", "Secret", "medium", SECRET),
    ("| Access Token Secret | {v} |", "Secret", "high", SECRET),
    ("| **Access Token Secret** | {v} |", "Secret", "high", SECRET),
    ('"token": "Bearer {v}"', "Bearer", "medium", SECRET),
    ("資格情報：PW {v}", "PW", "medium", PW),
    ("資格情報: PW（本番）：{v}", "PW", "high", PW),
    # 後ろのラベルだけが、包みの中にある
    ("Access Token `Secret`: {v}", "Secret", "high", SECRET),
    ("資格情報: [PW] = {v}", "PW", "high", PW),
    ("初期パスワード: 【パスワード】 {v}", "パスワード", "high", PW),
    ("資格情報：「パスワード」は{v}", "パスワード", "high", PW),
    ('PW "token" {v}', "token", "medium", SECRET),
]
# 値をほかの記号で包むと結果が変わる形（変形の試験では、包む変形を使わない）
FOLLOWING_QUOTED = [
    # 候補の中に、ラベルの語で終わる名前と値がある（値を「」で包むと、前の値も残る）
    ("資格情報: DB_PASSWORD={v}", "PASSWORD", "high", PW),
    ("資格情報: prodDbPassword={v}", "Password", "high", PW),
    ("資格情報: spring.datasource.password={v}", "password", "high", PW),
    (f"資格情報: {LONG_NAME}={{v}}", "PASSWORD", "high", PW),
    # 候補か、後ろのラベルの値が、包みの中にある
    ("資格情報「password={v}」", "password", "high", PW),
    ("資格情報（DB_PASSWORD={v}）", "PASSWORD", "high", PW),
    ("資格情報: password='{v}'", "password", "high", PW),
    ("資格情報: token=password=「{v}」", "password", "high", PW),
    ("'secret' => ['password' => '{v}']", "password", "high", PW),
    ("資格情報: `password={v}`,`host=db01`", "password", "high", PW),
    ('資格情報: "password" = "{v}"', "password", "high", PW),
    ("資格情報: `PW:` {v}", "PW", "high", PW),
    ('{"secret":"password={v}","host":"db01"}', "password", "high", PW),
    ('{"secret":"password={v}","host":"${DB_HOST}"}', "password", "high", PW),
    ('{"secret":"password: {v}","host":"${DB_HOST}"}', "password", "high", PW),
    ('{"secret":"password=\\"{v}\\""}', "password", "high", PW),
    ('{"token":"Bearer {v}","user":"alice","id":1}', "Bearer", "medium", SECRET),
    ('{"m":"{\\"token\\":\\"Bearer {v}\\",\\"id\\":1}"}', "Bearer", "medium", SECRET),
    ('{"m":"{\\"secret\\":\\"password={v}\\",\\"id\\":\\"1\\"}"}', "password", "high", PW),
]
CONTAINERS = [
    ('{"credentials":{"password":"{v}"}}', "password", "high", PW),
    ('{"credentials": {"password": "{v}"}}', "password", "high", PW),
    ('{"credentials":{"user":"alice","password":"{v}"}}', "password", "high", PW),
    ('{"credentials":[{"password":"{v}"}]}', "password", "high", PW),
    ('{"credentials": [ {"password": "{v}"} ]}', "password", "high", PW),
    ('{"credentials":{"token":{"password":"{v}"}}}', "password", "high", PW),
    ('{"Credentials":{"Id":"x","SecretAccessKey":"{v}"}}', "SecretAccessKey", "high", SECRET),
    ('{"m":"{\\"credentials\\":{\\"password\\":\\"{v}\\"}}"}', "password", "high", PW),
    ('credentials = {"password"=>"{v}"}', "password", "high", PW),
    ("credentials: {password: {v}}", "password", "high", PW),
    ('credentials: {password:\t"{v}"}', "password", "high", PW),
    ("credentials:{user:'alice',password:'{v}'}", "password", "high", PW),
    ("const credentials={password:`{v}`};", "password", "high", PW),
    ("credentials: {password:「{v}」}", "password", "high", PW),
    ('credentials = {password = "{v}", user = "alice"}', "password", "high", PW),
    ("credentials={password={v}}", "password", "high", PW),
]

QUOTED_LABELS = [
    ('{"note":"PW {v}","host":"db01"}', STRONG, "medium", PW),
    ('{"note":"PW: {v}","host":"db01"}', STRONG, "high", PW),
    ('{"note":"PWは{v}","host":"db01"}', STRONG, "high", PW),
    ('{"note":"PW is {v}","host":"db01"}', STRONG, "medium", PW),
    ('{"note":"ID/PW: alice/{v}","host":"db01"}', STRONG, "high", PW),
    ('{"note":"ID/PW: alice {v}","host":"db01"}', STRONG, "high", PW),
    ('{"note":"合言葉：{v}","host":"db01"}', PHRASE, "low", PW),
    ('headers.set("Authorization", "Bearer {v}");', STRONG, "medium", SECRET),
    ('{"msg":"Token refreshed","access_token":"{v}"}', F.mixed(40), "high", SECRET),
    ('{"Token type":"Bearer","access_token":"{v}"}', F.mixed(40), "high", SECRET),
    (r'{"m":"{\"note\":\"PW {v}\",\"host\":\"db01\"}"}', STRONG, "medium", PW),
    ("""書き方'注記 it's "db01" PW {v}';""", STRONG, "medium", PW),
    ("`PW {v}`,`host=db01`", STRONG, "medium", PW),
    ('{"note":"PW\t{v}","host":"db01"}', STRONG, "high", PW),
    ('"PW {v}",memo', STRONG, "medium", PW),
    ('f("PW {v}"),x', STRONG, "medium", PW),
    ('{"note":"PW {v}"},{"id":1}', STRONG, "medium", PW),
    ('["PW {v}"],["x"]', STRONG, "medium", PW),
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,value,conf,rule_id", QUOTED_LABELS)
def test_label_and_value_in_quote(unit_of, where, template, value, conf, rule_id):
    text = template.replace("{v}", value)
    unit = unit_of(text, where)
    start = text.index(value)
    found = [(h.start, h.end, h.confidence, h.rule_ids) for h in label.detect(unit, LABELS)]
    assert found == [(start, start + len(value), conf, [rule_id])]


WITH_LESS_THAN = STRONG[:2] + "<cd" + STRONG[2:]
WRAPPED_POSITIVES = [
    ('{"password":"{v}"}', STRONG[:2] + r"\"" + STRONG[2:], "high", PW),
    ('{"password":"{v}"}', WITH_LESS_THAN, "high", PW),
    ('{"password":"{v}"}', STRONG + "<cd" + STRONG2, "high", PW),
    ("PW: `{v}`", WITH_LESS_THAN, "high", PW),
    ("PW: 「{v}」", WITH_LESS_THAN, "high", PW),
    ("PW: 『{v}』", WITH_LESS_THAN, "high", PW),
    ("PW: **{v}**", STRONG[:2] + "*" + STRONG[2:], "high", PW),
    ("PW: '{v}'", STRONG[:2] + "\\" * 3 + "'" + STRONG[2:], "high", PW),
    ("PW: `{v}`", STRONG[:2] + r"\`" + STRONG[2:], "high", PW),
    ('{"password":"{v}","host":"db01"}', WITH_LESS_THAN + "\\\\", "high", PW),
    ("PW: ({v})", WITH_LESS_THAN, "high", PW),
    ("PW: [{v}]", WITH_LESS_THAN, "high", PW),
    ("PW: 【{v}】", WITH_LESS_THAN, "high", PW),
    (r'{"m":"{\"password\":\"{v}\",\"host\":\"db01\"}"}', WITH_LESS_THAN, "high", PW),
    (
        r'{"m":"{\"password\":\"{v}\",\"host\":\"db01\"}"}',
        STRONG[:2] + r'<cd\\"' + STRONG[2:],
        "high",
        PW,
    ),
]
SPACED_LABEL_POSITIVES = [
    ("PW {v}", "d" + STRONG, "medium", PW),
    ("PASS {v}", "word" + STRONG, "medium", PW),
    ("Pass {v}", "code" + STRONG, "medium", PW),
    ("Secret {v}", "key" + STRONG, "medium", SECRET),
    ("P W {v}", "d" + STRONG, "medium", PW),
    ('{"note":"PW {v}","host":"db01"}', "d" + STRONG, "medium", PW),
    (r'{"m":"{\"note\":\"PW {v}\",\"host\":\"db01\"}"}', "d" + STRONG, "medium", PW),
]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,value,conf,rule_id", WRAPPED_POSITIVES + SPACED_LABEL_POSITIVES)
def test_wrapped_value_or_shorter_label(unit_of, where, template, value, conf, rule_id):
    text = template.replace("{v}", value)
    (hit,) = label.detect(unit_of(text, where), LABELS)
    start = text.index(value)
    assert (hit.start, hit.end, hit.confidence, hit.rule_ids) == (
        start,
        start + len(value),
        conf,
        [rule_id],
    )


@pytest.mark.parametrize("space", ["\u3000", "\u00a0"], ids=["fullwidth", "nbsp"])
def test_shorter_label_with_non_ascii_space(space):
    value = "d" + STRONG
    assert label_values(f"PW{space}{value}") == [value]


@pytest.mark.parametrize(
    "template", ["PWD {v}", "Pass word: {v}", "Secret key: {v}", "パス ワード: {v}"]
)
def test_spaced_label_keeps_longer_match(template):
    text = template.format(v=STRONG)
    (result,) = label.scan(text_unit(text), LABELS)
    assert text[: result.end] == template.removesuffix("{v}").rstrip(": ")
    assert result.hit is not None and result.hit.value == STRONG


@pytest.mark.parametrize("text", ["PW details", "Pass wording", "Secret keys"])
def test_shorter_label_does_not_pick_up_prose(text):
    assert label_values(text) == []


@pytest.mark.parametrize(
    "template",
    [
        pytest.param("PW DB_PASSWORD {v}", id="identifier"),
        pytest.param("PW docs,token={v}", id="comma"),
        pytest.param("PW docs,token= {v}", id="comma-with-space"),
        pytest.param("PW dev/pass:{v}を使う", id="slash"),
        pytest.param("token: PW dev/pass:{v}を使う", id="slash-after-label"),
        pytest.param(f"PW d{STRONG2},token {{v}}", id="space-after-token"),
        pytest.param("PW docs：{v}、token：{v}", id="fullwidth-delimiters"),
        pytest.param('{"Secret keys":{"host":"${DB_HOST}","api_key":"{v}"}}', id="nested-json"),
        pytest.param('{"PW date":null,"password":"{v}"}', id="json-null"),
        pytest.param(
            '{"PW date":"2026-12-01","password":"{v}","blob":"{long}"}', id="json-long-blob"
        ),
    ],
)
def test_shorter_label_preserves_following_label(template):
    text = template.replace("{v}", STRONG)
    if "{long}" in text:
        text = text.replace("{long}", FakeFactory(34).chars("alnum", 4200))
    assert label_values(text) == [STRONG]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("PW dev/prod", id="path"),
        pytest.param(f"PW d{STRONG[:4]}/{STRONG[4:]}", id="slash-in-value"),
        pytest.param(f"PW docs：{STRONG}", id="fullwidth-colon"),
        pytest.param(f"PW docs({STRONG})", id="parentheses"),
        pytest.param(f'{{"Secret keys":"{STRONG}"}}', id="json-key"),
    ],
)
def test_shorter_label_rejects_value_with_separator(text):
    assert label_values(text) == []


@pytest.mark.parametrize(
    "template",
    [
        pytest.param('PW: "{v} tail"', id="space-before-close"),
        pytest.param('PW: "{v}注記"', id="japanese-before-close"),
        pytest.param('PW: "{v}', id="missing-close"),
        pytest.param(r"PW: \"{v}", id="missing-escaped-close"),
        pytest.param("PW: {v}", id="no-wrapper"),
    ],
)
def test_value_without_contiguous_wrapper_keeps_cut(template):
    assert label_values(template.format(v=STRONG + "<cd34")) == [STRONG]


@pytest.mark.parametrize(
    "text", ['PW: "***<redacted>***"', r"PW: \"***<redacted>***\""], ids=["plain", "escaped"]
)
def test_wrapped_value_remains_masked_before_cut(text):
    assert reasons(text) == [Reason.MASKED]
    assert label_values(text) == []


@pytest.mark.parametrize(
    "template",
    [
        pytest.param('credentials: "user=alice;password={v}"', id="semicolon"),
        pytest.param(
            '{"接続文字列":"Server=db01;Uid=sa;Pwd={v};Database=app"}', id="connection-string"
        ),
        pytest.param('password: "/reset?user=alice&password={v}"', id="query"),
        pytest.param('{"password":"${PW}&token={v}"}', id="variable-before-query"),
        pytest.param('{"password":"<name>&amp;token={v}"}', id="html-entity"),
        pytest.param(r'credentials: "user=alice\&password={v}"', id="backslash-before-query"),
        pytest.param("認証情報: 【ID=alice;PW={v}】", id="bracket"),
        pytest.param("認証情報: `user=alice&token={v}`", id="backtick"),
        pytest.param(r'{"m":"{\"credentials\":\"user=alice;password={v}\"}"}', id="escaped-query"),
        pytest.param('{"credentials":"ID:alice<br>PW:{v}"}', id="tag-before-label"),
        pytest.param('{"password":"{v}<br>"}', id="opening-tag"),
        pytest.param("PW: 「{v}</b>」", id="closing-tag"),
        pytest.param(r'{"m":"{\"password\":\"{v}<br/>\"}"}', id="escaped-self-closing-tag"),
        pytest.param(r'{"credentials":"user=\"alice\",password=\"{v}\""}', id="quoted-assignment"),
        pytest.param(r'{"credentials":"user=\"${USER}\",password=\"{v}\""}', id="quoted-variable"),
        pytest.param(r'credentials: "user:\"alice\",password:\"{v}\""', id="quoted-colon"),
        pytest.param(
            r'{"secret":"prod:{\"password\":\"{v}\",\"host\":\"${HOST}\"}"}',
            id="quoted-nested-object",
        ),
        pytest.param(r'{"credentials":"[\"user=${USER}\",\"password={v}\"]"}', id="quoted-array"),
        pytest.param(r'{"m":"{\"PW\":\"<br>Ab<cd,token={v}\"}"}', id="tag-in-escaped-wrapper"),
        pytest.param('PW: "{v}<x-' + "a" * 64 + '>"', id="long-tag"),
    ],
)
def test_value_in_wrapped_composite_keeps_its_span(template):
    text = template.replace("{v}", STRONG)
    start = text.index(STRONG)
    found = [hit for hit in hits(text_unit(text)) if STRONG in hit.value]
    assert [(hit.start, hit.end, hit.value) for hit in found] == [
        (start, start + len(STRONG), STRONG)
    ]


@pytest.mark.parametrize(
    "content",
    [
        f"PW {STRONG}",
        f"PW: {LETTERS}",
        f"PW {LETTERS}",
        "PW db.ini",
        "PW ********",
        "PW ●●●●●●",
        "PW ${X}",
        pytest.param(f'合言葉：{PHRASE[:3]}"a{PHRASE[3:]}', id="already-open"),
    ],
)
def test_quoted_label_matches_content_alone(content):
    prefix = '{"note":"'
    wrapped = text_unit(prefix + content + '","host":"db01"}')
    standalone = label.detect(text_unit(content), LABELS)
    found = label.detect(wrapped, LABELS)
    assert [(h.start - len(prefix), h.end - len(prefix), h.confidence) for h in found] == [
        (h.start, h.end, h.confidence) for h in standalone
    ]


@pytest.mark.parametrize(
    "head,reason",
    [
        ('"msg":"Token refreshed"', Reason.NOT_VALUE_LIKE),
        ('"msg":"PW ********"', Reason.MASKED),
        ('"msg":"PW ${X}"', Reason.TEMPLATE),
        ('"Token type":"Bearer"', Reason.NOT_VALUE_LIKE),
        ('"Password is type":"numeric"', Reason.NOT_VALUE_LIKE),
    ],
)
def test_label_after_rejected_candidate_in_json(head, reason):
    value = FakeFactory(33).mixed(40)
    text = f'{{{head},"access_token":"{value}"}}'
    first, *rest, last = label.scan(text_unit(text), LABELS)
    assert first.reason is reason
    assert all(r.hit is None for r in rest)
    assert last.hit is not None
    assert (last.hit.value, last.hit.start, last.hit.confidence, last.hit.rule_ids) == (
        value,
        text.index(value),
        "high",
        [SECRET],
    )


@pytest.mark.parametrize(
    "template,value",
    [
        ("PW {v}", STRONG[:4] + '"' + STRONG[4:]),
        ('"PW {v}",memo', STRONG[:4] + '"' + STRONG[4:]),
        ("PW {v}", STRONG[:4] + '",' + STRONG[4:]),
        ('{"note":"PW {v}","host":"db01"}', STRONG[:4] + r"\"" + STRONG[4:]),
        ('"PW {v}",memo', STRONG[:4] + '""' + STRONG[4:]),
        ('"PW {v}",memo', STRONG[:4] + '"",' + STRONG[4:]),
        ('{"note":"PW {v}","host":"db01"}', STRONG[:4] + r"\"," + STRONG[4:]),
        ('{"note":"PW {v}","host":"db01"}', "it's" + STRONG),
        ('"PW {v}"です', STRONG[:4] + '"' + STRONG[4:]),
        ('"PW {v}" memo', STRONG[:4] + '"' + STRONG[4:]),
        ('"PW {v}"', STRONG[:4] + '"' + STRONG[4:]),
        ('"PW {v}"\n', STRONG[:4] + '"' + STRONG[4:]),
        ('{"note":"PW {v}","host":"db01"}', "k='a',m='b'," + STRONG),
    ],
    ids=[
        "bare",
        "inside",
        "bare-comma",
        "escaped",
        "doubled",
        "doubled-comma",
        "escaped-comma",
        "apostrophe",
        "before-japanese",
        "before-space",
        "end-of-text",
        "before-newline",
        "nested-quotes",
    ],
)
def test_quote_inside_label_value(template, value):
    text = template.replace("{v}", value)
    (hit,) = label.detect(text_unit(text), LABELS)
    assert (hit.start, hit.end, hit.confidence, hit.rule_ids) == (
        text.index(value),
        text.index(value) + len(value),
        "medium",
        [PW],
    )


@pytest.mark.parametrize(
    "prefix",
    ['x"注記 ', '" 注記 ', '":注記 ', '",注記 ', '"注記\n'],
    ids=["word", "space", "colon", "comma", "line-break"],
)
def test_unpaired_quote_does_not_bound_label_value(prefix):
    value = STRONG + '",memo'
    assert label_values(prefix + "PW " + value) == [value]


def test_quotes_restart_on_the_next_line():
    assert label_values(f'"説明\n"PW {STRONG}",memo') == [STRONG]


def test_label_in_json_key_keeps_value_outside_key():
    assert label_values(f'{{"Password 1":"{STRONG}"}}') == [f'1":"{STRONG}']
    assert label_values(f'{{"Password 1": "{STRONG}"}}') == []


def _check_label(unit: Unit, word: str, conf: str, rule: str) -> list[label.LabelResult]:
    """値の区間・確度・規則の ID と、値を持つラベルを確かめ、ほかのラベルの結果を返す。"""
    at = unit.text.index(STRONG)
    found = [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit)]
    assert found == [(at, at + len(STRONG), conf, [rule])]
    *others, last = label.scan(unit, LABELS)
    assert (unit.text[last.start : last.end], last.reason) == (word, None)
    assert (last.value.start, last.value.end) == (at, at + len(STRONG))
    assert last.start == unit.text.rindex(word, 0, at)
    return others


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,word,conf,rule", FOLLOWING + FOLLOWING_QUOTED)
def test_value_of_following_label(unit_of, where, template, word, conf, rule):
    unit = unit_of(template.replace("{v}", STRONG), where)
    # 前のラベルは、値を採れなかった箇所にも数えない
    assert _check_label(unit, word, conf, rule) == []


@pytest.mark.parametrize(
    "text",
    [
        # 包みの中の、2 つ目からのラベルも読む
        f'{{"secret":"password={STRONG} token={STRONG2}","host":"db01"}}',
        # 包みの中の最後のラベルの値が、包みの外にある（引用符の対応が崩れた文）
        f'secret: "password={STRONG} token="{STRONG2}"',
        # 値の直後に、日本語のラベルが続く
        f"パスワード：{STRONG}トークン：{STRONG2}",
        # 配列の中の、2 つ目からの入れ物も読む
        f'{{"credentials": [ {{"password": "{STRONG}"}}, {{"token": "{STRONG2}"}} ]}}',
    ],
)
def test_all_labels_are_read(text):
    found = [(h.value, h.start, h.rule_ids) for h in hits(text_unit(text))]
    assert found == [(STRONG, text.index(STRONG), [PW]), (STRONG2, text.index(STRONG2), [SECRET])]


@pytest.mark.parametrize(
    "text,first",
    [
        # 矢印は、値の変更にも使う
        ("PW: password → {v}", ("password", "low", [PW])),
        ("PW: OldSecret ⇒ {v}", ("OldSecret", "high", [PW])),
        ("PW: OldSecret -> {v}", ("OldSecret", "high", [PW])),
        # ラベルの語は、弱い値そのものでもある
        ("資格情報: Password {v}", ("Password", "low", [SECRET])),
        ("資格情報: **Password** {v}", ("Password", "low", [SECRET])),
        ('{"secret":"Password {v}","host":"db01"}', ("Password", "low", [SECRET])),
        # ラベルの語で終わる名前は、値かもしれない
        ("PW: TopSecret: {v}", ("TopSecret:", "high", [PW])),
        ("Secret DB_PASSWORD: {v}", ("DB_PASSWORD:", "medium", [SECRET])),
        ("資格情報: DB_PASSWORD= {v}", ("DB_PASSWORD=", "high", [SECRET])),
        ("資格情報: DB_PASSWORD=「{v}」", ("DB_PASSWORD=", "high", [SECRET])),
        ("資格情報: DB_PASSWORD= token={v}", ("DB_PASSWORD=", "high", [SECRET])),
        (f"資格情報: {LONG_NAME}: {{v}}", (f"{LONG_NAME}:", "high", [SECRET])),
        # 包みの中が、ラベルの語と区切り記号だけ
        ("資格情報: `password:` {v}", ("password:", "high", [SECRET])),
    ],
)
def test_value_of_previous_label_is_kept(text, first):
    """どちらの値とも決められない形では、両方を拾う。"""
    found = spans(text_unit(text.replace("{v}", STRONG)))
    assert found[0] == first and [value for value, *_ in found[1:]] == [STRONG]
    assert spans(text_unit(text.replace("{v}", "2026-12-25"))) == [first]


@pytest.mark.parametrize(
    "text,value",
    [
        (f"Server=db01;User ID=alice;Password={LETTERS}Pw=;Database=app", f"{LETTERS}Pw="),
        (f"api_token={LETTERS}Pw=&type=user", f"{LETTERS}Pw="),
        (f'ID/PW: alice / "{LETTERS}Pw=",role=read', f"{LETTERS}Pw="),
        (f'ID/PW: alice / "{LETTERS}Pw=" (prod2026)', f"{LETTERS}Pw="),
        (f'{{"secret":"Password xxxx","user":"alice","api_key":"{STRONG}"}}', STRONG),
        (f'{{"secret":"Password reset","api_key":"{STRONG}"}}', STRONG),
        (f'{{"secret":"Password ${{X}}","api_key":"{STRONG}"}}', STRONG),
    ],
)
def test_value_is_not_lost(text, value):
    """ラベルの語で終わる値も、ほかの項目の値も失わない。"""
    assert value in [h.value for h in hits(text_unit(text))]


def test_arrow_in_candidate():
    """候補の中に、矢印とその後ろの値まで入っていれば、前の値は残さない。"""
    assert spans(text_unit(f"資格情報: password->{STRONG}")) == [(STRONG, "high", [PW])]


def test_labels_after_undecided_value_in_wrapper():
    """包みの中の最初の値を決められないときも、続きのラベルは包みの中で読む。"""
    text = f'{{"secret":"password: a1 token: {STRONG}","host":"db01"}}'
    assert [h.value for h in hits(text_unit(text))] == ["password:", STRONG]


@pytest.mark.parametrize("quote", ['"', '\\"'])
def test_long_value_in_wrapper(quote):
    """包みの中身が、値の長さの上限（4,096 文字）まで。"""
    value = STRONG * 340
    text = f"secret:{quote}password: {value}{quote},{quote}host{quote}:1"
    assert spans(text_unit(text)) == [(value, "high", [PW])]
    text = text.replace(value, value + "a" * (4096 - len("password: " + value)))
    assert [len(h.value) for h in hits(text_unit(text))] == [4096 - len("password: ")]


def _nested(prefix: str, value: str) -> str:
    marks = ["\\" * n + '"' for n in range(20)]
    return "".join(prefix + mark for mark in marks) + value + "".join(reversed(marks))


@pytest.mark.parametrize(
    "text,limit",
    [
        # 20 段の包みの入れ子
        (_nested("PW:", STRONG), 60),
        (_nested("PW: ", STRONG), 60),
        (_nested("PW:", "a1"), 60),
        (_nested("PW: ", "a1"), 60),
        (_nested("PW: ", "a1 PW"), 60),
        # 1 つの候補の中に並ぶラベル
        ("PW=" * 1000 + STRONG, 10),
        ("PW=" * 3000 + STRONG, 30),
    ],
)
def test_same_text_is_not_read_repeatedly(monkeypatch, text, limit):
    count, read = 0, label._read

    def counted(*args):
        nonlocal count
        count += 1
        return read(*args)

    monkeypatch.setattr(label, "_read", counted)
    label.scan(text_unit(text), LABELS)
    assert count <= limit


def test_following_label_added_by_user():
    """利用者が足した語は、値らしい文字列でも、後ろのラベルとして読む。"""
    labels = replace(LABELS, password=LABELS.password | {"vault2code"})
    unit = text_unit(f"資格情報: Vault2Code: {STRONG}")
    assert [h.value for h in hits(unit, labels)] == [STRONG]
    assert [unit.text[r.start : r.end] for r in label.scan(unit, labels)] == ["Vault2Code"]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,word,conf,rule", CONTAINERS)
def test_label_in_container(unit_of, where, template, word, conf, rule):
    unit = unit_of(template.replace("{v}", STRONG), where)
    others = _check_label(unit, word, conf, rule)
    assert others and {r.reason for r in others} == {Reason.TEMPLATE}


@pytest.mark.parametrize("length", [100, 4080, 4082, 4084, 4100, 9000])
def test_label_after_long_value_in_container(length):
    text = f'{{"credentials":{{"blob":"{"a" * length}","password":"{STRONG}"}}}}'
    assert spans(text_unit(text)) == [(STRONG, "high", [PW])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "text,value,conf,rule",
    [
        # 値が、ラベルの語で始まる
        ("初期パスワード Pass@1234", "Pass@1234", "medium", PW),
        ("PW pass-1234", "pass-1234", "medium", PW),
        ("PW Pass>1234", "Pass>1234", "medium", PW),
        ("PW Password__", "Password__", "medium", PW),
        ("PW Password**", "Password**", "medium", PW),
        ("**PW** Password**", "Password**", "medium", PW),
        ("PW Password** build2026", "Password**", "medium", PW),
        ("PW: *Pass=xyz1", "*Pass=xyz1", "high", PW),
        ("password: password", "password", "low", PW),
        # 値が、ラベルの語で終わる
        ("PW MySecret**", "MySecret**", "medium", PW),
        (f"PW {STRONG}PW", f"{STRONG}PW", "medium", PW),
        (f"PW: {STRONG}Password: メモ", f"{STRONG}Password:", "high", PW),
        (f"PW: Test1Password → {STRONG}", "Test1Password", "high", PW),
        (f"token: {STRONG}PW=", f"{STRONG}PW=", "high", SECRET),
        (f"token: {STRONG}-pw= です", f"{STRONG}-pw=", "high", SECRET),
        (f"token: {LETTERS}Pw= です", f"{LETTERS}Pw=", "high", SECRET),
        (f"token: '{LETTERS}Pw=', 1", f"{LETTERS}Pw=", "high", SECRET),
        (f"token: `{LETTERS}Pw=`.", f"{LETTERS}Pw=", "high", SECRET),
        (f"token: **{LETTERS}Pw=**", f"{LETTERS}Pw=", "high", SECRET),
        (f"token: {LETTERS}Pw= # 旧", f"{LETTERS}Pw=", "high", SECRET),
        (f'token: "{LETTERS}Pw= # 旧"', f"{LETTERS}Pw=", "high", SECRET),
        (f"token: **{LETTERS}Pw=**.", f"{LETTERS}Pw=", "high", SECRET),
        (f'ID/PW: alice/"{LETTERS}Pw=" # 旧', f"{LETTERS}Pw=", "high", PW),
        # 値の直後に、日本語のラベルが続く
        (f"パスワード：{STRONG}暗証番号：****", STRONG, "high", PW),
        # 値がラベルの語そのものか、ラベルの語で終わり、注記・コメント・次の項目が続く
        ("初期パスワード：password ※変更期限：2026-12-25", "password", "low", PW),
        ("PW: MySecret ※有効期限：2026-12-25", "MySecret", "high", PW),
        ("PW MySecret** ※有効期限：2026-12-25", "MySecret**", "medium", PW),
        ("PW: password :tada:", "password", "low", PW),
        ('CLIENT_SECRET="Password" # 初期設定', "Password", "low", SECRET),
        ("client_secret: password #temporary", "password", "low", SECRET),
        ("client_secret: 'password - reset'", "password", "low", SECRET),
        ("JWT_SECRET=password PORT=3000 node app.js", "password", "low", SECRET),
        # 値が括弧を含む
        (f'資格情報: (パスワード: "{BRACKET}")', BRACKET, "high", PW),
        (f"資格情報: (password: {BRACKETS})", BRACKETS, "high", PW),
        # 後ろのラベルの値としては短すぎるか、弱すぎる
        ("PW: pass:w1", "pass:w1", "medium", PW),
        ("PW: MyPw=sakura", "MyPw=sakura", "high", PW),
        # 値が `=` で終わる
        (f'{{"token":"Bearer {STRONG}=","id":1}}', f"{STRONG}=", "medium", SECRET),
        (f"token: 「Bearer {STRONG}=」", f"{STRONG}=", "medium", SECRET),
        # 区切り記号があれば、値らしくない語も値とみなす
        ("認証情報: password=sakura", "sakura", "medium", PW),
        ("認証情報: 'password=sakura'", "sakura", "medium", PW),
        # 64 文字を超える値
        (f"| Access Token Secret | {STRONG * 9} |", STRONG * 9, "high", SECRET),
        # 前のラベルから値を採れていて、後ろのラベルに区切り記号が無い
        ("PW: token abc12345", "token", "medium", PW),
        # 包みが `password=` で終わる
        ("資格情報: 'password=' # 旧", "password=", "high", SECRET),
        # 記号を足した値
        ("password = 'MyPass**=Winter26'", "MyPass**=Winter26", "high", PW),
        ("PW: 'X7-Password):null'", "X7-Password):null", "high", PW),
        # ID がラベルの語
        (f"ID/PW token / {STRONG}", STRONG, "medium", PW),
        (f'ID/PW: "token/pw={STRONG}"', STRONG, "high", PW),
        # `--` で始まる値
        ("PW --a$b1234", "--a$b1234", "medium", PW),
        ("PW --Gg09.Z!23", "--Gg09.Z!23", "medium", PW),
        ("PW --Gg09=Z!23", "--Gg09=Z!23", "medium", PW),
        ('token "--Gg_zzZZ=="', "--Gg_zzZZ==", "medium", SECRET),
        # 入れ物の中の、記号で始まる値
        (f"credentials={{password=!{STRONG}}}", f"!{STRONG}", "high", PW),
    ],
)
def test_label_word_in_value(unit_of, where, text, value, conf, rule):
    at = text.rindex(value)
    found = [(h.start, h.end, h.confidence, h.rule_ids) for h in hits(unit_of(text, where))]
    assert found == [(at, at + len(value), conf, [rule])]


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize(
    "text",
    [
        # `{…}` がひな形
        "PW: {token}",
        "PASSWORD={PASSWORD} VERSION=1.2.3",
        'f"password={password}:5432/db1x"',
        "f'password={password:*>12}'",
        "f'token: {token=}'",
        "f'token: {token=!r}'",
        "f'password={password=:>12}'",
        "f'password={password: >16s}'",
        'f"Token: {token:.10}..."',
        "const credentials={password:process.env.APP_KEY};",
        # コマンドの引数
        '--password "password" --port=3306',
        "docker login --password password --username alice registry.example.com",
        "mysql --password --host=db1.example",
        # 後ろのラベルの値が、値でないことがはっきりしている
        "The access token secret is required",
        "認証情報: password=null",
        "認証情報: password=********",
        "認証情報: password=${PASSWORD}",
        "認証情報: password= ${PASSWORD}",
        "認証情報: DB_PASSWORD=********",
        "認証情報: DB_PASSWORD=${PASSWORD}",
        "認証情報: token=https://example.com/get?x=1",
        "認証情報: password=128文字まで",
        '{"credentials":{"password":null}}',
        'Credentials (password = os.getenv("DB_KEY"))',
        # 後ろに続くのが、次の項目の代入か、コメント
        "API_TOKEN=token PORT=3000 node app.js",
        'API_TOKEN=token PORT="3000" node app.js',
        "API_TOKEN=token #temporary",
        "Access Token Secret #optional",
        # 表の見出し
        "| API Key | Secret | Description |",
        "API Key\tSecret\tDescription",
        # 空白だけで続く語が、識別子の一部
        "PW user_token abc12345",
        # 次の行の値を探すのは、ラベルの間が空白だけのとき
        "credentials: token\nhost2026",
        # 長すぎる
        "credentials=token=" + "a1" * 3000,
    ],
)
def test_no_value_after_following_label(unit_of, where, text):
    assert hits(unit_of(text, where)) == []


@pytest.mark.parametrize("note", ["パス変更メモ", "トークン管理メモ", "パスワード変更メモ"])
def test_label_is_kept_when_following_word_is_not_label(note):
    """後ろの語が説明の文の一部なら、前のラベルの結果を残す。"""
    assert reasons(f"PW {note} {STRONG}")[0] is Reason.MENTION


@pytest.mark.parametrize(
    "text,reason",
    [
        ("資格情報: PW: 8文字以上", Reason.FOLLOWED),
        ('資格情報: "PW: 8文字以上"', Reason.FOLLOWED),
        ("資格情報: 「パスワード：変更済み」", Reason.MENTION),
    ],
)
def test_only_following_label_is_counted(text, reason):
    assert reasons(text) == [reason]


@pytest.mark.parametrize(
    "text,expected",
    [
        ("PW: pass:w1", [None]),
        ('PW: "pass:w1"', [None]),
        ('PW: "pass:w1 token: ****"', [None, Reason.MASKED]),
        ('{"secret":"password","host":"db01"}', [None]),
        # 後ろに続くのが値でなく、見出しの語
        ("token: Secret - Description", [Reason.SECRET_SHORT]),
        ("token: 'Secret - Description'", [Reason.SECRET_SHORT]),
        # 値の候補の直後に続くラベルは、候補の一部ではない
        (f"資格情報: abc暗証番号：{STRONG}", [Reason.TOO_SHORT, None]),
    ],
)
def test_label_in_kept_value_is_not_counted(text, expected):
    """前のラベルの結果を残すとき、値の中のラベルは数えず、値の後ろのラベルは数える。"""
    assert reasons(text) == expected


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
