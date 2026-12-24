"""名前と値の組の区間・確度・重なりと集計（6.6、6.8、12.1）。"""

import csv
from dataclasses import replace

import pytest
from fakes import DIGITS, FakeFactory
from test_variants import Doc, scan_doc

from secret_miner import cli
from secret_miner.detectors import pair
from secret_miner.filters import Policy, merge_hits
from secret_miner.review import Review
from secret_miner.rules import load_known_rules, load_labels
from secret_miner.sources import Entry, FileRecord, ScanSettings, Unit

LABELS = load_labels()
RULES = load_known_rules()
F = FakeFactory(471)
VALUE = F.mixed(18)
KNOWN = F.github()
PASSWORD = "pair-password"
SECRET = "pair-secret"
JSON = '{{"name":"DB_PASSWORD","value":"{v}"}}'
YAML = "- name: DB_PASSWORD\n  value: {v}"
CLI = "ParameterKey=DBPassword,ParameterValue={v}"

POSITIVES = [
    (JSON, VALUE, "medium", PASSWORD),
    ("# " + JSON, VALUE, "medium", PASSWORD),
    ('{{\n  "name": "DB_PASSWORD",\n  "value": "{v}"\n}}', VALUE, "medium", PASSWORD),
    ('"name":"DB_PASSWORD","value":"{v}"', VALUE, "medium", PASSWORD),
    ('{{"name":"dbPassword","value":"{v}"}}', VALUE, "medium", PASSWORD),
    ('{{"name":"dbPassword","value":"{v}"}}', "enabled", "low", PASSWORD),
    ('{{"name":"パスワード","value":"{v}"}}', VALUE, "medium", PASSWORD),
    (
        '{{"Name":"/prod/db/password","Type":"SecureString","Value":"{v}"}}',
        VALUE,
        "medium",
        PASSWORD,
    ),
    ('{{"name":"DB_PASSWORD (prod)","value":"{v}"}}', VALUE, "medium", PASSWORD),
    (
        '{{"name":"__DB_PASSWORD__※本番の接続設定のための名前です","value":"{v}"}}',
        VALUE,
        "medium",
        PASSWORD,
    ),
    ('{{"name":"Secret access key","value":"{v}"}}', VALUE, "medium", SECRET),
    ('{{"key":"db_password","name":"DB 接続","value":"{v}"}}', VALUE, "medium", PASSWORD),
    ('{{"key":"DB 接続","name":"DB_PASSWORD","value":"{v}"}}', VALUE, "medium", PASSWORD),
    ('{{"key":"db_password","name":"DB_PASSWORD","value":"{v}"}}', VALUE, "medium", PASSWORD),
    (
        '{{"name":"DB_PASSWORD","tags":["a",{{"value":"old"}}],"value":"{v}"}}',
        VALUE,
        "medium",
        PASSWORD,
    ),
    (r'{{"name":"DB_PASSWORD","note":"{{x] \"value\":","value":"{v}"}}', VALUE, "medium", PASSWORD),
    (r"{{\n \"name\": \"DB_PASSWORD\",\n \"value\": \"{v}\"\n}}", VALUE, "medium", PASSWORD),
    (r'"{{\n \"name\": \"DB_PASSWORD\",\n \"value\": \"{v}\"\n}}"', VALUE, "medium", PASSWORD),
    (r'"\"name\": \"DB_PASSWORD\", \"value\": \"{v}\""', VALUE, "medium", PASSWORD),
    ("```json\n" + JSON + "\n```", VALUE, "medium", PASSWORD),
    ("Here's the setting: " + JSON, VALUE, "medium", PASSWORD),
    ("{{'name': 'DB_PASSWORD', 'value': '{v}'}}", VALUE, "medium", PASSWORD),
    ("{{ name: 'DB_PASSWORD', type: 'text', value: '{v}' }}", VALUE, "medium", PASSWORD),
    ("{{ name: 'DB_PASSWORD', // value: 'old', }}\n value: '{v}' }}", VALUE, "medium", PASSWORD),
    ('env = [{{ name = "DB_PASSWORD", value = "{v}" }}]', VALUE, "medium", PASSWORD),
    ('env {{ name = "DB_PASSWORD" value = "{v}" }}', VALUE, "medium", PASSWORD),
    (
        'env {{\n name = "DB_PASSWORD"\n # value = "old" }}\n'
        ' tags = {{ env = "x" }}\n value = "{v}"\n}}',
        VALUE,
        "medium",
        PASSWORD,
    ),
    (YAML, VALUE, "medium", PASSWORD),
    ("- name: DB_PASSWORD\n- value: {v}", VALUE, "medium", PASSWORD),
    ('- Name: "DB_PASSWORD"\n  Value: "{v}"', VALUE, "medium", PASSWORD),
    ("  - Key: DB_PASSWORD # 本番\n    value: {v} # 注記", VALUE, "medium", PASSWORD),
    (YAML, F.mixed(4, (DIGITS,)), "low", PASSWORD),
    (YAML, "-" + VALUE, "medium", PASSWORD),
    (YAML, VALUE + "#" + F.mixed(5), "medium", PASSWORD),
    (JSON, F.mixed(8) + r"\"" + F.mixed(8), "medium", PASSWORD),
    (JSON, F.mixed(8) + "<&;" + F.mixed(8), "medium", PASSWORD),
    ('{{"name":"REQUIRE_PASSWORD","value":"{v}"}}', "enabled", "low", PASSWORD),
    ('{{"name":"Cookie","value":"{v}"}}', "sid=" + VALUE, "low", SECRET),
    ('{{"key":"Authorization","value":"bEaReR {v}"}}', F.mixed(80), "medium", SECRET),
    ('{{"key":"Authorization","value":"Basic {v}"}}', F.mixed(80), "medium", SECRET),
    ('{{"ParameterKey":"DBPassword","ParameterValue":"{v}"}}', VALUE, "medium", PASSWORD),
    ('{{"OutputKey":"ApiKey","OutputValue":"{v}"}}', VALUE, "medium", SECRET),
    ("{{ ParameterKey: 'DBPassword', ParameterValue: '{v}' }}", VALUE, "medium", PASSWORD),
    ("{{ parameterKey: 'DBPassword', parameterValue: '{v}' }}", VALUE, "medium", PASSWORD),
    ("{{ OutputKey: 'ApiKey', OutputValue: '{v}' }}", VALUE, "medium", SECRET),
    ("{{ outputKey: 'ApiKey', outputValue: '{v}' }}", VALUE, "medium", SECRET),
    ("- ParameterKey: DBPassword\n  ParameterValue: {v}", VALUE, "medium", PASSWORD),
    ("- OutputKey: ApiKey\n  OutputValue: {v}", VALUE, "medium", SECRET),
    ("--parameters " + CLI + " ParameterKey=Env,ParameterValue=prod", VALUE, "medium", PASSWORD),
    (CLI, "enabled", "low", PASSWORD),
    ('{{"ParameterKey":"DBPassword","Value":"{v}"}}', VALUE, "medium", PASSWORD),
    ('[{{ParameterKey="DBPassword",ParameterValue="{v}"}}]', VALUE, "medium", PASSWORD),
]


def detect(text, **kwargs):
    return cli.detect_unit(Unit(text, "notes.txt", "text"), RULES, LABELS, **kwargs)


def assert_one_pair(text, value):
    (hit,) = detect(text)
    start = text.index(value)
    assert (hit.start, hit.end, hit.value, hit.confidence, hit.rule_ids) == (
        start,
        start + len(value),
        value,
        "medium",
        [PASSWORD],
    )


@pytest.mark.parametrize("where", ["text", "csv"])
@pytest.mark.parametrize("template,value,confidence,rule_id", POSITIVES)
def test_positive(tmp_path, where, template, value, confidence, rule_id):
    text = template.format(v=value)
    doc = Doc("text", text=text) if where == "text" else Doc("csv", rows=(("メモ",), (text,)))
    start = text.index(value)
    assert [
        (h.start, h.end, h.value, h.confidence, h.rule_ids) for h in scan_doc(tmp_path, doc)
    ] == [(start, start + len(value), value, confidence, [rule_id])]


@pytest.mark.parametrize(
    "prefix,body,suffix",
    [
        ("Issue #12: ", JSON, ""),
        ("POST https://api.example.com/v1 ", JSON, ""),
        ("2026-12-23 INFO https://api.example.com body=", JSON, ""),
        ("// ", '{{ name = "DB_PASSWORD", value = "{v}" }}', ""),
        ("curl -X POST https://api.example.com/env -d '", JSON, "'"),
        ("curl -d '", JSON, "' api.example.com"),
        ("json.loads('", JSON, "')"),
        ("BODY='", JSON, "'"),
        ("const o = { body: `", JSON, "` };"),
        ("設定は `", JSON, "` です"),
        ("```json\n", JSON, "\n```"),
        ('画面は 5" です ', JSON, ""),
        ('彼は "はい と言った\n', JSON, ""),
        ("the users' list ", JSON, ""),
        ("`foo ", JSON, ""),
        ("foo { bar\n", JSON, ""),
        ("foo [ bar\n", JSON, ""),
        ("foo } bar ", JSON, ""),
        ("## 環境変数\n", JSON, ""),
        ("- env: ", JSON, ""),
        ("C# の設定 ", JSON, ""),
        ('{"color":"#fff","env":', JSON, "}"),
        ("path = a//b ", JSON, ""),
        (r"C:\"foo ", JSON, ""),
        ("", JSON, ' これは "途中'),
        ("これは 'a と書く\n次に ", JSON, ""),
        ("<pre>", JSON, "</pre>"),
        ("<div data-env='", JSON, "'></div>"),
        ("a,b,", JSON, ""),
        ("INSERT INTO t VALUES ('", JSON, "');"),
        ("$x = json_decode('", JSON, "', true);"),
        ("container_definitions = jsonencode([", '{{ name = "DB_PASSWORD", value = "{v}" }}', "])"),
        ("cat <<'EOF' > env.json\n[", JSON, "]\nEOF"),
        ("data: '", JSON, "'"),
        ("docker run -e CONF='", JSON, "' img"),
    ],
)
def test_surroundings(prefix, body, suffix):
    text = prefix + body.format(v=VALUE) + suffix
    (hit,) = merge_hits(detect(text))
    start = text.index(VALUE)
    assert (hit.start, hit.end, hit.value, hit.confidence, hit.rule_ids) == (
        start,
        start + len(VALUE),
        VALUE,
        "medium",
        [PASSWORD],
    )


@pytest.mark.parametrize("mark", ["+", "-", "> ", "> > ", "# ", "// ", "## ", "+    # ", "- // "])
@pytest.mark.parametrize("line_break", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "template",
    [
        '{{\n  "name": "DB_PASSWORD",\n  "value": "{v}"\n}},',
        '{{\n  "name": "DB_PASSWORD",\n  "slotSetting": false,\n  "value": "{v}"\n}}',
        '{{\n  "name":\n    "DB_PASSWORD",\n  "value":\n    "{v}"\n}}',
        "{{\n  name: 'DB_PASSWORD',\n  value: '{v}',\n}}",
        'env {{\n  name = "DB_PASSWORD"\n  value = "{v}"\n}}',
        'env {{\n  name = "DB_PASSWORD" # 本番\n  value = "{v}"\n}}',
        YAML,
    ],
    ids=["json", "json-intervening", "json-split", "js", "hcl", "hcl-comment", "yaml"],
)
def test_line_marks(mark, line_break, template):
    """差分・引用・注釈の記号を、値に続く式や項目として読まない。"""
    body = template.format(v=VALUE)
    (hit,) = detect(line_break.join(mark + line for line in body.split("\n")))
    assert (hit.value, hit.confidence, hit.rule_ids) == (VALUE, "medium", [PASSWORD])


@pytest.mark.parametrize(
    "template",
    [
        '  + environment {{\n      + name = "DB_PASSWORD"\n      + value = "{v}"\n    }}',
        'env {{\n  name = "DB_PASSWORD"\n  # value = "disabled1"\n  value = "{v}"\n}}',
        '# env {{\n#   name = "DB_PASSWORD"\n#   # value = "disabled1"\n#   value = "{v}"\n# }}',
        '// env {{\n// name = "DB_PASSWORD"\n// // value = "disabled1"\n// value = "{v}"\n// }}',
    ],
    ids=["terraform-plan", "comment", "nested-hash", "nested-slash"],
)
def test_line_marks_with_comments(template):
    (hit,) = detect(template.format(v=VALUE))
    assert (hit.value, hit.confidence, hit.rule_ids) == (VALUE, "medium", [PASSWORD])


def test_value_key_with_unicode_prefix_does_not_stop_nextline():
    text = 'env {\n  name = "DB_PASSWORD"\n  旧value = "****"\n  value = <<EOF\n'
    (hit,) = detect(text + VALUE + "\nEOF\n}")
    assert (hit.value, hit.rule_ids) == (VALUE, ["nextline-password"])


@pytest.mark.parametrize(
    "template",
    [
        '{{ name: "DB_PASSWORD", $value: "{old}", value: "{v}" }}',
        '//{{\n//  name: "DB_PASSWORD",\n////value: "{old}",\n//  value: "{v}"\n//}}',
        '# env {{\n# name = "DB_PASSWORD"\n## value = "{old}"\n# value = "{v}"\n# }}',
        '//{{\n//  name: "DB_PASSWORD",\n///value: "{old}",\n//  value: "{v}"\n//}}',
        '{{name:"DB_PASSWORD", log: f(value = "{old}"), value:"{v}"}}',
    ],
    ids=["dollar-prefix", "nested-slash", "nested-hash", "extra-slash", "call"],
)
def test_pair_skips_other_values(template):
    text = template.format(old=F.mixed(18), v=VALUE)
    (hit,) = detect(text)
    assert (hit.start, hit.value, hit.rule_ids) == (text.index(VALUE), VALUE, [PASSWORD])


@pytest.mark.parametrize(
    "template",
    [
        '{{"key":"old... ' + JSON,
        "{{'name':'DB_PASSWORD','options':dict(value='plain'),'value':'{v}'}}",
        'P(type="x", name="DB_PASSWORD", value="{v}")',
    ],
    ids=["unclosed-name", "nested-dict-call", "call-arguments"],
)
def test_pair_after_unclosed_name_or_in_call(template):
    text = template.format(v=VALUE)
    (hit,) = detect(text)
    assert (hit.start, hit.value, hit.rule_ids) == (text.index(VALUE), VALUE, [PASSWORD])


@pytest.mark.parametrize("operator", ["+", ".", "%"])
def test_name_in_expression_is_not_a_pair(operator):
    assert detect(f'{{"name":"DB_PASSWORD"{operator}"_ENABLED","value":"enabled"}}') == []


def test_value_after_closing_parenthesis_is_not_a_pair():
    assert detect(f'P(type="x", name="DB_PASSWORD"), value="{VALUE}"') == []


@pytest.mark.parametrize("column", [200, 201])
def test_line_head_search_limit(column):
    name = "#" + " " * (column - 1) + '"name":"DB_PASSWORD"'
    text = f'設定\n{name},\n# "value":"{VALUE}"'
    assert [h.value for h in detect(text)] == ([VALUE] if column == 200 else [])


@pytest.mark.parametrize(
    "template",
    [
        '{{"name":"DB Password","value":"{v}"}}',
        '{{"name":"bypass","value":"{v}"}}',
        '{{"name":"ファイルパス","value":"{v}"}}',
        '[{{"name":"DB_PASSWORD"}},{{"name":"LOG","value":"{v}"}}]',
        '{{"name":"DB_PASSWORD","child":{{"value":"{v}"}}}}',
        '{{"child":{{"name":"DB_PASSWORD"}},"value":"{v}"}}',
        ']"name":"dbPassword"] ,"value":"{v}"',
        '{{"value":"{v}","name":"DB_PASSWORD"}}',
        '{{"name":"DB_PASSWORD","valueFrom":"{v}"}}',
        'name = "DB_PASSWORD"\nvalue = "{v}"',
        '{{ old = "a"\n name = "DB_PASSWORD"\n value = "{v}" }}',
        '{{"name":"DB_PASSWORD",value:"{v}"}}',
        '{{ name: "DB_PASSWORD", "value": "{v}" }}',
        '{{"name":"DB_PASSWORD","value":{v}}}',
        '{{"name":"DB_PASSWORD","value":"{v}}}',
        "{{'name': 'DB_PASSWORD', 'value': '{v}\"}}",
        '{{"name":"DB_PASSWORD","value":"{v}" + x}}',
        '{{"name":"DB_PASSWORD","value":"{v}" . x}}',
        '{{"name":"DB_PASSWORD","value":"{v}" % x}}',
        '{{"name":"DB_PASSWORD","value":"****","value":"{v}"}}',
        '{{"name":"DB_PASSWORD","value":null,"value":"{v}"}}',
        '{{"name":"DB_PASSWORD",// "value":"{v}"\n}}',
        '{{"name":"DB_PASSWORD","description":"value={v}"}}',
        'env {{\n  name = "DB_PASSWORD"\n  value="${{var.db_password}}"\n}}',
        'env {{\n  name = "DB_PASSWORD"\n  value="****"\n}}',
        'env {{\n  name = "DB_PASSWORD"\n  value="{v}\\\n  line2"\n}}',
        'env {{\n  name = "DB_PASSWORD"\n  # value = "{v}"\n}}',
        '// env {{\n// name = "DB_PASSWORD"\n# value = "{v}"\n// }}',
        "# - name: DB_PASSWORD\n  value: {v}",
        "  name: DB_PASSWORD\n# value: {v}",
        "#   name: DB_PASSWORD\n//  value: {v}",
        "- name: DB_PASSWORD\n   value: {v}",
        "- name: DB_PASSWORD\n\n  value: {v}",
        "- name: DB_PASSWORD\n  value: '{v}",
        '{{"name":"DB_PASSWORD","value":"{v} is a setting"}}',
        '{{"name":"DB_PASSWORD","value":"日本語の値"}}',
        '{{"OptionName":"DBPassword","OptionValue":"{v}"}}',
        '[{{"ParameterKey":"DBPassword"}},{{"ParameterKey":"Env","ParameterValue":"{v}"}}]',
        "ParameterKey=Env,ParameterValue={v}",
        "ParameterKey=DBPassword,UsePreviousValue=true ParameterKey=Env,ParameterValue={v}",
        "ParameterKey=DBPassword ParameterValue={v}",
        "ParameterValue={v},ParameterKey=DBPassword",
        'ParameterKey=DBPassword,ParameterValue="{v}',
        'ParameterKey=DBPassword,ParameterValue="{v} is a setting"',
        'ParameterKey="DB Password",ParameterValue={v}',
        "ParameterKey=DBPassword,ParameterValue=<password>",
        "ParameterKey=DBPassword,ParameterValue=$DB_PASSWORD",
        '[{{ParameterKey="DBPassword",ParameterValue=var.db_password}}]',
        "ParameterKey=DBPassword,ParameterValue=$(cat {v})",
        "ParameterKey=DBPassword,ParameterValue=`cat {v}`",
        "ParameterKey=DBPassword,ParameterValue={{{{resolve:ssm:{v}}}}}",
    ],
)
def test_negative(template):
    assert detect(template.format(v=VALUE)) == []


@pytest.mark.parametrize(
    "template",
    [
        CLI + ",UsePreviousValue=false",
        CLI + " \\\n  ParameterKey=Env,ParameterValue=prod",
        CLI + "\\\n  ParameterKey=Env,ParameterValue=prod",
        "--parameters '" + CLI + "' --region x",
        "ParameterKey=DBPassword,ParameterValue='{v}'",
        'ParameterKey="DBPassword",ParameterValue="{v}"',
        "ParameterKey=DB_PASSWORD,ParameterValue={v}",
        "parameterKey=DBPassword,parameterValue={v}",
        '["' + CLI + '","ParameterKey=Env,ParameterValue=prod"]',
        r'"run":"aws \"' + CLI + r'\" --region x"',
        r'"run":"aws ParameterKey=DBPassword,ParameterValue=\"{v}\" --region x"',
        '"run":"aws ' + CLI + r'\naws x"',
        "'[{{" + CLI + "}}]'",
        "$(aws " + CLI + ")",
        "（" + CLI + "）",
        "`" + CLI + "`",
        "<code>" + CLI + "</code>",
        CLI + "<br>次の行",
        CLI + "を渡す",
        r'"run":"aws x \\\n' + CLI + '"',
    ],
)
def test_cli_value_end(template):
    text = template.format(v=VALUE)
    assert_one_pair(text, VALUE)


@pytest.mark.parametrize(
    "template,value",
    [
        (CLI, F.mixed(8) + r"\," + F.mixed(8)),
        (CLI, F.mixed(8) + r"\\," + F.mixed(8)),
        (CLI, F.mixed(8) + r"\$" + F.mixed(8)),
        (CLI, F.mixed(8) + r"\_" + F.mixed(8)),
        (CLI, F.mixed(8) + "=;&<" + F.mixed(8, (DIGITS,))),
        (CLI.replace("{v}", '"{v}"'), F.mixed(8) + "," + F.mixed(8)),
        ("<code>" + CLI + "</code>", F.mixed(16) + "=="),
    ],
)
def test_cli_value_keeps_symbols(template, value):
    assert_one_pair(template.format(v=value) + " --region x", value)


@pytest.mark.parametrize("prefix", list("*&!|>%@`[{"))
def test_yaml_special_values(prefix):
    assert detect(YAML.format(v=prefix + VALUE)) == []


@pytest.mark.parametrize(
    "template",
    [
        "- name: DB_PASSWORD\n  value: |\n    {v}",
        "- name: DB_PASSWORD\n  value: >-\n    {v}",
        "- name: DB_PASSWORD\n  value: [\n    {v}\n  ]",
        'env {{\n  name = "DB_PASSWORD"\n  value = <<EOF\n{v}\nEOF\n}}',
    ],
)
def test_multiline_value_stays_nextline(template):
    (hit,) = detect(template.format(v=VALUE))
    assert (hit.value, hit.confidence, hit.rule_ids) == (VALUE, "medium", ["nextline-password"])


@pytest.mark.parametrize("size", [200, 201])
def test_name_length(size):
    name = "a" * (size - len("_PASSWORD")) + "_PASSWORD"
    text = JSON.replace("DB_PASSWORD", name).format(v=VALUE)
    assert [h.value for h in detect(text)] == ([VALUE] if size == 200 else [])


@pytest.mark.parametrize("size", [200, 201])
@pytest.mark.parametrize("quoted", [True, False])
def test_gap(size, quoted):
    name, key = ('"name"', '"value"') if quoted else ("name", "value")
    text = f'{{{name}:"DB_PASSWORD",' + " " * (size - 1) + f'{key}:"{VALUE}"}}'
    assert [h.value for h in detect(text)] == ([VALUE] if size == 200 else [])


@pytest.mark.parametrize("size", [4096, 4097])
@pytest.mark.parametrize("template", [JSON, YAML])
def test_value_length(size, template):
    value = F.mixed(size)
    assert [h.value for h in detect(template.format(v=value))] == ([value] if size == 4096 else [])


@pytest.mark.parametrize("size", [4096, 4097])
@pytest.mark.parametrize("template", [JSON, '- name: DB_PASSWORD\n  value: "{v}"'])
def test_value_closing_quote_limit(size, template):
    value = F.mixed(size)
    unit = Unit(template.format(v=value), "notes.txt", "text")
    assert len(pair.detect(unit, LABELS)) == (1 if size == 4096 else 0)


@pytest.mark.parametrize(
    "template,value,confidence,rule_id,dropped",
    [
        (
            "ログイン " + JSON.replace(',"value', ', "value'),
            "enabled",
            "low",
            PASSWORD,
            "proximity-password",
        ),
        (
            '{{"key":"Authorization","value":"Bearer {v}", "type":"text"}}',
            VALUE,
            "medium",
            SECRET,
            "label-secret",
        ),
        (JSON, "+" + KNOWN.value + "!", "high", KNOWN.rule_id, PASSWORD),
        (
            'PW\n{{ name = "dbPassword"\nvalue="{v}"\n}}',
            VALUE,
            "medium",
            PASSWORD,
            "nextline-password",
        ),
    ],
)
def test_containment(template, value, confidence, rule_id, dropped):
    text = template.format(v=value)
    mask_only = []
    (hit,) = merge_hits(detect(text, mask_only_hits=mask_only))
    inner = KNOWN.value if dropped == PASSWORD else value
    assert (hit.start, hit.end, hit.value, hit.confidence, hit.rule_ids) == (
        text.index(inner),
        text.index(inner) + len(inner),
        inner,
        confidence,
        [rule_id],
    )
    (outer,) = mask_only
    assert outer.rule.id == dropped and outer.start <= hit.start < hit.end <= outer.end
    assert (outer.start, outer.end) != (hit.start, hit.end)


def test_equal_known_value():
    (hit,) = merge_hits(detect(JSON.format(v=KNOWN.value)))
    assert hit.value == KNOWN.value and hit.rule.id == KNOWN.rule_id and hit.confidence == "high"
    assert set(hit.rule_ids) == {PASSWORD, KNOWN.rule_id}


def test_nested_pair_and_label_are_both_kept_for_masking():
    pair_value = KNOWN.value + "=="
    text = f'{{"key":"Authorization","value":"Bearer {pair_value}", "type":"text"}}'
    mask_only = []
    (hit,) = merge_hits(detect(text, mask_only_hits=mask_only))
    assert (hit.value, hit.rule_ids) == (KNOWN.value, [KNOWN.rule_id])
    assert {candidate.rule.id: candidate.value for candidate in mask_only} == {
        SECRET: pair_value,
        "label-secret": pair_value + '",',
    }


def test_url_value():
    text = JSON.format(v=f"postgres://app:{VALUE}@db/app")
    (hit,) = detect(text)
    assert (hit.value, hit.confidence, hit.rule_ids) == (VALUE, "high", ["url-password"])


@pytest.mark.parametrize(
    "template,value,taken,no_value",
    [
        (JSON, VALUE, 1, 0),
        (JSON, "${var.stage}", 0, 1),
        (JSON, "+" + KNOWN.value + "!", 0, 1),
        (JSON.replace("DB_PASSWORD", "dbPassword"), VALUE, 0, 0),
        ('{{"key":"db_password","name":"DB_PASSWORD","value":"{v}"}}', VALUE, 2, 0),
        ('{{"key":"Authorization","value":"Bearer {v}", "type":"text"}}', VALUE, 2, 0),
    ],
)
def test_stats(tmp_path, scan, template, value, taken, no_value):
    (tmp_path / "a.txt").write_text(template.format(v=value), encoding="utf-8")
    stats = scan("a.txt").findings["label_stats"]
    assert (stats["taken"], stats["no_value"]) == (taken, no_value)


def test_custom_name_label():
    labels = replace(LABELS, password=LABELS.password | {"入室符号"})
    unit = Unit(JSON.replace("DB_PASSWORD", "本番入室符号").format(v=VALUE), "notes.txt", "text")
    (hit,) = cli.detect_unit(unit, RULES, labels)
    assert (hit.value, hit.rule_ids) == (VALUE, [PASSWORD])


def test_review_excludes_dropped_pair_span():
    first, last = F.mixed(12), F.mixed(12)
    text = JSON.format(v=f"{first};{KNOWN.value};{last}")
    unit = Unit(text, "notes.txt", "text")
    results, mask_only = [], []
    found = cli.detect_unit(unit, RULES, LABELS, review_results=results, mask_only_hits=mask_only)
    review = Review()
    review.add(unit, results, LABELS, found + mask_only, Policy())
    assert sum(review.counts.values()) == 0


def test_pair_only_names_are_not_review_clues():
    text = JSON.replace("DB_PASSWORD", "dbPassword").format(v=f"{VALUE} is a setting")
    unit = Unit(text, "notes.txt", "text")
    results = []
    found = cli.detect_unit(unit, RULES, LABELS, review_results=results)
    review = Review()
    review.add(unit, results, LABELS, found, Policy())
    assert not found and sum(review.counts.values()) == 0


@pytest.mark.parametrize(
    "value",
    [
        "prod-${var.stage}",
        "prod-{{var.stage}}",
        "@Microsoft.KeyVault(SecretUri=prod)",
        "arn:aws:ssm:ap-northeast-1:123456789012:parameter/prod/db1",
    ],
)
@pytest.mark.parametrize("shape", ["label", "table", "pair"])
def test_reference_exclusions(tmp_path, scan, shape, value):
    if shape == "table":
        path = tmp_path / "a.csv"
        with path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["ID", "パスワード"], ["alice", value]])
    else:
        path = tmp_path / "a.txt"
        label_form = '"DB_PASSWORD":"{v}"' if value.startswith("@") else 'db_password = "{v}"'
        path.write_text((JSON if shape == "pair" else label_form).format(v=value), encoding="utf-8")
    assert scan(path.name).findings["findings"] == []


def test_broken_csv_keeps_pair_value_for_masking(tmp_path, scan):
    path = tmp_path / f"memo-{VALUE}.csv"
    with path.open("w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows([["メモ"], [JSON.format(v=VALUE)]])
        fh.write('"unterminated\n')
    reset_hits = []
    hits, _ = cli.scan_entry(
        Entry(str(path), path.name, path.name, "csv"),
        ScanSettings(header_words=LABELS.header_words),
        FileRecord(path.name),
        RULES,
        LABELS,
        Policy(),
        reset_hits=reset_hits,
    )
    assert not hits
    assert [(h.value, h.unit.kind, h.rule.id) for h in reset_hits] == [(VALUE, "csv", PASSWORD)]
    run = scan(path.name)
    assert run.code == 2
    assert run.findings["findings"] == []
    stats = run.findings["label_stats"]
    assert (stats["taken"], stats["no_value"]) == (0, 1)
    (file,) = run.findings["files"]
    assert "memo-" in file["path"] and "•••" in file["path"]
    assert VALUE not in run.html + run.stdout + run.stderr
