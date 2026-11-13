"""利用者の規則ファイル（9 章、15 章の PR 5）。

設定の `[rules]` の `files` に並べたファイルの既知形式の規則とラベルの語を、同梱のものに足す。
"""

from __future__ import annotations

import os

import pytest
from fakes import FakeFactory, fragments

from secret_miner.cli import ConfigError, parse_config
from secret_miner.rules import RuleFileError, load_known_rules, load_labels, load_user_rules

# 実在のサービスの形式ではない、試験用の形式（`acme_` で始まる 32 文字の英数字）
ACME_RULE = """
[[rules]]
id = "acme-token"
name = "ACME のトークン"
kind = "業務のサービス"
confidence = "medium"
keywords = ["acme_"]
regex = '''\\bacme_[A-Za-z0-9]{32}(?![A-Za-z0-9])'''
group = 0
show_prefix = 5
source = "secret-miner"
source_version = "-"
example = "acme_{alnum:32}"
"""

# 値のグループを持ち、接頭辞を見せない規則
ORBIT_RULE = """
[[rules]]
id = "orbit-pass"
name = "Orbit のパスコード"
kind = "業務のサービス"
confidence = "high"
keywords = ["orbit-pass="]
regex = '''orbit-pass=([A-Za-z0-9]{20})(?![A-Za-z0-9])'''
group = 1
show_prefix = 0
source = "secret-miner"
source_version = "-"
example = "orbit-pass={alnum:20}"
"""

SECRET = "Zx9" + "Qw7Ty5Ui3Op1"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def rule_item(**over) -> str:
    """利用者の規則ファイルの 1 つの規則を TOML で書く（項目を差し替えられる）。"""
    item = {
        "id": '"x-rule"',
        "name": '"x"',
        "kind": '"x"',
        "confidence": '"high"',
        "keywords": '["abc"]',
        "regex": "'abc'",
        "group": "0",
        "show_prefix": "0",
        "source": '"secret-miner"',
        "source_version": '"-"',
        "example": '"abc{alnum:4}"',
    }
    item.update(over)
    body = "".join(f"{k} = {v}\n" for k, v in item.items() if v is not None)
    return "[[rules]]\n" + body


def config_with(tmp_path, *names: str):
    files = ", ".join(f'"{n}"' for n in names)
    write(tmp_path / "secret-miner.toml", f"[rules]\nfiles = [{files}]\n")


def acme_value(f: FakeFactory) -> str:
    return f.example("acme_{alnum:32}")


# ---------------------------------------------------------------------------
# 設定の [rules]


def test_parse_config_rules_files_relative_to_config_dir():
    config = parse_config(
        {"rules": {"files": ["a.toml", "sub/b.toml", "/abs/c.toml", "~/d.toml"]}}, "conf"
    )
    assert config.rule_files == [
        os.path.join("conf", "a.toml"),
        os.path.join("conf", "sub", "b.toml"),
        "/abs/c.toml",  # 絶対パスはそのまま
        os.path.join("conf", "~", "d.toml"),  # `~` は展開しない
    ]


def test_parse_config_without_rules_has_no_files():
    assert parse_config({}).rule_files == []
    assert parse_config({"rules": {}}).rule_files == []
    assert parse_config({"rules": {"files": []}}).rule_files == []
    assert parse_config({"rules": {"files": ["a.toml"]}}).rule_files == ["a.toml"]


@pytest.mark.parametrize(
    "rules",
    [
        {"files": "a.toml"},
        {"files": ["a.toml", 1]},
        {"files": [""]},
        {"files": [["a.toml"]]},
    ],
)
def test_parse_config_rules_files_type_errors(rules):
    with pytest.raises(ConfigError) as exc:
        parse_config({"rules": rules})
    assert str(exc.value) == "設定の値が正しくありません（文字列の配列）: rules.files"


@pytest.mark.parametrize(
    "toml,expected",
    [
        (
            f'[rules]\n{SECRET} = ["a.toml"]\n',
            "エラー: 設定の [rules] の中に使えないキーがあります\n",
        ),
        (f'[rules]\nfiles = "{SECRET}"\n', "rules.files"),
        (f'rules = "{SECRET}"\n', "設定の値が正しくありません（表）: rules"),
    ],
)
def test_rules_config_errors_do_not_echo_values(tmp_path, scan, toml, expected):
    write(tmp_path / "secret-miner.toml", toml)
    write(tmp_path / "a.txt", "x")
    run = scan("a.txt")
    assert run.code == 2
    assert expected in run.stderr
    assert run.run_dir is None
    assert not fragments(SECRET) & fragments(run.stderr + run.stdout)


def test_relative_path_from_config_option_directory(tmp_path, scan):
    value = acme_value(FakeFactory())
    write(tmp_path / "conf" / "x.toml", '[rules]\nfiles = ["my-rules.toml"]\n')
    write(tmp_path / "conf" / "my-rules.toml", ACME_RULE)
    write(tmp_path / "a.txt", f"キーは{value}です\n")
    run = scan("a.txt", extra=("--config", "conf/x.toml"))
    assert run.code == 1, run.stderr
    (finding,) = run.findings["findings"]
    assert finding["rule_ids"] == ["acme-token"]


def test_relative_path_from_default_config_is_current_directory(tmp_path, scan):
    value = acme_value(FakeFactory())
    config_with(tmp_path, "rules/my-rules.toml")
    write(tmp_path / "rules" / "my-rules.toml", ACME_RULE)
    write(tmp_path / "a.txt", f"キーは{value}です\n")
    run = scan("a.txt")
    assert run.code == 1, run.stderr
    assert run.findings["findings"][0]["rule_ids"] == ["acme-token"]


def test_relative_path_does_not_fall_back_to_current_directory(tmp_path, scan):
    # --config の設定ファイルのディレクトリに無ければ、カレントディレクトリにあっても読まない
    write(tmp_path / "conf" / "x.toml", '[rules]\nfiles = ["my-rules.toml"]\n')
    write(tmp_path / "my-rules.toml", ACME_RULE)
    write(tmp_path / "a.txt", "x\n")
    run = scan("a.txt", extra=("--config", "conf/x.toml"))
    assert run.code == 2
    assert "利用者の規則ファイル（[rules] の files の 1 番目）が見つかりません" in run.stderr


def test_absolute_path(tmp_path, scan):
    value = acme_value(FakeFactory())
    rules = write(tmp_path / "elsewhere" / "my-rules.toml", ACME_RULE)
    write(tmp_path / "conf" / "x.toml", f'[rules]\nfiles = ["{rules}"]\n')
    write(tmp_path / "a.txt", f"キーは{value}です\n")
    run = scan("a.txt", extra=("--config", "conf/x.toml"))
    assert run.code == 1, run.stderr


# ---------------------------------------------------------------------------
# 利用者の規則での検出


def test_user_rule_detects_its_format(tmp_path, scan):
    f = FakeFactory()
    value, gh = acme_value(f), f.github()
    config_with(tmp_path, "my-rules.toml")
    write(tmp_path / "my-rules.toml", ACME_RULE)
    write(tmp_path / "a.txt", f"キーは{value}です\n同梱の規則: {gh.value}\n")
    write(tmp_path / "b.csv", f"サービス,メモ\nacme,設定：{value}\n")
    run = scan("a.txt", "b.csv", extra=("--fail-on", "medium"))
    assert run.code == 1, run.stderr
    by_rule = {tuple(f["rule_ids"]): f for f in run.findings["findings"]}
    assert set(by_rule) == {("acme-token",), ("github-token",)}
    acme = by_rule[("acme-token",)]
    # 確度と見せる接頭辞は、規則どおり
    assert acme["confidence"] == "medium"
    assert acme["masked_value"] == f"acme_…（{len(value)} 文字）"
    assert acme["name"] == "ACME のトークン"
    assert acme["kind"] == "業務のサービス"
    assert sorted(loc["kind"] for loc in acme["locations"]) == ["csv", "text"]
    # 確度「中」なので、基準を「高」にすると終了コード 0
    write(tmp_path / "a.txt", f"キーは{value}です\n")
    assert scan("a.txt", extra=("--fail-on", "high")).code == 0


def test_user_rule_with_group_and_no_prefix(tmp_path, scan):
    f = FakeFactory()
    text = f.example("orbit-pass={alnum:20}")
    value = text.split("=", 1)[1]
    config_with(tmp_path, "my-rules.toml")
    write(tmp_path / "my-rules.toml", ORBIT_RULE)
    write(tmp_path / "a.txt", f"接続は {text} で\n")
    run = scan("a.txt")
    assert run.code == 1, run.stderr
    (finding,) = run.findings["findings"]
    assert finding["confidence"] == "high"
    assert finding["length"] == len(value)
    assert finding["masked_value"] == f"•••（{len(value)} 文字・英大／英小／数字）"


def test_rules_from_several_files_in_order(tmp_path):
    words_only = write(tmp_path / "w.toml", '[proximity]\nwords = ["保守窓口"]\n')
    acme = write(tmp_path / "a.toml", ACME_RULE)
    orbit = write(tmp_path / "o.toml", ORBIT_RULE)
    known = load_known_rules()
    rules, labels = load_user_rules([str(orbit), str(words_only), str(acme)], known, load_labels())
    # 同梱の規則のあとに、files に並べた順
    assert [r.id for r in rules] == [r.id for r in known] + ["orbit-pass", "acme-token"]
    assert "保守窓口" in labels.proximity
    # 同じ入力なら、結果は毎回同じ
    again = load_user_rules([str(orbit), str(words_only), str(acme)], known, load_labels())
    assert [r.id for r in again[0]] == [r.id for r in rules]
    assert again[1] == labels


def test_no_user_files_keeps_bundled_rules_and_words():
    known, labels = load_known_rules(), load_labels()
    rules, merged = load_user_rules([], known, labels)
    assert rules == known
    assert merged == labels


def test_user_words_are_added_with_word_key(tmp_path):
    path = write(
        tmp_path / "w.toml",
        "[password]\n"
        'words = ["ＶＡＵＬＴ　Code", "合鍵"]\n'
        "[secret]\n"
        'words = ["Deploy-Key"]\n'
        "[id]\n"
        'words = ["担当者コード"]\n'
        "[proximity]\n"
        'words = ["保守　窓口"]\n',
    )
    base = load_labels()
    _, labels = load_user_rules([str(path)], [], base)
    assert labels.password == base.password | {"vaultcode", "合鍵"}
    assert labels.secret == base.secret | {"deploy-key"}
    assert labels.id == base.id | {"担当者コード"}
    assert labels.proximity == base.proximity | {"保守窓口"}
    assert {"vaultcode", "担当者コード", "deploy-key"} <= labels.header_words
    assert "保守窓口" in labels.all_words and "保守窓口" not in labels.header_words


# ---------------------------------------------------------------------------
# 利用者の語: CSV の見出しの行の判定と、前後の文脈の伏せ字の例外


def _titled_csv(path, value):
    # 1 行目は表題で、語と一致する欄が無い。2 行目の見出しは、利用者の語とだけ一致する
    write(path, f"顧客台帳\n担当者コード,合鍵,備考\nT-01,{value},なし\n")


def test_user_words_find_csv_header(tmp_path, scan):
    value = acme_value(FakeFactory())
    _titled_csv(tmp_path / "a.csv", value)
    write(tmp_path / "rules.toml", ACME_RULE)

    config_with(tmp_path, "rules.toml")
    without = scan("a.csv")
    (loc,) = without.findings["findings"][0]["locations"]
    assert loc["column_name"] is None  # 見出しの行が見つからない

    write(
        tmp_path / "words.toml",
        '[password]\nwords = ["合鍵"]\n[id]\nwords = ["担当者コード"]\n',
    )
    config_with(tmp_path, "rules.toml", "words.toml")
    run = scan("a.csv")
    assert run.code == 1, run.stderr
    (loc,) = run.findings["findings"][0]["locations"]
    assert (loc["row"], loc["column_index"], loc["column_name"]) == (3, 2, "合鍵")


def test_user_words_stay_in_context(tmp_path, scan):
    value = acme_value(FakeFactory())
    write(tmp_path / "a.txt", f"vaultcode: {value}\n")
    write(tmp_path / "rules.toml", ACME_RULE)
    config_with(tmp_path, "rules.toml")
    without = scan("a.txt")
    context = without.findings["findings"][0]["locations"][0]["context"]
    assert "vaultcode" not in context

    write(tmp_path / "words.toml", '[password]\nwords = ["VaultCode"]\n')
    config_with(tmp_path, "rules.toml", "words.toml")
    run = scan("a.txt")
    context = run.findings["findings"][0]["locations"][0]["context"]
    assert context.startswith("vaultcode: ")
    assert value not in context
    assert "vaultcode" in run.report


# ---------------------------------------------------------------------------
# 誤り: 終了コード 2。ファイルのパスと中身を出さない


TOKEN = FakeFactory(seed=31).github().value


def _assert_quiet(run, *secrets: str) -> None:
    assert run.code == 2
    assert run.run_dir is None
    assert run.stdout == ""
    assert run.stderr.startswith("エラー: ")
    assert run.stderr.count("\n") == 1
    for secret in (SECRET, TOKEN[4:], *secrets):
        assert not fragments(secret) & fragments(run.stderr + run.stdout)


FILE_ERRORS = [
    # （ファイルの中身、メッセージ）
    (f'x = "{SECRET}', "を UTF-8 の TOML として読めません"),
    (f"{SECRET} = 1\n", "に使えない表かキーがあります"),
    (f"[{TOKEN}]\nwords = []\n", "に使えない表かキーがあります"),
    (f'[password]\nwords = ["a"]\n{SECRET} = 1\n', "の [password] の中に使えないキーがあります"),
    (f'[secret]\nword = ["{SECRET}"]\n', "の [secret] の中に使えないキーがあります"),
    (f'password = "{SECRET}"\n', "の [password] が表ではありません"),
    (f'[id]\nwords = "{SECRET}"\n', "の [id] の words が正しくありません"),
    ("[id]\nwords = []\n", "の [id] の words が正しくありません"),
    ("[proximity]\n", "の [proximity] の words が正しくありません"),
    (f'[proximity]\nwords = ["{SECRET}", 1]\n', "の [proximity] の words が正しくありません"),
    (f'[password]\nwords = ["{SECRET}", ""]\n', "の [password] の words が正しくありません"),
    (f'[password]\nwords = ["{SECRET}", "　 "]\n', "の [password] の words が正しくありません"),
    ("", "に規則も語もありません"),
    (f"# {SECRET}\n", "に規則も語もありません"),
    ("rules = []\n", ": 規則ファイルに規則がありません"),
    (f'rules = "{SECRET}"\n', ": 規則ファイルに規則がありません"),
    # 規則の項目の誤り（規則の ID を示す）
    (rule_item(example=None), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(**{SECRET: '"x"'}), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(confidence=f'"{SECRET}"'), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(confidence=f'["{SECRET}"]'), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(confidence='{ value = "high" }'), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(keywords=f'["{SECRET}"]'), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(group='"0"'), ": 規則ファイルの項目が正しくありません: x-rule"),
    (rule_item(example=f'"{SECRET}"'), ": 規則の試験用の値の型が正しくありません: x-rule"),
    (rule_item(regex=f"'({SECRET}'"), ": 規則の正規表現を読めません: x-rule"),
    (rule_item(regex=f"'{TOKEN}(x)'", group="2"), ": 規則の値のグループが正しくありません: x-rule"),
    (
        rule_item(regex=f"'[[:alpha:]]{SECRET}'"),
        ": 規則の正規表現に、Python で意味が変わる記法があります（POSIX の文字クラス）: x-rule",
    ),
    (
        rule_item(regex=f"'abc(?i){TOKEN}'"),
        ": 規則の正規表現に、Python で意味が変わる記法があります（式の途中に置いた全体のフラグ）",
    ),
    (
        rule_item(ignore_values=f"['{SECRET}\\z']"),
        ": 規則の正規表現に、Python で意味が変わる記法があります（\\z（文字列の終わり））: x-rule",
    ),
    # 読めない ID は番号で示す
    (rule_item(id=f'"{SECRET}!"'), ": 規則の ID が正しくないか重なっています: 1 番目の規則"),
    (
        rule_item() + rule_item(id=f'"{TOKEN}"'),
        ": 規則の ID が正しくないか重なっています: 2 番目の規則",
    ),
    (
        rule_item() + rule_item(id=None, name=f'"{SECRET}"'),
        ": 規則ファイルの項目が正しくありません: 2 番目の規則",
    ),
    # 同じファイルの中の ID の重なり
    (rule_item() + rule_item(), ": 規則の ID が正しくないか重なっています: x-rule"),
    # 同梱の規則と同じ ID
    (
        rule_item(id='"github-token"'),
        ": 規則の ID が、同梱の規則かほかの利用者の規則と重なっています: github-token",
    ),
]


@pytest.mark.parametrize("content,expected", FILE_ERRORS)
def test_user_file_errors(tmp_path, scan, content, expected):
    # パスにも秘密らしい文字列を入れ、メッセージに出ないことを確かめる
    write(tmp_path / f"cfg-{SECRET}" / f"{TOKEN}.toml", content)
    write(tmp_path / "ok.toml", '[password]\nwords = ["合鍵"]\n')
    config_with(tmp_path, "ok.toml", f"cfg-{SECRET}/{TOKEN}.toml")
    write(tmp_path / "a.txt", "x\n")
    run = scan("a.txt")
    _assert_quiet(run)
    assert f"エラー: 利用者の規則ファイル（[rules] の files の 2 番目）{expected}" in run.stderr


def test_user_file_missing(tmp_path, scan):
    config_with(tmp_path, f"{TOKEN}/{SECRET}.toml")
    write(tmp_path / "a.txt", "x\n")
    run = scan("a.txt")
    _assert_quiet(run)
    assert (
        run.stderr == "エラー: 利用者の規則ファイル（[rules] の files の 1 番目）が見つかりません\n"
    )


def test_user_file_is_a_directory(tmp_path, scan):
    (tmp_path / f"{SECRET}.toml").mkdir()
    config_with(tmp_path, f"{SECRET}.toml")
    write(tmp_path / "a.txt", "x\n")
    run = scan("a.txt")
    _assert_quiet(run)
    assert "利用者の規則ファイル（[rules] の files の 1 番目）を読めません（" in run.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root は権限に関わらず読める")
def test_user_file_unreadable(tmp_path, scan):
    path = write(tmp_path / f"{SECRET}.toml", ACME_RULE)
    path.chmod(0)
    try:
        config_with(tmp_path, f"{SECRET}.toml")
        write(tmp_path / "a.txt", "x\n")
        run = scan("a.txt")
    finally:
        path.chmod(0o600)
    _assert_quiet(run)
    assert run.stderr == (
        "エラー: 利用者の規則ファイル（[rules] の files の 1 番目）"
        "を読めません（PermissionError）\n"
    )


@pytest.mark.parametrize(
    "data",
    [
        f'[password]\nwords = ["{SECRET}"]\n'.encode("cp932") + b"\x82\xa0",
        f'[password]\nwords = ["{SECRET}"]\n'.encode("utf-16"),
    ],
)
def test_user_file_not_utf8(tmp_path, scan, data):
    (tmp_path / "w.toml").write_bytes(data)
    config_with(tmp_path, "w.toml")
    write(tmp_path / "a.txt", "x\n")
    run = scan("a.txt")
    _assert_quiet(run)
    assert (
        "利用者の規則ファイル（[rules] の files の 1 番目）を UTF-8 の TOML として読めません"
        in (run.stderr)
    )


def test_duplicate_id_across_user_files(tmp_path, scan):
    write(tmp_path / "a.toml", ACME_RULE)
    write(tmp_path / "b.toml", ORBIT_RULE)
    write(tmp_path / "c.toml", ACME_RULE.replace(r"{32}", "{40}"))
    config_with(tmp_path, "a.toml", "b.toml", "c.toml")
    write(tmp_path / "x.txt", "x\n")
    run = scan("x.txt")
    _assert_quiet(run)
    assert run.stderr == (
        "エラー: 利用者の規則ファイル（[rules] の files の 3 番目）: 規則の ID が、"
        "同梱の規則かほかの利用者の規則と重なっています: acme-token\n"
    )


def test_same_file_twice_with_rules_is_a_duplicate(tmp_path, scan):
    write(tmp_path / "a.toml", ACME_RULE)
    config_with(tmp_path, "a.toml", "./a.toml")
    write(tmp_path / "x.txt", "x\n")
    run = scan("x.txt")
    _assert_quiet(run)
    assert "files の 2 番目" in run.stderr and "acme-token" in run.stderr


def test_load_user_rules_error_is_rule_file_error(tmp_path):
    path = write(tmp_path / "a.toml", rule_item(regex=f"'({SECRET}'"))
    with pytest.raises(RuleFileError) as exc:
        load_user_rules([str(path)], load_known_rules(), load_labels())
    message = str(exc.value)
    assert "x-rule" in message
    assert str(tmp_path) not in message and SECRET not in message


# ---------------------------------------------------------------------------
# 利用者の規則に由来する文字列の伏せ字


def _outputs(run) -> list[str]:
    raw_json = (run.run_dir / "findings.json").read_text(encoding="utf-8")
    return [run.report, raw_json, run.stdout, run.stderr]


def test_rule_name_with_detected_value_is_masked(tmp_path, scan):
    """規則の名前に検出した値が入っていても、レポートの見出しを含むどの出力にも平文で残さない。"""
    f = FakeFactory()
    value = acme_value(f)
    config_with(tmp_path, "my-rules.toml")
    write(tmp_path / "my-rules.toml", ACME_RULE.replace("ACME のトークン", f"ACME {value}"))
    write(tmp_path / "a.txt", f"キーは{value}です\n")
    run = scan("a.txt")
    assert run.code == 1, run.stderr
    for text in _outputs(run):
        assert not fragments(value[5:]) & fragments(text)


def test_column_name_with_value_having_spaces_is_not_shown(tmp_path, scan):
    """両端に空白を含む値を拾う規則でも、その値を見出しに持つ列の名前は出さない。"""
    f = FakeFactory()
    value = "acme_" + f.chars("alpha", 8) + " "
    rule = rule_item(
        id='"spaced"',
        keywords='["acme_"]',
        regex="'acme_[A-Za-z]{8} '",
        example='"acme_{alpha:8} "',
    )
    config_with(tmp_path, "my-rules.toml")
    write(tmp_path / "my-rules.toml", rule)
    write(tmp_path / "a.tsv", f"{value}\tパスワード\n{value}\tx\n")
    run = scan("a.tsv")
    assert run.code == 1, run.stderr
    locations = [loc for item in run.findings["findings"] for loc in item["locations"]]
    assert locations and all(loc["column_name"] is None for loc in locations)
    for text in _outputs(run):
        assert not fragments(value[5:13]) & fragments(text)
