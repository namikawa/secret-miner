"""文字コードとバイナリの判定。受け入れ基準 4・5（バイナリ）。"""

from __future__ import annotations

import codecs

import pytest
from fakes import FakeFactory


def contexts(run):
    return [loc["context"] for f in run.findings["findings"] for loc in f["locations"]]


def text_for(value: str) -> str:
    return f"設定メモ\nキーは{value}です。\n"


@pytest.mark.parametrize(
    "name,encode",
    [
        ("utf8-bom", lambda s: codecs.BOM_UTF8 + s.encode("utf-8")),
        ("utf16le-bom", lambda s: codecs.BOM_UTF16_LE + s.encode("utf-16-le")),
        ("utf16be-bom", lambda s: codecs.BOM_UTF16_BE + s.encode("utf-16-be")),
        ("utf8", lambda s: s.encode("utf-8")),
        ("cp932", lambda s: s.encode("cp932")),
        ("iso2022jp", lambda s: s.encode("iso2022_jp")),
    ],
)
@pytest.mark.parametrize("ext", ["txt", "csv"])
def test_encodings_are_detected(tmp_path, scan, name, encode, ext):
    gh = FakeFactory().github()
    (tmp_path / f"{name}.{ext}").write_bytes(encode(text_for(gh.value)))
    run = scan(f"{name}.{ext}")
    assert run.code == 1, run.stderr
    assert run.findings["files"] == []  # UTF-16 もバイナリとして除外しない
    (finding,) = run.findings["findings"]
    (loc,) = finding["locations"]
    if ext == "txt":
        assert (loc["line"], loc["column"]) == (2, 4)
        assert "キーは" in loc["context"]
    else:
        assert (loc["row"], loc["char"]) == (2, 4)
        assert loc["context"].startswith("キーは")


def test_broken_utf8_is_replaced_and_partial(tmp_path, scan):
    gh = FakeFactory().github()
    data = ("日本語の文章です。" * 200 + "\n").encode() + b"\xff" + text_for(gh.value).encode()
    (tmp_path / "broken.txt").write_bytes(data)
    run = scan("broken.txt")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert entry["status"] == "partial"
    assert entry["reasons"] == ["UTF-8 として読めない箇所を置換した"]
    assert "キーは" in contexts(run)[0]


def test_euc_jp_with_configured_encoding(tmp_path, scan):
    gh = FakeFactory().github()
    (tmp_path / "secret-miner.toml").write_text(
        '[scan]\nencoding = { "legacy/**" = "euc_jp" }\n', encoding="utf-8"
    )
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.txt").write_bytes(text_for(gh.value).encode("euc_jp"))
    run = scan("legacy")
    assert run.code == 1
    assert "キーは" in contexts(run)[0]


def test_utf16_without_bom_with_configured_encoding(tmp_path, scan):
    gh = FakeFactory().github()
    (tmp_path / "secret-miner.toml").write_text(
        '[scan]\nencoding = { "*.txt" = "utf-16-le" }\n', encoding="utf-8"
    )
    (tmp_path / "w.txt").write_bytes(text_for(gh.value).encode("utf-16-le"))
    run = scan("w.txt")
    assert run.code == 1
    assert run.findings["files"] == []
    assert "キーは" in contexts(run)[0]


def test_utf16_without_bom_and_without_setting_is_binary(tmp_path, scan):
    gh = FakeFactory().github()
    (tmp_path / "w.txt").write_bytes(text_for(gh.value).encode("utf-16-le"))
    (tmp_path / "ok.txt").write_text("検出なし\n", encoding="utf-8")
    run = scan("w.txt", "ok.txt")
    assert run.code == 0  # バイナリの除外は終了コードに影響しない
    (entry,) = run.findings["files"]
    assert entry["status"] == "excluded"


def test_configured_encoding_that_cannot_decode_fails(tmp_path, scan):
    (tmp_path / "secret-miner.toml").write_text(
        '[scan]\nencoding = { "*.txt" = "utf-8" }\n', encoding="utf-8"
    )
    (tmp_path / "s.txt").write_bytes("キーは値です\n".encode("cp932"))
    run = scan("s.txt")
    assert run.code == 2
    (entry,) = run.findings["files"]
    assert entry["status"] == "unscanned"
    assert entry["reasons"] == ["設定で指定した文字コードで読めない"]


def test_binary_is_excluded_without_affecting_exit_code(tmp_path, scan):
    gh = FakeFactory().github()
    (tmp_path / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + gh.value.encode())
    (tmp_path / "a.txt").write_text(text_for(gh.value), encoding="utf-8")
    run = scan("img.png", "a.txt")
    assert run.code == 1
    (entry,) = run.findings["files"]
    assert entry["status"] == "excluded"
    assert entry["affects_exit_code"] is False
    assert "バイナリ" in run.report


def test_configured_encoding_strips_bom(tmp_path, scan):
    gh = FakeFactory().github()
    (tmp_path / "secret-miner.toml").write_text(
        '[scan]\nencoding = { "*.csv" = "utf-8", "*.txt" = "utf-8" }\n', encoding="utf-8"
    )
    (tmp_path / "a.csv").write_bytes(codecs.BOM_UTF8 + f"ID,メモ\nalice,{gh.value}\n".encode())
    (tmp_path / "b.txt").write_bytes(codecs.BOM_UTF8 + f"{gh.value}\n".encode())
    run = scan("a.csv", "b.txt")
    (finding,) = run.findings["findings"]
    csv_loc, text_loc = finding["locations"]
    assert csv_loc["column_name"] == "メモ"  # BOM を外したので 1 行目の「ID」が見出しの語に当たる
    assert (text_loc["line"], text_loc["column"]) == (1, 1)


@pytest.mark.parametrize("delimiter", [",", ";"])
def test_configured_encoding_bom_before_quoted_first_field(tmp_path, scan, delimiter):
    f = FakeFactory()
    pem, gh = f.private_key(), f.github()
    (tmp_path / "secret-miner.toml").write_text(
        '[scan]\nencoding = { "*.csv" = "utf-8" }\n', encoding="utf-8"
    )
    body = f'"{pem.value}"{delimiter}memo\nfoo{delimiter}{gh.value}\n'
    (tmp_path / "k.csv").write_bytes(codecs.BOM_UTF8 + body.encode())
    run = scan("k.csv")
    assert run.code == 1
    assert run.findings["files"] == [] and run.findings["warnings"] == []
    by_rule = {rid: f["locations"][0] for f in run.findings["findings"] for rid in f["rule_ids"]}
    key = by_rule["private-key"]
    assert (key["row"], key["column_index"], key["char"], key["start_line"]) == (1, 1, 1, 1)
    token = by_rule["github-token"]
    assert (token["row"], token["column_index"], token["char"]) == (2, 2, 1)
