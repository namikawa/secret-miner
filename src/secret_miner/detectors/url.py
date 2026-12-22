"""URL の中の認証情報の検出器（6.4）。

URL の範囲は extract.url_spans で決め、文字列を書き換えずに、元の位置のまま分解する。

- ユーザー情報のパスワード: `https://<ユーザー>:<パスワード>@host/...`、
  `postgres://<ユーザー>:<パスワード>@host/db` など（データベースの接続文字列を含む）
- クエリの値: `?` か `&` の後ろの `<名前>=<値>`。HTML の `&amp;` は `&` に戻さず、そのまま
  区切りとして読む。値は `&`、`#`、URL の終わりで切り、6.3 の包みを外す手順はかけない。
  パーセントエンコードも戻さない（同じ値のまとめも、元の文字列のままの値で行う）
- 断片の値: `#` の直後の `<名前>=<値>`（`#access_token=…`）。クエリの値と同じに扱う
- 名前の一覧（認証情報を示す名前、署名、名前が曖昧なもの、会議の参加用パスコード）は
  data/values.toml の [url] に置く

値には、ラベルの値と同じ除外（6.7 の表）をかける。名前が曖昧なクエリは、値が検出用の値らしい
文字列で 20 文字以上のときだけ拾い、UUID の形と内部 ID らしい値は拾わない。
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from itertools import chain

from ..extract import url_spans
from ..rules import Rule
from ..sources import Unit
from ..values import confidence, discard_reason, is_detect_like
from . import Hit

_NO_PATTERN = re.compile("(?!)")


def _rule(rule_id: str, name: str, kind: str, conf: str) -> Rule:
    return Rule(
        id=rule_id,
        name=name,
        kind=kind,
        confidence=conf,
        keywords=(),
        pattern=_NO_PATTERN,
        group=0,
        show_prefix=0,
        known_format=False,
    )


_KIND = "URL の中の認証情報"
PASSWORD_RULE = _rule("url-password", "URL のパスワード", _KIND, "high")
CREDENTIAL_RULE = _rule("url-credential", "URL の認証情報（クエリ）", _KIND, "high")
SIGNATURE_RULE = _rule("url-signature", "URL の署名", _KIND, "medium")
AMBIGUOUS_RULE = _rule("url-ambiguous", "URL のクエリの値", _KIND, "low")
MEETING_RULE = _rule("meeting-passcode", "会議のパスコード", "会議のパスコード", "low")

# 名前が曖昧なクエリの値の長さの下限
AMBIGUOUS_MIN = 20

# `<名前>=<値>`。値は `&` と `#` の手前まで
_NAME_VALUE = r"([A-Za-z0-9_.\-\[\]]{1,64})=([^&#]*)"
# `?` か `&`（`&amp;` を含む）の後ろ
_PARAM_RE = re.compile(r"(?:\?|&(?:amp;)?)" + _NAME_VALUE)
# 断片の `#` の直後。値の中の `?` より後ろ（`#route=/cb?token=…`）を _PARAM_RE でも読むため、
# 1 つの式にまとめない
_FRAGMENT_RE = re.compile("#" + _NAME_VALUE)
_AUTHORITY_END_RE = re.compile(r"[/?#]")
# UUID の形（8-4-4-4-12 の 16 進数）
_UUID_RE = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
# 内部 ID らしい値: 英大文字と数字の並びを記号でつないだもの（`PRJ-2024-000123`）と、
# 英字の後ろに数字が続くもの（`ticket20240101000123`）
_INTERNAL_ID_RE = re.compile(r"[A-Z0-9]+(?:[-_.:][A-Z0-9]+)+|[A-Za-z]+[-_]?[0-9]+")


@dataclass(frozen=True)
class UrlWords:
    password: frozenset[str]
    secret: frozenset[str]
    signature: frozenset[str]
    ambiguous: frozenset[str]
    meeting_hosts: tuple[str, ...]
    meeting_names: frozenset[str]


@lru_cache(maxsize=1)
def url_words() -> UrlWords:
    """同梱の名前の一覧（data/values.toml の [url]）を読む。名前は英字を小文字にして照らす。"""
    data = resources.files("secret_miner").joinpath("data", "values.toml").read_bytes()
    table = tomllib.loads(data.decode("utf-8"))["url"]

    def names(values: list[str]) -> frozenset[str]:
        return frozenset(v.lower() for v in values)

    return UrlWords(
        password=names(table["password"]),
        secret=names(table["secret"]),
        signature=names(table["signature"]),
        ambiguous=names(table["ambiguous"]),
        meeting_hosts=tuple(h.lower() for h in table["meeting"]["hosts"]),
        meeting_names=names(table["meeting"]["names"]),
    )


def is_uuid(value: str) -> bool:
    return _UUID_RE.fullmatch(value) is not None


def is_internal_id(value: str) -> bool:
    """内部 ID らしい値（`PRJ-2024-000123`、`ticket20240101000123`）。"""
    return _INTERNAL_ID_RE.fullmatch(value) is not None


def _host(norm: str, start: int, end: int) -> str:
    """URL の [start, end) の中の、ユーザー情報とポートを除いたホスト名（英小文字）。"""
    host = norm[start:end]
    at = host.rfind("@")
    if at >= 0:
        host = host[at + 1 :]
    if host.startswith("["):  # IPv6 の書き方
        return host.split("]", 1)[0].lower()
    return host.split(":", 1)[0].lower()


def _is_meeting_host(host: str, hosts: tuple[str, ...]) -> bool:
    return any(host == h or host.endswith("." + h) for h in hosts)


def _userinfo_password(unit: Unit, body: int, authority_end: int, hits: list[Hit]) -> None:
    """`<スキーム>://<ユーザー>:<パスワード>@host` のパスワードを拾う。"""
    norm = unit.norm
    at = norm.rfind("@", body, authority_end)
    if at < 0:
        return
    colon = norm.find(":", body, at)
    if colon < 0 or colon + 1 >= at:
        return
    start, end = colon + 1, at
    value = norm[start:end]
    if discard_reason(value, secret=False, password=False) is not None:
        return
    conf = confidence(value, strong_separator=True)
    hits.append(Hit(unit, start, end, PASSWORD_RULE, conf, [PASSWORD_RULE.id]))


def _query_hit(
    unit: Unit, name: str, start: int, end: int, meeting: bool, words: UrlWords
) -> Hit | None:
    value = unit.norm[start:end]
    if meeting and name in words.meeting_names:
        if discard_reason(value, secret=False, password=False) is not None:
            return None
        return Hit(unit, start, end, MEETING_RULE, "low", [MEETING_RULE.id])
    if name in words.password or name in words.secret:
        secret = name in words.secret
        if discard_reason(value, secret=secret, password=False) is not None:
            return None
        conf = confidence(value, strong_separator=True)
        return Hit(unit, start, end, CREDENTIAL_RULE, conf, [CREDENTIAL_RULE.id])
    if name in words.signature:
        if discard_reason(value, secret=False, password=False) is not None:
            return None
        conf = confidence(value, strong_separator=False)
        return Hit(unit, start, end, SIGNATURE_RULE, conf, [SIGNATURE_RULE.id])
    if name in words.ambiguous:
        if len(value) < AMBIGUOUS_MIN or not is_detect_like(value):
            return None
        if is_uuid(value) or is_internal_id(value):
            return None
        if discard_reason(value, secret=False, password=False) is not None:
            return None
        return Hit(unit, start, end, AMBIGUOUS_RULE, "low", [AMBIGUOUS_RULE.id])
    return None


def detect(unit: Unit) -> list[Hit]:
    """URL の中の認証情報の候補を返す。"""
    norm = unit.norm
    if "://" not in norm:
        return []
    words = url_words()
    hits: list[Hit] = []
    for start, end in url_spans(norm):
        body = norm.find("://", start, end) + 3
        found = _AUTHORITY_END_RE.search(norm, body, end)
        authority_end = found.start() if found else end
        _userinfo_password(unit, body, authority_end, hits)
        meeting = _is_meeting_host(_host(norm, body, authority_end), words.meeting_hosts)
        params = chain(
            _PARAM_RE.finditer(norm, authority_end, end),
            _FRAGMENT_RE.finditer(norm, authority_end, end),
        )
        for match in params:
            vs, ve = match.span(2)
            if vs == ve:
                continue
            hit = _query_hit(unit, match.group(1).lower(), vs, ve, meeting, words)
            if hit is not None:
                hits.append(hit)
    return hits
