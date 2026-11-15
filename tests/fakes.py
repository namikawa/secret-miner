"""試験用の偽の値を、実行時に作る。

実在の形のトークンを文字列のままリポジトリに置かないため、接頭辞は分けて書き、
本体は乱数で作る。本体は「英大・英小・数字」を順に繰り返すので、どの 4 文字の断片にも
3 種の文字が入り、レポートの決まった文言や数字と偶然に一致しない（漏れの試験のため）。
"""

from __future__ import annotations

import base64
import random
from dataclasses import dataclass
from importlib import resources

from secret_miner.rules import Rule, parse_example

UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
LOWER = "abcdefghijkmnpqrstuvwxyz"
DIGITS = "23456789"

# 試験用の値の型（known.toml の example）の文字の種類ごとに、順に繰り返す文字の集合と、
# 間に挟む記号。記号は先頭と末尾に置かない（前後の文字との境界の条件を変えないため）
_EXAMPLE_CYCLES: dict[str, tuple[tuple[str, ...], str]] = {
    "alnum": ((UPPER, LOWER, DIGITS), ""),
    "alpha": ((UPPER, LOWER), ""),
    "upper": ((UPPER,), ""),
    "lower": ((LOWER,), ""),
    "digit": ((DIGITS,), ""),
    "hex": (("abcdef", DIGITS), ""),
    "base64": ((UPPER, LOWER, DIGITS), "+/"),
    "base64url": ((UPPER, LOWER, DIGITS), "-_"),
    "base32": ((UPPER, "234567"), ""),
}


@dataclass(frozen=True)
class Fake:
    rule_id: str
    value: str  # 検出される値（規則の値のグループ）
    text: str  # 文書に書く形（認証ヘッダなら「Authorization: Bearer <値>」）
    show_prefix: int


# CSS の色や決まった語と重なる断片を、漏れとして誤認しない値を作る。
_REPORT_CSS = (
    resources.files("secret_miner").joinpath("data/report.css").read_text(encoding="utf-8")
)
_CSS_FRAGMENTS = {_REPORT_CSS[i : i + 4] for i in range(len(_REPORT_CSS) - 3)}


class FakeFactory:
    def __init__(self, seed: int = 20261113) -> None:
        self.rng = random.Random(seed)

    def mixed(self, n: int, classes: tuple[str, ...] = (UPPER, LOWER, DIGITS)) -> str:
        return "".join(self.rng.choice(classes[i % len(classes)]) for i in range(n))

    def chars(self, kind: str, n: int) -> str:
        """試験用の値の型の 1 つの部分（`{種類:長さ}`）を作る。"""
        cycle, symbols = _EXAMPLE_CYCLES[kind]
        while True:
            out = []
            for i in range(n):
                if symbols and 0 < i < n - 1 and i % 7 == 3:
                    out.append(symbols[(i // 7) % len(symbols)])
                else:
                    out.append(self.rng.choice(cycle[i % len(cycle)]))
            value = "".join(out)
            if not any(value[i : i + 4] in _CSS_FRAGMENTS for i in range(len(value) - 3)):
                return value

    def example(self, example: str) -> str:
        """試験用の値の型から文字列を作る（例: `ghp_{alnum:36}`）。"""
        return "".join(
            part if isinstance(part, str) else self.chars(*part) for part in parse_example(example)
        )

    def for_rule(self, rule: Rule) -> Fake:
        """規則の試験用の値の型から、文書に書く形と、検出される値を作る。"""
        text = self.example(rule.example)
        match = rule.pattern.search(text)
        assert match is not None, rule.id
        return Fake(rule.id, match.group(rule.group), text, rule.show_prefix)

    def undetected(self) -> str:
        """数字を含み、どの規則にも当たらない形の値。"""
        return self.mixed(14)

    def github(self) -> Fake:
        v = "gh" + "p_" + self.mixed(36)
        return Fake("github-token", v, v, 4)

    def github_fine_grained(self) -> Fake:
        v = "github" + "_pat_" + self.mixed(82)
        return Fake("github-token", v, v, 4)

    def gitlab(self) -> Fake:
        v = "gl" + "pat-" + self.mixed(20)
        return Fake("gitlab-pat", v, v, 6)

    def slack_token(self) -> Fake:
        v = "xo" + "xb-" + self.mixed(12) + "-" + self.mixed(12) + "-" + self.mixed(24)
        return Fake("slack-token", v, v, 5)

    def slack_webhook(self) -> Fake:
        path = "T" + self.mixed(10) + "/B" + self.mixed(10) + "/" + self.mixed(24)
        v = "https://hooks." + "slack.com/" + "services/" + path
        return Fake("slack-webhook-url", v, v, 23)

    def google(self) -> Fake:
        v = "AI" + "za" + self.mixed(35)
        return Fake("google-api-key", v, v, 4)

    def openai(self) -> Fake:
        v = "sk-" + "proj-" + self.mixed(58) + "T3Blbk" + "FJ" + self.mixed(58)
        return Fake("openai-api-key", v, v, 3)

    def anthropic(self) -> Fake:
        v = "sk-" + "ant-" + "api03-" + self.mixed(93) + "AA"
        return Fake("anthropic-api-key", v, v, 7)

    def stripe(self) -> Fake:
        v = "sk_" + "live_" + self.mixed(24)
        return Fake("stripe-key", v, v, 8)

    def jwt(self) -> Fake:
        v = "ey" + "J" + self.mixed(30) + ".ey" + "J" + self.mixed(40) + "." + self.mixed(43)
        return Fake("jwt", v, v, 3)

    def aws(self) -> Fake:
        v = "AK" + "IA" + self.mixed(16, (UPPER, "234567"))
        return Fake("aws-access-key-id", v, v, 4)

    def bearer(self) -> Fake:
        v = self.mixed(40)
        return Fake("authorization-header", v, "Authorization: " + "Bearer " + v, 0)

    def basic(self) -> Fake:
        raw = f"user{self.mixed(6)}:{self.mixed(12)}".encode()
        v = base64.b64encode(raw).decode()
        return Fake("authorization-header", v, "Authorization: " + "Basic " + v, 0)

    def private_key(self, json_escaped: bool = False) -> Fake:
        nl = "\\n" if json_escaped else "\n"
        body = nl.join(self.mixed(64) for _ in range(4))
        head = "-----BEGIN RSA " + "PRIVATE KEY-----"
        tail = "-----END RSA " + "PRIVATE KEY-----"
        v = head + nl + body + nl + tail
        return Fake("private-key", v, v, 10)

    def all_rules(self) -> list[Fake]:
        """PR 1 の代表 12 種の値を 1 つずつ（GitHub は 2 形式）。"""
        return [
            self.private_key(),
            self.aws(),
            self.github(),
            self.github_fine_grained(),
            self.gitlab(),
            self.slack_token(),
            self.slack_webhook(),
            self.google(),
            self.openai(),
            self.anthropic(),
            self.stripe(),
            self.jwt(),
            self.bearer(),
            self.basic(),
        ]


def fullwidth(text: str) -> str:
    """ASCII の英数字・記号と空白を全角にする。"""
    out = []
    for c in text:
        if c == " ":
            out.append("\u3000")
        elif "!" <= c <= "~":
            out.append(chr(ord(c) + 0xFEE0))
        else:
            out.append(c)
    return "".join(out)


def fragments(text: str, size: int = 4) -> set[str]:
    return {text[i : i + size] for i in range(len(text) - size + 1)}
