"""試験用の偽の値を、実行時に作る。

実在の形のトークンを文字列のままリポジトリに置かないため、接頭辞は分けて書き、
本体は乱数で作る。本体は「英大・英小・数字」を順に繰り返すので、どの 4 文字の断片にも
3 種の文字が入り、レポートの決まった文言や数字と偶然に一致しない（漏れの試験のため）。
"""

from __future__ import annotations

import base64
import random
from dataclasses import dataclass

UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
LOWER = "abcdefghijkmnpqrstuvwxyz"
DIGITS = "23456789"


@dataclass(frozen=True)
class Fake:
    rule_id: str
    value: str  # 検出される値（規則の値のグループ）
    text: str  # 文書に書く形（認証ヘッダなら「Authorization: Bearer <値>」）
    show_prefix: int


class FakeFactory:
    def __init__(self, seed: int = 20261113) -> None:
        self.rng = random.Random(seed)

    def mixed(self, n: int, classes: tuple[str, ...] = (UPPER, LOWER, DIGITS)) -> str:
        return "".join(self.rng.choice(classes[i % len(classes)]) for i in range(n))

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
        """代表 12 種の値を 1 つずつ（GitHub は 2 形式）。"""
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
