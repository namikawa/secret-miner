"""全角から半角への 1 文字ずつの置き換え。

全角の英数字・記号（U+FF01〜U+FF5E）と全角空白（U+3000）を、対応する半角の文字に
置き換えた写しを作る。1 文字を 1 文字に置き換えるので、写しの位置は元の位置と同じになる。
Unicode の NFKC 正規化は文字数が変わるので使わない。
"""

from __future__ import annotations

_TABLE = {cp: cp - 0xFEE0 for cp in range(0xFF01, 0xFF5F)}
_TABLE[0x3000] = 0x20

# 全角の英数字だけを半角にする表（伏せ字の並びを探すときに使う。全角の記号は区切りとして残す）
_ALNUM_TABLE = {
    cp: cp - 0xFEE0
    for cp in [*range(0xFF10, 0xFF1A), *range(0xFF21, 0xFF3B), *range(0xFF41, 0xFF5B)]
}

# 長音の異体（ラベルの語を照らすときに「ー」にそろえる）
_LONG_VOWELS = {ord(c): "ー" for c in "－ｰ―—‐−"}


def to_halfwidth(text: str) -> str:
    """全角の英数字・記号・空白を半角にした写しを返す（長さは変わらない）。"""
    return text.translate(_TABLE)


def alnum_to_halfwidth(text: str) -> str:
    """全角の英数字だけを半角にした写しを返す（長さは変わらない）。"""
    return text.translate(_ALNUM_TABLE)


def is_fullwidth_alnum(c: str) -> bool:
    return ord(c) in _ALNUM_TABLE


def word_key(text: str) -> str:
    """語を照らすための形にする（半角、小文字、空白なし、長音の異体をそろえる）。"""
    # 全角の「－」は半角の「-」にする前に、長音として「ー」にそろえる
    s = to_halfwidth(text.translate(_LONG_VOWELS)).lower()
    return "".join(s.split())
