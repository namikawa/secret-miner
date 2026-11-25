"""入力のファイルの列挙と除外、文字コードの判定、検査の単位への分割。

- ファイルとディレクトリを複数受け取り、ディレクトリは再帰的にたどる
  （シンボリックリンクはたどらない）
- 出力先は入力から除き、出力先やその中を直接指定したときは InputError を出す
- BOM、設定で指定した文字コード、バイナリ（先頭 8 KB の NUL）、テキストの上限を見る
- テキストはファイル全体を 1 単位に、CSV・TSV・Excel は欄ごとに 1 単位にする
"""

from __future__ import annotations

import bisect
import codecs
import csv
import io
import os
import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from .normalize import to_halfwidth, word_key

HEAD_BYTES = 8192
CHUNK_BYTES = 1 << 20
SNIFF_CHARS = 1 << 20
SNIFF_RECORDS = 20
# 見出しの欄として語と照らす長さの上限（長い欄は見出しとみなさない）
HEADER_CELL_MAX = 200
# 1 行目に語が無いとき、見出しの行を探す範囲（表計算ソフトの行番号で何行目まで）
HEADER_SEARCH_ROWS = 20
# UTF-8 として読めない箇所がこの割合未満なら、置換して UTF-8 で読む
UTF8_REPLACE_RATIO = 0.001

BINARY_REASON = "バイナリ（先頭 8 KB に NUL を含む）"

# CSV の読み直しを示す印。これを受け取ったら、そのファイルでそれまでに受け取った単位を捨てる
RESET = object()


class InputError(Exception):
    """入力の拒否。メッセージには入力した値を入れない。"""


# ---------------------------------------------------------------------------
# glob


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """glob を正規表現にする。`**` は 0 個以上のディレクトリ、`*` と `?` は `/` を含まない。"""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == n:
            out.append("(?:/.*)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            end = pattern.find("]", i + 2)
            if end == -1:
                out.append(re.escape("["))
                i += 1
            else:
                body = pattern[i + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = end + 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out), re.DOTALL)


def _glob_targets(display: str, rel: str) -> tuple[str, ...]:
    d = display.replace(os.sep, "/")
    while d.startswith("./"):
        d = d[2:]
    return (d, rel)


def _matches(patterns: Sequence[re.Pattern[str]], display: str, rel: str) -> bool:
    targets = _glob_targets(display, rel)
    return any(p.fullmatch(t) for p in patterns for t in targets)


def path_matches(patterns: Sequence[re.Pattern[str]], display: str, rel: str | None = None) -> bool:
    """表示するパスか相対パスが、glob のどれかに当たるか（`[scan]` の `exclude` と同じ照らし方）。

    rel が無いとき（入力の引数そのものの記録など）は、表示するパスだけで照らす。
    """
    return _matches(patterns, display, rel if rel is not None else display)


# ---------------------------------------------------------------------------
# 設定と記録


@dataclass
class ScanSettings:
    include: list[re.Pattern[str]] = field(default_factory=list)
    exclude: list[re.Pattern[str]] = field(default_factory=list)
    max_text_bytes: int = 50 * 1024 * 1024
    max_csv_field_chars: int = 64 * 1024 * 1024
    max_xlsx_bytes: int = 1024 * 1024 * 1024
    encodings: list[tuple[re.Pattern[str], str]] = field(default_factory=list)
    # CSV・TSV・Excel の見出しの行の判定に使う語（word_key をかけた形）
    header_words: frozenset[str] = frozenset()

    def encoding_for(self, entry: Entry) -> str | None:
        for pattern, codec in self.encodings:
            if _matches([pattern], entry.display, entry.rel):
                return codec
        return None


@dataclass
class Entry:
    display: str
    real: str
    rel: str
    table: str | None  # "csv" / "tsv" / "xlsx" / None（テキスト）


@dataclass
class FileRecord:
    """ファイルごとの検査の結果（状態、理由、警告）。

    status:
      scanned   最後まで検査した
      partial   一部のみ検査（終了コード 2）
      unscanned 未検査（終了コード 2）
      excluded  想定内の除外（バイナリ、シンボリックリンクなど。終了コードに影響しない）
    """

    path: str
    kind: str = "text"
    size: int = 0
    status: str = "scanned"
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def exclude(self, reason: str) -> None:
        self.status = "excluded"
        self.reasons.append(reason)

    def fail(self, reason: str) -> None:
        self.status = "unscanned"
        self.reasons.append(reason)

    def partial(self, reason: str) -> None:
        if self.status == "scanned":
            self.status = "partial"
        self.reasons.append(reason)

    @property
    def inspected(self) -> bool:
        return self.status in ("scanned", "partial")


# ---------------------------------------------------------------------------
# ファイルの列挙


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _table_kind(name: str) -> str | None:
    lower = name.lower()
    if lower.endswith(".csv"):
        return "csv"
    if lower.endswith(".tsv"):
        return "tsv"
    if lower.endswith((".xlsx", ".xlsm", ".xls", ".xlsb")):
        return "xlsx"
    return None


def collect_files(
    paths: list[str], out_dir: str, settings: ScanSettings
) -> tuple[list[Entry], list[FileRecord]]:
    """入力のパスからファイルを列挙する。

    返り値は、検査するファイルと、検査しないファイルの記録（シンボリックリンクなど）。
    含める・除く glob は、ディレクトリをたどって見つけたファイルにだけかける。

    引数は、ファイルを先、ディレクトリを後にし、それぞれ引数の文字列の順に並べ替えてから
    たどる。同じ実体のファイルは、最初に当たった経路（表示するパスと相対パス）で扱うので、
    引数の順によらず同じ扱いになり、直接指定したファイルはいつもその経路が優先される。
    入力の拒否のエラーの番号は、並べ替える前の、利用者が書いた順の番号にする。
    """
    out_real = os.path.realpath(out_dir)
    for pos, arg in enumerate(paths, 1):
        if not os.path.lexists(arg):
            raise InputError(f"入力のパスが見つかりません（{pos} 番目の入力）")
        if _within(os.path.realpath(arg), out_real):
            raise InputError(f"出力先かその中が入力に指定されています（{pos} 番目の入力）")

    entries: list[Entry] = []
    skipped: list[FileRecord] = []
    seen: set[str] = set()

    def add(display: str, path: str, rel: str) -> None:
        real = os.path.realpath(path)
        if real in seen:
            return
        seen.add(real)
        entries.append(Entry(display, real, rel, _table_kind(path)))

    def walk(dir_path: str, display_dir: str, rel_dir: str) -> None:
        try:
            with os.scandir(dir_path) as it:
                items = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            rec = FileRecord(path=display_dir, kind="dir")
            rec.fail(f"ディレクトリを読めない（{type(exc).__name__}）")
            skipped.append(rec)
            return
        for item in items:
            display = os.path.join(display_dir, item.name)
            rel = f"{rel_dir}/{item.name}" if rel_dir else item.name
            try:
                if item.is_symlink():
                    if not _matches(settings.exclude, display, rel):
                        rec = FileRecord(path=display, kind="link")
                        rec.exclude("シンボリックリンク（たどらない）")
                        skipped.append(rec)
                elif item.is_dir(follow_symlinks=False):
                    if _within(os.path.realpath(item.path), out_real):
                        continue
                    if _matches(settings.exclude, display + "/", rel + "/"):
                        continue
                    walk(item.path, display, rel)
                elif item.is_file(follow_symlinks=False):
                    if settings.include and not _matches(settings.include, display, rel):
                        continue
                    if _matches(settings.exclude, display, rel):
                        continue
                    add(display, item.path, rel)
                else:
                    rec = FileRecord(path=display, kind="other")
                    rec.exclude("通常のファイルではない")
                    skipped.append(rec)
            except OSError as exc:
                rec = FileRecord(path=display)
                rec.fail(f"ファイルの種類を確かめられない（{type(exc).__name__}）")
                skipped.append(rec)

    def order(arg: str) -> tuple[int, str]:
        if os.path.islink(arg):
            return (2, arg)
        if os.path.isfile(arg):
            return (0, arg)
        if os.path.isdir(arg):
            return (1, arg)
        return (2, arg)

    for arg in sorted(paths, key=order):
        if os.path.islink(arg):
            rec = FileRecord(path=arg, kind="link")
            rec.exclude("シンボリックリンク（たどらない）")
            skipped.append(rec)
        elif os.path.isdir(arg):
            walk(arg, arg, "")
        elif os.path.isfile(arg):
            add(arg, arg, os.path.basename(arg))
        else:
            rec = FileRecord(path=arg, kind="other")
            rec.exclude("通常のファイルではない")
            skipped.append(rec)
    return entries, skipped


# ---------------------------------------------------------------------------
# 検査の単位と場所


@dataclass(frozen=True)
class Location:
    """元のデータでの場所。kind は text・csv・xlsx・path。"""

    path: str
    kind: str
    line: int | None = None
    column: int | None = None
    row: int | None = None
    column_index: int | None = None
    column_name: str | None = None
    char: int | None = None
    start_line: int | None = None
    sheet: str | None = None
    sheet_index: int | None = None
    part: str | None = None

    def sort_key(self) -> tuple:
        if self.kind == "xlsx":
            return (
                self.path,
                self.kind,
                self.sheet_index or 0,
                self.row or 0,
                self.column_index or 0,
                {"cell": 0, "link": 1, "formula": 2}[self.part],
                self.char or 0,
            )
        return (
            self.path,
            self.kind,
            self.line or 0,
            self.row or 0,
            self.column_index or 0,
            self.column or 0,
            self.char or 0,
        )


class Unit:
    """検査の単位。text は元の文字列、norm は全角を半角にした写し（位置は同じ）。"""

    __slots__ = (
        "text",
        "norm",
        "path",
        "kind",
        "row",
        "column_index",
        "column_name",
        "start_line",
        "_line_starts",
        "sheet",
        "sheet_index",
        "part",
    )

    def __init__(
        self,
        text: str,
        path: str,
        kind: str,
        row: int | None = None,
        column_index: int | None = None,
        column_name: str | None = None,
        start_line: int | None = None,
        sheet: str | None = None,
        sheet_index: int | None = None,
        part: str | None = None,
    ) -> None:
        self.text = text
        self.norm = to_halfwidth(text)
        self.path = path
        self.kind = kind
        self.row = row
        self.column_index = column_index
        self.column_name = column_name
        self.start_line = start_line
        self.sheet = sheet
        self.sheet_index = sheet_index
        self.part = part
        self._line_starts: list[int] | None = None

    @property
    def is_row_cell(self) -> bool:
        return self.kind == "csv" or (self.kind == "xlsx" and self.part == "cell")

    def location(self, offset: int) -> Location:
        if self.kind in ("csv", "xlsx"):
            return Location(
                path=self.path,
                kind=self.kind,
                sheet=self.sheet,
                sheet_index=self.sheet_index,
                part=self.part,
                row=self.row,
                column_index=self.column_index,
                column_name=self.column_name,
                char=offset + 1,
                start_line=self.start_line,
            )
        if self.kind == "path":
            return Location(path=self.path, kind="path", char=offset + 1)
        if self._line_starts is None:
            self._line_starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        index = bisect.bisect_right(self._line_starts, offset) - 1
        return Location(
            path=self.path,
            kind="text",
            line=index + 1,
            column=offset - self._line_starts[index] + 1,
        )


@dataclass
class Row:
    """CSV・TSV の 1 件か Excel の 1 行と、それに効く見出しの行（表の検出器に渡す）。

    cells は列の順の欄の単位（空の欄は None）、header はその件に効く見出しの行の欄の文字列
    （見出しの行そのものなら、その行）、is_header はこの件が見出しの行か。
    """

    cells: list[Unit | None]
    header: list[str] | None
    is_header: bool


# ---------------------------------------------------------------------------
# 文字コード


@dataclass
class Decision:
    codec: str = "utf-8"
    errors: str = "strict"
    strip_bom: bool = False
    binary: bool = False
    fail_reason: str | None = None
    partial_reason: str | None = None


class _ErrorCounter:
    count = 0


_counter = _ErrorCounter()


def _count_errors(exc: UnicodeError) -> tuple[str, int]:
    if not isinstance(exc, UnicodeDecodeError):
        raise exc
    _counter.count += exc.end - exc.start
    return ("\ufffd", exc.end)


codecs.register_error("secret_miner.count", _count_errors)

_ISO2022_ESCAPES = (b"\x1b$B", b"\x1b$@", b"\x1b(J", b"\x1b(I", b"\x1b$(D")


def _chunks(path: str) -> Iterator[bytes]:
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_BYTES)
            if not chunk:
                return
            yield chunk


def _decodes(path: str, codec: str) -> bool:
    decoder = codecs.getincrementaldecoder(codec)("strict")
    try:
        for chunk in _chunks(path):
            decoder.decode(chunk)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return False
    return True


def _is_utf16(codec: str) -> bool:
    return codecs.lookup(codec).name.startswith("utf-16")


def _bom_codec(head: bytes) -> str | None:
    if head.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return None


def is_binary(head: bytes, configured: str | None) -> bool:
    """先頭 8 KB に NUL を含めばバイナリとする（5.1）。

    先に設定で指定した文字コードと BOM を見る。UTF-16 の BOM があるファイルと、設定で
    UTF-16 を指定したファイルは、バイナリの判定にかけない。先頭だけを見るので、ファイル
    全体を読む文字コードの判定より前に使える。
    """
    if configured:
        utf16 = _is_utf16(configured)
    else:
        utf16 = _bom_codec(head) == "utf-16"
    return not utf16 and b"\0" in head


def decide_encoding(path: str, head: bytes, configured: str | None) -> Decision:
    """5.2 の順に文字コードを決め、バイナリの判定（5.1）もここで行う。"""
    if is_binary(head, configured):
        return Decision(binary=True)
    if configured:
        codec = codecs.lookup(configured).name
        if not _decodes(path, codec):
            return Decision(fail_reason="設定で指定した文字コードで読めない")
        return Decision(codec=codec, strip_bom=True)

    bom_codec = _bom_codec(head)
    if bom_codec:
        if _decodes(path, bom_codec):
            return Decision(codec=bom_codec)
        return Decision(
            codec=bom_codec,
            errors="replace",
            partial_reason="BOM の文字コードとして読めない箇所を置換した",
        )

    all_ascii = True
    has_escape = False
    total = 0
    tail = b""
    cp932_ok = True
    cp932 = codecs.getincrementaldecoder("cp932")("strict")
    utf8 = codecs.getincrementaldecoder("utf-8")("secret_miner.count")
    _counter.count = 0
    for chunk in _chunks(path):
        total += len(chunk)
        if all_ascii and not chunk.isascii():
            all_ascii = False
        if all_ascii and not has_escape:
            window = tail + chunk
            has_escape = any(e in window for e in _ISO2022_ESCAPES)
            tail = chunk[-4:]
        utf8.decode(chunk)
        if cp932_ok:
            try:
                cp932.decode(chunk)
            except UnicodeDecodeError:
                cp932_ok = False
    utf8.decode(b"", final=True)
    if cp932_ok:
        try:
            cp932.decode(b"", final=True)
        except UnicodeDecodeError:
            cp932_ok = False
    invalid = _counter.count

    if all_ascii and has_escape and _decodes(path, "iso2022_jp"):
        return Decision(codec="iso2022_jp")
    if invalid == 0:
        return Decision(codec="utf-8")
    if invalid / total < UTF8_REPLACE_RATIO:
        return Decision(
            codec="utf-8",
            errors="replace",
            partial_reason="UTF-8 として読めない箇所を置換した",
        )
    if cp932_ok:
        return Decision(codec="cp932")
    return Decision(
        codec="utf-8",
        errors="replace",
        partial_reason="文字コードを判定できず、読めない箇所を置換して読んだ",
    )


# ---------------------------------------------------------------------------
# 読み込み


def read_units(entry: Entry, settings: ScanSettings, record: FileRecord) -> Iterator[object]:
    """ファイルを検査の単位に分けて返す。RESET を返したら、それまでの単位を捨てる。

    CSV・TSV では、1 件の欄の単位を返した後に、その件の Row を返す（表の検出器に使う）。
    """
    try:
        record.size = os.stat(entry.real).st_size
        with open(entry.real, "rb") as f:
            head = f.read(HEAD_BYTES)
        if entry.table == "xlsx":
            from .xlsx import read_workbook

            record.kind = "xlsx"
            if head.startswith(b"PK\x03\x04"):
                if entry.real.lower().endswith(".xlsb"):
                    record.fail(
                        "Excel のバイナリ形式（xlsb）のため読めない。xlsx か CSV で保存し直す"
                    )
                else:
                    yield from read_workbook(entry, settings, record)
                return
            if head.startswith(b"\xd0\xcf\x11\xe0"):
                record.fail(
                    "Excel の古い形式（xls）か暗号化したブックのため読めない。"
                    "xlsx か CSV で保存し直す（暗号化したブックはパスワードを外す）"
                )
                return
            entry = Entry(entry.display, entry.real, entry.rel, None)
            record.kind = "text"
        configured = settings.encoding_for(entry)
        try:
            # 先頭だけで決まるバイナリの判定と、テキストの上限を、ファイル全体を読む
            # 文字コードの判定より前に見る
            if is_binary(head, configured):
                record.exclude(BINARY_REASON)
                return
            if entry.table is None and record.size > settings.max_text_bytes:
                record.fail("テキストの上限を超えている")
                return
            decision = decide_encoding(entry.real, head, configured)
        except LookupError:
            record.fail("設定で指定した文字コードを使えない")
            return
        if decision.binary:
            record.exclude(BINARY_REASON)
            return
        if decision.fail_reason:
            record.fail(decision.fail_reason)
            return
        if decision.partial_reason:
            record.partial(decision.partial_reason)
        if entry.table is None:
            yield _text_unit(entry, decision)
        else:
            yield from _read_table(entry, settings, record, decision)
    except (OSError, UnicodeDecodeError) as exc:
        if entry.table != "xlsx":
            yield RESET
        record.fail(f"読み込みに失敗した（{type(exc).__name__}）")


def _decode_all(entry: Entry, decision: Decision) -> str:
    with open(entry.real, "rb") as f:
        data = f.read()
    text = data.decode(decision.codec, decision.errors)
    if decision.strip_bom and text.startswith("\ufeff"):
        text = text[1:]
    return text


def _text_unit(entry: Entry, decision: Decision) -> Unit:
    return Unit(_decode_all(entry, decision), entry.display, "text")


def _open_text(entry: Entry, decision: Decision) -> io.TextIOWrapper:
    """デコードした文字の流れを開く。

    設定で文字コードを指定したとき（strip_bom）は、区切り文字の判定と CSV の読み取りより前に、
    先頭の U+FEFF を取り除く（先頭の引用符を欄の始まりとして読めるようにするため）。
    """
    # 生のファイルは TextIOWrapper を閉じるときに一緒に閉じる
    raw = open(entry.real, "rb")
    stream = io.TextIOWrapper(raw, encoding=decision.codec, errors=decision.errors, newline="")
    if decision.strip_bom and stream.read(1) != "\ufeff":
        stream.seek(0)
    return stream


def _is_blank(row: list[str]) -> bool:
    return all(not cell.strip() for cell in row)


def sniff_delimiter(sample: str, at_eof: bool) -> str:
    """先頭の 20 件を、カンマ・タブ・セミコロンで読み、列の数が最もそろう区切り文字を返す。

    そろい方は、最も多い列の数（2 列以上）の件数の割合で比べる。最も多い列の数の件数が
    半分に満たないものは「そろわない」とする。同じなら、カンマ、タブ、セミコロンの順に
    優先する。どれもそろわなければカンマ。
    """
    best = ","
    best_score = 0.0
    csv.field_size_limit(_FIELD_LIMIT_MAX)
    for delimiter in (",", "\t", ";"):
        counts: list[int] = []
        try:
            reader = csv.reader(io.StringIO(sample, newline=""), delimiter=delimiter)
            for row in reader:
                if _is_blank(row):
                    continue
                counts.append(len(row))
                if len(counts) > SNIFF_RECORDS:
                    break
        except csv.Error:
            pass
        if not at_eof and len(counts) <= SNIFF_RECORDS and counts:
            counts.pop()  # 途中で切れているかもしれない最後の件を除く
        counts = counts[:SNIFF_RECORDS]
        if not counts:
            continue
        columns, freq = Counter(counts).most_common(1)[0]
        score = freq / len(counts)
        if columns >= 2 and freq * 2 >= len(counts) and score > best_score:
            best, best_score = delimiter, score
    return best


_FIELD_LIMIT_MAX = 2**31 - 1


_HEADER_NOTE_RE = re.compile(r"[（(][^（）()]*[)）]\s*$")


def strip_header_note(cell: str) -> str:
    """見出しの欄から、末尾の括弧書きと ※ 以降を外した文字列。

    `パスワード（必須）` は `パスワード` になる。
    """
    s = cell.split("※", 1)[0].strip()
    while s.endswith((")", "）")):
        m = _HEADER_NOTE_RE.search(s)
        if not m or m.start() == 0:
            break
        s = s[: m.start()].rstrip()
    return s


def header_key(cell: str) -> str:
    """見出しの欄を語と照らす形にする（末尾の括弧書きと ※ 以降を外す）。"""
    return word_key(strip_header_note(cell))


def _header_keys_and_counts(cells: list[str]) -> tuple[list[str], Counter[str]] | None:
    for cell in cells:
        if len(cell) > HEADER_CELL_MAX and not cell.isspace():
            return None
    keys = [header_key(c) for c in cells if c.strip()]
    return keys, Counter(keys)


class HeaderTracker:
    """CSV・TSV・Excel 共通の見出しの行の判定（5.4）。

    - 1 行目（空でない最初の行）は、常に見出しの行にする。
    - 1 行目に語と一致する欄が無ければ、先頭の 20 行の中で、2 つ以上の欄が
      語と一致する最初の行を見出しにする（表題の行の後に表が始まる一覧のため）。
    - 空の行の直後は、2 つ以上の欄が語と一致すれば新しい見出しにする。
    - 空の行の直後でなくても、1 つ以上の欄が語と一致し、空でない欄を
      語と照らす形にそろえると直前の見出しと並び順だけが違う行は、新しい見出しにする。
      200 字を超える空でない欄を含む行や見出しは、並び順を比べない。
    - Excel で行番号が飛んだところは、空の行とみなす。
    """

    def __init__(self, words: frozenset[str]) -> None:
        self.words = words
        self.header: list[str] | None = None
        self._header_order: tuple[list[str], Counter[str]] | None = None
        self.first_seen = False
        self.searching = False
        self.after_blank = False
        self.previous_row = 0

    def accept(self, cells: list[str], row: int) -> tuple[list[str] | None, bool] | None:
        if row > self.previous_row + 1:
            self.after_blank = True
        self.previous_row = row
        if _is_blank(cells):
            self.after_blank = True
            return None
        matches = sum(len(c) <= HEADER_CELL_MAX and header_key(c) in self.words for c in cells)
        if self.searching and row > HEADER_SEARCH_ROWS:
            self.searching = False
        is_header = False
        order = None
        if not self.first_seen:
            self.first_seen = True
            is_header = True
            self.searching = matches == 0
        elif (self.searching or self.after_blank) and matches >= 2:
            is_header = True
            self.searching = False
        elif matches >= 1 and self._header_order is not None:
            order = _header_keys_and_counts(cells)
            if order is not None:
                keys, counts = order
                previous_keys, previous_counts = self._header_order
                is_header = keys != previous_keys and counts == previous_counts
        self.after_blank = False
        if is_header:
            self.header = list(cells)
            self._header_order = order if order is not None else _header_keys_and_counts(cells)
        return self.header, is_header


def _read_table(
    entry: Entry, settings: ScanSettings, record: FileRecord, decision: Decision
) -> Iterator[object]:
    record.kind = entry.table or "csv"

    if entry.table == "tsv":
        delimiter = "\t"
    else:
        with _open_text(entry, decision) as stream:
            sample = stream.read(SNIFF_CHARS)
            at_eof = len(sample) < SNIFF_CHARS or not stream.read(1)
        delimiter = sniff_delimiter(sample, at_eof)

    row_no = 0
    with _open_text(entry, decision) as stream:
        csv.field_size_limit(settings.max_csv_field_chars)
        reader = csv.reader(stream, delimiter=delimiter, strict=True)
        prev_line = 0
        headers = HeaderTracker(settings.header_words)
        mismatch = 0
        try:
            for rec in reader:
                row_no += 1
                start_line = prev_line + 1
                prev_line = reader.line_num
                decision_header = headers.accept(rec, row_no)
                if decision_header is None:
                    continue
                header, is_header = decision_header
                if not is_header and header is not None and len(rec) != len(header):
                    mismatch += 1
                cells: list[Unit | None] = []
                for index, cell in enumerate(rec):
                    if not cell:
                        cells.append(None)
                        continue
                    name = header[index] if header is not None and index < len(header) else None
                    unit = Unit(
                        cell,
                        entry.display,
                        "csv",
                        row=row_no,
                        column_index=index + 1,
                        column_name=name,
                        start_line=start_line,
                    )
                    cells.append(unit)
                    yield unit
                yield Row(cells, header, is_header)
        except csv.Error as exc:
            too_large = "field larger than field limit" in str(exc)
            line = reader.line_num
            cause = "CSV の欄が上限を超えた" if too_large else "CSV の引用符が崩れている"
            if record.size <= settings.max_text_bytes:
                yield RESET
                record.partial(f"{cause}（{line:,} 行目付近）ため、テキストとして読み直した")
                yield _text_unit(entry, decision)
            else:
                record.partial(
                    f"{cause}（{line:,} 行目付近）。テキストの上限も超えるため、"
                    f"{max(row_no - 1, 0):,} 件目までだけ検査した"
                )
            return
        if mismatch:
            record.warnings.append(f"列の数が見出しの行と合わない行が {mismatch:,} 件ある")
