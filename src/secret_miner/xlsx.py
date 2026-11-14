"""Excel の ZIP の関係をたどり、DTD を拒む XML パーサーでシートを行ごとに読む。"""

from __future__ import annotations

import posixpath
import re
import zipfile
import zlib
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from xml.parsers import expat

from .sources import Entry, FileRecord, HeaderTracker, Row, ScanSettings, Unit

CHUNK_SIZE = 64 * 1024
MAX_ROW = 1_048_576
MAX_COLUMN = 16_384
COMMON_REASON = "Excel のブックの共通の部品を読めない"
SHEET_REASON = "枚目のシートを最後まで読めなかった"


class InvalidPart(ValueError):
    """入力の内容を文言に含めずに、部品の読み込みを止める。"""


class MissingPart(InvalidPart):
    """必要な部品か関係が無い。XML の属性の欠落とは分ける。"""


class DoctypeFound(InvalidPart):
    """DTD を実体宣言より前に拒む。"""


class TextTooLarge(InvalidPart):
    """共有文字列か関係の一覧がテキストの上限を超えた。"""


class FieldTooLarge(InvalidPart):
    """欄か 1 行の文字数が上限を超えた。"""


class AddressTooLarge(InvalidPart):
    """番地が Excel の上限を超えた。"""


def _cause(error: Exception, *, sheet: bool = False) -> str:
    if isinstance(error, MissingPart):
        return "見つからない"
    if isinstance(error, DoctypeFound):
        return "DTD を含む"
    if isinstance(error, TextTooLarge):
        return "関係の一覧がテキストの上限を超えている" if sheet else "テキストの上限を超えている"
    if isinstance(error, FieldTooLarge):
        return "欄か 1 行の文字数が上限を超えた"
    if isinstance(error, AddressTooLarge):
        return "Excel の上限を超える番地がある"
    return "壊れている"


READ_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    EOFError,
    expat.ExpatError,
    KeyError,
    ValueError,
    OverflowError,
    RuntimeError,
    NotImplementedError,
    OSError,
)
_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")
_ADDRESS = re.compile(r"([A-Za-z]+)([1-9][0-9]*)\Z", re.ASCII)


def unescape(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        code = int(match[1], 16)
        return match[0] if 0xD800 <= code <= 0xDFFF else chr(code)

    return _ESCAPE.sub(replace, text)


def column_letters(column: int) -> str:
    out = ""
    while column:
        column, remainder = divmod(column - 1, 26)
        out = chr(65 + remainder) + out
    return out


def address(text: str) -> tuple[int, int]:
    match = _ADDRESS.fullmatch(text)
    if match is None:
        raise InvalidPart()
    if len(match[1]) > 3 or len(match[2]) > 7:
        raise AddressTooLarge()
    column = 0
    for c in match[1].upper():
        column = column * 26 + ord(c) - 64
    row = int(match[2])
    if row > MAX_ROW or column > MAX_COLUMN:
        raise AddressTooLarge()
    return row, column


def _local(name: str) -> str:
    return name.rsplit(" ", 1)[-1]


def _target(source: str, target: str) -> str:
    return posixpath.normpath(
        posixpath.join(posixpath.dirname(source), target)
        if not target.startswith("/")
        else target.lstrip("/")
    )


def _rels_name(part: str) -> str:
    directory, name = posixpath.split(part)
    return posixpath.join(directory, "_rels", name + ".rels")


class XMLReader:
    def __init__(self) -> None:
        self.ready: deque[object] = deque()
        self.parser = expat.ParserCreate(namespace_separator=" ")
        self.parser.buffer_text = True
        self.parser.StartDoctypeDeclHandler = self.doctype
        self.parser.StartElementHandler = lambda n, a: self.start(
            _local(n), {_local(k): v for k, v in a.items()}
        )
        self.parser.EndElementHandler = lambda n: self.end(_local(n))
        self.parser.CharacterDataHandler = self.data

    def doctype(self, *args: object) -> None:
        raise DoctypeFound()

    def start(self, name: str, attrs: dict[str, str]) -> None:
        pass

    def end(self, name: str) -> None:
        pass

    def data(self, text: str) -> None:
        pass

    def read(self, book: Package, part: str) -> Iterator[object]:
        with book.archive.open(book.info(part)) as stream:
            while True:
                chunk = stream.read(CHUNK_SIZE)
                try:
                    self.parser.Parse(chunk, not chunk)
                except READ_ERRORS:
                    # 同じ塊の中でも、閉じタグまで読めた行は残す。途中の行は返さない。
                    while self.ready:
                        yield self.ready.popleft()
                    raise
                while self.ready:
                    yield self.ready.popleft()
                if not chunk:
                    return


class Relationships(XMLReader):
    def __init__(self) -> None:
        super().__init__()
        self.items: dict[str, tuple[str, str, str]] = {}

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "Relationship":
            self.items[attrs["Id"]] = (
                attrs["Type"].rsplit("/", 1)[-1],
                attrs["Target"],
                attrs.get("TargetMode", ""),
            )


class Workbook(XMLReader):
    def __init__(self) -> None:
        super().__init__()
        self.sheets: list[tuple[str, str]] = []

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "sheet":
            self.sheets.append((unescape(attrs["name"]), attrs["id"]))


class Strings(XMLReader):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[str] = []
        self.pieces: list[str] | None = None
        self.phonetic = 0
        self.in_text = False

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "si":
            self.pieces = []
        elif name == "rPh":
            self.phonetic += 1
        elif name == "t":
            self.in_text = True

    def end(self, name: str) -> None:
        if name == "si":
            self.items.append(unescape("".join(self.pieces or [])))
            self.pieces = None
        elif name == "rPh":
            self.phonetic -= 1
        elif name == "t":
            self.in_text = False

    def data(self, text: str) -> None:
        if self.pieces is not None and self.in_text and not self.phonetic:
            self.pieces.append(text)


class Package:
    def __init__(self, archive: zipfile.ZipFile, settings: ScanSettings) -> None:
        self.archive = archive
        self.settings = settings
        self.names = {i.filename.lower(): i for i in archive.infolist()}

    def info(self, part: str) -> zipfile.ZipInfo:
        try:
            return self.names[part.lower()]
        except KeyError:
            raise MissingPart() from None

    def exists(self, part: str) -> bool:
        return part.lower() in self.names

    def load(self, reader: XMLReader, part: str, bounded: bool = False) -> None:
        if bounded and self.info(part).file_size > self.settings.max_text_bytes:
            raise TextTooLarge()
        for _ in reader.read(self, part):
            pass

    def rels(self, part: str) -> dict[str, tuple[str, str, str]]:
        reader = Relationships()
        self.load(reader, part, bounded=True)
        return reader.items


@dataclass
class Sheet:
    name: str
    index: int
    part: str
    rels: str


class Worksheet(XMLReader):
    def __init__(
        self,
        sheet: Sheet,
        path: str,
        strings: list[str],
        links: dict[str, tuple[str, str, str]],
        settings: ScanSettings,
    ) -> None:
        super().__init__()
        self.sheet = sheet
        self.path = path
        self.strings = strings
        self.links = links
        self.limit = settings.max_csv_field_chars
        self.headers = HeaderTracker(settings.header_words)
        self.row = 0
        self.column = 0
        self.in_row = False
        self.in_cell = False
        self.cell_type = ""
        self.capture: str | None = None
        self.phonetic = 0
        self.value: list[str] = []
        self.formula: list[str] = []
        self.has_value = False
        self.cell_size = 0
        self.row_size = 0
        self.cells: dict[int, str] = {}
        self.formulas: list[Unit] = []
        self.hyperlinks: list[Unit] = []

    def unit(self, text: str, part: str, row: int, column: int) -> Unit:
        return Unit(
            text,
            self.path,
            "xlsx",
            row=row,
            column_index=column,
            sheet=self.sheet.name,
            sheet_index=self.sheet.index,
            part=part,
        )

    def charge(self, count: int) -> None:
        if self.cell_size + count > self.limit or self.row_size + count > self.limit:
            raise FieldTooLarge()
        self.cell_size += count
        self.row_size += count

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "row":
            self.row = int(attrs["r"]) if "r" in attrs else self.row + 1
            if self.row > MAX_ROW:
                raise AddressTooLarge()
            if self.row < 1:
                raise InvalidPart()
            self.in_row = True
            self.column = 0
            self.row_size = 0
            self.cells = {}
            self.formulas = []
        elif name == "c" and self.in_row:
            self.column += 1
            if "r" in attrs:
                row, self.column = address(attrs["r"])
                if row != self.row:
                    raise InvalidPart()
            if self.column > MAX_COLUMN:
                raise AddressTooLarge()
            self.in_cell = True
            self.cell_type = attrs.get("t", "n")
            self.cell_size = 0
            self.value = []
            self.formula = []
            self.has_value = False
        elif self.in_cell:
            if name == "rPh":
                self.phonetic += 1
            elif name == "f":
                self.capture = "formula"
            elif name == "v" or (name == "t" and self.cell_type == "inlineStr"):
                self.has_value = True
                self.capture = "value"
        elif name == "hyperlink":
            relation = self.links.get(attrs.get("id", ""))
            if relation is None or relation[0] != "hyperlink":
                return
            target = relation[1]
            if "location" in attrs:
                target += "#" + attrs["location"]
            refs = attrs["ref"].split()
            if not refs:
                raise InvalidPart()
            row, column = address(refs[0].split(":")[0])
            self.hyperlinks.append(self.unit(target, "link", row, column))

    def data(self, text: str) -> None:
        if not self.in_cell or self.capture is None or self.phonetic:
            return
        self.charge(len(text))
        (self.formula if self.capture == "formula" else self.value).append(text)

    def end(self, name: str) -> None:
        if name in ("v", "t", "f"):
            self.capture = None
        elif name == "rPh":
            self.phonetic -= 1
        elif name == "c" and self.in_cell:
            value = "".join(self.value)
            if self.has_value:
                if self.cell_type == "s":
                    index = int(value)
                    if not 0 <= index < len(self.strings):
                        raise InvalidPart()
                    self.cell_size -= len(value)
                    self.row_size -= len(value)
                    value = self.strings[index]
                    self.charge(len(value))
                elif self.cell_type in ("inlineStr", "str"):
                    value = unescape(value)
                elif self.cell_type not in ("n", "d"):
                    value = ""
                if value.strip():
                    self.cells[self.column] = value
            formula = "".join(self.formula)
            if "://" in formula:
                self.formulas.append(self.unit(formula, "formula", self.row, self.column))
            self.in_cell = False
        elif name == "row":
            self.in_row = False
            width = max(self.cells, default=0)
            texts = [self.cells.get(c, "") for c in range(1, width + 1)]
            decision = self.headers.accept(texts, self.row)
            if decision is not None:
                header, is_header = decision
                cells: list[Unit | None] = []
                for c, text in enumerate(texts, 1):
                    unit = self.unit(text, "cell", self.row, c) if text else None
                    if unit is not None:
                        unit.column_name = header[c - 1] if header and c <= len(header) else None
                        self.ready.append(unit)
                    cells.append(unit)
                self.ready.append(Row(cells, header, is_header))
            self.ready.extend(self.formulas)


def _prepare(book: Package) -> tuple[list[Sheet], list[str]]:
    root = "_rels/.rels"
    package_rels = book.rels(root)
    office = next((v for v in package_rels.values() if v[0] == "officeDocument"), None)
    if office is None:
        raise MissingPart()
    if office[2] == "External":
        raise InvalidPart()
    workbook_part = _target("", office[1])
    workbook_rels = _rels_name(workbook_part)
    relations = book.rels(workbook_rels)
    parts = {root, workbook_part, workbook_rels}
    # 関係の一覧だけで集計し、ブック本体の XML を読む前に展開後の上限を確かめる。
    for kind, target, mode in relations.values():
        if mode == "External" or kind not in ("worksheet", "sharedStrings"):
            continue
        part = _target(workbook_part, target)
        parts.add(part)
        if kind == "worksheet":
            rels = _rels_name(part)
            if book.exists(rels):
                parts.add(rels)
    # 無いシートの部品は、そのシートを読むときに失敗として記録する。
    total = sum(book.info(p).file_size for p in {p.lower() for p in parts} if book.exists(p))
    if total > book.settings.max_xlsx_bytes:
        raise WorkbookTooLarge()
    workbook = Workbook()
    book.load(workbook, workbook_part)
    sheets = []
    for index, (name, rid) in enumerate(workbook.sheets, 1):
        if rid not in relations:
            raise MissingPart()
        kind, target, mode = relations[rid]
        if kind != "worksheet":
            continue
        if mode == "External":
            raise InvalidPart()
        part = _target(workbook_part, target)
        sheets.append(Sheet(name, index, part, _rels_name(part)))
    shared = next((v for v in relations.values() if v[0] == "sharedStrings"), None)
    strings = Strings()
    if shared is not None:
        if shared[2] == "External":
            raise InvalidPart()
        book.load(strings, _target(workbook_part, shared[1]), bounded=True)
    return sheets, strings.items


class WorkbookTooLarge(ValueError):
    pass


def read_workbook(entry: Entry, settings: ScanSettings, record: FileRecord) -> Iterator[object]:
    try:
        archive = zipfile.ZipFile(entry.real)
    except READ_ERRORS:
        record.fail("Excel のブックを ZIP として開けない")
        return
    with archive:
        try:
            book = Package(archive, settings)
            sheets, strings = _prepare(book)
        except WorkbookTooLarge:
            record.fail("Excel のブックの展開後の大きさが上限を超えている")
            return
        except READ_ERRORS as error:
            record.fail(f"{COMMON_REASON}（{_cause(error)}）")
            return
        for sheet in sheets:
            reader = None
            try:
                links = book.rels(sheet.rels) if book.exists(sheet.rels) else {}
                reader = Worksheet(sheet, entry.display, strings, links, settings)
                yield from reader.read(book, sheet.part)
            except READ_ERRORS as error:
                record.partial(f"{sheet.index} {SHEET_REASON}（{_cause(error, sheet=True)}）")
            if reader is not None:
                # シートが途中で壊れても、そこまでに読み終えたリンク先は検査する
                yield from reader.hyperlinks
