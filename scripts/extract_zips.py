#!/usr/bin/env python3
"""指定ディレクトリ直下のZIPを展開し、成功したZIPを退避する。"""

import argparse
import lzma
import os
import shutil
import stat
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath, PureWindowsPath

PROCESSED_DIRECTORY = "processed_zip"
ARCHIVE_ERRORS = (
    OSError,
    ValueError,
    RuntimeError,
    NotImplementedError,
    EOFError,
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    zlib.error,
    lzma.LZMAError,
)

try:
    from compression.zstd import ZstdError
except ImportError:
    pass
else:
    ARCHIVE_ERRORS += (ZstdError,)


def is_case_sensitive(root: Path) -> bool:
    with tempfile.NamedTemporaryFile(dir=root, prefix=".extract_zips_case_") as probe:
        path = Path(probe.name)
        try:
            return not path.samefile(path.with_name(path.name.swapcase()))
        except FileNotFoundError:
            return True


def plan_entries(
    archive: zipfile.ZipFile, root: Path, case_sensitive: bool, archive_stem: str
) -> list[tuple[zipfile.ZipInfo, Path, bool]]:
    """書き込み前に全エントリと既存の展開先を検査する。"""

    def path_key(parts: tuple[str, ...]) -> tuple[str, ...]:
        return parts if case_sensitive else tuple(part.casefold() for part in parts)

    entries = []
    destinations: dict[tuple[str, ...], bool] = {}
    for entry in archive.infolist():
        name = entry.orig_filename
        path = PurePosixPath(name)
        if (
            "\x00" in name
            or "\\" in name
            or path.is_absolute()
            or PureWindowsPath(name).drive
            or ".." in path.parts
        ):
            raise ValueError(f"invalid archive path: {name!r}")
        parts = path.parts
        if parts and parts[0].casefold() == PROCESSED_DIRECTORY.casefold():
            raise ValueError(f"reserved archive path: {name!r}")

        kind = stat.S_IFMT(entry.external_attr >> 16)
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ValueError(f"special archive entry: {name!r}")
        is_directory = entry.is_dir() or kind == stat.S_IFDIR
        if not parts and not is_directory:
            raise ValueError(f"empty archive path: {name!r}")

        for index in range(1, len(parts) + 1):
            prefix = parts[:index]
            key = path_key(prefix)
            needs_directory = index < len(parts) or is_directory
            if key in destinations and destinations[key] != needs_directory:
                raise ValueError(f"conflicting archive path: {name!r}")
            destinations[key] = needs_directory
            target = root.joinpath(*prefix)
            try:
                mode = target.lstat().st_mode
            except FileNotFoundError:
                continue
            if not (stat.S_ISDIR(mode) if needs_directory else stat.S_ISREG(mode)):
                raise ValueError(f"conflicting destination: {target}")

        entries.append((entry, root.joinpath(*parts), is_directory))

    planned = []
    assigned = set()
    for entry, target, is_directory in entries:
        if not is_directory:
            key = path_key(target.relative_to(root).parts)
            if key in assigned or target.exists():
                stem, extension = os.path.splitext(target.name)
                number = 1
                while True:
                    suffix = "" if number == 1 else f"--{number}"
                    candidate = target.with_name(f"{stem}--{archive_stem}{suffix}{extension}")
                    key = path_key(candidate.relative_to(root).parts)
                    if key not in destinations and key not in assigned:
                        try:
                            candidate.lstat()
                        except FileNotFoundError:
                            target = candidate
                            break
                    number += 1
            assigned.add(key)
        planned.append((entry, target, is_directory))
    return planned


def extract_archive(source: Path, root: Path, processed: Path, case_sensitive: bool) -> None:
    if source.is_symlink():
        raise ValueError("ZIP symlinks are not supported")
    destination = processed / source.name
    if destination.exists() or destination.is_symlink():
        raise ValueError(f"archive destination already exists: {destination}")
    with zipfile.ZipFile(source) as archive:
        entries = plan_entries(archive, root, case_sensitive, source.stem)
        for entry, target, is_directory in entries:
            if is_directory:
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as incoming, target.open("xb") as outgoing:
                    shutil.copyfileobj(incoming, outgoing)
    source.rename(destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="ZIPを含むディレクトリ")
    args = parser.parse_args(argv)
    try:
        root = args.input.resolve()
        if not root.is_dir():
            parser.error(f"not a directory: {args.input}")
    except (OSError, RuntimeError) as error:
        parser.error(str(error))

    processed = root / PROCESSED_DIRECTORY
    try:
        if processed.is_symlink():
            raise ValueError(f"archive directory must not be a symlink: {processed}")
        processed.mkdir(exist_ok=True)
        archives = sorted(
            (
                path
                for path in root.iterdir()
                if path.suffix.lower() == ".zip" and (path.is_symlink() or path.is_file())
            ),
            key=lambda path: path.name,
        )
        case_sensitive = is_case_sensitive(root) if archives else True
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    failed = False
    for source in archives:
        try:
            extract_archive(source, root, processed, case_sensitive)
        except ARCHIVE_ERRORS as error:
            print(f"error: {source.name}: {error}", file=sys.stderr)
            failed = True
        else:
            print(f"extracted: {source.name}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
