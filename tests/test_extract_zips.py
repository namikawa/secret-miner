"""ZIP一括展開の成功・上書き防止・失敗後の継続を確認する。"""

import importlib.util
import io
import os
import stat
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_zips.py"
SPEC = importlib.util.spec_from_file_location("extract_zips", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
extract_zips = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(extract_zips)


def make_zip(path, entries):
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return path


@pytest.mark.parametrize("existing_processed", [False, True])
def test_extracts_sorted_archives_and_preserves_directories(tmp_path, capsys, existing_processed):
    if existing_processed:
        (tmp_path / "processed_zip").mkdir()
    (tmp_path / "nested").mkdir()
    make_zip(tmp_path / "b.ZIP", [("nested/b.txt", "second")])
    make_zip(tmp_path / "a.zip", [("nested/", ""), ("nested/a.txt", "first")])

    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "nested/a--a.txt").read_text() == "first"
    assert (tmp_path / "nested/b--b.txt").read_text() == "second"
    assert sorted(p.name for p in (tmp_path / "processed_zip").iterdir()) == ["a.zip", "b.ZIP"]
    assert not (tmp_path / "a.zip").exists()
    assert not (tmp_path / "b.ZIP").exists()
    assert capsys.readouterr().out.splitlines() == ["extracted: a.zip", "extracted: b.ZIP"]


def test_only_initial_direct_archives_are_processed(tmp_path):
    nested = tmp_path / "nested"
    nested.mkdir()
    make_zip(nested / "ignored.zip", [("ignored.txt", "ignored")])
    (tmp_path / "directory.zip").mkdir()
    buffer = io.BytesIO()
    make_zip(buffer, [("later.txt", "later")])
    make_zip(tmp_path / "a.zip", [("later.zip", buffer.getvalue())])

    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "later--a.zip").is_file()
    assert (nested / "ignored.zip").is_file()
    assert not (tmp_path / "later.txt").exists()
    assert not (tmp_path / "later--later--a.txt").exists()
    assert not (nested / "ignored.txt").exists()
    assert not (nested / "ignored--ignored.txt").exists()


@pytest.mark.parametrize("conflict", ["output", "source", "other_zip"])
def test_existing_files_are_preserved_and_new_outputs_are_renamed(tmp_path, conflict):
    target_name = "result.txt"
    other_zip = None
    if conflict == "source":
        target_name = "a.zip"
    elif conflict == "other_zip":
        target_name = "b.zip"
        other_zip = make_zip(tmp_path / target_name, [("other.txt", "other")]).read_bytes()
    else:
        (tmp_path / target_name).write_text("keep output")
    source = make_zip(tmp_path / "a.zip", [("safe.txt", "safe"), (target_name, "replace")])
    original = source.read_bytes()

    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "processed_zip/a.zip").read_bytes() == original
    assert (tmp_path / "safe--a.txt").read_text() == "safe"
    renamed = {"output": "result--a.txt", "source": "a--a.zip", "other_zip": "b--a.zip"}
    assert (tmp_path / renamed[conflict]).read_text() == "replace"
    if conflict == "output":
        assert (tmp_path / target_name).read_text() == "keep output"
    elif conflict == "other_zip":
        assert (tmp_path / "processed_zip/b.zip").read_bytes() == other_zip
        assert (tmp_path / "other--b.txt").read_text() == "other"


def test_existing_archive_destination_prevents_any_extraction(tmp_path):
    (tmp_path / "processed_zip").mkdir()
    destination = tmp_path / "processed_zip/a.zip"
    destination.write_bytes(b"keep archived ZIP")
    source = make_zip(tmp_path / "a.zip", [("safe.txt", "safe")])
    original = source.read_bytes()
    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.read_bytes() == original
    assert destination.read_bytes() == b"keep archived ZIP"
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--a.txt").exists()


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt",
        "nested/../../outside.txt",
        "/absolute.txt",
        "C:/drive.txt",
        "C:drive.txt",
        "nested\\file.txt",
        "processed_zip/file.txt",
        "./PROCESSED_ZIP/file.txt",
    ],
)
def test_invalid_paths_reject_the_whole_archive(tmp_path, name):
    source = make_zip(tmp_path / "bad.zip", [("safe.txt", "safe"), (name, "bad")])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.exists()
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--bad.txt").exists()
    assert list((tmp_path / "processed_zip").iterdir()) == []


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO])
def test_special_entries_are_rejected(tmp_path, kind):
    entry = zipfile.ZipInfo("special")
    entry.create_system = 3
    entry.external_attr = (kind | 0o777) << 16
    make_zip(tmp_path / "bad.zip", [("safe.txt", "safe"), (entry, "target")])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--bad.txt").exists()
    assert not (tmp_path / "special").exists()
    assert not (tmp_path / "special--bad").exists()


@pytest.mark.parametrize("symlink_parent", [False, True])
def test_existing_symlink_in_output_path_is_rejected(tmp_path, symlink_parent):
    target = tmp_path / "real"
    target.mkdir()
    (tmp_path / "link").symlink_to(target if symlink_parent else target / "missing")
    name = "link/file.txt" if symlink_parent else "link"
    make_zip(tmp_path / "bad.zip", [(name, "bad")])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert list(target.iterdir()) == []


def test_zip_symlinks_are_reported_and_left_in_place(tmp_path, capsys):
    source = make_zip(tmp_path / "real", [("result.txt", "result")])
    (tmp_path / "link.zip").symlink_to(source)
    assert extract_zips.main([str(tmp_path)]) == 1
    assert (tmp_path / "link.zip").is_symlink()
    assert not (tmp_path / "result.txt").exists()
    assert not (tmp_path / "result--link.txt").exists()
    assert "link.zip" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_invalid_processed_directory_stops_all_extraction(tmp_path, kind):
    processed = tmp_path / "processed_zip"
    if kind == "file":
        processed.write_text("keep")
    else:
        processed.symlink_to(tmp_path)
    source = make_zip(tmp_path / "a.zip", [("result.txt", "result")])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.exists()
    assert not (tmp_path / "result.txt").exists()
    assert not (tmp_path / "result--a.txt").exists()


@pytest.mark.parametrize(
    "names",
    [("node", "node/child"), ("node/child", "node")],
)
def test_archive_file_directory_conflicts_are_rejected(tmp_path, names):
    make_zip(tmp_path / "bad.zip", [(name, "value") for name in names])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert not (tmp_path / names[0]).exists()
    assert not (tmp_path / "node--bad").exists()
    assert not (tmp_path / "node/child--bad").exists()


@pytest.mark.parametrize("failure", ["invalid_zip", "crc", "encrypted", "unsupported"])
def test_bad_archives_remain_and_later_archives_succeed(tmp_path, capsys, failure):
    source = make_zip(tmp_path / "a.zip", [("partial.txt", "partial"), ("bad.txt", "unique!")])
    content = bytearray(source.read_bytes())
    if failure == "invalid_zip":
        content = b"not a ZIP"
    elif failure == "crc":
        content[content.index(b"unique!")] ^= 1
    else:
        local = content.index(b"PK\x03\x04")
        central = content.index(b"PK\x01\x02")
        if failure == "encrypted":
            struct.pack_into("<H", content, local + 6, 1)
            struct.pack_into("<H", content, central + 8, 1)
        else:
            struct.pack_into("<H", content, local + 8, 99)
            struct.pack_into("<H", content, central + 10, 99)
    source.write_bytes(content)
    make_zip(tmp_path / "b.zip", [("success.txt", "success")])

    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.exists()
    assert (tmp_path / "processed_zip/b.zip").exists()
    assert (tmp_path / "success--b.txt").read_text() == "success"
    assert "a.zip" in capsys.readouterr().err
    if failure == "crc":
        assert (tmp_path / "partial--a.txt").read_text() == "partial"


def test_move_failure_leaves_source_and_extracted_files_and_continues(tmp_path, monkeypatch):
    make_zip(tmp_path / "a.zip", [("a.txt", "a")])
    make_zip(tmp_path / "b.zip", [("b.txt", "b")])
    original_rename = Path.rename

    def fail_first_rename(source, target):
        if source.name == "a.zip":
            raise OSError("cannot move archive")
        return original_rename(source, target)

    monkeypatch.setattr(Path, "rename", fail_first_rename)
    assert extract_zips.main([str(tmp_path)]) == 1
    assert (tmp_path / "a.zip").exists()
    assert (tmp_path / "a--a.txt").read_text() == "a"
    assert (tmp_path / "processed_zip/b.zip").exists()


def test_no_archives_is_success_and_creates_processed_directory(tmp_path):
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "processed_zip").is_dir()


@pytest.mark.parametrize("argument", [None, "missing", "file"])
def test_invalid_arguments_exit_with_two(tmp_path, argument):
    (tmp_path / "file").write_text("file")
    argv = [] if argument is None else [str(tmp_path / argument)]
    with pytest.raises(SystemExit) as error:
        extract_zips.main(argv)
    assert error.value.code == 2


CASE_CONFLICTS = [
    ("A.txt", "a.txt"),
    ("Node", "node/child.txt"),
    ("node/child.txt", "Node"),
    ("Dir/A.txt", "dir/a.txt"),
]


@pytest.mark.parametrize("names", [CASE_CONFLICTS[1], CASE_CONFLICTS[2]])
def test_case_insensitive_conflicts_fail_before_writing_and_continue(tmp_path, monkeypatch, names):
    monkeypatch.setattr(extract_zips, "is_case_sensitive", lambda root: False)
    source = make_zip(
        tmp_path / "a.zip", [("safe.txt", "safe"), *((name, "value") for name in names)]
    )
    make_zip(tmp_path / "b.zip", [("success.txt", "success")])

    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.exists()
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--a.txt").exists()
    assert not (tmp_path / names[0]).exists()
    assert not (tmp_path / "Node--a").exists()
    assert not (tmp_path / "node/child--a.txt").exists()
    assert (tmp_path / "success--b.txt").read_text() == "success"
    assert (tmp_path / "processed_zip/b.zip").is_file()


@pytest.mark.parametrize("names", CASE_CONFLICTS)
def test_case_sensitive_plans_preserve_distinct_names(tmp_path, names):
    source = make_zip(tmp_path / "a.zip", [(name, "value") for name in names])
    with zipfile.ZipFile(source) as archive:
        entries = extract_zips.plan_entries(
            archive, tmp_path, case_sensitive=True, archive_stem="a"
        )
    expected = {
        "A.txt": "A--a.txt",
        "a.txt": "a--a.txt",
        "Node": "Node--a",
        "node/child.txt": "node/child--a.txt",
        "Dir/A.txt": "Dir/A--a.txt",
        "dir/a.txt": "dir/a--a.txt",
    }
    assert [target for _, target, _ in entries] == [tmp_path / expected[name] for name in names]


@pytest.mark.parametrize("case_sensitive", [False, True])
def test_case_variants_of_directories_can_share_entries(tmp_path, monkeypatch, case_sensitive):
    monkeypatch.setattr(extract_zips, "is_case_sensitive", lambda root: case_sensitive)
    make_zip(tmp_path / "a.zip", [("Dir/one.txt", "one"), ("dir/two.txt", "two")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "Dir/one--a.txt").read_text() == "one"
    assert (tmp_path / "dir/two--a.txt").read_text() == "two"


def test_case_probe_matches_filesystem_and_removes_temporary_file(tmp_path):
    marker = tmp_path / "lowercase"
    marker.write_text("marker")
    alternate = tmp_path / "LOWERCASE"
    expected = not (alternate.exists() and marker.samefile(alternate))
    before = set(tmp_path.iterdir())
    assert extract_zips.is_case_sensitive(tmp_path) is expected
    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize("result", [True, False, FileNotFoundError, PermissionError])
def test_case_probe_handles_samefile_results_and_cleans_up(tmp_path, monkeypatch, result):
    def samefile(path, alternate):
        assert path.exists()
        assert path.parent == alternate.parent == tmp_path
        assert path.name.swapcase() == alternate.name
        assert path.name != alternate.name
        if isinstance(result, type):
            raise result("probe failure")
        return result

    monkeypatch.setattr(Path, "samefile", samefile)
    if result is PermissionError:
        with pytest.raises(PermissionError):
            extract_zips.is_case_sensitive(tmp_path)
    else:
        assert extract_zips.is_case_sensitive(tmp_path) is (result is not True)
    assert list(tmp_path.iterdir()) == []


def test_case_probe_runs_once_and_directories_merge_on_actual_filesystem(tmp_path, monkeypatch):
    original_probe = extract_zips.is_case_sensitive
    calls = []

    def probe(root):
        result = original_probe(root)
        calls.append(result)
        return result

    monkeypatch.setattr(extract_zips, "is_case_sensitive", probe)
    make_zip(tmp_path / "a.zip", [("Dir/one.txt", "one"), ("dir/two.txt", "two")])
    make_zip(tmp_path / "b.zip", [("other.txt", "other")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert len(calls) == 1
    assert (tmp_path / "Dir/one--a.txt").read_text() == "one"
    assert (tmp_path / "dir/two--a.txt").read_text() == "two"
    assert (tmp_path / "Dir").samefile(tmp_path / "dir") is (not calls[0])
    assert not list(tmp_path.glob(".extract_zips_case_*"))


@pytest.mark.parametrize("has_archive", [False, True])
def test_case_probe_failure_aborts_only_when_archives_exist(
    tmp_path, monkeypatch, capsys, has_archive
):
    def fail_probe(root):
        raise PermissionError("probe failure")

    monkeypatch.setattr(extract_zips, "is_case_sensitive", fail_probe)
    if has_archive:
        make_zip(tmp_path / "a.zip", [("safe.txt", "safe")])
    assert extract_zips.main([str(tmp_path)]) == int(has_archive)
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--a.txt").exists()
    if has_archive:
        assert (tmp_path / "a.zip").exists()
        assert "probe failure" in capsys.readouterr().err


def test_corrupt_zstandard_archive_remains_and_later_archive_succeeds(tmp_path):
    zstd = pytest.importorskip("compression.zstd")
    source = tmp_path / "a.zip"
    with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_ZSTANDARD) as archive:
        archive.writestr("bad.txt", "corrupt this compressed payload")
    content = bytearray(source.read_bytes())
    name_length, extra_length = struct.unpack_from("<HH", content, 26)
    payload_offset = 30 + name_length + extra_length
    content[payload_offset : payload_offset + 4] = b"FAIL"
    source.write_bytes(content)
    with zipfile.ZipFile(source) as archive, pytest.raises(zstd.ZstdError):
        archive.read("bad.txt")
    make_zip(tmp_path / "b.zip", [("success.txt", "success")])

    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path)], capture_output=True, text=True
    )
    assert result.returncode == 1
    assert source.exists()
    assert not (tmp_path / "processed_zip/a.zip").exists()
    assert (tmp_path / "success--b.txt").read_text() == "success"
    assert (tmp_path / "processed_zip/b.zip").exists()
    assert "error: a.zip:" in result.stderr


def test_cli_runs_with_current_python_without_extra_dependencies(tmp_path):
    root = tmp_path / "ZIP input 日本語"
    root.mkdir()
    make_zip(root / "a.zip", [("result.txt", "result")])
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(root)], capture_output=True, text=True, cwd=tmp_path
    )
    assert result.returncode == 0, result.stderr
    assert (root / "result--a.txt").read_text() == "result"
    assert (root / "processed_zip/a.zip").is_file()


def test_overlapping_files_across_archives_keep_contents_in_name_order(tmp_path):
    make_zip(tmp_path / "b.zip", [("nested/xyz.csv", "second")])
    make_zip(tmp_path / "a.zip", [("nested/xyz.csv", "first")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "nested/xyz--a.csv").read_text() == "first"
    assert (tmp_path / "nested/xyz--b.csv").read_text() == "second"


def test_repeated_entries_with_different_contents_keep_each_occurrence(tmp_path):
    with pytest.warns(UserWarning, match="Duplicate name"):
        make_zip(
            tmp_path / "abc.zip",
            [("xyz.csv", "first"), ("xyz.csv", "second"), ("xyz.csv", "third")],
        )
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "xyz--abc.csv").read_text() == "first"
    assert (tmp_path / "xyz--abc--2.csv").read_text() == "second"
    assert (tmp_path / "xyz--abc--3.csv").read_text() == "third"


@pytest.mark.parametrize(
    ("filename", "zip_name", "expected"),
    [
        ("xyz.csv", "abc.zip", "xyz--abc.csv"),
        ("README", "abc.zip", "README--abc"),
        ("data.tar.gz", "abc.zip", "data.tar--abc.gz"),
        (".hidden", "abc.zip", ".hidden--abc"),
        (".hidden.json", "abc.zip", ".hidden--abc.json"),
        ("xyz.csv", "abc.v2.ZIP", "xyz--abc.v2.csv"),
        ("xyz.csv", "日本語.zip", "xyz--日本語.csv"),
    ],
)
@pytest.mark.parametrize("existing_file", [False, True])
def test_output_names_preserve_last_extension_and_parent(
    tmp_path, filename, zip_name, expected, existing_file
):
    parent = tmp_path / "nested"
    parent.mkdir()
    if existing_file:
        (parent / filename).write_text("keep")
    make_zip(tmp_path / zip_name, [(f"nested/{filename}", "new")])
    assert extract_zips.main([str(tmp_path)]) == 0
    if existing_file:
        assert (parent / filename).read_text() == "keep"
    else:
        assert not (parent / filename).exists()
    assert (parent / expected).read_text() == "new"


def test_original_names_are_not_reserved_and_existing_numbered_files_are_not_taken(tmp_path):
    (tmp_path / "xyz.csv").write_text("existing")
    (tmp_path / "xyz--abc--2.csv").write_text("existing second")
    with pytest.warns(UserWarning, match="Duplicate name"):
        make_zip(
            tmp_path / "abc.zip",
            [("xyz.csv", "first"), ("xyz--abc.csv", "original"), ("xyz.csv", "second")],
        )
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "xyz.csv").read_text() == "existing"
    assert (tmp_path / "xyz--abc.csv").read_text() == "first"
    assert (tmp_path / "xyz--abc--abc.csv").read_text() == "original"
    assert (tmp_path / "xyz--abc--2.csv").read_text() == "existing second"
    assert (tmp_path / "xyz--abc--3.csv").read_text() == "second"


@pytest.mark.parametrize("occupied", ["file", "directory", "symlink", "fifo", "reserved_directory"])
def test_generated_candidates_skip_all_occupied_paths(tmp_path, occupied):
    (tmp_path / "xyz.csv").write_text("existing")
    candidate = tmp_path / "xyz--abc.csv"
    entries = [("xyz.csv", "new")]
    if occupied == "file":
        candidate.write_text("keep candidate")
    elif occupied == "directory":
        candidate.mkdir()
    elif occupied == "symlink":
        candidate.symlink_to(tmp_path / "missing")
    elif occupied == "fifo":
        os.mkfifo(candidate)
    else:
        entries.append(("xyz--abc.csv/child.txt", "child"))
    make_zip(tmp_path / "abc.zip", entries)

    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "xyz.csv").read_text() == "existing"
    assert (tmp_path / "xyz--abc--2.csv").read_text() == "new"
    if occupied == "file":
        assert candidate.read_text() == "keep candidate"
    elif occupied in ("directory", "reserved_directory"):
        assert candidate.is_dir()
        if occupied == "reserved_directory":
            assert (candidate / "child--abc.txt").read_text() == "child"
    elif occupied == "symlink":
        assert candidate.is_symlink()
    else:
        assert stat.S_ISFIFO(candidate.lstat().st_mode)


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (("A.txt", "a.txt"), ("A--abc.txt", "a--abc--2.txt")),
        (("Dir/A.txt", "dir/a.txt"), ("Dir/A--abc.txt", "dir/a--abc--2.txt")),
    ],
)
def test_case_insensitive_file_collisions_number_later_output(
    tmp_path, monkeypatch, names, expected
):
    monkeypatch.setattr(extract_zips, "is_case_sensitive", lambda root: False)
    make_zip(tmp_path / "abc.zip", [(names[0], "first"), (names[1], "second")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / expected[0]).read_text() == "first"
    assert (tmp_path / expected[1]).read_text() == "second"


def test_case_insensitive_original_names_do_not_reserve_generated_names(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(extract_zips, "is_case_sensitive", lambda root: False)
    (tmp_path / "xyz.csv").write_text("existing")
    make_zip(tmp_path / "abc.zip", [("xyz.csv", "renamed"), ("XYZ--ABC.csv", "original")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert (tmp_path / "xyz--abc.csv").read_text() == "renamed"
    assert (tmp_path / "XYZ--ABC--abc.csv").read_text() == "original"


@pytest.mark.parametrize("kind", ["directory", "fifo", "parent_file"])
def test_original_paths_with_non_file_conflicts_fail_before_writing(tmp_path, kind):
    destination = tmp_path / "node"
    name = "node"
    if kind == "directory":
        destination.mkdir()
    elif kind == "fifo":
        os.mkfifo(destination)
    else:
        destination.write_text("keep")
        name = "node/child.txt"
    source = make_zip(tmp_path / "abc.zip", [("safe.txt", "safe"), (name, "bad")])
    assert extract_zips.main([str(tmp_path)]) == 1
    assert source.exists()
    assert not (tmp_path / "safe.txt").exists()
    assert not (tmp_path / "safe--abc.txt").exists()


def test_reruns_ignore_processed_archives_and_only_extract_new_archives(tmp_path, capsys):
    make_zip(tmp_path / "abc.zip", [("xyz.csv", "first")])
    assert extract_zips.main([str(tmp_path)]) == 0
    processed = tmp_path / "processed_zip"
    original = (processed / "abc.zip").read_bytes()
    make_zip(processed / "ignored.zip", [("ignored.txt", "ignore")])
    capsys.readouterr()

    assert extract_zips.main([str(tmp_path)]) == 0
    assert capsys.readouterr().out == ""
    assert (processed / "abc.zip").read_bytes() == original
    assert (tmp_path / "xyz--abc.csv").read_text() == "first"
    assert not (tmp_path / "xyz--abc--2.csv").exists()
    assert not (processed / "ignored.txt").exists()
    assert not (processed / "ignored--ignored.txt").exists()
    assert not (tmp_path / "ignored.txt").exists()
    assert not (tmp_path / "ignored--ignored.txt").exists()

    make_zip(tmp_path / "new.zip", [("xyz.csv", "second")])
    assert extract_zips.main([str(tmp_path)]) == 0
    assert capsys.readouterr().out == "extracted: new.zip\n"
    assert (tmp_path / "xyz--abc.csv").read_text() == "first"
    assert (tmp_path / "xyz--new.csv").read_text() == "second"
    assert (processed / "abc.zip").read_bytes() == original
    assert (processed / "new.zip").is_file()
