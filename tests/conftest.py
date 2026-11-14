from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from html_helpers import html_text  # noqa: E402

from secret_miner.cli import main  # noqa: E402


@dataclass
class Run:
    code: int
    stdout: str
    stderr: str
    run_dir: Path | None

    @property
    def report(self) -> str:
        return html_text(self.html)

    @property
    def html(self) -> str:
        assert self.run_dir is not None
        return (self.run_dir / "report.html").read_text(encoding="utf-8")

    @property
    def findings(self) -> dict:
        assert self.run_dir is not None
        return json.loads((self.run_dir / "findings.json").read_text(encoding="utf-8"))


@pytest.fixture
def scan(tmp_path, capsys, monkeypatch):
    """CLI を動かし、終了コード・標準出力・標準エラー・出力のディレクトリを返す。"""
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out"

    def run(*args: str, out_dir: Path | None = out, extra: tuple[str, ...] = ()) -> Run:
        argv = ["scan", *args]
        if out_dir is not None:
            argv += ["--out", str(out_dir)]
        argv += list(extra)
        before = set(out_dir.iterdir()) if out_dir is not None and out_dir.exists() else set()
        code = main(argv)
        captured = capsys.readouterr()
        run_dir = None
        if out_dir is not None and out_dir.exists():
            new = sorted(set(out_dir.iterdir()) - before)
            run_dir = new[-1] if new else None
        return Run(code, captured.out, captured.err, run_dir)

    return run
