"""The report stream must remain parseable even when a scan emits diagnostics."""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest


@pytest.fixture
def offline_scan(tmp_path: Path) -> Callable[..., subprocess.CompletedProcess[str]]:
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("sample-package==1.0.0\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"findings": []}', encoding="utf-8")

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "vulnscanner.cli",
                "scan-deps",
                str(manifest),
                "--no-network",
                "--baseline",
                str(baseline),
                *args,
            ],
            env={**os.environ, "VULNSCANNER_DB": str(tmp_path / "cache.sqlite")},
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )

    return run


@pytest.mark.parametrize("report_format", ["json", "sarif", "csv"])
def test_diagnostics_do_not_contaminate_redirected_report(offline_scan, tmp_path, report_format):
    saved = tmp_path / "saved.json"
    result = offline_scan("--format", report_format, "--save-baseline", str(saved))
    assert result.returncode == 0, result.stderr
    if report_format == "json":
        assert json.loads(result.stdout)["cache_misses"] == 1
    elif report_format == "sarif":
        assert json.loads(result.stdout)["runs"][0]["results"] == []
    else:
        (header,) = csv.reader(io.StringIO(result.stdout))
        assert header[:4] == ["id", "package", "ecosystem", "version"]
    assert json.loads(saved.read_text(encoding="utf-8"))["cache_misses"] == 1
    assert "Baseline saved to" in result.stderr
    assert "Baseline comparison:" in result.stderr
    assert "Cache-only mode" in result.stderr


def test_strict_cache_keeps_report_and_exit_code(offline_scan):
    result = offline_scan("--format", "json", "--strict-cache")
    assert result.returncode == 11, result.stderr
    assert json.loads(result.stdout)["cache_misses"] == 1
    assert "Policy failed: cache_miss=1" in result.stderr


def test_file_report_leaves_stdout_empty(offline_scan, tmp_path):
    report = tmp_path / "report.json"
    result = offline_scan("--format", "json", "--output", str(report))
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert json.loads(report.read_text(encoding="utf-8"))["cache_misses"] == 1
    assert "Report written to" in result.stderr
