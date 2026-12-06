"""External tool registry + detection (fake binaries, no network)."""

import os
import stat
import sys

from reconforge.core.tools import TOOLS, detect, doctor_report


def _fake_binary(tmp_path, name="subfinder", version="subfinder v2.6.6"):
    if sys.platform.startswith("win"):
        exe = tmp_path / f"{name}.bat"
        exe.write_text(f"@echo off\r\necho {version}\r\n", encoding="utf-8")
    else:
        exe = tmp_path / name
        exe.write_text(f"#!/bin/sh\necho {version}\n", encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    return str(tmp_path)


def test_detect_finds_fake_binary_with_version(tmp_path):
    path_env = _fake_binary(tmp_path)
    status = detect("subfinder", path_env=path_env)
    assert status.found is True
    assert "subfinder" in status.path.lower()
    assert "2.6.6" in status.version


def test_detect_missing_tool_reports_install_hint(tmp_path):
    status = detect("nuclei", path_env=str(tmp_path))
    assert status.found is False
    assert "nuclei" in status.install_cmd


def test_broken_version_probe_still_found(tmp_path):
    exe_dir = _fake_binary(tmp_path, version="garbage")
    # make the fake exit non-zero on --version by replacing content
    if sys.platform.startswith("win"):
        (tmp_path / "subfinder.bat").write_text("@echo off\r\nexit /b 3\r\n",
                                                  encoding="utf-8")
    else:
        p = tmp_path / "subfinder"
        p.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    status = detect("subfinder", path_env=exe_dir)
    assert status.found is True


def test_doctor_report_shape():
    report = doctor_report()
    assert set(report["tools"]) >= {"subfinder", "nmap", "httpx"}
    assert isinstance(report["missing"], list)
    assert report["python"]


def test_registry_covers_phase2_set():
    for name in ("subfinder", "dnsx", "httpx", "naabu", "tlsx", "katana",
                 "nuclei", "uncover", "alterx", "gau", "nmap"):
        assert name in TOOLS
    assert os.sep or True
