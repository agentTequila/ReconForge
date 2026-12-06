"""External tool registry + detection (doctor).

Adapters (Phase 2) consume this: a missing binary is a skipped module
with an install hint, never a crashed scan. Detection never raises.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str
    purpose: str
    install_cmd: str
    version_args: tuple[str, ...] = ("--version",)


@dataclass(frozen=True)
class ToolStatus:
    name: str
    found: bool
    path: str = ""
    version: str = ""
    install_cmd: str = ""
    purpose: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "found": self.found, "path": self.path,
                "version": self.version, "install_cmd": self.install_cmd,
                "purpose": self.purpose}


def _go(modpath: str) -> str:
    return f"go install {modpath}@latest"


TOOLS: dict[str, ToolSpec] = {
    "subfinder": ToolSpec("subfinder", "subfinder", "Passive subdomain enumeration",
                          _go("github.com/projectdiscovery/subfinder/v2/cmd/subfinder")),
    "dnsx": ToolSpec("dnsx", "dnsx", "DNS resolution and record lookup",
                     _go("github.com/projectdiscovery/dnsx/cmd/dnsx")),
    "httpx": ToolSpec("httpx", "httpx", "HTTP probing, titles, tech detection",
                      _go("github.com/projectdiscovery/httpx/cmd/httpx")),
    "naabu": ToolSpec("naabu", "naabu", "Fast port scanning",
                      _go("github.com/projectdiscovery/naabu/v2/cmd/naabu")),
    "tlsx": ToolSpec("tlsx", "tlsx", "TLS certificate inspection",
                     _go("github.com/projectdiscovery/tlsx/cmd/tlsx")),
    "katana": ToolSpec("katana", "katana", "Web crawling and endpoint discovery",
                       _go("github.com/projectdiscovery/katana/cmd/katana")),
    "nuclei": ToolSpec("nuclei", "nuclei", "Template-based vulnerability scanning",
                       _go("github.com/projectdiscovery/nuclei/v3/cmd/nuclei")),
    "uncover": ToolSpec("uncover", "uncover", "Search-engine host discovery (Shodan/Censys/FOFA…)",
                        _go("github.com/projectdiscovery/uncover/cmd/uncover")),
    "alterx": ToolSpec("alterx", "alterx", "Subdomain permutation generation",
                       _go("github.com/projectdiscovery/alterx/cmd/alterx")),
    "gau": ToolSpec("gau", "gau", "Historical URL collection (Wayback/Common Crawl)",
                    _go("github.com/lc/gau")),
    "ffuf": ToolSpec("ffuf", "ffuf", "Directory and parameter fuzzing",
                     _go("github.com/ffuf/ffuf/v2")),
    "shuffledns": ToolSpec("shuffledns", "shuffledns", "Wordlist DNS brute-force (massdns)",
                           _go("github.com/projectdiscovery/shuffledns/cmd/shuffledns")),
    "nmap": ToolSpec("nmap", "nmap", "Service/version detection",
                     "Install via your OS package manager: apt-get install nmap (Linux), "
                     "brew install nmap (macOS), choco install nmap (Windows)"),
    "amass": ToolSpec("amass", "amass", "Deep attack-surface mapping (optional)",
                      _go("github.com/owasp-amass/amass/v4/cmd/amass")),
}


def _probe_version(path: str, args: tuple[str, ...]) -> str:
    try:
        if os.path.splitext(path)[1].lower() in (".bat", ".cmd"):
            cmd = ["cmd", "/c", path, *args]
        else:
            cmd = [path, *args]
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=5, encoding="utf-8", errors="replace")
    except Exception:
        return ""
    for line in (proc.stdout or "").splitlines() + (proc.stderr or "").splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""


def detect(name: str, path_env: str | None = None) -> ToolStatus:
    spec = TOOLS.get(name)
    if spec is None:
        return ToolStatus(name=name, found=False,
                          install_cmd=f"unknown tool: {name}")
    found_path = shutil.which(spec.binary, path=path_env)
    if not found_path:
        return ToolStatus(name=name, found=False,
                          install_cmd=spec.install_cmd, purpose=spec.purpose)
    return ToolStatus(name=name, found=True, path=found_path,
                      version=_probe_version(found_path, spec.version_args),
                      install_cmd=spec.install_cmd, purpose=spec.purpose)


def doctor_report() -> dict:
    tools = {name: detect(name).to_dict() for name in TOOLS}
    return {
        "tools": tools,
        "missing": [n for n, t in tools.items() if not t["found"]],
        "python": sys.version.split()[0],
    }
