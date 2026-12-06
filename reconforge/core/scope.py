"""Scope policy: roots, blacklist (always wins), scope distance."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import urlparse

from reconforge.core.eventmodel import (
    DNS_NAME,
    IP_ADDRESS,
    OPEN_TCP_PORT,
    URL,
    ReconEvent,
)

GATED_PRESETS = {"active", "web", "deep"}


@dataclass(frozen=True)
class ScopePolicy:
    roots: tuple[str, ...] = ()
    blacklist: tuple[str, ...] = ()
    search_distance: int = 0
    report_distance: int = 0

    def __post_init__(self) -> None:
        for entry in self.blacklist:
            e = str(entry)
            if e.lower().startswith("re:"):
                try:
                    re.compile(e[3:])
                except re.error as exc:
                    raise ValueError(
                        f"invalid blacklist regex {e!r}: {exc}") from exc

    @classmethod
    def from_yaml(cls, path: Path | str) -> "ScopePolicy":
        import yaml

        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(
            roots=tuple(str(x) for x in raw.get("roots", []) or []),
            blacklist=tuple(str(x) for x in raw.get("blacklist", []) or []),
            search_distance=int(raw.get("search_distance", 0) or 0),
            report_distance=int(raw.get("report_distance", 0) or 0),
        )

    @staticmethod
    def requires_authorization(preset: str) -> bool:
        return str(preset).lower() in GATED_PRESETS

    # -- blacklist ------------------------------------------------------
    def _is_blacklisted(self, value: str) -> bool:
        v = value.lower().rstrip(".")
        domain = v.split("@")[-1]
        for entry in self.blacklist:
            e = str(entry).strip()
            low = e.lower()
            if low.startswith("re:"):
                if re.search(e[3:], v):
                    return True
                continue
            if "/" in e:
                try:
                    net = ipaddress.ip_network(e, strict=False)
                    if ipaddress.ip_address(v) in net:
                        return True
                    continue
                except ValueError:
                    pass
            if low.startswith("."):
                if v == low[1:] or v.endswith(low) or domain == low[1:] \
                        or domain.endswith(low):
                    return True
                continue
            if v == low or v.endswith("." + low) or domain == low \
                    or domain.endswith("." + low):
                return True
        return False

    # -- distance -------------------------------------------------------
    def distance_for(self, value: str, seed_kind: str = "domain") -> int | None:
        v = str(value).strip().lower().rstrip(".")
        if self._is_blacklisted(v):
            return None
        domain = v.split("@")[-1]
        for root in self.roots:
            r = str(root).strip().lower().rstrip(".")
            if v == r or domain == r:
                return 0
            if v.endswith("." + r) or domain.endswith("." + r):
                return 0
            if seed_kind == "email" and (domain == r or domain.endswith("." + r)):
                return 0
        if seed_kind in ("username", "person", "phone"):
            return 1  # singleton seeds: derived identifiers live at distance 1
        if seed_kind == "ip":
            return 1  # reverse hostnames and related addresses
        if self.search_distance >= 1:
            return 1
        return None

    def filter_event(self, event: ReconEvent,
                     seed_kind: str = "domain") -> ReconEvent | None:
        if event.type == URL:
            host = urlparse(event.data).hostname or event.data
        elif event.type == OPEN_TCP_PORT:
            host = str(event.data_json.get("host") or event.data.rsplit(":", 1)[0])
        elif event.type in (DNS_NAME, IP_ADDRESS):
            host = event.data
        else:
            host = event.data
        distance = self.distance_for(host, seed_kind=seed_kind)
        if distance is None:
            return None
        return replace(event, scope_distance=distance)
