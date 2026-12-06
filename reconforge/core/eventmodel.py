"""ReconEvent: the typed currency of the event pipeline.

Identity is content-only (type + normalised data), so the same host
discovered by three modules is one event. Provenance multiplicity lives
in the store's observations table, not here (see core/store.py).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

TARGET = "TARGET"
DNS_NAME = "DNS_NAME"
IP_ADDRESS = "IP_ADDRESS"
OPEN_TCP_PORT = "OPEN_TCP_PORT"
URL = "URL"
EMAIL_ADDRESS = "EMAIL_ADDRESS"
USERNAME = "USERNAME"
PHONE_NUMBER = "PHONE_NUMBER"
FINDING = "FINDING"

EVENT_TYPES = (TARGET, DNS_NAME, IP_ADDRESS, OPEN_TCP_PORT, URL,
               EMAIL_ADDRESS, USERNAME, PHONE_NUMBER, FINDING)

_LOWER_TYPES = {DNS_NAME, EMAIL_ADDRESS, USERNAME}


def normalize_data(type_: str, data: str) -> str:
    value = str(data).strip()
    if type_ in _LOWER_TYPES:
        return value.rstrip(".").lower()
    if type_ == URL:
        parsed = urlparse(value)
        if parsed.scheme and parsed.netloc:
            return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(),
                                 parsed.path, parsed.params, parsed.query,
                                 parsed.fragment))
        return value.lower()
    return value.rstrip(".") if type_ == DNS_NAME else value


@dataclass(frozen=True)
class ReconEvent:
    type: str
    data: str
    module: str
    parent_id: str = ""
    data_json: dict = field(default_factory=dict)
    scope_distance: int = 0
    tags: tuple[str, ...] = ()
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            object.__setattr__(
                self, "id",
                hashlib.sha256(f"{self.type}:{self.data}".encode()).hexdigest())

    @classmethod
    def make(cls, type_: str, data: str, module: str, parent_id: str = "",
             data_json: dict | None = None, tags: tuple[str, ...] = (),
             scope_distance: int = 0) -> "ReconEvent":
        return cls(type=type_, data=normalize_data(type_, data), module=module,
                   parent_id=parent_id, data_json=dict(data_json or {}),
                   scope_distance=scope_distance, tags=tuple(tags))

    def to_dict(self) -> dict:
        return {
            "id": self.id, "type": self.type, "data": self.data,
            "data_json": self.data_json, "module": self.module,
            "parent_id": self.parent_id,
            "scope_distance": self.scope_distance,
            "tags": list(self.tags), "ts": self.ts,
        }
