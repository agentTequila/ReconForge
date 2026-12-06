"""SQLite WAL event store: scans, deduped events, observations, diff."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reconforge.core.eventmodel import ReconEvent

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT DEFAULT '',
    target_kind TEXT NOT NULL,
    target_value TEXT NOT NULL,
    preset TEXT DEFAULT '',
    status TEXT DEFAULT 'running',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    data_json TEXT DEFAULT '{}',
    first_module TEXT DEFAULT '',
    scope_distance INTEGER DEFAULT 0,
    tags TEXT DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    module TEXT DEFAULT '',
    parent_id TEXT DEFAULT '',
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_obs_event ON observations(event_id);
CREATE TABLE IF NOT EXISTS scan_events (
    scan_id INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    PRIMARY KEY (scan_id, event_id)
);
"""

_SECRET_KEYS = {"api_key", "secret", "token", "password"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("[redacted]" if (str(k).lower().endswith("_api_key")
                                      or str(k).lower() in _SECRET_KEYS)
                    else _redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def default_db_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "reconforge" / "reconforge.db"
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "reconforge" / "reconforge.db"
    return Path.home() / ".local" / "share" / "reconforge" / "reconforge.db"


class EventStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- scans ----------------------------------------------------------
    def start_scan(self, target_kind: str, target_value: str, preset: str = "",
                   batch_id: str = "") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO scans (batch_id, target_kind, target_value, preset,"
                " status, started_at) VALUES (?, ?, ?, ?, 'running', ?)",
                (batch_id, target_kind, target_value, preset, _now()))
            self._conn.commit()
            return int(cur.lastrowid)

    def finish_scan(self, scan_id: int, status: str = "finished") -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE scans SET status = ?, finished_at = ? WHERE id = ?",
                (status, _now(), scan_id))
            self._conn.commit()

    def get_scan(self, scan_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def list_scans(self, target_value: str | None = None) -> list[dict]:
        with self._lock:
            if target_value:
                rows = self._conn.execute(
                    "SELECT * FROM scans WHERE target_value = ? ORDER BY id DESC",
                    (target_value,)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM scans ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    # -- events ---------------------------------------------------------
    def append(self, scan_id: int, events: list[ReconEvent]) -> tuple[int, int]:
        """Insert new events, link + observe every occurrence.

        Returns (new_event_count, duplicate_count): a duplicate is an
        event id already present in the global events table.
        """
        inserted = dupes = 0
        with self._lock:
            for e in events:
                exists = self._conn.execute(
                    "SELECT 1 FROM events WHERE event_id = ?", (e.id,)).fetchone()
                ts = e.ts or _now()
                if exists:
                    dupes += 1
                    self._conn.execute(
                        "UPDATE events SET last_seen = ? WHERE event_id = ?",
                        (ts, e.id))
                else:
                    inserted += 1
                    self._conn.execute(
                        "INSERT INTO events (event_id, type, data, data_json,"
                        " first_module, scope_distance, tags, first_seen, last_seen)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (e.id, e.type, e.data,
                         json.dumps(_redact(e.data_json), default=str),
                         e.module, e.scope_distance, json.dumps(list(e.tags)),
                         ts, ts))
                self._conn.execute(
                    "INSERT INTO observations (scan_id, event_id, module,"
                    " parent_id, ts) VALUES (?, ?, ?, ?, ?)",
                    (scan_id, e.id, e.module, e.parent_id, ts))
                self._conn.execute(
                    "INSERT OR IGNORE INTO scan_events (scan_id, event_id)"
                    " VALUES (?, ?)", (scan_id, e.id))
            self._conn.commit()
        return inserted, dupes

    def observations_for(self, event_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT scan_id, event_id, module, parent_id, ts FROM observations"
                " WHERE event_id = ? ORDER BY id", (event_id,)).fetchall()
        return [dict(r) for r in rows]

    def _event_rows(self, scan_id: int) -> dict[str, dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT e.* FROM events e JOIN scan_events se"
                " ON se.event_id = e.event_id WHERE se.scan_id = ?",
                (scan_id,)).fetchall()
        return {r["event_id"]: dict(r) for r in rows}

    def events_for_scan(self, scan_id: int) -> list[ReconEvent]:
        """Events belonging to exactly this scan (provenance-correct)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT e.* FROM events e JOIN scan_events se"
                " ON se.event_id = e.event_id WHERE se.scan_id = ?"
                " ORDER BY e.data", (scan_id,)).fetchall()
        return [ReconEvent(
            type=r["type"], data=r["data"], module=r["first_module"],
            data_json=json.loads(r["data_json"] or "{}"),
            scope_distance=r["scope_distance"],
            tags=tuple(json.loads(r["tags"] or "[]")),
            ts=r["last_seen"], id=r["event_id"]) for r in rows]

    def events_for(self, target_value: str) -> list[ReconEvent]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT e.* FROM events e JOIN scan_events se"
                " ON se.event_id = e.event_id JOIN scans s ON s.id = se.scan_id"
                " WHERE s.target_value = ? ORDER BY e.last_seen",
                (target_value,)).fetchall()
        out = []
        for r in rows:
            out.append(ReconEvent(
                type=r["type"], data=r["data"], module=r["first_module"],
                data_json=json.loads(r["data_json"] or "{}"),
                scope_distance=r["scope_distance"],
                tags=tuple(json.loads(r["tags"] or "[]")),
                ts=r["last_seen"], id=r["event_id"]))
        return out

    def scan_event_ids(self, scan_id: int) -> set[str]:
        return set(self._event_rows(scan_id))

    def diff(self, older_scan_id: int, newer_scan_id: int) -> dict[str, list[dict]]:
        older = self.get_scan(older_scan_id)
        newer = self.get_scan(newer_scan_id)
        if older is None or newer is None:
            raise ValueError("unknown scan id")
        for scan in (older, newer):
            if scan["status"] == "running":
                raise ValueError(
                    f"scan {scan['id']} is still running - diff needs finished scans")
            if scan["status"] != "finished":
                raise ValueError(
                    f"scan {scan['id']} is {scan['status']}, not finished")
        if older["target_value"] != newer["target_value"]:
            raise ValueError("cannot diff scans of different targets")
        old_rows = self._event_rows(older_scan_id)
        new_rows = self._event_rows(newer_scan_id)
        # Everything seen in any finished scan of this seed before `older`.
        with self._lock:
            prior = self._conn.execute(
                "SELECT DISTINCT se.event_id FROM scan_events se JOIN scans s"
                " ON s.id = se.scan_id WHERE s.target_value = ? AND s.id < ?"
                " AND s.status = 'finished'",
                (older["target_value"], older_scan_id)).fetchall()
        prior_ids = {r[0] for r in prior}
        gained = set(new_rows) - set(old_rows)
        return {
            "new": [new_rows[i] for i in sorted(gained - prior_ids, key=lambda i: new_rows[i]["data"])],
            "returning": [new_rows[i] for i in sorted(gained & prior_ids, key=lambda i: new_rows[i]["data"])],
            "removed": [old_rows[i] for i in sorted(set(old_rows) - set(new_rows), key=lambda i: old_rows[i]["data"])],
            "still": [new_rows[i] for i in sorted(set(old_rows) & set(new_rows), key=lambda i: new_rows[i]["data"])],
        }
