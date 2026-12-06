"""SQLite event store: dedup, provenance, diff (offline, tmp_path)."""

import pytest

from reconforge.core.eventmodel import ReconEvent
from reconforge.core.store import EventStore, default_db_path


def ev(data, module="m1"):
    return ReconEvent.make("DNS_NAME", data, module)


def test_append_dedups_globally_but_keeps_observations(tmp_path):
    store = EventStore(tmp_path / "db.sqlite")
    s1 = store.start_scan("domain", "example.com", "passive")
    s2 = store.start_scan("domain", "example.com", "passive")
    a = ev("api.example.com", "mod.a")
    inserted, dupes = store.append(s1, [a])
    assert (inserted, dupes) == (1, 0)
    inserted2, dupes2 = store.append(s2, [ev("api.example.com", "mod.b")])
    assert (inserted2, dupes2) == (0, 1)
    obs = store.observations_for(a.id)
    assert {o["module"] for o in obs} == {"mod.a", "mod.b"}
    assert {o["scan_id"] for o in obs} == {s1, s2}


def test_diff_buckets_new_returning_removed(tmp_path):
    store = EventStore(tmp_path / "db.sqlite")

    def scan_with(names):
        sid = store.start_scan("domain", "example.com", "passive")
        store.append(sid, [ev(n) for n in names])
        store.finish_scan(sid)
        return sid

    scan_with(["a.example.com", "b.example.com"])
    s2 = scan_with(["b.example.com", "c.example.com"])
    s3 = scan_with(["c.example.com", "a.example.com", "d.example.com"])
    d = store.diff(s2, s3)
    by = lambda rows: {r["data"] for r in rows}  # noqa: E731
    assert by(d["new"]) == {"d.example.com"}
    assert by(d["returning"]) == {"a.example.com"}
    assert by(d["removed"]) == {"b.example.com"}
    assert by(d["still"]) == {"c.example.com"}


def test_diff_rejects_running_scan(tmp_path):
    store = EventStore(tmp_path / "db.sqlite")
    s1 = store.start_scan("domain", "example.com", "passive")
    store.finish_scan(s1)
    s2 = store.start_scan("domain", "example.com", "passive")
    with pytest.raises(ValueError, match="running"):
        store.diff(s1, s2)


def test_secret_values_redacted_in_store(tmp_path):
    path = tmp_path / "db.sqlite"
    store = EventStore(path)
    sid = store.start_scan("domain", "example.com", "passive")
    evil = ReconEvent.make("DNS_NAME", "api.example.com", "m",
                           data_json={"SHODAN_API_KEY": "SENTINEL-SECRET",
                                      "nested": {"api_key": "SENTINEL-SECRET"}})
    store.append(sid, [evil])
    store.close()
    assert b"SENTINEL-SECRET" not in path.read_bytes()


def test_finish_cancelled_and_list_scans(tmp_path):
    store = EventStore(tmp_path / "db.sqlite")
    sid = store.start_scan("ip", "192.0.2.1", "passive")
    store.finish_scan(sid, status="cancelled")
    rows = store.list_scans("192.0.2.1")
    assert rows[0]["status"] == "cancelled" and rows[0]["id"] == sid


def test_default_db_path_respects_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    p = default_db_path()
    assert p == tmp_path / "reconforge" / "reconforge.db"
