"""Engine + store integration with fake modules (no network)."""

from reconforge.core import engine, registry
from reconforge.core.context import ScanContext
from reconforge.core.eventmodel import DNS_NAME, TARGET
from reconforge.core.scope import ScopePolicy
from reconforge.core.store import EventStore
from reconforge.core.target import Target


def _register(mid, func):
    if mid in registry._REGISTRY:
        del registry._REGISTRY[mid]
    registry.register_module(
        id=mid, target_kinds=["domain"], profile="passive",
        description="fake")(func)


def test_run_scan_writes_scoped_events_to_store(tmp_path):
    def fake(target, ctx):
        return ({"subdomains": ["api.example.com", "x.other.com"],
                 "note": "SENTINEL-SECRET"},
                ["found api"])

    _register("fake.store", fake)
    db = tmp_path / "db.sqlite"
    store = EventStore(db)
    ctx = ScanContext(keys={"SHODAN_API_KEY": "SENTINEL-SECRET"},
                      store=store, scope=ScopePolicy(roots=("example.com",)),
                      preset="passive")
    result = engine.run_scan(Target("domain", "example.com"), ctx,
                             include_ids=["fake.store"])
    assert result.scan_id != 0
    row = store.get_scan(result.scan_id)
    assert row["status"] == "finished" and row["preset"] == "passive"
    dns = [e.data for e in store.events_for("example.com") if e.type == DNS_NAME]
    assert dns == ["api.example.com"]  # out-of-scope host filtered
    assert any(e.type == TARGET for e in store.events_for("example.com"))
    store.close()
    assert b"SENTINEL-SECRET" not in db.read_bytes()


def test_run_scan_without_store_unchanged_shape():
    def fake(target, ctx):
        return {"subdomains": ["api.example.com"]}, []

    _register("fake.nostore", fake)
    result = engine.run_scan(Target("domain", "example.com"),
                             ScanContext(), include_ids=["fake.nostore"])
    assert result.scan_id == 0
    assert result.to_dict()["scan_id"] == 0
    assert result.modules["fake.nostore"].status == "ok"
