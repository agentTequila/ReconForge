"""Whole-branch review fix pass: Critical + Important findings (offline)."""

import json

import pytest
from click.testing import CliRunner

from reconforge.cli import main
from reconforge.core import engine, registry
from reconforge.core.context import ScanContext
from reconforge.core.eventmodel import ReconEvent
from reconforge.core.extract import extract_events
from reconforge.core.scope import ScopePolicy
from reconforge.core.store import EventStore
from reconforge.core.target import Target

# ── C1: stacked preset authorization gate ────────────────────────────────────


def test_stacked_preset_active_first_still_gates():
    runner = CliRunner()
    r = runner.invoke(main, ["--no-banner", "scan", "example.com",
                             "--preset", "web", "--preset", "passive"])
    assert r.exit_code != 0
    assert "confirmation" in r.output.lower()


# ── C2 + I4: reports scrubbed of blacklisted values and secrets ─────────────


def _register(mid, func, kinds=("domain",)):
    if mid in registry._REGISTRY:
        del registry._REGISTRY[mid]
    registry.register_module(id=mid, target_kinds=list(kinds),
                             profile="passive", description="fake")(func)


def test_reports_scrubbed_of_blacklisted_and_secrets(tmp_path):
    def fake(target, ctx):
        return ({"subdomains": ["api.example.com", "db.internal.example.com"]},
                ["SAN includes db.internal.example.com and SENTINEL-SECRET"])

    _register("fake.scrub", fake)
    store = EventStore(tmp_path / "db.sqlite")
    ctx = ScanContext(keys={"SHODAN_API_KEY": "SENTINEL-SECRET"}, store=store,
                      scope=ScopePolicy(roots=("example.com",),
                                        blacklist=(".internal.example.com",)))
    result = engine.run_scan(Target("domain", "example.com"), ctx,
                             include_ids=["fake.scrub"])
    blob = json.dumps(result.to_dict())
    assert "db.internal.example.com" not in blob
    assert "SENTINEL-SECRET" not in blob
    assert "api.example.com" in blob
    store.close()


# ── I1: real module shapes ───────────────────────────────────────────────────


def test_extract_real_shapes():
    cases = [
        ({"subject_alt_names": ["www.example.com"]}, ("DNS_NAME", "www.example.com")),
        ({"hosts": [{"host": "a.example.com", "ip": "192.0.2.1"}]}, ("DNS_NAME", "a.example.com")),
        ({"emails": [{"value": "a@example.com"}]}, ("EMAIL_ADDRESS", "a@example.com")),
        ({"emails_found": ["c@example.com"]}, ("EMAIL_ADDRESS", "c@example.com")),
        ({"open_services": [{"port": 443}]}, ("OPEN_TCP_PORT", "example.com:443")),
        ({"hostname": "host.example.net", "aliases": ["alias.example.net"]}, ("DNS_NAME", "host.example.net")),
        ({"interesting_urls": ["https://example.com/x"]}, ("URL", "https://example.com/x")),
    ]
    for data, want in cases:
        got = {(e.type, e.data) for e in extract_events("m", "example.com", data)}
        assert want in got, (data, got)


# ── I2: username profiles found-only + tagged; singleton distance 1 ─────────


def test_extract_username_profiles_found_and_possible_only():
    data = {"found": [{"platform": "GitHub", "status": "likely_found",
                        "url": "https://github.com/octocat"}],
            "possible": [{"platform": "GitLab", "status": "possible",
                          "url": "https://gitlab.com/octocat"}],
            "unknown": [{"platform": "X", "status": "error",
                         "url": "https://x.com/octocat"}]}
    evs = extract_events("username.platforms", "octocat", data)
    urls = [(e.data, e.tags) for e in evs if e.type == "URL"]
    assert ("https://github.com/octocat", ("platform:github",)) in urls
    assert ("https://gitlab.com/octocat", ("platform:gitlab",)) in urls
    assert all("x.com" not in u for u, _ in urls)


def test_singleton_seed_derived_is_distance_one():
    p = ScopePolicy(roots=("octocat",))
    assert p.distance_for("github.com", seed_kind="username") == 1


# ── I3: bad regex rejected upfront; engine errors finish the scan row ───────


def test_bad_blacklist_regex_rejected_at_construction():
    with pytest.raises(ValueError):
        ScopePolicy(blacklist=("RE:[",))


def test_engine_exception_finishes_scan_as_error(tmp_path, monkeypatch):
    def fake(target, ctx):
        return {"subdomains": ["api.example.com"]}, []

    _register("fake.err", fake)
    store = EventStore(tmp_path / "db.sqlite")

    def boom(*a, **k):
        raise RuntimeError("extract boom")

    monkeypatch.setattr(engine, "extract_events", boom)
    ctx = ScanContext(store=store)
    with pytest.raises(RuntimeError, match="extract boom"):
        engine.run_scan(Target("domain", "example.com"), ctx,
                        include_ids=["fake.err"])
    row = store.list_scans("example.com")[0]
    assert row["status"] == "error"
    store.close()


# ── I5: per-scan events, store level ─────────────────────────────────────────


def test_events_for_scan_returns_only_that_scan(tmp_path):
    store = EventStore(tmp_path / "db.sqlite")
    s1 = store.start_scan("domain", "example.com", "passive")
    store.append(s1, [ReconEvent.make("DNS_NAME", "a.example.com", "m")])
    store.finish_scan(s1)
    s2 = store.start_scan("domain", "example.com", "passive")
    store.append(s2, [ReconEvent.make("DNS_NAME", "b.example.com", "m")])
    store.finish_scan(s2)
    got = {e.data for e in store.events_for_scan(s2)}
    assert got == {"b.example.com"}
    store.close()
