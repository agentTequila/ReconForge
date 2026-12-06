"""CLI Unix contract: jsonl, stdin batches, doctor/presets/history/diff."""

import json

from click.testing import CliRunner

from reconforge.cli import main
from reconforge.core import registry
from reconforge.core.eventmodel import ReconEvent
from reconforge.core.store import EventStore


def _register_fake():
    def fake(target, ctx):
        return {"subdomains": ["api.example.com"]}, ["found api"]

    if "fake.cli" in registry._REGISTRY:
        del registry._REGISTRY["fake.cli"]
    registry.register_module(id="fake.cli", target_kinds=["domain", "ip"],
                             profile="passive", description="fake")(
        fake)


def _seed_store(path):
    store = EventStore(path)

    def scan(names, finish=True):
        sid = store.start_scan("domain", "example.com", "passive")
        store.append(sid, [ReconEvent.make("DNS_NAME", n, "fake.cli")
                           for n in names])
        if finish:
            store.finish_scan(sid)
        return sid

    scan(["a.example.com"])
    scan(["a.example.com", "b.example.com"])
    store.close()


def test_scan_jsonl_streams_events_without_banner(tmp_path):
    _register_fake()
    runner = CliRunner()
    db = tmp_path / "db.sqlite"
    result = runner.invoke(main, ["--no-banner", "scan", "example.com",
                                  "--modules", "fake.cli", "--jsonl",
                                  "--db", str(db), "-y"])
    assert result.exit_code == 0, result.output
    lines = [ln for ln in result.output.splitlines() if ln.startswith("{")]
    objs = [json.loads(ln) for ln in lines]
    assert any(o["type"] == "DNS_NAME" and o["data"] == "api.example.com"
               and o["target"] == "example.com" for o in objs)
    assert "ReconForge" not in result.output.split("{")[0]


def test_scan_stdin_batch(tmp_path):
    _register_fake()
    runner = CliRunner()
    db = tmp_path / "db.sqlite"
    result = runner.invoke(
        main, ["--no-banner", "scan", "--modules", "fake.cli",
               "--db", str(db), "-y"],
        input="example.com\n# comment\n\nexample.com\n8.8.8.8\n")
    assert result.exit_code == 0, result.output
    store = EventStore(db)
    scans = store.list_scans()
    assert {s["target_value"] for s in scans} == {"example.com", "8.8.8.8"}
    assert len({s["batch_id"] for s in scans}) == 1 and scans[0]["batch_id"]


def test_doctor_presets_completions_commands():
    runner = CliRunner()
    r = runner.invoke(main, ["--no-banner", "doctor"])
    assert r.exit_code == 0 and "nmap" in r.output
    r = runner.invoke(main, ["--no-banner", "presets", "list"])
    assert r.exit_code == 0 and "passive" in r.output
    r = runner.invoke(main, ["--no-banner", "completions", "bash"])
    assert r.exit_code == 0 and "_RECONFORGE_COMPLETE" in r.output


def test_history_and_diff(tmp_path):
    db = tmp_path / "db.sqlite"
    _seed_store(db)
    runner = CliRunner()
    r = runner.invoke(main, ["--no-banner", "history", "example.com",
                             "--db", str(db)])
    assert r.exit_code == 0 and "finished" in r.output
    r = runner.invoke(main, ["--no-banner", "diff", "example.com",
                             "--db", str(db), "--json"])
    assert r.exit_code == 0, r.output
    payload = json.loads(r.output)
    assert [e["data"] for e in payload["new"]] == ["b.example.com"]


def test_tools_check_command():
    runner = CliRunner()
    r = runner.invoke(main, ["--no-banner", "tools", "check", "nmap"])
    assert r.exit_code == 0 and "nmap" in r.output
