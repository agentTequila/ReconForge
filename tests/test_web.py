"""Web console: token guard, jobs+SSE, keys hygiene (offline)."""

import json
import time

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from reconforge.core import registry  # noqa: E402
from reconforge.web.app import create_app  # noqa: E402

TOKEN = "test-token-123"
HEADERS = {"X-ReconForge-Token": TOKEN}


def _register(mid, func):
    if mid in registry._REGISTRY:
        del registry._REGISTRY[mid]
    registry.register_module(id=mid, target_kinds=["domain"],
                             profile="passive", description="fake")(func)


def _client(tmp_path):
    app = create_app(db_path=tmp_path / "db.sqlite", token=TOKEN,
                     key_dir=tmp_path, output_root=tmp_path / "out")
    return TestClient(app)


def test_health_open_doctor_guarded(tmp_path):
    client = _client(tmp_path)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/doctor").status_code == 403
    r = client.get("/api/doctor", headers=HEADERS)
    assert r.status_code == 200 and "nmap" in r.json()["tools"]


def test_keys_are_write_only(tmp_path):
    client = _client(tmp_path)
    r = client.post("/api/keys", headers=HEADERS,
                    json={"SHODAN_API_KEY": "SENTINEL-KEY"})
    assert r.status_code == 200
    r = client.get("/api/keys", headers=HEADERS)
    assert r.json()["keys"]["SHODAN_API_KEY"] is True
    assert "SENTINEL-KEY" not in r.text


def test_scan_job_runs_and_streams(tmp_path):
    def fake(target, ctx):
        return {"subdomains": ["api.example.com"]}, ["found"]

    _register("fake.web", fake)
    client = _client(tmp_path)
    r = client.post("/api/scans", headers=HEADERS, json={
        "targets": ["example.com"], "presets": ["passive"],
        "modules": ["fake.web"]})
    assert r.status_code == 200, r.text
    job_id = r.json()["jobs"][0]

    deadline = time.time() + 15
    seen = []
    with client.stream("GET", f"/api/scans/{job_id}/events",
                       headers=HEADERS) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if time.time() > deadline:
                break
            if line.startswith("data:"):
                seen.append(json.loads(line[5:]))
            if any(e.get("type") == "job_finished" for e in seen):
                break
    types = [e.get("type") for e in seen]
    assert "scan_started" in types and "job_finished" in types
    assert any(e.get("type") == "recon_event" for e in seen)

    r = client.get("/api/scans", headers=HEADERS)
    assert any(s["target_value"] == "example.com" and s["status"] == "finished"
               for s in r.json()["scans"])


def test_active_preset_needs_confirmation(tmp_path):
    client = _client(tmp_path)
    r = client.post("/api/scans", headers=HEADERS, json={
        "targets": ["example.com"], "presets": ["active"]})
    assert r.status_code == 400


def test_cancel_stops_between_modules(tmp_path):
    import time as _t

    def slow(target, ctx):
        _t.sleep(0.6)
        return {}, []

    _register("fake.web.slow1", slow)
    _register("fake.web.slow2", slow)
    client = _client(tmp_path)
    r = client.post("/api/scans", headers=HEADERS, json={
        "targets": ["example.com"], "presets": ["passive"],
        "modules": ["fake.web.slow1", "fake.web.slow2"]})
    job_id = r.json()["jobs"][0]
    r = client.post(f"/api/scans/{job_id}/cancel", headers=HEADERS)
    assert r.status_code == 200
    deadline = time.time() + 15
    status = ""
    while time.time() < deadline:
        status = client.get(f"/api/scans/{job_id}",
                            headers=HEADERS).json()["status"]
        if status in ("cancelled", "finished", "error"):
            break
        time.sleep(0.1)
    assert status == "cancelled"


def test_index_hides_token(tmp_path):
    client = _client(tmp_path)
    r = client.get("/")
    assert r.status_code == 200
    assert TOKEN not in r.text
    assert "ReconForge" in r.text
