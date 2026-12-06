"""Extractor shim: module output dicts -> typed events (no network)."""

from reconforge.core.eventmodel import ReconEvent
from reconforge.core.extract import extract_events


def test_extract_maps_known_fields_only():
    evs = extract_events("domain.subdomains", "example.com",
                         {"subdomains": ["api.example.com"], "mystery": ["x"]})
    assert [(e.type, e.data) for e in evs] == [("DNS_NAME", "api.example.com")]


def test_extract_parent_is_target_event():
    evs = extract_events("whois", "example.com", {"emails": ["a@example.com"]})
    target = ReconEvent.make("TARGET", "example.com", "whois")
    assert evs[0].parent_id == target.id


def test_extract_ports_carry_host_in_data_json():
    evs = extract_events("domain.ports", "example.com", {"ports": [443, 80]})
    assert [(e.type, e.data) for e in evs] == [
        ("OPEN_TCP_PORT", "example.com:80"), ("OPEN_TCP_PORT", "example.com:443")]
    assert evs[0].data_json == {"host": "example.com", "port": 80}


def test_extract_nested_dns_records_and_sans():
    data = {"records": {"A": ["192.0.2.1"]}, "sans": ["www.example.com"]}
    evs = extract_events("domain.dns", "example.com", data)
    got = {(e.type, e.data) for e in evs}
    assert ("IP_ADDRESS", "192.0.2.1") in got
    assert ("DNS_NAME", "www.example.com") in got


def test_extract_empty_and_unknown_shapes_yield_nothing():
    assert extract_events("m", "example.com", None) == []
    assert extract_events("m", "example.com", {}) == []
    assert extract_events("m", "example.com", "just a string") == []
    assert extract_events("m", "example.com", {"count": 3}) == []


def test_extract_dedupes_within_result():
    evs = extract_events("m", "example.com",
                         {"subdomains": ["API.example.com"], "sans": ["api.example.com"]})
    assert len(evs) == 1
