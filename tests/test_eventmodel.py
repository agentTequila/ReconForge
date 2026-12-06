"""ReconEvent identity/normalisation (no network)."""

from reconforge.core.eventmodel import ReconEvent


def test_same_host_from_two_modules_has_same_id():
    a = ReconEvent.make("DNS_NAME", "WWW.Example.COM.", "domain.subdomains")
    b = ReconEvent.make("DNS_NAME", "www.example.com", "domain.ssl")
    assert a.data == "www.example.com" and a.id == b.id


def test_email_lowercased_and_trimmed():
    e = ReconEvent.make("EMAIL_ADDRESS", "  User@Example.COM ", "whois")
    assert e.data == "user@example.com"


def test_url_host_lowercased_path_preserved():
    e = ReconEvent.make("URL", "HTTPS://API.Example.COM/V1/Path", "httpx")
    assert e.data == "https://api.example.com/V1/Path"


def test_to_dict_is_json_safe_and_roundtrips_fields():
    e = ReconEvent.make("OPEN_TCP_PORT", "example.com:443", "ports",
                        data_json={"host": "example.com", "port": 443},
                        tags=("tcp",))
    d = e.to_dict()
    assert d["type"] == "OPEN_TCP_PORT" and d["data"] == "example.com:443"
    assert d["data_json"] == {"host": "example.com", "port": 443}
    assert d["tags"] == ["tcp"] and d["id"] == e.id and d["ts"]
