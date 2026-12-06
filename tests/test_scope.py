"""Scope policy: distances, blacklist-wins, non-domain seeds."""


from reconforge.core.eventmodel import ReconEvent
from reconforge.core.scope import ScopePolicy


def test_domain_seed_roots_subdomains_at_zero():
    p = ScopePolicy(roots=("example.com",))
    assert p.distance_for("example.com") == 0
    assert p.distance_for("api.example.com") == 0
    assert p.distance_for("other.com") is None


def test_search_distance_admits_one_hop():
    p = ScopePolicy(roots=("example.com",), search_distance=1)
    assert p.distance_for("other.com") == 1


def test_blacklist_always_wins():
    p = ScopePolicy(roots=("example.com",),
                    blacklist=(".internal.example.com", "RE:^dev-.*"),
                    search_distance=2, report_distance=2)
    assert p.distance_for("db.internal.example.com") is None
    assert p.distance_for("dev-api.example.com") is None
    assert p.distance_for("www.example.com") == 0


def test_cidr_blacklist():
    p = ScopePolicy(roots=("example.com",), blacklist=("10.0.0.0/8",),
                    search_distance=1)
    assert p.distance_for("10.1.2.3") is None
    assert p.distance_for("192.0.2.1") == 1


def test_email_seed_roots_its_domain():
    p = ScopePolicy(roots=("example.com",))
    assert p.distance_for("user@example.com", seed_kind="email") == 0
    assert p.distance_for("api.example.com", seed_kind="email") == 0


def test_ip_seed_reverse_hostname_is_distance_one():
    p = ScopePolicy(roots=("192.0.2.1",), search_distance=1)
    assert p.distance_for("192.0.2.1", seed_kind="ip") == 0
    assert p.distance_for("host.example.net", seed_kind="ip") == 1


def test_username_seed_is_singleton():
    p = ScopePolicy(roots=("octocat",))
    assert p.distance_for("octocat", seed_kind="username") == 0
    # derived identifiers are stored at distance 1, not dropped
    assert p.distance_for("github.com", seed_kind="username") == 1


def test_filter_event_stamps_distance_and_drops_blacklisted():
    p = ScopePolicy(roots=("example.com",), blacklist=(".internal.example.com",))
    ok = ReconEvent.make("DNS_NAME", "api.example.com", "m")
    bad = ReconEvent.make("DNS_NAME", "db.internal.example.com", "m")
    assert p.filter_event(ok).scope_distance == 0
    assert p.filter_event(bad) is None


def test_from_yaml(tmp_path):
    f = tmp_path / "scope.yaml"
    f.write_text("roots: [example.com]\nblacklist: ['.internal.example.com']\n"
                 "search_distance: 1\nreport_distance: 0\n", encoding="utf-8")
    p = ScopePolicy.from_yaml(f)
    assert p.distance_for("api.example.com") == 0
    assert p.distance_for("db.internal.example.com") is None


def test_requires_authorization_per_preset():
    p = ScopePolicy()
    assert p.requires_authorization("active") is True
    assert p.requires_authorization("web") is True
    assert p.requires_authorization("deep") is True
    assert p.requires_authorization("passive") is False
    assert p.requires_authorization("subdomain-enum") is False
    assert p.requires_authorization("monitor") is False
