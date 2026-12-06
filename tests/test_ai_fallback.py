"""AI provider selection and fallback (no network - a fake session answers).

The bug these cover: a GUI whose provider dropdown always reads "openai"
hard-stopped users who only had a Gemini key, and a single failed request
abandoned the whole AI call instead of trying the next configured provider.
"""

import pytest

from reconforge.ai import analyze, providers
from reconforge.ai.providers import (
    AUTO,
    PROVIDERS,
    AIError,
    complete_chain,
    normalize_provider,
    provider_chain,
)
from reconforge.core.context import ScanContext

GEMINI = "GEMINI_API_KEY"
OPENAI = "OPENAI_API_KEY"


def ctx_with(**keys) -> ScanContext:
    return ScanContext(keys={k: v for k, v in keys.items() if v})


class FakeResp:
    def __init__(self, status, payload):
        self.status_code = status
        self.text = str(payload)
        self._payload = payload

    def json(self):
        return self._payload


class FakeSession:
    """Per-host replies plus a record of every endpoint actually hit."""

    def __init__(self, replies):
        self.replies = replies
        self.seen = []

    def post(self, url, **kw):
        self.seen.append(url)
        host = url.split("/")[2]
        status, payload = self.replies.get(host, (500, "unmapped host"))
        return FakeResp(status, payload)


def gemini_ok(text="GEMINI ANSWER"):
    return (200, {"candidates": [{"content": {"parts": [{"text": text}]}}]})


def openai_denied():
    return (401, {"error": {"message": "invalid api key"}})


# ── selection ────────────────────────────────────────────────────────────────


def test_auto_select_picks_the_only_configured_key():
    ctx = ctx_with(**{GEMINI: "k"})
    chain = provider_chain(None, ctx)
    assert chain[0].name == "gemini"


def test_auto_select_follows_registry_order():
    ctx = ctx_with(**{GEMINI: "k", OPENAI: "k"})
    assert [s.name for s in provider_chain(None, ctx)] == ["openai", "gemini"]


def test_explicit_provider_goes_first():
    ctx = ctx_with(**{GEMINI: "k", OPENAI: "k"})
    chain = provider_chain("gemini", ctx)
    assert chain[0].name == "gemini"
    assert [s.name for s in chain[1:]] == ["openai"]


def test_explicit_provider_without_its_key_still_falls_back():
    """THE BUG: 'openai' selected, only a Gemini key present."""
    ctx = ctx_with(**{GEMINI: "k"})
    chain = provider_chain("openai", ctx)
    assert [s.name for s in chain] == ["gemini"]


def test_unknown_provider_raises():
    with pytest.raises(AIError, match="unknown provider"):
        provider_chain("sky-net", ctx_with(**{GEMINI: "k"}))


def test_no_keys_configured_raises_helpfully():
    with pytest.raises(AIError, match="no AI key configured"):
        provider_chain(None, ctx_with())


def test_normalize_maps_auto_to_none():
    assert normalize_provider(AUTO) is None
    assert normalize_provider(None) is None
    assert normalize_provider("") is None
    assert normalize_provider("gemini") == "gemini"


def test_auto_is_offered_by_the_frontends():
    """The dropdown must list 'auto' first, otherwise it silently means openai."""
    assert AUTO == "auto"
    assert AUTO in providers.PROVIDER_CHOICES
    assert providers.PROVIDER_CHOICES[0] == AUTO


# ── fallback ─────────────────────────────────────────────────────────────────


def test_falls_back_to_the_next_provider_on_http_error():
    """THE BUG: a dead OpenAI key abandoned the call instead of moving on."""
    ctx = ctx_with(**{OPENAI: "stale", GEMINI: "good"})
    ctx.session = FakeSession({"api.openai.com": openai_denied(),
                               "generativelanguage.googleapis.com": gemini_ok()})
    out = complete_chain(provider_chain(None, ctx), "sys", "user", ctx,
                         timeout=5)
    assert out == "GEMINI ANSWER"
    assert [u.split("/")[2] for u in ctx.session.seen] == [
        "api.openai.com", "generativelanguage.googleapis.com"]


def test_prefers_the_explicit_provider_when_it_works():
    ctx = ctx_with(**{OPENAI: "good", GEMINI: "good"})
    ctx.session = FakeSession(
        {"api.openai.com": (200, {"choices": [
            {"message": {"content": "OPENAI ANSWER"}}]}),
         "generativelanguage.googleapis.com": gemini_ok()})
    out = complete_chain(provider_chain("gemini", ctx), "sys", "user", ctx,
                         timeout=5)
    assert out == "GEMINI ANSWER"


def test_skips_providers_with_no_key_entirely():
    ctx = ctx_with(**{GEMINI: "good"})
    ctx.session = FakeSession(
        {"generativelanguage.googleapis.com": gemini_ok()})
    complete_chain(provider_chain("openai", ctx), "sys", "user", ctx,
                   timeout=5)
    assert [u.split("/")[2] for u in ctx.session.seen] == [
        "generativelanguage.googleapis.com"]


def test_all_providers_failing_names_every_one():
    ctx = ctx_with(**{OPENAI: "a", GEMINI: "b"})
    ctx.session = FakeSession({"api.openai.com": openai_denied(),
                               "generativelanguage.googleapis.com": (429,
                                                                      "rate limited")})
    with pytest.raises(AIError) as exc:
        complete_chain(provider_chain(None, ctx), "sys", "user", ctx,
                       timeout=5)
    msg = str(exc.value)
    assert "OpenAI" in msg and "Google Gemini" in msg


def test_analyze_ask_accepts_a_chain_and_falls_back():
    ctx = ctx_with(**{OPENAI: "stale", GEMINI: "good"})
    ctx.session = FakeSession({"api.openai.com": openai_denied(),
                               "generativelanguage.googleapis.com": gemini_ok()})
    from reconforge.core.engine import ScanResult
    from reconforge.core.target import Target

    result = ScanResult(target=Target("domain", "example.com"),
                        profile="passive")
    out = analyze.ask(provider_chain(None, ctx), ctx, result, "what matters?")
    assert out == "GEMINI ANSWER"


def test_analyze_run_ai_accepts_a_chain():
    ctx = ctx_with(**{GEMINI: "good"})
    ctx.session = FakeSession(
        {"generativelanguage.googleapis.com": gemini_ok("OK")})
    from reconforge.core.engine import ScanResult
    from reconforge.core.target import Target

    result = ScanResult(target=Target("domain", "example.com"),
                        profile="passive")
    out = analyze.run_ai({"summarize": True}, provider_chain(None, ctx), ctx,
                         result)
    assert out["Executive Summary"] == "OK"


def test_single_spec_still_works():
    """Backwards compatibility: callers passing one ProviderSpec keep working."""
    ctx = ctx_with(**{GEMINI: "good"})
    ctx.session = FakeSession(
        {"generativelanguage.googleapis.com": gemini_ok("SOLO")})
    from reconforge.core.engine import ScanResult
    from reconforge.core.target import Target

    result = ScanResult(target=Target("domain", "example.com"),
                        profile="passive")
    out = analyze.ask(PROVIDERS["gemini"], ctx, result, "q")
    assert out == "SOLO"
