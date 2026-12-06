"""Bring-your-own-key AI providers (OpenAI, Anthropic, Gemini, Groq,
Mistral, OpenRouter, Ollama-local). Plain requests, no SDK dependencies."""

from __future__ import annotations

from dataclasses import dataclass

import requests

from reconforge.core.context import ScanContext


class AIError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    key_name: str | None  # None = local, no key needed
    base_url: str
    default_model: str
    style: str  # openai | anthropic | gemini
    label: str


# "auto" is the sentinel the frontends send when the user has not pinned a
# provider: try whatever key they actually have, in registry order.
AUTO = "auto"

PROVIDERS: dict[str, ProviderSpec] = {
    "openai": ProviderSpec("openai", "OPENAI_API_KEY", "https://api.openai.com/v1",
                           "gpt-4o-mini", "openai", "OpenAI"),
    "anthropic": ProviderSpec("anthropic", "ANTHROPIC_API_KEY",
                              "https://api.anthropic.com/v1",
                              "claude-3-5-haiku-latest", "anthropic", "Anthropic"),
    "gemini": ProviderSpec("gemini", "GEMINI_API_KEY",
                           "https://generativelanguage.googleapis.com/v1beta",
                           "gemini-2.0-flash", "gemini", "Google Gemini"),
    "groq": ProviderSpec("groq", "GROQ_API_KEY", "https://api.groq.com/openai/v1",
                         "llama-3.3-70b-versatile", "openai", "Groq"),
    "mistral": ProviderSpec("mistral", "MISTRAL_API_KEY", "https://api.mistral.ai/v1",
                            "mistral-small-latest", "openai", "Mistral"),
    "openrouter": ProviderSpec("openrouter", "OPENROUTER_API_KEY",
                               "https://openrouter.ai/api/v1",
                               "openai/gpt-4o-mini", "openai", "OpenRouter"),
    "ollama": ProviderSpec("ollama", None, "http://localhost:11434/v1",
                           "llama3.2", "openai", "Ollama (local)"),
}


# What the provider dropdowns offer. "auto" is first on purpose: it is the
# default, and it is the only choice that actually reaches the
# pick-whatever-key-you-have logic in provider_chain().
PROVIDER_CHOICES = [AUTO, *PROVIDERS]


def normalize_provider(name: str | None) -> str | None:
    """Map a dropdown value onto a provider_chain() name (auto -> None)."""
    if not name or name.strip().lower() == AUTO:
        return None
    return name.strip().lower()


def available_providers(ctx: ScanContext) -> list[ProviderSpec]:
    """Every provider this context can actually authenticate with."""
    return [spec for spec in PROVIDERS.values()
            if spec.key_name and ctx.has_key(spec.key_name)]


def provider_chain(name: str | None, ctx: ScanContext) -> list[ProviderSpec]:
    """Providers to try, in order.

    An explicit choice puts that provider first and then every other one that
    has a key, so one dead or absent key never blocks the rest. "auto" (or
    None) simply walks the registry in order.
    """
    usable = available_providers(ctx)
    wanted = normalize_provider(name)

    if wanted is None:
        chain = usable
    else:
        if wanted not in PROVIDERS:
            raise AIError(f"unknown provider: {wanted} (choose from "
                          f"{', '.join(PROVIDER_CHOICES)})")
        spec = PROVIDERS[wanted]
        chain = ([spec] if spec in usable else []) + \
            [s for s in usable if s is not spec]

    if not chain:
        raise AIError(
            "no AI key configured - run `reconforge keys set gemini <key>` "
            "or use --provider ollama with a local Ollama server"
        )
    return chain


def complete_chain(chain: list[ProviderSpec], system: str, user: str,
                   ctx: ScanContext, timeout: int = 120) -> str:
    """Ask each provider in turn and return the first answer.

    A provider that is unreachable, rejects its key or rate-limits is skipped
    rather than aborting the call, so a working Gemini key saves the request
    when OpenAI is down. Only when every one has failed do we raise.
    """
    failures: list[str] = []
    for spec in chain:
        try:
            return complete(spec, system, user, ctx, timeout)
        except AIError as exc:
            failures.append(f"{spec.label}: {exc}")
            if spec is not chain[-1]:
                ctx.log(f"AI: {spec.label} failed, trying the next provider",
                        "warn")
    raise AIError("all AI providers failed - " + "; ".join(failures))


def complete(spec: ProviderSpec, system: str, user: str, ctx: ScanContext,
             timeout: int = 120) -> str:
    ctx.log(f"AI request -> {spec.label} ({spec.default_model})", "info")
    try:
        if spec.style == "openai":
            return _openai_style(spec, system, user, ctx, timeout)
        if spec.style == "anthropic":
            return _anthropic_style(spec, system, user, ctx, timeout)
        return _gemini_style(spec, system, user, ctx, timeout)
    except requests.RequestException as exc:
        raise AIError(f"{spec.label} request failed: {exc}") from exc


def _openai_style(spec: ProviderSpec, system: str, user: str, ctx: ScanContext,
                  timeout: int) -> str:
    headers = {}
    if spec.key_name:
        headers["Authorization"] = f"Bearer {ctx.keys[spec.key_name]}"
    resp = ctx.session.post(
        f"{spec.base_url}/chat/completions",
        headers=headers,
        json={
            "model": spec.default_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.2,
        },
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise AIError(f"{spec.label} HTTP {resp.status_code}: {resp.text[:200]}")
    return resp.json()["choices"][0]["message"]["content"]


def _anthropic_style(spec: ProviderSpec, system: str, user: str, ctx: ScanContext,
                     timeout: int) -> str:
    resp = ctx.session.post(
        f"{spec.base_url}/messages",
        headers={
            "x-api-key": ctx.keys[spec.key_name],
            "anthropic-version": "2023-06-01",
        },
        json={
            "model": spec.default_model,
            "max_tokens": 2048,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        },
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise AIError(f"{spec.label} HTTP {resp.status_code}: {resp.text[:200]}")
    blocks = resp.json().get("content", [])
    return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")


def _gemini_style(spec: ProviderSpec, system: str, user: str, ctx: ScanContext,
                  timeout: int) -> str:
    resp = ctx.session.post(
        f"{spec.base_url}/models/{spec.default_model}:generateContent",
        params={"key": ctx.keys[spec.key_name]},
        json={
            "system_instruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.2},
        },
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise AIError(f"{spec.label} HTTP {resp.status_code}: {resp.text[:200]}")
    candidates = resp.json().get("candidates", [])
    if not candidates:
        raise AIError(f"{spec.label} returned no candidates")
    parts = candidates[0].get("content", {}).get("parts", [])
    return "".join(p.get("text", "") for p in parts)
