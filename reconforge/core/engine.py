"""Scan orchestrator: selects modules, enforces timeouts, collects results."""

from __future__ import annotations

import concurrent.futures
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from reconforge.core import registry
from reconforge.core.context import ModuleResult, ScanContext
from reconforge.core.eventmodel import TARGET, ReconEvent
from reconforge.core.extract import extract_events
from reconforge.core.scope import ScopePolicy
from reconforge.core.target import Target

SCHEMA_VERSION = 1


@dataclass
class ScanResult:
    target: Target
    profile: str
    started_at: str = ""
    finished_at: str = ""
    modules: dict[str, ModuleResult] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    ai: dict[str, Any] | None = None
    scan_id: int = 0

    @property
    def ok_count(self) -> int:
        return sum(1 for m in self.modules.values() if m.status == "ok")

    @property
    def error_count(self) -> int:
        return sum(1 for m in self.modules.values() if m.status in ("error", "timeout"))

    @property
    def skipped_count(self) -> int:
        return sum(1 for m in self.modules.values() if m.status == "skipped")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": "reconforge",
            "target": {"kind": self.target.kind, "value": self.target.value,
                       "meta": self.target.meta},
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "stats": {
                "total": len(self.modules),
                "ok": self.ok_count,
                "skipped": self.skipped_count,
                "errors": self.error_count,
                "findings": len(self.findings),
            },
            "findings": self.findings,
            "scan_id": self.scan_id,
            "modules": {k: v.to_dict() for k, v in self.modules.items()},
            "ai": self.ai,
        }


def _scrub_text(text: str, needles, repl: str) -> str:
    for needle in sorted({n for n in needles if n}, key=len, reverse=True):
        text = text.replace(str(needle), repl)
    return text


def _scrub_value(obj, needles, repl: str):
    if isinstance(obj, str):
        return _scrub_text(obj, needles, repl)
    if isinstance(obj, dict):
        return {k: _scrub_value(v, needles, repl) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        scrubbed = [_scrub_value(v, needles, repl) for v in obj]
        return tuple(scrubbed) if isinstance(obj, tuple) else scrubbed
    if isinstance(obj, (set, frozenset)):
        return type(obj)(_scrub_value(v, needles, repl) for v in obj)
    return obj


def _default_scope(target: Target, ctx: ScanContext) -> ScopePolicy | None:
    if ctx.scope is not None:
        return ctx.scope
    if ctx.store is None:
        return None
    root = target.value
    if target.kind == "email" and "@" in root:
        root = root.split("@")[-1]
    return ScopePolicy(roots=(root,))


def run_scan(
    target: Target,
    ctx: ScanContext,
    profile: str = "passive",
    include_ids: list[str] | None = None,
    exclude_ids: list[str] | None = None,
    store=None,
) -> ScanResult:
    """Run all matching modules sequentially with per-module timeout."""
    if profile not in registry.PROFILES:
        raise ValueError(f"unknown profile: {profile}")

    registry.load_builtin_modules()
    modules = registry.get_modules(target_kind=target.kind, profile=profile)
    if include_ids is not None:
        modules = registry.get_modules(ids=include_ids)
        modules = [m for m in modules if target.kind in m.target_kinds]
    if exclude_ids:
        modules = [m for m in modules if m.id not in set(exclude_ids)]

    result = ScanResult(
        target=target,
        profile=profile,
        started_at=datetime.now(timezone.utc).isoformat(),
    )
    active_store = store if store is not None else ctx.store
    scope = _default_scope(target, ctx) if active_store is not None else None
    if active_store is not None:
        result.scan_id = active_store.start_scan(
            target.kind, target.value, ctx.preset or profile,
            batch_id=str(ctx.options.get("batch_id", "")))
        seed = ReconEvent.make(TARGET, target.value, "engine")
        active_store.append(result.scan_id, [seed])

    ctx.emit("scan_started", target=str(target), profile=profile,
             total_modules=len(modules))
    ctx.log(f"{len(modules)} module(s) queued for {target.value}", level="info")

    cancelled = False
    secrets = [v for v in ctx.keys.values() if v]
    try:
        for meta in modules:
            if ctx.cancel_token is not None and ctx.cancel_token.is_set():
                cancelled = True
                break
            ctx.emit("module_started", module_id=meta.id,
                     description=meta.description)

            missing = [k for k in meta.requires_keys if not ctx.has_key(k)]
            if missing:
                module_result = ModuleResult(
                    module_id=meta.id,
                    status="skipped",
                    error=f"missing API key(s): {', '.join(missing)}",
                )
            else:
                module_result = _run_single(meta, target, ctx)

            if secrets:
                module_result.data = _scrub_value(
                    module_result.data, secrets, "[redacted]")
                module_result.findings = [
                    _scrub_text(f, secrets, "[redacted]")
                    for f in module_result.findings]
                if isinstance(module_result.error, str):
                    module_result.error = _scrub_text(
                        module_result.error, secrets, "[redacted]")

            result.modules[meta.id] = module_result
            if active_store is not None and module_result.status == "ok":
                extracted = extract_events(
                    meta.id, target.value, module_result.data)
                surviving, rejected_events = [], []
                for event in extracted:
                    kept = scope.filter_event(event, seed_kind=target.kind) \
                        if scope is not None else event
                    if kept is None:
                        rejected_events.append(event)
                    else:
                        surviving.append(kept)
                if rejected_events:
                    needles = [e.data for e in rejected_events]
                    module_result.data = _scrub_value(
                        module_result.data, needles, "[out-of-scope]")
                    module_result.findings = [
                        _scrub_text(f, needles, "[out-of-scope]")
                        for f in module_result.findings]
                if surviving:
                    active_store.append(result.scan_id, surviving)
                    for event in surviving:
                        ctx.emit("recon_event", event=event.to_dict())
                if rejected_events:
                    ctx.log(
                        f"scope rejected {len(rejected_events)} event(s) "
                        f"from {meta.id}", level="warn")
            for finding in module_result.findings:
                result.findings.append(f"[{meta.id}] {finding}")
                ctx.emit("finding", message=finding, module_id=meta.id)
            ctx.emit(
                "module_finished",
                module_id=meta.id,
                status=module_result.status,
                duration_s=module_result.duration_s,
                error=module_result.error,
                findings=len(module_result.findings),
            )
    except Exception:
        if active_store is not None and result.scan_id:
            active_store.finish_scan(result.scan_id, status="error")
        raise

    result.finished_at = datetime.now(timezone.utc).isoformat()
    if active_store is not None and result.scan_id:
        active_store.finish_scan(
            result.scan_id, status="cancelled" if cancelled else "finished")
    if cancelled:
        ctx.emit("scan_cancelled", target=str(target), scan_id=result.scan_id)
    ctx.emit(
        "scan_finished",
        target=str(target),
        ok=result.ok_count,
        skipped=result.skipped_count,
        errors=result.error_count,
        findings=len(result.findings),
    )
    return result


def _run_single(meta: registry.ModuleMeta, target: Target, ctx: ScanContext) -> ModuleResult:
    start = time.monotonic()
    timeout = ctx.module_timeout
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(meta.func, target, ctx)
        try:
            data, findings = future.result(timeout=timeout)
        except concurrent.futures.TimeoutError:
            # don't block on a hung module - abandon the thread (its own I/O
            # timeouts bound its lifetime)
            pool.shutdown(wait=False, cancel_futures=True)
            return ModuleResult(
                module_id=meta.id, status="timeout",
                error=f"timed out after {timeout}s",
                duration_s=time.monotonic() - start,
            )
        module_result = ModuleResult(
            module_id=meta.id,
            status="ok",
            data=data,
            findings=list(findings or []),
        )
    except _Skipped as exc:
        module_result = ModuleResult(module_id=meta.id, status="skipped", error=str(exc))
    except Exception as exc:  # module boundary: never let one failure kill the scan
        module_result = ModuleResult(
            module_id=meta.id, status="error", error=f"{type(exc).__name__}: {exc}"
        )
    else:
        pool.shutdown(wait=False)
    module_result.duration_s = time.monotonic() - start
    return module_result


class _Skipped(Exception):
    """Modules raise this for 'nothing to do' (e.g. no key)."""


def skip(reason: str):
    raise _Skipped(reason)
