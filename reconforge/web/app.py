"""Local web console: token-guarded API, background scan jobs, SSE live view.

Run via ``reconforge web``. Binds loopback by default; the per-launch
token rides in the URL fragment and an X-ReconForge-Token header.
API keys are write-only here: GET /api/keys returns booleans, never values.
"""

from __future__ import annotations

import json
import queue as queue_mod
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from reconforge.core import config, registry
from reconforge.web.jobs import Job, JobManager

_STATIC_DIR = Path(__file__).resolve().parent / "static"
TOKEN_HEADER = "X-ReconForge-Token"


def _policy_from_text(text: str | None, root: str):
    from reconforge.core.scope import ScopePolicy

    if not text:
        return None
    import yaml

    raw = yaml.safe_load(text) or {}
    roots = tuple(str(x) for x in raw.get("roots", []) or []) or (root,)
    return ScopePolicy(
        roots=roots,
        blacklist=tuple(str(x) for x in raw.get("blacklist", []) or []),
        search_distance=int(raw.get("search_distance", 0) or 0),
        report_distance=int(raw.get("report_distance", 0) or 0),
    )


def create_app(db_path=None, token: str = "", key_dir=None,
               output_root=None) -> FastAPI:
    from reconforge.core.store import EventStore, default_db_path

    db = Path(db_path) if db_path else default_db_path()
    key_directory = Path(key_dir) if key_dir else None
    manager = JobManager(max_workers=1)
    app = FastAPI(title="ReconForge", version="0.2.2")
    app.state.jobs = manager
    app.state.token = token

    def require_token(request: Request) -> None:
        if token and request.headers.get(TOKEN_HEADER) != token:
            raise HTTPException(status_code=403, detail="invalid or missing token")

    auth = Depends(require_token)

    def load_keys():
        return config.load_keys(key_directory) if key_directory else config.load_keys()

    def open_store() -> EventStore:
        return EventStore(db)

    # -- health / meta ---------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"status": "ok", "tool": "reconforge"}

    @app.get("/api/doctor", dependencies=[auth])
    def doctor():
        from reconforge.core.tools import doctor_report

        return doctor_report()

    @app.get("/api/presets", dependencies=[auth])
    def presets_list():
        from reconforge.core.presets import builtin_preset_names, load_preset

        out = []
        for name in builtin_preset_names():
            p = load_preset(name)
            out.append({"name": p.name, "description": p.description,
                        "profile": p.profile, "modules": list(p.modules),
                        "exclude": list(p.exclude)})
        return {"presets": out}

    # -- keys (write-only values) ----------------------------------------
    @app.get("/api/keys", dependencies=[auth])
    def keys_get():
        current = load_keys()
        return {"keys": {n: bool(current.get(n)) for n in config.API_KEY_NAMES}}

    @app.post("/api/keys", dependencies=[auth])
    async def keys_post(request: Request):
        body = await request.json()
        updates = {}
        for name, value in (body or {}).items():
            key_name = str(name).upper()
            if key_name not in config.API_KEY_NAMES:
                raise HTTPException(status_code=400, detail=f"unknown key: {name}")
            updates[key_name] = str(value or "")
        config.save_keys(updates, directory=key_directory)
        return {"saved": sorted(updates)}

    # -- scans -------------------------------------------------------------
    def run_one(job: Job, raw: str, preset_names, modules_include,
                scope_text, ai_enabled, provider, confirm, batch_id):
        from reconforge.ai import analyze
        from reconforge.ai.providers import AIError, provider_chain
        from reconforge.core import engine
        from reconforge.core.context import ScanContext
        from reconforge.core.events import EventBus
        from reconforge.core.presets import resolve_presets
        from reconforge.core.target import parse_target
        from reconforge.reporting import output_directory, write_all

        parsed = parse_target(raw)
        resolved = resolve_presets(list(preset_names or ["passive"]))
        registry.load_builtin_modules()
        valid = {m.id for m in registry.all_modules()}
        include = list(modules_include or resolved.modules or [])
        include = [m for m in include if m in valid] or None
        root = parsed.value.split("@")[-1] \
            if parsed.kind == "email" and "@" in parsed.value else parsed.value
        policy = _policy_from_text(scope_text, root)

        store = open_store()
        bus = EventBus()
        bus.subscribe(lambda e: job.emit({"type": e.type, **e.data}))
        ctx = ScanContext(keys=load_keys(), events=bus, store=store,
                          scope=policy, preset=resolved.name,
                          cancel_token=job.cancel_token, yes=bool(confirm))
        ctx.options["batch_id"] = batch_id
        try:
            result = engine.run_scan(parsed, ctx, profile=resolved.profile,
                                     include_ids=include)
            job.scan_id = result.scan_id
            if ai_enabled:
                try:
                    chain = provider_chain(provider, ctx)
                    result.ai = analyze.run_ai(
                        {"summarize": True, "correlate": True, "suggest": True},
                        chain, ctx, result)
                except AIError:
                    pass
            directory = output_directory(
                Path(output_root) if output_root else None, result)
            write_all(result, directory)
        finally:
            store.close()
        status = "cancelled" if job.cancel_token.is_set() else "finished"
        job.emit({"type": "job_finished", "status": status,
                  "scan_id": job.scan_id})

    @app.post("/api/scans", dependencies=[auth])
    async def scans_post(request: Request):
        from reconforge.core.presets import resolve_presets
        from reconforge.core.scope import ScopePolicy

        body = await request.json() or {}
        targets = body.get("targets") or ([body["target"]] if body.get("target") else [])
        targets = [str(t).strip() for t in targets if str(t).strip()]
        if not targets:
            raise HTTPException(status_code=400, detail="no targets supplied")
        preset_names = body.get("presets") or ["passive"]
        try:
            resolved = resolve_presets(list(preset_names))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        gated = ScopePolicy.requires_authorization(resolved.profile) or any(
            ScopePolicy.requires_authorization(str(n)) for n in preset_names)
        confirm = bool(body.get("confirm_active"))
        if gated and not confirm:
            raise HTTPException(
                status_code=400,
                detail="active presets require confirm_active=true")
        batch_id = uuid.uuid4().hex[:12] if len(targets) > 1 else ""
        jobs = []
        for raw in targets:
            job = manager.submit(
                label=raw,
                runner=lambda j, raw=raw: run_one(
                    j, raw, preset_names, body.get("modules"),
                    body.get("scope_yaml") or body.get("scope"),
                    bool(body.get("ai")), body.get("provider") or "auto",
                    confirm, batch_id))
            jobs.append(job.id)
        return {"jobs": jobs, "batch_id": batch_id}

    @app.get("/api/scans", dependencies=[auth])
    def scans_list():
        store = open_store()
        try:
            rows = store.list_scans()
        finally:
            store.close()
        return {"scans": rows,
                "jobs": [j.to_dict() for j in manager.all()]}

    @app.get("/api/scans/{scan_ref}", dependencies=[auth])
    def scan_get(scan_ref: str):
        job = manager.get(scan_ref)
        if job is not None:
            return job.to_dict()
        try:
            scan_id = int(scan_ref)
        except ValueError:
            raise HTTPException(status_code=404, detail="unknown scan") from None
        store = open_store()
        try:
            row = store.get_scan(scan_id)
            events = [e.to_dict() for e in store.events_for_scan(scan_id)] \
                if row else []
        finally:
            store.close()
        if row is None:
            raise HTTPException(status_code=404, detail="unknown scan")
        return {**row, "events": events}

    @app.post("/api/scans/{job_id}/cancel", dependencies=[auth])
    def scan_cancel(job_id: str):
        job = manager.cancel(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown job")
        return job.to_dict()

    @app.get("/api/scans/{job_id}/events", dependencies=[auth])
    def scan_events(job_id: str):
        job = manager.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown job")

        def gen():
            while True:
                try:
                    item = job.queue.get(timeout=0.5)
                except queue_mod.Empty:
                    if job.status in ("finished", "cancelled", "error"):
                        break
                    yield ": keepalive\n\n"
                    continue
                yield f"data: {json.dumps(item, default=str)}\n\n"
                if item.get("type") in ("job_finished", "job_error"):
                    break

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/api/targets/{kind}/{value:path}/history", dependencies=[auth])
    def target_history(kind: str, value: str):
        store = open_store()
        try:
            rows = store.list_scans(value)
        finally:
            store.close()
        return {"target": value, "kind": kind, "scans": rows}

    @app.get("/api/targets/{kind}/{value:path}/diff", dependencies=[auth])
    def target_diff(kind: str, value: str):
        store = open_store()
        try:
            finished = [r for r in reversed(store.list_scans(value))
                        if r["status"] == "finished"]
            if len(finished) < 2:
                raise HTTPException(status_code=400,
                                    detail="need at least two finished scans")
            return store.diff(finished[-2]["id"], finished[-1]["id"])
        finally:
            store.close()

    # -- static shell ------------------------------------------------------
    if _STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        page = _STATIC_DIR / "index.html"
        if page.exists():
            return FileResponse(str(page))
        return JSONResponse({"detail": "web console assets missing"}, status_code=500)

    return app
