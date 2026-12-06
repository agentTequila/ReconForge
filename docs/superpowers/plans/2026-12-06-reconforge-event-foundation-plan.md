# ReconForge Event Foundation (Phase 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give ReconForge a recursive-event foundation — typed events with provenance, a SQLite store, scope policy, YAML presets, JSONL/stdin Unix contract, and `doctor`/`history`/`diff` — without breaking any existing module, flag, or report.

**Architecture:** Existing `(target, ctx) -> (data, findings)` modules keep running unchanged. After each module, an extractor shim converts known output fields into `ReconEvent`s, scope filtering assigns `scope_distance`, and events are deduplicated into a SQLite WAL store. The CLI gains presets/JSONL/stdin; a local web console (`reconforge web`, Task 8) drives the same engine as background jobs with SSE live streaming. The Tk GUI is legacy from here on — untouched except that everything it drives now also lands in the store.

**Tech Stack:** Python ≥3.10, click, rich, requests, dnspython, SQLite3 (stdlib), PyYAML (new, presets only).

**Spec:** `docs/superpowers/specs/2026-12-06-reconforge-linux-first-design.md`

## Global Constraints

- MIT; Python ≥3.10; core never imports UI code; new deps allowed: PyYAML (presets), and FastAPI+uvicorn **only** as the optional `web` extra (Task 8). No other heavy dependencies without a spec update.
- Web console: loopback bind by default, per-launch token required on API calls, keys write-only (never returned by any endpoint), no CDN/external assets.
- Subprocess adapters: argument lists only, timeouts enforced, output size-capped; missing binary = skipped module + doctor hint.
- Tests offline by default: fake binaries and canned CLI output as fixtures; network tests marked.
- `.apikeys` remains the only secret store (env > project > global); secrets never enter the event store or scan outputs.
- Compatibility: existing CLI flags, module ids, report files, and `full_results.json` schema v1 keep working through every phase.
- Authorized-testing posture strengthens, never weakens: scope policy + confirmation gates active presets on both OSes.
- Do not commit or push until the user says so (applies to Task 0 and every commit step: commits are local until his go-ahead).

## Review Focus

1. **Out-of-scope leak:** an event outside scope (blacklisted suffix/CIDR/regex) must never appear in a report or JSONL stream, even if `report_distance` is raised; blacklist always wins. Pinned in Task 3 + Task 5.
2. **Duplicate/cyclic events:** the same host discovered by three modules, or a module echoing its own input, must store once and never loop. Pinned in Task 1 + Task 2.
3. **Secret leakage:** an API-key value must never be written to the store, JSONL, logs, or reports, even if a module echoes it in findings. Pinned in Task 2 (redaction) + Task 5.
4. **Missing external binary:** a scan on a machine with no `subfinder`/`nmap` must complete with those modules `skipped` + install hint, never abort. Pinned in Task 6.
5. **Interrupted scan:** killing a scan mid-run leaves the last scan row `running`; `diff` only compares `finished` scans and says so. Pinned in Task 2 + Task 7.
6. **Web exposure:** an API call without the launch token (or from a non-loopback bind without one) must 401/403 and never leak key values; the token rides in the URL fragment, never in served HTML or logs. Pinned in Task 8.

---

### Task 0: Land v0.2.2 (release gate)

**Files:**
- Existing uncommitted tree (10 modified files + `tests/test_ai_fallback.py`); artifacts already built in `dist/` (GUI `34e5abf9…`, CLI `47d02fc0…`).

**Interfaces:**
- Consumes: nothing. Produces: clean tree at `7c4a03b` + tag `v0.2.2`, the base every later task branches from.

- [ ] **Step 1: Confirm the tree is the verified one**

Run: `git status --short && & ".\.venv\Scripts\python.exe" -m pytest -q`
Expected: 11 entries (10 modified + untracked test), `74 passed, 1 skipped`.

- [ ] **Step 2: Wait for the user's explicit go-ahead to push** (standing instruction). Do not improvise this.

- [ ] **Step 3: Commit, tag, push, release on go-ahead**

```bash
git add reconforge/gui.py reconforge/__init__.py reconforge/ai/analyze.py reconforge/ai/providers.py reconforge/cli.py packaging/file_version_info.txt packaging/file_version_info_cli.txt tools/build_exe.ps1 CHANGELOG.md .gitignore tests/test_ai_fallback.py
git commit -m "v0.2.2: three themes with switcher, AI provider fallback, toolbar fixes"
git tag v0.2.2
git push origin main v0.2.2
```

Then create the GitHub release from the tag's CHANGELOG section with `dist/ReconForge-v0.2.2-win64.exe`, `dist/reconforge-cli-v0.2.2-win64.exe`, `dist/SHA256SUMS.txt`. NEVER add or push `ReconForge-POC.docx` (gitignored, local-only by instruction).

### Task 1: ReconEvent model + extractor shim

**Files:**
- Create: `reconforge/core/eventmodel.py`
- Create: `reconforge/core/extract.py`
- Test: `tests/test_eventmodel.py`, `tests/test_extract.py`

**Interfaces:**
- Produces: `ReconEvent` dataclass — fields `type: str`, `data: str`, `data_json: dict`, `module: str`, `parent_id: str = ""`, `scope_distance: int = 0`, `tags: tuple[str, ...] = ()`, `ts: str` (UTC ISO), derived `id: str`. Classmethod `ReconEvent.make(type, data, module, parent_id="", data_json=None, tags=()) -> ReconEvent` normalises data (hosts/emails lower-cased, trailing dot stripped) and computes `id = sha256(f"{type}:{normalised}:{module-independent}")` — identity is type+data only, so the same host from three modules is one event. `to_dict() -> dict` JSON-safe.
- Event types (v1 constants): `TARGET`, `DNS_NAME`, `IP_ADDRESS`, `OPEN_TCP_PORT`, `URL`, `EMAIL_ADDRESS`, `USERNAME`, `PHONE_NUMBER`, `FINDING`. Profile hits are `URL` events tagged `platform:<name>` — no separate profile type in v1.
- Produces: `extract_events(module_id: str, target_value: str, data: Any) -> list[ReconEvent]` in `extract.py`: recursively walks module `data` dicts/lists; keys `subdomains`/`hosts`/`resolved` → `DNS_NAME`; `emails` → `EMAIL_ADDRESS`; `ips`/`a`/`addresses` → `IP_ADDRESS`; `urls`/`live` → `URL`; `ports` (ints) → `OPEN_TCP_PORT` with `data_json={"host": target_value, "port": n}`; `username`/`found` profile dicts → `USERNAME`. Unknown shapes yield no events (never guesses). Parent is the `TARGET` event for the seed value.

- [ ] **Step 1: Write failing tests**

```python
def test_same_host_from_two_modules_has_same_id():
    a = ReconEvent.make("DNS_NAME", "WWW.Example.COM.", "domain.subdomains")
    b = ReconEvent.make("DNS_NAME", "www.example.com", "domain.ssl")
    assert a.data == "www.example.com" and a.id == b.id

def test_extract_maps_known_fields_only():
    evs = extract_events("domain.subdomains", "example.com",
                         {"subdomains": ["api.example.com"], "mystery": ["x"]})
    assert [(e.type, e.data) for e in evs] == [("DNS_NAME", "api.example.com")]
```

Plus: email lower-casing, port `data_json`, empty/`None` data → `[]`, non-dict data → `[]`, parent is TARGET.

- [ ] **Step 2: Run to verify failure**

Run: `pytest tests/test_eventmodel.py tests/test_extract.py -q`
Expected: FAIL — modules do not exist.

- [ ] **Step 3: Implement the two modules** (signatures above; keep each file focused, no imports from `events.py` — the UI bus stays separate).

- [ ] **Step 4: Run to verify pass.** Expected: PASS. Then `ruff check reconforge/core/eventmodel.py reconforge/core/extract.py` clean.

- [ ] **Step 5: Commit** (local only): `feat(core): typed recon events with stable dedup ids + module-output extractor`.

### Task 2: SQLite event store

**Files:**
- Create: `reconforge/core/store.py`
- Test: `tests/test_store.py`

**Interfaces:**
- Produces: `EventStore(path: Path)` — opens SQLite WAL, creates schema:
  `scans(id, batch_id, target_kind, target_value, preset, started_at, finished_at, status)` (one row per target; batches group rows),
  `events(event_id, type, data, data_json, first_module, scope_distance, tags, first_seen, last_seen)` deduped globally (UNIQUE event_id),
  `observations(scan_id, event_id, module, parent_id, ts)` recording **every** discovery (provenance is multi-module, never first-wins-only),
  `scan_events(scan_id, event_id)` link derived from observations.
- `default_db_path() -> Path`: `$XDG_DATA_HOME/reconforge/reconforge.db` else `~/.local/share/reconforge/reconforge.db`; on Windows `%LOCALAPPDATA%\reconforge\reconforge.db`.
- `start_scan(kind, value, preset, batch_id="") -> int` (status `running`); `finish_scan(scan_id)` sets `finished` + timestamp; `append(scan_id, events) -> tuple[int, int]` returns `(inserted, duplicates)`, upserts `last_seen`, writes one observation row per event occurrence, redacts any `data_json` key matching `*_API_KEY`/`api_key`/`secret` (value → `"[redacted]"`); `events_for(store_target: str) -> list[ReconEvent]`; `list_scans(target_value) -> list[dict]`; `diff(older_scan_id, newer_scan_id) -> dict[str, list[dict]]` with keys `new`, `returning`, `removed`, `still` — `new` = absent from the older scan **and** every earlier finished scan of the same seed; `returning` = absent from older but seen before it (Review Focus #5: finished scans only — raise `ValueError` naming the running scan).

- [ ] **Step 1: Write failing tests** (tmp_path DB): append dedups same id across two scans and counts duplicates; `finish_scan` flips status; diff returns exactly the new/removed ids; `diff` on a `running` scan raises; secret-looking `data_json` values are stored redacted (read raw DB text and assert the sentinel secret is absent — Review Focus #3).

- [ ] **Step 2: Run to verify failure.** Expected: FAIL — module missing.

- [ ] **Step 3: Implement `EventStore`** per interface above. Thread-safe: single connection guarded by a lock; `check_same_thread=False`.

- [ ] **Step 4: Run to verify pass** + full suite still green.

- [ ] **Step 5: Commit**: `feat(core): SQLite WAL event store with scan history and diff`.

### Task 3: Scope policy

**Files:**
- Create: `reconforge/core/scope.py`
- Test: `tests/test_scope.py`

**Interfaces:**
- Produces: `ScopePolicy(roots: tuple[str, ...] = (), blacklist: tuple[str, ...] = (), search_distance: int = 0, report_distance: int = 0)`.
  - `ScopePolicy.from_yaml(path: Path) -> ScopePolicy` — YAML keys `roots: [example.com]`, `blacklist: [".internal.example.com", "10.0.0.0/8", "RE:^dev-.*\\.example\\.com$"]`, `search_distance`, `report_distance`.
  - `distance_for(value: str, seed_kind: str = "domain") -> int | None`: `None` = out of scope/blacklisted. The seed itself is always distance 0 for every kind; a domain seed also roots suffix-matching subdomains at 0; an email seed roots its domain at 0; an IP seed's reverse hostname is 1; username/person/phone seeds are singletons (derived identifiers 1). Non-matching values return `1` only when `search_distance >= 1`, else `None`. Blacklist checked first and always wins (suffix, CIDR via `ipaddress`, `RE:` regex).
  - `filter_event(event: ReconEvent, seed_kind: str = "domain") -> ReconEvent | None`: returns a copy with `scope_distance` set, or `None` (caller logs the rejection). Blacklisted → `None` regardless of distances (Review Focus #1).
  - `requires_authorization(preset: str) -> bool`: True for `active`, `web`, `deep`; False for `passive`, `subdomain-enum`, `monitor` *(decided by user, 2026-12-06; spec §5/§11)*.

- [ ] **Step 1: Write failing tests**: root suffix match distance 0; unrelated host `None` at default distances and `1` with `search_distance: 1`; blacklist suffix beats root; CIDR blacklist; `RE:` blacklist; `filter_event` stamps distance; blacklisted event filtered even with `report_distance: 2`.

- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** per interface. Pure stdlib + `ipaddress`; YAML via `yaml.safe_load`.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit**: `feat(core): scope policy with blacklist-wins and scope distance`.

### Task 4: YAML presets

**Files:**
- Create: `reconforge/core/presets.py`
- Create: `reconforge/data/presets/passive.yml`, `active.yml`, `subdomain-enum.yml`, `web.yml`, `deep.yml`, `monitor.yml` (Phase 1 ships passive/active/subdomain-enum as real presets; web/deep/monitor may declare module sets only — their adapter modules arrive in Phases 2–3, and unknown module ids in a preset are dropped with a warning, not an error)
- Modify: `pyproject.toml` (add `PyYAML>=6.0`; package-data `reconforge = ["data/*.json", "data/*.txt", "data/presets/*.yml"]`)
- Test: `tests/test_presets.py`

**Interfaces:**
- Produces: `@dataclass Preset(name, description="", profile="passive", modules: tuple = (), exclude: tuple = (), config: dict = {})`.
- `load_preset(name: str) -> Preset`: built-in data dir first, then user dir (`$XDG_CONFIG_HOME/reconforge/presets/<name>.yml`, `%APPDATA%\reconforge\presets\` on Windows); unknown name → `ValueError` listing available presets.
- `resolve_presets(names: list[str]) -> Preset`: stack in order — `modules` union, `exclude` subtracts, `profile` from the last preset that sets one, `config` merged (later wins).
- `builtin_preset_names() -> list[str]`.
- Preset YAML shape: `name`, `description`, `profile`, `modules: [ids...]`, `exclude: [ids...]`, `config: {...}`. An empty `modules` means "all modules for the profile" (today's behaviour), so built-in `passive.yml` is intentionally near-empty.

- [ ] **Step 1: Write failing tests**: built-in `passive` loads with profile `passive`; stacking `passive`+`subdomain-enum` unions modules and applies excludes; unknown preset raises listing names; user-dir preset overrides built-in (tmp user dir via monkeypatched path helper — expose `user_preset_dir() -> Path` for testability).
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** loader + the six shipped YAML files; wire PyYAML into `pyproject.toml`.
- [ ] **Step 4: Run to verify pass** + `pip install -e .` still resolves.
- [ ] **Step 5: Commit**: `feat(core): stackable YAML presets (passive/active/subdomain-enum/…)`.

### Task 5: Engine + context integration

**Files:**
- Modify: `reconforge/core/context.py` (`ScanContext.__init__` gains keyword-only `store: EventStore | None = None`, `scope: ScopePolicy | None = None`, `preset: str = ""` appended after existing params — positional compatibility preserved)
- Modify: `reconforge/core/engine.py` (`ScanResult` gains `scan_id: int = 0`, included in `to_dict()`; `run_scan` gains `store=None` param defaulting to `ctx.store`)
- Test: `tests/test_engine_store.py`

**Interfaces:**
- Consumes: Task 1 `extract_events`/`ReconEvent`, Task 2 `EventStore`, Task 3 `ScopePolicy.filter_event`.
- Behaviour: when a store is active, `run_scan` calls `store.start_scan` first (seed `TARGET` event from the target), and after each module finishes: extract events → scope-filter (parent = seed/target event id) → `store.append` → `ctx.emit("recon_event", event=event.to_dict())` per surviving event. Rejections are counted and emitted as one `log` line (`scope rejected N event(s)`), never printed per-event. `finish_scan` in all paths (including the exception path that currently emits `scan_finished` with empty data — check `gui.py` worker relies on `scan_done`, not engine internals). Findings strings and `status` handling are byte-identical to today; store-less runs (all existing tests/GUI default) behave exactly as before.
- WORKING NOTE for implementer: the GUI worker passes `provider`/`ai_var` through `run_scan` call sites in `reconforge/gui.py` and `cli.py`; do not change their signatures — store flows through `ctx` only.

- [ ] **Step 1: Write failing tests**: monkeypatch `registry.get_modules` to return one fake `ModuleMeta` whose func returns `({"subdomains": ["api.example.com", "x.other.com"]}, ["found"])`; run with tmp store + `ScopePolicy(roots=("example.com",))`; assert store has TARGET + `api.example.com` only (Review Focus #1), `result.scan_id != 0`, scan row is `finished`, and a sentinel `ctx.keys` value appears nowhere in the DB bytes (Review Focus #3). Second test: no store → result identical shape to today.
- [ ] **Step 2: Run to verify failure** (scan_id always 0).
- [ ] **Step 3: Implement** the two modifications above; keep `_run_single` untouched.
- [ ] **Step 4: Run to verify pass** + full suite + `ruff check .`.
- [ ] **Step 5: Commit**: `feat(core): engine writes scoped, deduped events to the store`.

### Task 6: Tool registry + doctor

**Files:**
- Create: `reconforge/core/tools.py`
- Test: `tests/test_tools.py`

**Interfaces:**
- Produces: `@dataclass(frozen=True) ToolSpec(name, binary, purpose, install_cmd, version_args=("--version",))`; `TOOLS: dict[str, ToolSpec]` with at least `subfinder`, `dnsx`, `httpx`, `naabu`, `tlsx`, `katana`, `nuclei`, `uncover`, `alterx`, `gau`, `ffuf`, `nmap`, `amass` (binary names and `go install github.com/projectdiscovery/<tool>/cmd/<tool>@latest`-style commands; `nmap` install hint is the OS package manager, `gau` is `github.com/lc/gau`).
- `detect(name: str, path_env: str | None = None) -> ToolStatus` where `ToolStatus(name, found: bool, path: str = "", version: str = "")`; uses `shutil.which(binary, path=path_env)`, runs `[binary, "--version"]` with a 5 s timeout, captures first line (failure to run ⇒ `found=True, version=""`, never raises).
- `doctor_report() -> dict`: `{"tools": {name: status-dict}, "missing": [names], "python": sys.version}`.

- [ ] **Step 1: Write failing tests**: create a fake executable `subfinder` in tmp_path (a small shell/python script printing `subfinder v2.6.6`), prepend to a copied PATH string, `detect` finds it with version; absent tool → `found=False` with install cmd present; a binary that exits non-zero on `--version` still reports found (Review Focus #4's detection half).
- [ ] **Step 2: Run to verify failure.**
- [ ] **Step 3: Implement** registry + detection. No installs in Phase 1.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit**: `feat(core): external tool registry + doctor detection`.

### Task 7: CLI Unix contract + history/diff/presets/completions

**Files:**
- Modify: `reconforge/cli.py`
- Test: `tests/test_cli_unix.py` (click `CliRunner`, offline: use `--modules` with a fake-friendly target type and no network where possible; assert on stdout/stderr separation, not exact rich rendering — pass `--no-banner` in most cases)

**Interfaces:**
- Consumes: Tasks 2/4/5/6 (`EventStore.default_db_path`, `resolve_presets`, `doctor_report`).
- Changes:
  - Group callback: banner only when `sys.stdout.isatty()` (piped output ⇒ no banner on stdout, ever). `--no-banner` unchanged.
  - `scan`: new mutually-compatible options `--preset` (multiple), `--scope PATH`, `--db PATH`, `--jsonl`, `--silent`. Existing `--profile/--active/--modules/--exclude/--format/--ai/--provider` keep working; `--preset` resolves via Task 4 and, when its module list is non-empty, replaces the profile-derived module set (profile remains the fallback). Target argument becomes optional: omitted or `-` reads targets line-by-line from stdin (trimmed, blanks and `#` comments skipped, exact duplicates removed preserving order, each line auto-detected; `--type` pins all lines; an unparseable line is reported and skipped, the batch continues), scanning each sequentially as its own store scan row under one `batch_id`, reports written per target as today. Exit code `0` when at least one target completes; `1` only when every target fails or no valid target was supplied.
  - `--jsonl`: subscribe a listener that prints each `recon_event` as one JSON object per line to stdout (flush per line); `--silent` suppresses rich progress/tables (reports still written). `--jsonl` implies silent human output.
  - New commands: `doctor` (rich table from `doctor_report()` + install hints for missing), `tools` (`list`/`check` subcommands via a small group), `presets` (`list`, `show <name>`), `history <target>` (scans from store, newest first), `diff <target>` (latest two finished scans; prints new/removed; `--json` flag for machine output), `completions <bash|zsh|fish>` (via `click.shell_completion.get_completion_script`).
  - `ScanContext` construction in `scan` passes `store=EventStore(db_path)`, `scope=ScopePolicy.from_yaml(...)` when `--scope` given; active presets without scope and without `--yes`-authorization keep today's YES gate (reuse `_confirm_active`).

- [ ] **Step 1: Write failing tests**: runner with `--jsonl` on a fake-module target asserts stdout lines parse as JSON and contain no banner text; stdin target list (`-` + input `"example.com\n# comment\n8.8.8.8\n"`, modules limited via `--modules` to key-less ones or a monkeypatched engine) scans both; `doctor` exits 0 and lists `nmap`; `presets list` contains `passive`; `completions bash` output contains `_RECONFORGE_COMPLETE`; `history`/`diff` on a tmp `--db` seeded via Task 2 API print the seeded new host.
- [ ] **Step 2: Run to verify failure** (options/commands missing).
- [ ] **Step 3: Implement** per interface. Keep the existing scan body intact for the single-target path; factor the per-target loop minimally (helpers, no framework).
- [ ] **Step 4: Run to verify pass** + full suite + manual smoke: `& ".\.venv\Scripts\python.exe" -m reconforge.cli --version` equivalent via entry point, `doctor`, `presets list`, and a `--jsonl` scan of `example.com` with a tmp `--db` (network modules may fail individually — assertions target JSONL validity and store rows, not live results).
- [ ] **Step 5: Commit**: `feat(cli): unix contract — presets, scope, jsonl/stdin, doctor/history/diff/completions`.

### Task 8: Web console skeleton (`reconforge web`)

**Files:**
- Create: `reconforge/web/__init__.py`, `reconforge/web/app.py`, `reconforge/web/jobs.py`
- Create: `reconforge/web/static/index.html`, `reconforge/web/static/app.css`, `reconforge/web/static/app.js` (no build step, no CDN)
- Modify: `reconforge/core/context.py` (`cancel_token: threading.Event | None` kwarg), `reconforge/core/engine.py` (between modules: if token set → `store.finish_scan(scan_id, status="cancelled")`, emit `scan_cancelled`, stop), `reconforge/core/store.py` (`finish_scan(scan_id, status="finished")`), `reconforge/cli.py` (`web` command), `pyproject.toml` (`[project.optional-dependencies] web = ["fastapi>=0.110", "uvicorn>=0.29"]`; package-data gains `web/static/*`)
- Test: `tests/test_web.py` (`pytest.importorskip("fastapi")` at module top so the core suite passes without the extra; CI web job installs `.[web]`)

**Interfaces:**
- Consumes: Tasks 2–7 (store, presets, scope, engine, doctor report).
- Produces: `create_app(db_path: Path | None = None, token: str = "") -> FastAPI` in `web/app.py`; `JobManager(max_workers: int = 1)` in `web/jobs.py` with `submit_scan(...) -> job_id: str`, `cancel(job_id)`, and a per-job event queue consumed by SSE.
- Endpoints (v1): `GET /` (static shell), `GET /api/health`, `GET /api/doctor`, `GET /api/presets`, `GET /api/keys` (names + configured booleans only), `POST /api/keys`, `POST /api/scans` (JSON: targets list, preset stack, scope text, ai/provider → job id; active presets require `confirm_active: true`, mirroring the CLI YES gate), `GET /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/events` (SSE: `id/data` lines from the job queue), `POST /api/scans/{id}/cancel`, `GET /api/targets/{kind}/{value}/history`, `GET /api/targets/{kind}/{value}/diff`.
- Auth: every `/api/*` call requires header `X-ReconForge-Token` matching the launch token (403 otherwise; empty token in tests = loopback-dev mode off — production CLI always generates one). The browser UI reads the token from the URL fragment (`#t=…`, never sent to the server) and stores it in `sessionStorage`.
- CLI: `reconforge web [--host 127.0.0.1] [--port 8765] [--no-browser] [--token T] [--db PATH]` — generates a token (`secrets.token_urlsafe`) when absent, prints `http://host:port/#t=<token>`, opens the browser via `webbrowser.open` unless `--no-browser`, then `uvicorn.run`. Missing extra → `ClickException` with the `pipx install reconforge[web]` hint. Non-loopback `--host` without `--token` → refuse with an explanation.
- UI shell (static): top bar (wordmark, theme switch MATRIX/MODERN/PIXEL persisted in localStorage, doctor/keys health chips), Dashboard view (health cards), New Scan view (targets textarea, preset multi-select, scope textarea, AI toggle + provider `auto` default, Launch), Live view placeholder wired to the SSE stream (module lines + findings feed + Cancel). Results/History/Settings full views are Phase 2 (§5A).

- [ ] **Step 1: Write failing tests** (TestClient): `/api/health` 200 without token; `/api/doctor` 403 without token, 200 with; `GET /api/keys` returns names/booleans and never values (Review Focus #6); `POST /api/scans` with a monkeypatched single fake module (Task 5 pattern) returns a job id, SSE stream yields `scan_started`…`scan_finished`, store rows exist; `POST /api/scans/{id}/cancel` mid-run (fake long module + cancel token) ends the scan as `cancelled`; active preset without `confirm_active` → 400; static `/` contains no token string.
- [ ] **Step 2: Run to verify failure** (module missing / extra absent — with the extra installed in the dev venv, FAIL on import of `reconforge.web`).
- [ ] **Step 3: Implement** jobs + app + static shell + CLI command per interfaces. Scan execution reuses `engine.run_scan` on a worker thread with its own `ScanContext` (own `EventBus` bridged to the job queue, cancel token from the job). No core imports of fastapi anywhere outside `reconforge/web/`.
- [ ] **Step 4: Run to verify pass** + full suite (core tests still pass with the extra absent — verify by the importorskip) + manual smoke: `reconforge web --no-browser --port 8791`, curl health/doctor, open `/`, launch a passive scan of `example.com` with tmp `--db`, watch SSE, check the store.
- [ ] **Step 5: Commit**: `feat(web): local web console skeleton — token-guarded API, background scan jobs, SSE live view`.

### Task 9: Docs + full verification

**Files:**
- Modify: `README.md` (add the daily-loop quickstart from spec §6 and the new commands; keep prose humanised per repo convention — run the `humanize` skill on new prose only, never on code/identifiers)
- Modify: `CHANGELOG.md` (new `Unreleased` section listing Phase 1 additions)

**Interfaces:** Consumes Tasks 1–7. Produces: updated docs; no code change.

- [ ] **Step 1: Update README/CHANGELOG** per interface.
- [ ] **Step 2: Full verification**: `pytest -q` (expect previous 74 + new tests, 1 skipped), `ruff check .`, frozen-exe smoke (`reconforge-cli --version`, `doctor` from the rebuilt exe if rebuilt), GUI import smoke (`python -c "import reconforge.gui"` — no display instantiation in CI).
- [ ] **Step 3: Commit**: `docs: Phase 1 event foundation in README + changelog`.

## Later phases (separate plans, written after Phase 1 lands)

- **Phase 2 plan:** tool install command, ProjectDiscovery adapters behind the Task 6 registry, checkpoint/resume at scan level, screenshots + change detection, adaptive rate limiting, and completion of the web console (Results/History-Diff/Settings views, report downloads, AI chat panel v1 over `analyze.ask`).
- **Phase 3 plan:** correlation YAML engine + shipped rules, ranked findings in reports, webhook output module, `watch`, and the full AI analyst (§5B: store-querying chat service, approve-to-run next steps, CLI REPL + web panel).
- **Phase 4 plan:** username dataset v2 (ranked, profile extraction, opt-in recursion) preceded by the licence audit.
- **Phase 5 plan:** script-only distribution — Linux install script, Dockerfile, `pipx` as the documented install on both OSes, retire the Tk GUI (entrypoint shim → `reconforge web`) and end exe builds.
