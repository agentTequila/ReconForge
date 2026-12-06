# ReconForge — Linux-First Strong Recon Design Spec

Date: 2026-12-06
Status: Draft for approval (revision 2, 2026-12-06 — web GUI pivot, see §5A)
Supersedes: the non-goals in `2026-10-11-reconforge-design.md` (§2 "no
crawling/spidering" is reversed for scoped, opt-in active presets;
exploitation stays out of scope — see §9), and this spec's own revision 1
position on frontends ("GUI secondary / no web dashboard"), replaced by
the user's 2026-12-06 decision: **two first-class frontends — CLI and a
local Web GUI — on Windows and Linux, no exe builds.** The Tkinter GUI
is legacy: preserved working through Phase 1 (§5 facade), replaced by
the web console, and removed at Phase 5. The already-built v0.2.2 exes
still ship for that release only.
Repo target: public GitHub repository `ReconForge`

## 1. Intent

ReconForge becomes a professional, Linux-first, all-in-one reconnaissance
tool that a practitioner opens every day. Two first-class frontends share
one core: the **CLI** (flagship terminal experience) and a **local Web
GUI** (full graphical experience, SpiderFoot-style, served by a background
process the user launches from the terminal). Both run on Windows and
Linux from the same codebase. There are no exe builds from Phase 1
onward: installation is `pipx install reconforge` (or pip / Docker /
install script), and `reconforge web` starts the local server and opens
the browser. The CustomTkinter GUI is retired in favour of the web
console (see §5A).

The user's own daily loop is a design requirement, but not the only one.
The users who must find this indispensable:

- **Bug-bounty hunters** — run passive recon on a program in the morning,
  see only what is *new* since yesterday, and go straight to the new assets.
- **Pentesters / ASM analysts** — one scoped command produces a ranked,
  evidence-backed picture of a client's external surface, resumable when a
  scan is interrupted, diffable next week.
- **IR / threat analysts** — triage a domain, email, username, or IP to a
  correlated answer in minutes, with provenance for every claim.
- **Students / researchers** — no keys needed to start; every module that
  cannot run still emits a ready-to-open lead.

Success looks like: `reconforge scan <target> --preset passive` is the first
command of the day; the tool is piped, scripted, and scheduled, not just
clicked. Failure looks like: a bigger pile of unranked module output that
nobody opens twice (the failure mode SpiderFoot users report today).

## 2. Research findings (GitHub, checked 2026-12-06)

| Tool | What it proves | What we take | What we reject |
|---|---|---|---|
| **BBOT** (11.5k★, AGPL) | Recursive event pipeline beats fixed phases; scope distance; presets as stackable YAML; one test per module | Event model, scope distance, preset files, output modules concept, testing discipline | AGPL code (concepts only, never copied); Neo4j-first storage |
| **SpiderFoot** (25k★, MIT) | 200+ pub/sub modules feed each other; YAML correlation rules turn data into opinions; SQLite provenance store | Publisher/subscriber thinking, correlation-rules-as-files, SQLite WAL store | Web-UI-first product; output-dump problem (correlation must be default-visible, not buried) |
| **reconFTW** (8.4k★, MIT) | Bash orchestration of best-of-breed binaries; checkpoint/resume markers; diff mode; screenshot change hashing; adaptive rate limiting | Resume semantics, diff/new-only, adaptive backoff on 429/503, config-file culture | Bash codebase; "YOLO" payload modes (SQLi/XSS exploitation) — vuln *template* scanning stays opt-in and scoped |
| **ProjectDiscovery suite** (MIT tools) | Unix contract: stdin→stdout, one result per line, `-silent`, `-jsonl`, pipeable (`subfinder \| httpx \| nuclei`); template-based detection (13k+ community templates); `pdtm` tool manager | External-tool adapters for subfinder/dnsx/httpx/naabu/tlsx/katana/nuclei/uncover/alterx/gau; `doctor`/`tools` manager UX; JSONL as first-class output | Reimplementing Go tools in Python — we orchestrate them, never fork them |
| **Amass** (OWASP, Go) | Deep graph-based enumeration incl. active DNS | Adapter slot reserved (`amass` external, optional, Phase 2+) | Its graph DB as our store |
| **Maigret / Sherlock** | Username checking at scale needs a *ranked* site dataset (top-N by traffic by default, `--all` to widen), profile extraction, recursive linked-username discovery, auto-updated site DB | Popularity ranking field, opt-in recursive extraction, dataset update path | WhatsMyName's CC-BY-SA dataset wholesale (licence); unverified "found = same person" claims — UI must say *lead, not conclusion* |
| **recon-ng, theHarvester, Osmedeus, Axiom/Ax** | Frameworks/framework UX and distributed fleets exist | CLI ergonomics notes only | Cloud-fleet distribution in this roadmap (deferred §10) |

Cross-cutting lessons, in order of importance:

1. **Recursive events > linear phases.** A subdomain found in the last
   minute must still get port-checked, probed, and screenshotted without
   restarting the scan. (BBOT/SpiderFoot)
2. **The Unix contract is the product on Linux.** stdin/stdout, `-silent`,
   `-jsonl | jq`, exit codes. If it cannot be piped, it is not finished.
3. **Collection without correlation is a dump.** Ship opinionated,
   ranked findings by default; YAML rules users can read and extend.
4. **State beats folders.** A queryable store (SQLite) with provenance —
   which module, from which parent event, first/last seen — makes diff,
   history, resume, and watch almost free. reconFTW's `.called_fn`
   markers and screenshot hashes are the poor-man's version of this.
5. **Scope is a safety feature, not paperwork.** Target list defines
   scope, blacklist always wins, `scope_distance` decides what is even
   reported, and every run writes an audit manifest.
6. **Orchestrate best-of-breed binaries; soft-fail when absent.** A missing
   `subfinder` must degrade one module, never abort a scan — and `doctor`
   must say exactly what to install.

## 3. Goals / non-goals / anti-goals

Goals:

- Linux terminal is the flagship surface: professional CLI (rich live
  progress interactively; silent/JSONL when piped), presets, resume,
  diff, watch, store, doctor/tool-manager, shell completions, Docker.
- A local **Web GUI** is the second flagship surface: `reconforge web`
  launches a background server (loopback by default, token-guarded);
  scans run as background jobs with live streaming into the browser;
  results, history/diff, keys, doctor status, and the AI analyst chat
  panel are all first-class views. No build step and no CDN: static
  assets ship in the package and work offline.
- One core, two frontends (CLI + Web), zero platform forks: identical
  behaviour on Windows and Linux; external tools are optional adapters
  on both. The Tkinter GUI is legacy during transition and removed in
  Phase 5; future releases are script/pipx/Docker installs, no exes.
- Event-centric core with provenance, dedup, scope distance; existing
  44 modules keep working unchanged behind an extractor shim.
- External-tool adapters (ProjectDiscovery stack first) as first-class
  modules producing the same events as native modules.
- Daily-use loop: `scan → diff (new only) → watch (scheduled, notify)`.
- Ranked findings via a small YAML correlation engine; AI (BYOK, with
  provider fallback) summarises *ranked findings*, never raw dumps,
  and — in chat form (§5B) — answers questions and plans next steps
  against the whole scan history.

Non-goals (this roadmap): exploit payloads (SQLi/XSS exploitation,
credential attacks), a hosted/cloud dashboard (the web GUI is
local-first, single-user), cloud-fleet distribution, Neo4j/MCP
exports, rewriting the Go tools in Python, native exe installers.

Anti-goals (would make this a failure even if it "works"): a phase
pipeline that misses late discoveries; output nobody can pipe; keys or
secrets landing in the store/logs/reports; a scope bypass; a Windows-only
feature path; a big-bang engine rewrite that breaks today's 44 modules.

## 4. Current state (audit, 2026-12-06)

Strengths to preserve: modular registry (`@register_module`), UI-free
core with an event bus, per-module timeout + failure isolation, `.apikeys`
BYOK with provider fallback (fixed 0.2.2), 6 target types, 64+ platform
username checks, JSON/MD/HTML/txt reports, offline tests (74 passing).

Gaps against §2:

- Engine is **sequential, one-shot**: modules run once against the seed
  target; discoveries never feed back (no recursion). Findings are bare
  strings — no provenance, dedup beyond per-module sets, or distance.
- Profiles are only `passive`/`active`; no presets, no config file, no
  scope/blacklist policy, no resume, no diff/history/watch.
- No external-tool layer except opportunistic `nmap` parsing in the IP
  module; no `doctor`, no tool detection/install guidance.
- CLI is interactive-shaped: banner always (except `--no-banner`), no
  stdin target lists, no streaming `--jsonl`, no `-silent`, no shell
  completions command.
- Username dataset is flat and unranked (64+ entries, no popularity, no
  profile extraction, no recursion).
- Linux exists on paper (README) but packaging is pip-from-source only;
  no install script, Docker image, or CI-verified Linux build.

## 5. Target architecture

```
                 ┌─────────────────────────── frontends ───────────────────────────┐
                 │  CLI (flagship terminal)        Web GUI (local server + browser)│
                 │  Tkinter GUI: legacy, retired Phase 5                           │
                 └───────────────┬──────────────────────────┬──────────────────────┘
                                 │ subscribe to UI events   │ same run API / jobs
                 ┌───────────────▼──────────────────────────▼──────────────────────┐
                 │                    ScanRunner (core)                            │
                 │  resolve presets → build scope policy → checkpoint/resume      │
                 └───────────────┬─────────────────────────────────────────────────┘
                                 │ ReconEvents                                     │
                 ┌───────────────▼─────────────────────────────────────────────────┐
                 │  Event pipeline                                                 │
                 │  Ingress: dedup hash → blacklist/scope check → scope_distance   │
                 │  Interceptors: dnsresolve · cloud/cdn tag · excavate (web)      │
                 │  Modules (parallel queues, watched/produced event types)        │
                 │  Egress: report_distance filter → output modules                │
                 └──────┬──────────────────────────────────────┬───────────────────┘
                        │                                      │
                 ┌──────▼───────┐                    ┌─────────▼─────────────┐
                 │  EventStore  │                    │  Output modules       │
                 │  SQLite WAL  │◄── diff/history ──►│ stdout rich · jsonl   │
                 │  scans/events│                    │ txt · csv · md/html   │
                 │  correlations│                    │ webhook (new findings)│
                 └──────────────┘                    └───────────────────────┘
```

Module kinds, one pipeline:

- **Native modules** (today's 44): keep the `(target, ctx) -> (data,
  findings)` contract. An extractor shim maps their output fields to
  `ReconEvent`s (subdomains → `DNS_NAME`, WHOIS emails →
  `EMAIL_ADDRESS`, …), so recursion/diff/store apply immediately with
  zero module rewrites. Modules may later declare watched/produced
  types directly.
- **External adapters** (Phase 2, frozen set decided 2026-12-06):
  subfinder, dnsx, httpx, naabu, tlsx, katana, nuclei, uncover,
  alterx, gau, and upgraded nmap; amass, ffuf and shuffledns are
  stretch goals. Subprocess, never `shell=True`; detected via PATH
  registry; stream-parse JSONL/text output into events; missing
  binary → module `skipped` with an install hint from `doctor`.
  Versions are recorded by `doctor`, not hard-pinned; adapters parse
  tolerantly. Screenshots are files keyed by content hash in the
  scan output directory, never DB blobs.

Data rules: event id = SHA256(type + normalised data); dedup is global
per store. Provenance is **not** singular: the event row keeps the first
discoverer, and an `observations` table
`(scan_id, event_id, module, parent_id, ts)` records every discovery, so
"found by 3 modules" is queryable. Every event carries `scope_distance`
and `tags`; `first_seen`/`last_seen` span the whole store. API keys are
never written to the store, logs, or reports.

Event taxonomy (v1, authoritative): `TARGET`, `DNS_NAME`,
`IP_ADDRESS`, `OPEN_TCP_PORT`, `URL`, `EMAIL_ADDRESS`, `USERNAME`,
`PHONE_NUMBER`, `FINDING`. Person/username profile hits are `URL`
events tagged with the platform (`tags=("platform:github",)`) — no
separate profile type in v1. HTTP response detail (status/title/tech)
arrives with the Phase 2 adapters, not in P1.

Diff semantics: `new` = event id absent from the previous **finished**
scan of the same seed (kind+value); an id seen in an older scan but not
the previous one is reported separately as `returning`, never as `new`.
The first P1 diff starts from an empty baseline — no backfill from
pre-P1 `reconforge_output/` folders (import tooling is a later call).

Scope for non-domain seeds: the seed itself is distance 0 for every
kind. A domain seed also roots its subdomains at 0. An email seed roots
its domain at 0 (email scans already run domain modules). An IP seed
roots the exact IP at 0 and its reverse hostname at 1. Username, person
and phone seeds are singletons: derived URLs/identifiers are distance
1. Presets requiring a scope file + YES confirmation: `active`, `web`,
`deep`. `passive`, `subdomain-enum` (passive mode) and `monitor` run
freely. *(Decided by user, 2026-12-06 — see Decision log.)*

Multi-target batches (P1): one scan row **per target**, grouped by a
`batch_id`; sequential execution. Stdin/`-` lines are trimmed, blanks
and `#` comments skipped, exact duplicates removed preserving order,
each line auto-detected independently (`--type` pins every line, and a
line that fails to parse is reported and skipped, batch continues).
JSONL events carry `target` so streams stay attributable. Exit code:
`0` if at least one target completes, `1` only if every target fails
or no valid target was supplied.

GUI compatibility: a legacy facade is preserved through P1–P4 —
`engine.run_scan`, the UI `EventBus` event types, and
`ScanResult.modules/findings/ai` keep their shapes, so the Tk GUI works
unchanged while the core grows events/store underneath. *(Superseded
by §5A: the web console is now the GUI investment; Tk receives no new
features and is removed in Phase 5.)*

Resume (Phase 2, decided early so P1 doesn't paint it into a corner):
checkpoint granularity is **module × seed-target** (reconFTW-style
markers, implemented as store rows, not files and not a persisted
queue). The v1 pipeline is observe-only — events feed the store and
outputs but do **not** re-dispatch into modules until Phase 2 adds
watched/produced declarations; a `dnsresolve`-style interceptor is
therefore an active-preset behaviour, never passive.
Resume invalidation keys: preset name, scope-file hash, and tool
version per adapter module; native modules re-run when the preset
changes. Partial adapter output streamed before a kill is kept (events
are append-only), module completion is not marked.

Presets: YAML files (built-in shipped in `reconforge/data/presets/`,
user copies in `~/.config/reconforge/presets/`), stackable
(`--preset passive --preset web`), CLI flags override. Built-ins:
`passive`, `subdomain-enum`, `web`, `active`, `deep`, `monitor`.
`--profile passive|active` remains as a compatibility alias.

Scope: `--scope scope.yaml` (or stdin/file target lists) defines
in-scope roots; blacklist entries (suffix, CIDR, `RE:` regex) always
win; `scope.search_distance` (default 0) and `report_distance` (default
0) follow BBOT semantics. Active presets refuse to run without a scope
file or `--i-have-authorization` plus the existing YES confirmation.

Tool manager: `reconforge doctor` (binary presence + versions + install
commands), `reconforge tools list|check|install <name...>` — install
uses `go install`/`pipx`/package-manager commands printed by default;
actual execution requires the tool present or `--yes`. No silent sudo.

Watch: `reconforge watch <target> --preset passive --every daily
[--webhook URL]` loops scan→store→diff→notify-new-only. Docs ship a
systemd timer + cron example for Linux; Task Scheduler note for Windows.

## 5A. Web application (local server + browser GUI)

Decision (user, 2026-12-06): a SpiderFoot-style web application is a
first-class frontend alongside the CLI — on Windows and Linux alike.
No exe: the user installs once (`pipx install reconforge[web]`, pip,
Docker, or the install script), runs `reconforge web` in a terminal,
and the browser opens on the console. Everything runs in the
background of that terminal process; closing the terminal (or Ctrl+C)
stops the server. The CLI remains fully usable in a second terminal —
same store, same scans.

**Server.** FastAPI + uvicorn as an optional extra (`reconforge[web]`);
the core and CLI never import them. `reconforge web [--host 127.0.0.1]
[--port 8765] [--no-browser] [--token T]` binds loopback by default,
generates a per-launch token (printed once, embedded in the page, sent
as a header on every mutating/API call), and refuses non-loopback
binds without an explicit token plus a printed warning. The server is
single-user and local-first: no accounts, no database server, no
telemetry, no CDN — frontend is static HTML/CSS/JS shipped in the
package, works offline, with the existing MATRIX/MODERN/PIXEL themes
carried over client-side.

**Jobs, not requests.** A scan is a background job
(`SvcJobManager`: bounded worker pool, default 1 concurrent scan,
queued rest), never a blocking HTTP request. The existing core
`EventBus` is bridged per-job to a Server-Sent Events stream, so the
browser sees the same live log/progress/findings as the CLI.
Cancellation is cooperative: a cancel token is checked between modules
(Phase 1) and terminates adapter subprocesses (Phase 2); cancelled
scans are recorded as `cancelled` in the store.

**API (v1).** `GET /api/health`, `GET /api/doctor`, `GET /api/tools`,
`GET /api/presets`, `GET /api/keys` (names + configured/masked status
only — values are write-only via `POST /api/keys`), `POST /api/scans`
(targets, preset stack, scope text, AI options → job id),
`GET /api/scans` + `GET /api/scans/{id}`, `GET /api/scans/{id}/events`
(SSE), `POST /api/scans/{id}/cancel`, `GET /api/scans/{id}/report/{fmt}`
(download md/html/json/txt), `GET /api/targets/{kind}/{value}/history`,
`GET /api/targets/{kind}/{value}/diff`, `POST /api/chat` (AI analyst,
§5B, streamed over SSE).

**Views.** Dashboard (doctor/tools/keys health at a glance) · New Scan
(target field(s) with kind auto-detect, preset cards, scope/blacklist
editor, AI toggle with `auto` provider) · Live Scan (module progress,
streaming log, findings feed, cancel) · Results (events table
filterable by type/module/scope-distance, provenance per row, ranked
findings, report downloads) · History & Diff (per-target timeline,
new/returning/removed) · Settings (API keys masked with provider
links, AI provider, store path, theme).

**Windows/Linux parity.** Identical on both: same command, same
server, same quirks budget (path separators, `localhost` resolution,
no Unix signals — cancellation is token-based everywhere).

## 5B. AI analyst chat (BYOK, over the whole scan)

Decision (user, 2026-12-06): the BYOK AI is not a one-shot summariser.
It is an analyst the user converses with *about the scan* — in the web
GUI as a persistent chat panel, and in the terminal as
`reconforge chat <target>` (Phase 3). The existing single-question
`reconforge ai` / GUI ASK box becomes the Phase 1 seed of the same
service (`analyze.ask` over the fallback provider chain).

How it works:

- **Grounded in the store, not in a pasted dump.** Each turn, the chat
  service loads ranked findings, new-since-last-scan deltas, and event
  counts for the seed; the model answers through read-only store
  queries (show unresolved subdomains, group by module, evidence for a
  finding) rather than receiving the full JSON every turn. Answers
  cite evidence (module + parent event); when the store doesn't
  support a claim, it says so.
- **Plans the next step concretely.** Recommendations are executable
  ReconForge actions (preset/module/scope-scoped scan intents), shown
  for approval before anything runs. On approval they execute through
  the same job pipeline as a manual scan — in the web GUI as a new job,
  in the CLI as the printed command — subject to the same scope and
  authorization gates. The AI never runs active steps unapproved.
- **Session memory.** Conversation + decisions persist per target in
  the store and are appended to the scan report's AI section.
- **Safety/cost.** Same provider fallback chain as §4's BYOK fixes;
  `--redact` hashing applies before anything leaves the machine;
  a per-session context budget prioritises findings > deltas >
  raw module data, fetching raw data only on demand.

## 6. Linux terminal UX (the flagship contract)

```bash
reconforge scan example.com --preset passive          # daily driver, minutes
reconforge web                                        # local Web GUI (browser opens)
reconforge chat example.com                           # AI analyst REPL over the store
reconforge scan example.com --preset subdomain-enum   # clean subdomains.txt
cat targets.txt | reconforge scan --preset passive --jsonl | jq -r '.data'
reconforge scan example.com --preset web --silent > live.txt
subfinder -d example.com | reconforge scan - --preset web --jsonl
reconforge diff example.com                           # new since last run
reconforge watch example.com --preset passive --every daily --webhook $HOOK
reconforge doctor && reconforge tools install httpx nuclei
reconforge presets list; reconforge history example.com
reconforge username octocat --all-sites               # ranked dataset, wider net
```

Rules: piped stdout ⇒ no banner/progress on stdout (progress to stderr
or suppressed); `--jsonl` streams events as they happen; `--silent`
keeps stdout results-only; exit code non-zero only on hard failure.
Completions: `reconforge completions bash|zsh|fish`.

## 7. Phases (each ships working software on its own)

- **P0 — Land 0.2.2.** Commit/tag/release the current unreleased tree
  (themes, AI provider fallback, build-script fixes) so the refactor
  starts from a clean, tagged base. *Gate: user says push.*
- **P1 — Event foundation.** `ReconEvent` model, SQLite `EventStore`,
  scope policy, preset loader, extractor shim for existing modules,
  `--jsonl`/stdin/`-silent`, `doctor`/`tools check`, `history`/`diff`
  commands, shell completions. No behaviour change for existing scans
  except additive store/JSONL. Ends with the web-console skeleton
  (Task 9 in the plan): FastAPI app, token guard, job manager with
  SSE live events, static two-view shell (Dashboard + New Scan).
- **P2 — Linux power adapters + web console completion.** Tool
  registry + `tools install`, ProjectDiscovery adapters, difff/resume
  checkpoints in store,
  adaptive rate limiting, screenshots (httpx/nuclei headless) with
  change detection. Windows: adapters opportunistically via PATH.
  In parallel: complete the web console (Results, History/Diff,
  Settings views; cancel; report downloads).
- **P3 — Correlation, watch & AI analyst.** YAML correlation engine
  (SpiderFoot-style subset) + 10 shipped rules, ranked findings in
  md/html, webhook output module, `watch` command, and the full AI
  analyst chat (§5B): web chat panel + `reconforge chat` REPL sharing
  one store-querying chat service, with approve-to-run next steps.
- **P4 — Person/username depth.** Dataset v2 with popularity ranking,
  opt-in `--all-sites`, profile extraction for found accounts, opt-in
  depth-1 recursive linked-username discovery, licence audit gate
  before importing any external dataset.
- **P5 — Script-only distribution.** Linux install script, Dockerfile,
  `pipx` one-liner as the documented install on Windows and Linux,
  shell completions shipped, README/docs overhaul around the daily
  loop and the web console. Retire the Tkinter GUI (entrypoint becomes
  a deprecation shim that launches `reconforge web`) and end exe
  builds. Deferred beyond P5: Ax-like fleets, Neo4j/MCP export,
  hosted multi-user mode.

## 8. Global constraints

- MIT; Python ≥3.10; core never imports UI code; new dep allowed:
  PyYAML (presets). No other heavy dependencies without a spec update.
- Subprocess adapters: argument lists only, timeouts enforced, output
  size-capped; missing binary = skipped module + doctor hint.
- Tests offline by default: fake binaries and canned CLI output as
  fixtures (BBOT's one-test-per-module rule); network tests marked.
- `.apikeys` remains the only secret store (env > project > global);
  secrets never enter the event store or scan outputs.
- Compatibility: existing CLI flags, module ids, report files, and
  `full_results.json` schema v1 keep working through every phase.
- Authorized-testing posture strengthens, never weakens: scope policy
  + confirmation gates active presets on both OSes.

## 9. Safety posture

Passive by default. Active/web presets require scope or explicit
authorization flag + confirmation. Blacklist always wins; out-of-scope
events are stored (distance ≥1) but excluded from reports unless
`report_distance` is raised — and even then labelled with distance.
Every scan writes a manifest (preset, scope file hash, tool versions,
commands run, rejections) for audit. No exploit payloads anywhere in
this roadmap; `nuclei` runs template checks only, severity-filterable.

## 10. Open decisions (builder's calls, flagged for review)

- Store location: `~/.local/share/reconforge/reconforge.db`
  (XDG_DATA_HOME aware; `%LOCALAPPDATA%\reconforge\` on Windows),
  overridable with `--db`. One store for all targets (diff across
  targets stays simple); scan folders remain for human exports.
- `--profile` alias maps `passive→--preset passive`, `active→--preset
  active`; presets win if both given.
- Correlation v1 implements exact/regex/threshold/outlier only —
  enough for the 10 shipped rules; joins across collections deferred.
- `watch` in-process loop for v1; systemd/cron are documented wrappers,
  not embedded schedulers.
- Username dataset expansion is contribution-led (own MIT entries with
  a known-good test account each); any bulk import needs the P4 licence
  audit first. No CC-BY-SA data is vendored.
- P3 ships these 10 candidate correlation rules (final list + ranking
  formula are settled in the P3 sub-spec, not now): multiple-malicious,
  database-exposed, version-revealed-on-open-port, remote-desktop-
  exposed, expired/TLS-anomaly cert, dev-or-test host, email-in-
  multiple-breaches, host-only-from-cert-transparency, outlier-
  webserver, new-asset-since-last-scan. Ranking inputs: rule severity
  × corroboration count, penalised by scope distance; AI consumes
  ranked findings from P3 onward.

## 11. Decision log

Settled by the builder check (2026-12-06), recorded above: P1-only
detailed plan with later phases planned separately (§7) and P0 gated on
the user's push go-ahead; event taxonomy and per-module extractor
mapping (§5); observations-table provenance, returning-vs-new diff
semantics, no pre-P1 backfill (§5); multi-target batch semantics (§5);
resume granularity and observe-only P1 (§5).

**Awaiting the user's call** — none outstanding. Decided by the user,
2026-12-06: Phase 1 is observe-only (no live re-dispatch until Phase 2
adapters land with watched/produced declarations); non-domain scope
rules and active-preset gating exactly as §5; home GUI direction
revised the same day (§5A) — local Web GUI + CLI dual frontends, no
future exe builds, Tk GUI legacy until Phase 5 removal (this replaces
the earlier "facade now, light P5" answer); Phase 2 adapter set frozen to subfinder, dnsx, httpx, naabu,
tlsx, katana, nuclei, uncover, alterx, gau and upgraded nmap — with
amass, ffuf and shuffledns as stretch goals. Screenshots (Phase 2) are
stored as files keyed by content hash under the scan's output
directory (change detection = hash comparison, reconFTW-style), never
as DB blobs. Tool versions are not hard-pinned: `doctor` records the
detected version and adapters parse output tolerantly, with fixtures
captured from the versions current at build time.
