# Changelog

All notable changes to ReconForge, newest first, in
[Keep a Changelog](https://keepachangelog.com/) format.

## [Unreleased]

### Added
- **An event store under every scan.** Results now land in a SQLite database
  (`~/.local/share/reconforge/reconforge.db`, `%LOCALAPPDATA%\reconforge\`
  on Windows) as typed events with provenance: which module found a host,
  from which parent, first and last seen. The same host found by three
  modules is one event with three observations, not three loose strings.
- **Scope files and named presets.** `--scope scope.yaml` fixes the roots and
  a blacklist that always wins, and assigns every event a scope distance.
  `--preset` stacks YAML scan configurations (`passive`, `subdomain-enum`,
  `web`, `active`, `deep`, `monitor`); your own go in
  `~/.config/reconforge/presets/` and override by name.
- **A Unix-shaped CLI.** Targets can arrive on stdin, events stream out with
  `--jsonl`, and piping the output switches the banner and progress off
  automatically. `reconforge doctor` and `reconforge tools check` report
  which external binaries are present and how to install the rest.
  `history` and `diff` read the store: `diff` separates what is new from
  what merely came back. Shell completions come from
  `reconforge completions bash|zsh|fish`.
- **A local web console.** `reconforge web` starts a token-guarded server on
  loopback and opens the browser. Scans run as background jobs with live
  streaming, cancellation, and the store behind Results-ready history.
  Install it with `pipx install "reconforge[web]"`. Keys set through the
  web UI are write-only: the API returns configured/not-set, never values.

## [0.2.2] - 2026-10-17

Three themes now, plus the machinery that swaps them. This release also fixes a
toolbar that had stopped fitting its own contents.

### Added
- **Three color themes, chosen from a new THEME dropdown in the toolbar.**
  MATRIX is the phosphor-green terminal that shipped in 0.2.0. MODERN drops the
  terminal framing for rounded corners and a sans-serif face, so it reads like
  a current desktop app. PIXEL goes the other way: a 90s pixel-art palette of
  hot magenta, cyan and arcade yellow on deep purple, with hard square edges.
  Themes carry a font family and a corner radius alongside their colors, so
  every surface, border and label follows the active one. Switching mid-scan
  leaves the scan running.
- Themes are a flat dictionary keyed by name. A fourth one is a new entry in
  that table, not a code change.

### Fixed
- **[ API KEYS ] and [ SCAN ] had disappeared from the toolbar.** The two
  vertical rules in the header were declared as one-pixel-tall hairlines, then
  stretched to fill the row vertically, which left each of them free to claim
  hundreds of pixels of width. Between them they took the room the buttons
  needed and pushed them off the left edge, where Tk reported them as unmapped.
  The rules are now pinned to one pixel whichever way they run, and the action
  buttons claim their space before the rest of the header is laid out.
- **Switching themes crashed the app.** Tk's Canvas class shadows the
  widget-level `lower()` method with its own item-stacking version, so hiding
  the scanline layer behind the interface raised a TclError and killed the
  window. The layer now goes through the correct Tk entry point.
- **The THEME dropdown could name the wrong theme.** `switch_theme()` repainted
  everything but never touched the control, so switching from code left it
  naming the previous theme.
- **Fonts and corner radius were ignored until you restarted.** Both are fixed
  when a widget is built, and only colors were reapplied on a switch, so MODERN
  came up square and monospaced. The whole widget tree is revisited now.
- **AI gave up after the first provider.** The [ ASK ] button and the automatic
  post-scan analysis each pinned a single provider, so a missing or rejected
  OpenAI key stopped the request even when a Gemini key was configured. Every
  call now walks the providers that have a key, moving to the next one when the
  current answer is refused or unreachable, and errors out only once all of them
  have been tried. The AI bar's dropdown now opens on "auto" as well; it used to
  read back "openai" whether or not you held that key.

## [0.2.1] - 2026-10-13

Fixes and polish. v0.2.0 shipped a progress bar that silently never rendered;
this release makes scan progress real and adds proper key management to the GUI.

### Fixed
- **GUI progress/log was completely dead.** The scan thread published `Event`
  objects onto a queue, but the GUI's drain loop read them as dicts, so the
  first event raised and killed the loop. The log stayed empty, the progress
  bar sat frozen, and the scan looked hung. The drain loop now normalizes both
  shapes and survives handler errors.
- **CLI output no longer garbled.** Module lines, findings, and logs are
  buffered and flushed above the live progress bar instead of interleaving
  with it, so the bar animates cleanly and results stay readable.

### Added
- **API keys dialog** in the GUI (toolbar → "API keys"): edit every service and
  AI key in one place, masked fields, a "?" link that opens the provider's key
  page, and blank-to-clear semantics. Keys save to `.apikeys`.
- Scans now log a completion summary and switch to the Results tab, so you can
  tell when one is actually done.

## [0.2.0] - 2026-10-12

### Added
- **Live scan progress**: the CLI shows a rich progress bar (flavor text +
  module count + elapsed time) driven by real engine events; the GUI progress
  bar now tracks actual module totals from scan start.
- **Fancy verbose**: every module announces itself with OSINT flavor text
  ("sifting through certificate ashes", "waking Shodan's sleepless eyes",
  "counting open doors" ...) in both frontends.
- 4 new modules (**44 total**):
  - `ip.nmap` - Nmap service/version detection on the top 100 ports
    (active profile, requires the `nmap` binary; skips gracefully if absent)
  - `ip.bgp` - BGP announcements: ASN, prefix, owning organization
  - `domain.urlscan` - urlscan.io crowd-sourced page scans of the domain
  - `domain.hackertarget` - HackerTarget hostsearch subdomains (free tier)
- Windows taskbar/title-bar icon: the GUI now sets the window's raster icon
  via `iconphoto` (re-applied just after the window maps), so Windows shows
  the ReconForge radar everywhere instead of Tk's default feather.

## [0.1.0] - 2026-10-11

Initial public release.

### Added
- Modular core engine: module registry, per-module timeouts, failure isolation,
  response cache, token-bucket rate limiting, event bus.
- 40 built-in modules across 6 target types:
  domain (17), email (8), phone (4), person (6), username (2), ip (6).
- Passive/active scan profiles with authorization confirmation for active scans.
- CLI (`reconforge`) with startup banner (version, API key count, capabilities),
  rich tables, and commands: `scan`, `modules`, `platforms`, `keys`, `ai ask`.
- GUI (`reconforge-gui`) built on CustomTkinter: live log, module checklist,
  results inspector, platforms browser, AI panel, report actions, radar icon.
- 64+ platform dataset (`data/platforms.json`) with per-site detection logic,
  community-editable without code changes.
- BYOK AI analysis: OpenAI, Anthropic, Gemini, Groq, Mistral, OpenRouter, and
  local Ollama, for summaries, risk correlation, questions, and next steps;
  optional PII redaction.
- Hidden `.apikeys` file (generated on first run; Hidden attribute on Windows,
  `0600` on POSIX) with env-var override and legacy `.env` fallback.
- Reports: `full_results.json` (schema v1), `REPORT.md`, `report.html`,
  `summary.txt`.
- Proxy support (`--proxy socks5h://127.0.0.1:9050`), response cache,
  HTTPS everywhere in generated links.
- Offline pytest suite (52 tests) + ruff lint config + CI workflow.
- Portable Windows executables: PyInstaller specs (`packaging/`), one-command
  build (`tools/build_exe.ps1`), SHA256 checksums, published on GitHub Releases.

### Fixed

- Windows application icon (Explorer, taskbar, Alt+Tab) now renders the dark
  brand design at every size. The ICO uses all-PNG entries because Pillow's BMP
  frames lost the background in shell views.
