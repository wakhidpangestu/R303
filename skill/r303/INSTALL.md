# R303 Skill: Installation and Plug-and-Play Guide

This directory is a self-contained, production-ready **agent skill**. It works with any AI
agent that supports `SKILL.md` + YAML frontmatter (Claude Code, Codex, Cursor, Antigravity,
Orca, and compatible tools). It contains zero framework-specific tool schemas and zero
hardcoded local user paths.

## 1. Install the skill into your agent

Copy the `r303/` directory into the skills directory your agent loads:

| Agent / Tool | Typical Skill Path |
|---|---|
| Shared cross-agent | `~/.agents/skills/r303/` |
| Claude Code (user) | `~/.claude/skills/r303/` |
| Claude Code (project) | `<repo>/.claude/skills/r303/` |
| Codex | `~/.codex/skills/r303/` |
| Orca bot home | `~/.orca/bots/<bot>/skills/r303/` |

```powershell
# Windows (PowerShell)
Copy-Item -Recurse skill\r303 "$env:USERPROFILE\.agents\skills\r303"
```

```bash
# macOS / Linux
cp -r skill/r303 ~/.agents/skills/r303
```

> **Windows note:** Some agent runtimes skip NTFS directory junctions inside `skills/`. Always
> copy `r303/` as a real directory (not a symlink or junction).

Or unzip the packaged archive (`dist/r303-skill.zip`, built by `scripts/package_skill.py`)
straight into your skills folder.

## 2. Bootstrap the R303 runtime (first time on a new machine)

If the machine does not yet have an R303 checkout:

```powershell
# Windows (PowerShell)
git clone https://github.com/wakhidpangestu/R303.git
cd R303
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m r303 sync-trustpositif
```

```bash
# macOS / Linux
git clone https://github.com/wakhidpangestu/R303.git
cd R303
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/python -m pip install -e .
cp .env.example .env
.venv/bin/python -m r303 sync-trustpositif
```

Optional but recommended for maximum discovery throughput:
- Go OSINT binaries in `GO_BIN_DIR` (defaults to `~/go/bin` or `PATH`): `dnsx`, `subfinder`,
  `pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`.
- Optional LLM key (`DEEPSEEK_API_KEY` or `GEMINI_API_KEY`) in `.env` or via the dashboard
  **Settings** view for borderline second-opinion analysis. R303 runs fully offline/locally
  without any API key using its deterministic Deep DOM engine.

## 3. Package Layout

```text
r303/
  SKILL.md                          entry point: mental model, non-negotiables, router
  INSTALL.md                        installation, bootstrap, and portability guide
  references/
    cli.md                          every production CLI command, flag, and default
    discovery.md                    discovery engines, 4 threat categories, rejected pivots
    verification.md                 lifecycle, 3-pass grades, allowlists, quality gate, AI guard
    export_and_reporting.md         streaming CSV/JSON exports, Markdown reports, SIEM/RPZ feeds
    dashboard.md                    FastAPI server, /ws/live, 3D graph, local security model
    operations.md                   24/7 supervision, WAL storage, VPS/Tailscale deployment
    troubleshooting.md              diagnosing stalled stages, zero counters, and recovery
    measurements.md                 measured throughput, latency, test suite, and honest limits
```

Only `SKILL.md` is loaded by default; reference files are read on demand so agent context
stays compact.

## 4. Validate and package

```powershell
# Validate frontmatter, reference links, CLI parity, encoding, and zero leakage
.\.venv\Scripts\python.exe scripts\validate_skill.py

# Build dist/r303-skill.zip (runs validation first)
.\.venv\Scripts\python.exe scripts\package_skill.py

# Build and install directly into ~/.agents/skills/r303
.\.venv\Scripts\python.exe scripts\package_skill.py --install
```

## 5. Portability guarantees

1. **Zero hardcoded user paths.** Every example uses `<checkout>` or `~/go/bin`.
2. **No global PATH assumption.** Commands invoke `.venv/Scripts/python.exe -m r303` (Windows)
   or `.venv/bin/python -m r303` (macOS/Linux).
3. **Production-neutral scope.** Focused strictly on threat intelligence, verification,
   syndicate mapping, and IOC exports, usable by any SOC, researcher, or regulator team.
4. **Cross-platform snippets.** Every shell command is valid in the labelled shell.
