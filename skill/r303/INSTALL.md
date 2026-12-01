# R303 skill: installation and portability

This directory is a self-contained **agent skill**. It works with any agent that reads
`SKILL.md` + YAML frontmatter (Claude Code, Codex, Cursor, DSH, and similar), because it
contains no tool-calling or framework-specific instructions: only Markdown that tells an
agent how to operate the R303 CLI.

## Install

Copy the `r303/` directory into the skills directory your agent reads.

| Agent | Typical location |
|---|---|
| Shared / cross-agent | `~/.agents/skills/r303/` |
| Claude Code (project) | `<repo>/.claude/skills/r303/` |
| Claude Code (user) | `~/.claude/skills/r303/` |
| DSH | `~/.agents/skills/r303/` |

```powershell
# Windows
Copy-Item -Recurse r303 "$env:USERPROFILE\.agents\skills\r303"

# macOS / Linux
cp -r r303 ~/.agents/skills/
```

Then confirm the agent lists `r303` in its skill catalog.

## Layout

```
r303/
  SKILL.md                 entry point: mental model, non-negotiables, router
  references/
    cli.md                 every command and flag
    discovery.md           how hosts are found; measured yield; rejected vectors
    verification.md        status lifecycle, grades, quality gate, distinctness
    submission.md          official rules, batching, Day-H runner safety
    dashboard.md           API, WebSocket, latency, troubleshooting
    operations.md          24/7 running, supervisor, failure modes
    troubleshooting.md     diagnosing stalled stages, zero counters, recovery
    measurements.md        all measured numbers + honest gaps
```

`SKILL.md` is the only file an agent loads by default. The reference files are pulled in
on demand, which keeps context small while making the detail available.

## Validate a copy

```powershell
.\.venv\Scripts\python.exe scripts\validate_skill.py
```

Checks the YAML frontmatter, that `name` matches the directory, that the description is long
enough and contains routing triggers, that every referenced file exists, and that no file
carries double-encoding damage.

## Portability rules followed

1. **No hardcoded user paths.** The skill tells the agent to locate the checkout, and the
   code itself uses a relative `PROJECT_ROOT`.
2. **No assumptions about an installed command.** Examples show
   `python -m r303 <cmd>` with a discoverable interpreter, and mention the `r303` console
   script as an alternative.
3. **No framework coupling.** Nothing here depends on a specific agent's tool-calling schema.
4. **Commands are OS-labelled.** PowerShell examples for Windows; the Python invocations are
   portable to macOS/Linux by substituting `.venv/bin/python`.

## What an agent can do with this skill

- run and interpret the discovery pipeline
- judge whether a finding is strong or weak evidence
- build a submission batch that maximises valid entries
- diagnose a stalled stage or a wrong counter
- explain the measured limits and the rejected pivots instead of re-proposing them

## Keeping it current

If you change behaviour in the code, update the matching reference file and re-run
`validate_skill.py`. The skill is documentation an agent will act on, so a stale figure is a
real defect (the measurements file states this explicitly).
