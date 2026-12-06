# Submission: rules, batching, and the Day-H runner

## Official constraints (hard limits, not knobs)

These come from the organiser's published rules. The code enforces them; do not relax them.

| Rule | Enforced in |
|---|---|
| max **20 links** per post | `submit_rules.MAX_LINKS_PER_POST`, `validate_batch` |
| minimum **3 second** gap between posts | `spacing_ok`, persisted across restarts |
| each link http/https, **no port**, no user/pass | `violated_rules` |
| **not** an IP or localhost, **≤300 chars** | `violated_rules` |
| note only on single-link posts, ≤140 chars | `note_violation` (wired, off by default) |
| path kept **case-sensitively**; query, fragment, trailing slash dropped | `normalize.canonicalize_url` |

## Duplicate rules — the part that decides winners

Two entries are the same link when their **recorded form** matches. The recorded form drops
scheme, `www.`, domain case, query, fragment and trailing slash. **Path is kept and is
case-sensitive.** Different subdomains and different domains are different links.

Consequences:

- `site.com` and `site.com/amp.html` are **two** claimable entries
- `mirror-a.xyz` and `mirror-b.info` are **two** entries even with byte-identical HTML
- The **first recorded** entry holds the link. Ties are broken by submit time, not review time.
- A **Rejected** entry does not hold the link, so it can be resubmitted. A **Duplicate**
  does not revive on its own if the first entry is later rejected.

Never pre-collapse by host or content hash — that silently discards scoreable entries.

## Batching

```powershell
.\.venv\Scripts\python.exe -m python -m r303 export-batch --size 20 --root-first --per-host 1
```

### Two ordering controls that matter

**`--root-first`** puts domain-root entries before path entries. Both are legally valid, but
a bare domain is unambiguous evidence while four deep routes of one portal may read as one
site to a reviewer.

Measured difference on the same queue:

| Mode | Result |
|---|---|
| default | 8 root + 12 path, 11 hosts |
| `--root-first --per-host 1` | **20 root, 20 hosts, 0 path** |

**`--per-host`** caps how many entries one host can take. Default 4 of 20. Use 1 for the
strongest, most diverse posts.

### Evidence gate inside `create_batch`

Order of selection:

1. non-weak (tier A/B) before weak (tier C)
2. title-distinct before same-title duplicates
3. higher confidence first
4. per-host cap applied (1 for one-page hosts)
5. weak entries only fill a post that would otherwise be short — never displace a strong one

## The Day-H runner (`r303/dayh_runner.py`)

```powershell
.\.venv\Scripts\python.exe -m python -m r303 dayh --root-first --per-host 1              # dry run, writes paste-ready files
.\.venv\Scripts\python.exe -m python -m r303 dayh --root-first --per-host 1 --max-posts 10
.\.venv\Scripts\python.exe -m python -m r303 dayh --root-first --per-host 1 --live       # requires form contract + cookie
```

Dry-run output lands in `data/exports/dayh_queue/` as one `.txt` (one link per line) and one
`.json` (metadata) per post.

### Safety design

- **Dry run is the default.** Nothing is posted without an explicit form contract *and*
  `--live`.
- The 3-second gap runs on a monotonic clock **and** is persisted as wall-clock, so a
  restart cannot squeeze two posts together.
- Every payload is re-validated against the official rules immediately before sending, so a
  malformed row cannot poison a post.
- Success requires a **positive marker** (`berhasil`, `sukses`, `diterima`, `terkirim`,
  `success`, `submitted`, …).
- Duplicate wording (`duplicate`, `duplikat`, `sudah diambil`, `already submitted`, …) is a
  definitive loss: the rows are marked `CLAIMED_OTHER` and **never retried**, because a retry
  looks like spam.
- A bare `2xx` with no marker is **not** claimed — it is parked for a human instead of
  guessed.
- `RUN INI` vs `TOTAL KUMULATIF` are reported separately; the counters persist across runs.

### Form contract (`.env`, only for `--live`)

```
R303_FORM_ACTION=<form POST url>
R303_FORM_LINKS_FIELD=links
R303_FORM_SUBMIT_FIELD=<submit button name>
R303_FORM_SUBMIT_VALUE=1
R303_FORM_REFERER=<page the form lives on>
R303_SESSION_COOKIE=<captured logged-in cookie>
```

### Before trusting `--live`

It has **not** been exercised against the real competition form. Send a single small post
first and confirm the response contains a success marker rather than assuming it worked.

## Batch hygiene checks

Before submitting, verify the files:

```powershell
Get-ChildItem data\exports\dayh_queue\*.txt | ForEach-Object {
  $lines = Get-Content $_.FullName
  "$($_.Name): $($lines.Count) links, blank=$($lines | Where-Object { $_ -eq '' } | Measure-Object | Select-Object -ExpandProperty Count)"
}
```

Every file should have ≤20 lines, all starting `https://`, no blank lines, and ideally no
more than one entry per host when `--per-host 1` is used.

## What "valid" actually means to the organiser

There is no automated check at submit time. A human reviews each entry and marks it Valid or
Rejected with a reason. So the practical question for every entry is:

> Opening this URL, would a person conclude "this is an Indonesian illegal gambling site"?

A domain-root page carrying a gambling brand passes easily. A deep route that renders the
same shell may still pass — the rule allows it — but it is weaker evidence and a strict
reviewer may reject it. Spend the strong claims first.
