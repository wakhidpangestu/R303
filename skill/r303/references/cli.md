# R303 CLI reference

All commands run through the package interpreter when `r303` is not on PATH:

```powershell
.\.venv\Scripts\python.exe -m r303 <command> [flags]
```

## Discovery

### `mine-blocklist`
Differentially mine the national Komdigi blocklist for sites that are still live.

```powershell
r303 mine-blocklist --batch 2400 --rounds 1 --min-score 40
```

| Flag | Default | Meaning |
|---|---|---|
| `--batch` | 900 | domains sampled per round |
| `--rounds` | 1 | sampling rounds |
| `--min-score` | 40 | minimum page score to accept |

Measured: batch 2400 with 300 dnsx threads resolves ~26% in ~10s; ~47% of resolved hosts
still answer HTTP 200. Runs write straight to `VERIFIED` because a regulator-adjudicated
domain that is live and carries gambling content needs no further lock.

### `surface`
Multiply live hosts into every distinct page they publish.

```powershell
r303 surface --limit 60 --min-score 35
```

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | 40 | live hosts to expand |
| `--min-score` | 35 | minimum page score to accept a path |

~25 entries per host. Respects `robots.txt`, dedups identical content, and only follows
`href`s the site publishes itself.

### `continuous`
Run the always-on pipeline (blocklist → surface → promote → restock) until Ctrl-C.

```powershell
r303 continuous
```

### `serve`
Dashboard **and** pipeline in one process. This is what `START.bat` runs.

```powershell
r303 serve
```

### `dashboard`
Dashboard only, no pipeline.

```powershell
r303 dashboard --host 127.0.0.1 --port 8787
```

## Verification

### `verify`
Three-stage verification for `CANDIDATE` rows.

```powershell
r303 verify --limit 100 --use-stealth/--no-stealth --use-ai/--no-ai
```

### `verify-3x`
Multi-pass lock to `BOUNTY_LOCKED_3X`.

```powershell
r303 verify-3x --limit 80 --jitter 1.0
```

Note: "3x" is two network probes plus one re-score, not three independent fetches. It is
temporal stability, not repeated proof.

### `reverify-all`
Re-check both `CANDIDATE` and `VERIFIED`. Cannot downgrade an already-locked row.

```powershell
r303 reverify-all --limit 500
```

## Legacy harvesters

These predate the blocklist engine and are useful as gap-fillers, not primary discovery.

```powershell
r303 hunt-feeds --limit 150        # URLScan / crt.sh / threat feeds
r303 hunt-gov-edu --limit 150      # defaced .ac.id/.go.id/.sch.id
r303 hunt-goldmines --limit 300    # bio-link hubs, cloud/AMP clones, clusters
r303 hunt-certstream --minutes 5   # CertStream live logs
r303 expand-mirrors --limit 20     # subfinder + katana + dnsx permutations
r303 wave-harvest                  # chains all of the above
```

Known weakness: URLScan pagination is not implemented in these paths, so each call reads
only page one. Do not expect deep recall from `hunt-feeds`.

## Batch and export

### `export-batch`
Reserve and print up to 20 canonical URLs.

```powershell
r303 export-batch --size 20 --tier 1 --root-first --per-host 1
```

| Flag | Default | Meaning |
|---|---|---|
| `--size` | 20 | batch size, hard max 20 |
| `--tier` | 1 | tier filter (1, 2, or omit) |
| `--category` | ALL | category filter |
| `--root-first` | off | domain-root entries before path entries |
| `--per-host` | 4 | max entries from one host |

### `stats`
Vault summary, goldmine breakdown, recent runs.

```powershell
r303 stats
```

### `writeup-report`
Generate an evidence Markdown report.

```powershell
r303 writeup-report --out data/writeup_report.md
```

## Submission

### `dayh`
Drain verified entries into posts every 3 seconds.

```powershell
# Dry run (default): writes paste-ready files, posts nothing
r303 dayh --root-first --per-host 1

# Limit how many posts this run makes
r303 dayh --root-first --per-host 1 --max-posts 10

# Live posting: requires form contract + session cookie in .env
r303 dayh --root-first --per-host 1 --live
```

| Flag | Default | Meaning |
|---|---|---|
| `--live` / `--dry-run` | dry-run | actually POST |
| `--max-posts` | 0 | stop after N posts (0 = until queue empty) |
| `--root-first` | off | spend domain-root entries first |
| `--per-host` | 4 | max entries from one host per post |

Output separates **RUN INI** from **TOTAL KUMULATIF** — the lifetime counters survive
restarts, so never quote the cumulative number as if it were this run's result.

### `sync-trustpositif`
Refresh the blocklist cache.

```powershell
r303 sync-trustpositif
```
