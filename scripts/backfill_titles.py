"""Backfill titles for queue hosts that still lack them.

Titles are what let the batcher tell "this host publishes many genuinely different pages"
(slotamia.org: 188 entries, 188 distinct titles) from "this host is one page under many route
names" (vpnslotfafa88.fun: 84 entries, 1 title). Without them the distinctness gate is blind.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from r303.config import settings

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _db_path() -> Path:
    env_db = os.getenv("R303_DB_PATH", "").strip()
    if env_db:
        p = Path(env_db)
        return p if p.is_absolute() else (PROJECT_ROOT / p)
    return settings.db_path


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()), timeout=30.0)
    conn.execute("PRAGMA busy_timeout=30000")
    conn.row_factory = sqlite3.Row
    return conn


def targets(limit: int) -> list[tuple[str, str]]:
    with _connect() as c:
        return [(r["canonical_key"], r["host"]) for r in c.execute("""
            select canonical_key, host from urls
            where status='VERIFIED' and batch_id is null
              and (title is null or title='')
            order by length(canonical_key)
            limit ?
        """, (limit,))]


async def fill(rows: list[tuple[str, str]], conc: int) -> dict[str, str]:
    sem = asyncio.Semaphore(conc)
    out: dict[str, str] = {}
    limits = httpx.Limits(max_connections=conc, max_keepalive_connections=conc)
    async with httpx.AsyncClient(verify=False, limits=limits, timeout=12.0,
                                 follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
        async def one(key: str) -> None:
            async with sem:
                for scheme in ("https", "http"):
                    try:
                        r = await client.get(f"{scheme}://{key}", timeout=12.0)
                    except Exception:
                        continue
                    if r.status_code == 200:
                        m = TITLE.search(r.text or "")
                        title_val = re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""
                        if title_val:
                            out[key] = title_val
                        return
        await asyncio.gather(*[one(k) for k, _h in rows])
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=1500)
    ap.add_argument("--concurrency", type=int, default=60)
    args = ap.parse_args()

    rows = targets(args.limit)
    print(f"baris tanpa title: {len(rows):,}")
    if not rows:
        return

    t0 = time.time()
    titles = asyncio.run(fill(rows, args.concurrency))
    non_empty = [(t, k) for k, t in titles.items() if t]
    print(f"selesai {time.time()-t0:.0f}s: berhasil {len(non_empty):,}/{len(rows):,}")

    if non_empty:
        with _connect() as c:
            c.executemany(
                "update urls set title=? where canonical_key=? and (title is null or title='')",
                non_empty,
            )
            c.commit()

    # report hosts where one title covers many entries (the padding pattern)
    per = collections.defaultdict(list)
    for key, _h in rows:
        per[key.split("/")[0]].append((titles.get(key) or "").strip().lower())
    bad = []
    for h, ts in per.items():
        nonblank = [t for t in ts if t]
        if len(nonblank) >= 3 and len(set(nonblank)) == 1:
            bad.append((h, len(nonblank)))
    if bad:
        print("\nhost yang semua entrinya berjudul sama (dibatasi 1 entri/post):")
        for h, n in sorted(bad, key=lambda x: -x[1])[:12]:
            print(f"  {h:<38} {n} entri")
    else:
        print("\ntidak ada host berjudul seragam di batch ini")


if __name__ == "__main__":
    main()
