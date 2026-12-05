"""Backfill <title> for queued rows so the title-distinctness gate can work.

Rows written before the schema change carry no title, so the gate could not tell that
`30ibisawin.com/desktop/game/slot/jili` and `.../spadegaming` render the identical page title.
Without titles the batcher still prefers the worst hosts (measured: 6 same-titled paths = 1
visibly distinct page for a reviewer).

Fetches each url once, stores its title, and records a per-host title-uniqueness score so the
batcher can down-rank hosts that are really one page wearing many route names.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import re
import sqlite3
import time

import httpx

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
DB = "data/r303.db"


def pending(hosts: list[str] | None, limit: int) -> list[tuple[str, str]]:
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    sql = """
        select canonical_key, host from urls
        where status = 'VERIFIED' and batch_id is null
          and (title is null or title = '')
    """
    args: list = []
    if hosts:
        sql += " and host in (%s)" % ",".join("?" for _ in hosts)
        args.extend(hosts)
    sql += " limit ?"
    args.append(limit)
    return [(r["canonical_key"], r["host"]) for r in c.execute(sql, args)]


async def fill(rows: list[tuple[str, str]], concurrency: int) -> dict[str, str]:
    sem = asyncio.Semaphore(concurrency)
    out: dict[str, str] = {}
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)

    async with httpx.AsyncClient(verify=False, limits=limits, timeout=14.0,
                                 follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
        async def one(key: str) -> None:
            async with sem:
                for scheme in ("https", "http"):
                    try:
                        r = await client.get(f"{scheme}://{key}", timeout=14.0)
                    except Exception:
                        continue
                    if r.status_code == 200:
                        m = TITLE.search(r.text or "")
                        out[key] = re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""
                        return
                out[key] = ""

        await asyncio.gather(*[one(k) for k, _h in rows])
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=2000)
    ap.add_argument("--concurrency", type=int, default=60)
    ap.add_argument("--top-hosts", type=int, default=0,
                    help="only backfill the N hosts with the most queue entries")
    args = ap.parse_args()

    hosts: list[str] | None = None
    if args.top_hosts:
        c = sqlite3.connect(DB)
        hosts = [r[0] for r in c.execute("""
            select host, count(*) n from urls
            where status='VERIFIED' and batch_id is null and path <> ''
            group by host order by n desc limit ?
        """, (args.top_hosts,))]
        print(f"membatasi ke {len(hosts)} host teratas")

    rows = pending(hosts, args.limit)
    print(f"baris tanpa title yang akan diisi: {len(rows):,}")
    if not rows:
        return

    t0 = time.time()
    titles = asyncio.run(fill(rows, args.concurrency))
    print(f"selesai fetch dalam {time.time()-t0:.0f}s")

    c = sqlite3.connect(DB)
    c.executemany("update urls set title = ? where canonical_key = ?",
                  [(t, k) for k, t in titles.items()])
    c.commit()

    # Per-host visible-page ratio: unique titles / rows. 1.0 = every entry is a distinct page.
    per_host = collections.defaultdict(list)
    for key, _h in rows:
        t = (titles.get(key) or "").strip().lower()
        per_host[key.split("/")[0]].append(t)
    weak = []
    for h, ts in per_host.items():
        nonblank = [t for t in ts if t]
        if len(nonblank) < 2:
            continue
        ratio = len(set(nonblank)) / len(nonblank)
        if ratio < 0.5:
            weak.append((h, len(nonblank), len(set(nonblank)), round(ratio, 2)))

    print(f"\nhost yang sebagian besar entrinya berjudul sama (akan diturunkan prioritasnya):")
    for h, n, u, r in sorted(weak, key=lambda x: x[3])[:15]:
        print(f"  {h:<40} {n} entri -> {u} judul unik ({r:.0%})")
    print(f"\ntotal host bermasalah: {len(weak)}")


if __name__ == "__main__":
    main()
