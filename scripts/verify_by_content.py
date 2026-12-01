"""Evidence-based gate: decide from the ACTUAL page content, not the hostname.

A hostname or title cannot tell a squatted business site (a real company page that also hosts
a judol section) from a genuine gambling portal. Only the fetched body can. This re-verifies
every queued root/entry by fetching it and requiring gambling evidence in the page itself,
then writes a definitive allow/deny list.

No guessing: a page either carries the evidence or it does not.
"""
from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from pathlib import Path

import httpx

from r303.quality import SHORTENER_HOSTS

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Gambling evidence that survives obfuscation reasonably well.
STRONG = re.compile(
    r"\b(?:slot(?:s)?|togel|toto|casino|judi|gacor|maxwin|jackpot|rtp|taruhan|"
    r"bandar(?:slot|togel|judi)?|situs\s+(?:slot|togel|judi)|link\s+alternatif|"
    r"depo(?:sit)?\s*(?:10|20|25|50|100)?k?|pragmatic\s*play|pg\s*soft|habanero|"
    r"live\s*casino|sports?book|prediksi\s+(?:togel|sgp|hk)|4d|scatter|zeus|"
    r"qris|dana|gopay|ovo)\b", re.I)
PARKED = re.compile(
    r"index of /|directory listing|coming soon|under construction|"
    r"domain (?:is )?for sale|parked|default web page|"
    r"welcome to nginx|apache2? .* default page", re.I)

DB = Path(__file__).resolve().parent.parent / "data" / "r303.db"


def load_queue(limit: int | None = None) -> list[dict]:
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    sql = ("select canonical_key, host, path, title from urls "
           "where status='VERIFIED' and batch_id is null")
    if limit:
        sql += f" limit {int(limit)}"
    rows = [dict(r) for r in c.execute(sql)]
    c.close()
    return rows


async def verify(rows: list[dict], conc: int = 60) -> list[dict]:
    sem = asyncio.Semaphore(conc)
    limits = httpx.Limits(max_connections=conc, max_keepalive_connections=conc)
    out: list[dict] = []

    async with httpx.AsyncClient(verify=False, limits=limits, timeout=15.0,
                                 follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
        async def one(r: dict) -> None:
            key = r["canonical_key"]
            host = r["host"]
            if host.lower().removeprefix("www.") in SHORTENER_HOSTS:
                out.append({**r, "verdict": "REJECT", "why": "shortener host", "hits": 0})
                return
            async with sem:
                for scheme in ("https", "http"):
                    try:
                        resp = await client.get(f"{scheme}://{key}", timeout=15.0)
                    except Exception:
                        continue
                    if resp.status_code != 200:
                        continue
                    body = resp.text or ""
                    m = TITLE.search(body)
                    title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
                    text = body[:400000]
                    if PARKED.search(title) or "index of /" in title.lower():
                        out.append({**r, "verdict": "REJECT",
                                    "why": f"parked/listing: {title[:50]}", "hits": 0})
                        return
                    hits = len(set(x.lower() for x in STRONG.findall(text)))
                    verdict = "ACCEPT" if hits >= 3 else "REJECT"
                    out.append({**r, "verdict": verdict,
                                "why": f"{hits} distinct gambling terms: {title[:50]}",
                                "hits": hits})
                    return
                out.append({**r, "verdict": "REJECT", "why": "unreachable", "hits": 0})

        await asyncio.gather(*[one(r) for r in rows])
    return out


def main() -> None:
    rows = load_queue()
    print(f"memverifikasi {len(rows):,} entri antrean berdasarkan ISI halaman...")
    results = asyncio.run(verify(rows))

    accept = [r for r in results if r["verdict"] == "ACCEPT"]
    reject = [r for r in results if r["verdict"] == "REJECT"]

    print(f"\n  ACCEPT (bukti judol di halaman) : {len(accept):,}")
    print(f"  REJECT                          : {len(reject):,}")

    import collections
    reasons = collections.Counter(r["why"].split(":")[0] for r in reject)
    print("\n  alasan penolakan:")
    for why, n in reasons.most_common(10):
        print(f"    {why:<40} {n:,}")

    Path("scripts").mkdir(exist_ok=True)
    Path("scripts/_content_verdict.json").write_text(
        json.dumps({
            "accept": [r["canonical_key"] for r in accept],
            "reject": [{"key": r["canonical_key"], "why": r["why"]} for r in reject],
        }, indent=2), encoding="utf-8")
    print("\n  tersimpan: scripts/_content_verdict.json")


if __name__ == "__main__":
    main()
