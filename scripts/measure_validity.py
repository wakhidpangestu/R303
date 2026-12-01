"""Measure the REAL validity rate of the submit queue on a large sample.

A link is only valid if, right now:
  * it resolves and returns HTTP 200
  * it is not a shortener / link-in-bio / cloaking proxy
  * it is not a parked, expired, or for-sale domain
  * the fetched page itself carries unmistakable Indonesian gambling evidence

This is the ground-truth baseline before any fix.
"""
from __future__ import annotations

import asyncio
import collections
import json
import random
import re
import sqlite3
from pathlib import Path

import httpx

DB = Path(__file__).resolve().parent.parent / "data" / "r303.db"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Infrastructure that is never a gambling operation
SHORTENER_HOSTS = {
    "many.link", "heylink.me", "linktr.ee", "linksta.cc", "bio.link", "taplink.cc",
    "rebrand.ly", "bit.ly", "tinyurl.com", "ln.run", "cutt.ly", "t.ly", "s.id",
    "telegram.me", "t.me", "wa.me", "carrd.co", "msha.ke", "beacons.ai", "linkpop.com",
    "solo.to", "linkin.bio", "tap.bio", "shor.by", "shorturl.at", "is.gd", "v.gd",
    "rb.gy", "tiny.one", "clck.ru", "goo.gl", "ow.ly", "buff.ly", "snip.ly",
    "linknagamasuk.com", "gatottech.io", "yourls.org", "kaskus.co.id",
}
SHORTENER_TITLE = re.compile(
    r"url shortener|link shortener|shortlink|short link|link in bio|biolink|"
    r"free url|free link|yourls|linktree|taplink|shorturl", re.I)
PARKED = re.compile(
    r"index of /|directory listing|coming soon|under construction|"
    r"domain (?:is )?for sale|buy this domain|parked (?:domain|page)|"
    r"this domain (?:is|may be) for sale|default web page|welcome to nginx|"
    r"apache2? .*default page|domain has expired|expired domain|"
    r"godaddy|namecheap parking|sedo|afternic", re.I)
# Unmistakable gambling evidence
STRONG = re.compile(
    r"\b(slot(?:s)?|togel|toto|casino|judi|gacor|maxwin|jackpot|rtp|taruhan|"
    r"bandar(?:slot|togel|judi|qiu|poker)?|situs\s+(?:slot|togel|judi)|"
    r"link\s+alternatif|pragmatic(?:\s*play)?|pg\s*soft|habanero|live\s*casino|"
    r"sports?book|prediksi\s+(?:togel|sgp|hk|sydney)|scatter|zeus|"
    r"depo(?:sit)?\s*(?:\d+)\s*k|scatter\s*hit|maxwin|mahjong\s*ways|"
    r"bonus\s*(?:new|member|harian)|rtp\s*(?:slot|live)|idn(?:live|poker|play|sport))\b",
    re.I)

c = sqlite3.connect(DB)
c.row_factory = sqlite3.Row
rows = [dict(r) for r in c.execute(
    "select canonical_key, host, path, title, evidence_snippet, heuristic_score "
    "from urls where status='VERIFIED' and batch_id is null")]
c.close()

random.seed(7)
SAMPLE = 400
sample = random.sample(rows, min(SAMPLE, len(rows)))
print(f"antrean siap-submit: {len(rows):,}")
print(f"sampel acak untuk diukur: {len(sample)}")
print("memverifikasi live...\n")

sem = asyncio.Semaphore(50)


async def probe(row: dict, client: httpx.AsyncClient) -> dict:
    key, host = row["canonical_key"], row["host"]
    h = host.lower().removeprefix("www.")
    out = {"key": key, "host": host, "status": 0, "title": "", "hits": 0,
           "verdict": "INVALID", "why": ""}

    if h in SHORTENER_HOSTS:
        out["why"] = "shortener host"
        return out

    async with sem:
        for scheme in ("https", "http"):
            try:
                r = await client.get(f"{scheme}://{key}", timeout=14.0)
            except Exception:
                continue
            if r.status_code != 200:
                out["status"] = r.status_code
                continue
            body = r.text or ""
            m = TITLE.search(body)
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
            out.update(status=200, title=title)

            if SHORTENER_TITLE.search(title):
                out["why"] = f"shortener page: {title[:40]}"
                return out
            if PARKED.search(title) or PARKED.search(body[:3000]):
                out["why"] = f"parked/expired: {title[:40]}"
                return out

            hits = len({x.lower() for x in STRONG.findall(body[:400000])})
            out["hits"] = hits
            if hits >= 3:
                out.update(verdict="VALID", why=f"{hits} gambling terms")
            else:
                out["why"] = f"only {hits} gambling terms"
            return out

    if out["status"]:
        out["why"] = f"HTTP {out['status']}"
    else:
        out["why"] = "unreachable"
    return out


async def main() -> None:
    limits = httpx.Limits(max_connections=50, max_keepalive_connections=50)
    async with httpx.AsyncClient(verify=False, limits=limits, timeout=16.0,
                                 follow_redirects=True,
                                 headers={"User-Agent": UA}) as client:
        res = await asyncio.gather(*[probe(r, client) for r in sample])

    valid = [r for r in res if r["verdict"] == "VALID"]
    invalid = [r for r in res if r["verdict"] != "VALID"]
    rate = len(valid) / len(res) * 100

    print("=" * 78)
    print(f"BASELINE VALIDITY: {len(valid)}/{len(res)} = {rate:.1f}%")
    print("=" * 78)

    reasons = collections.Counter(r["why"].split(":")[0].split("(")[0].strip()
                                  for r in invalid)
    print("\nalasan tidak valid:")
    for why, n in reasons.most_common(12):
        print(f"  {why:<46} {n:>4}  ({n/len(res)*100:.1f}%)")

    print("\ncontoh yang gagal:")
    for r in invalid[:25]:
        print(f"  {r['host'][:44]:<44} {r['why'][:48]}")

    Path("scripts/_baseline.json").write_text(json.dumps({
        "sample": len(res), "valid": len(valid), "rate": rate,
        "invalid": [{"host": r["host"], "why": r["why"]} for r in invalid],
    }, indent=2), encoding="utf-8")
    print("\ntersimpan: scripts/_baseline.json")


asyncio.run(main())
