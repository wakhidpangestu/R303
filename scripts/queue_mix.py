"""Measure the evidence mix of the submit queue, then make it selectable.

The user's concern was legitimate: 85% of queued entries are path-level routes of one portal,
and a strict reviewer rejects some of those. The queue must therefore be orderable by evidence
strength so a root/domain entry is always spent before a deep route of the same site.
"""
from __future__ import annotations

import collections
import sqlite3

from r303.quality import classify_path

DB = "data/r303.db"
c = sqlite3.connect(DB)
c.row_factory = sqlite3.Row

rows = list(c.execute("""
    select canonical_key, host, path, title, evidence_snippet, heuristic_score
    from urls where status='VERIFIED' and batch_id is null
"""))
print(f"antrean siap-submit: {len(rows):,}\n")

root = [r for r in rows if not (r["path"] or "")]
deep = [r for r in rows if (r["path"] or "")]
print(f"  domain/root entries : {len(root):,} ({len(root)/len(rows)*100:.1f}%)")
print(f"  path entries        : {len(deep):,} ({len(deep)/len(rows)*100:.1f}%)")

tiers = collections.Counter()
for r in rows:
    shell = "app-shell" in (r["evidence_snippet"] or "")
    tiers[classify_path(r["path"] or "", is_app_shell=shell).tier] += 1
print(f"\n  tier A (konten dalam): {tiers['A']:,}")
print(f"  tier B (level-1)     : {tiers['B']:,}")
print(f"  tier C (lemah)       : {tiers['C']:,}")

# concentration: how many hosts carry the path entries
per_host = collections.Counter(r["host"] for r in deep)
print(f"\n  host penyumbang path: {len(per_host):,}")
print(f"    top 10 host = {sum(n for _h,n in per_host.most_common(10)):,} entri")
print(f"    top 50 host = {sum(n for _h,n in per_host.most_common(50)):,} entri")

# how many entries have a title to judge distinctness by
titled = sum(1 for r in rows if (r["title"] or "").strip())
print(f"\n  punya title (bisa dinilai beda/tidak): {titled:,} ({titled/len(rows)*100:.1f}%)")

print("\n=== contoh entri domain/root (bukti terkuat) ===")
for r in root[:10]:
    print(f"  {r['canonical_key'][:56]:<56} | {(r['title'] or '')[:34]}")

print("\n=== host dengan path terbanyak (risiko konsentrasi) ===")
for h, n in per_host.most_common(10):
    titled_host = [r for r in deep if r["host"] == h and (r["title"] or "").strip()]
    uniq = len({(r["title"] or "").strip().lower() for r in titled_host})
    note = f"{uniq} judul unik dari {len(titled_host)} berjudul" if titled_host else "belum ada title"
    print(f"  {h:<36} {n:>4} entri  ({note})")
