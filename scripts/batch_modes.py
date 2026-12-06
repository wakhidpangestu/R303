"""Prove the root-first batch mode actually prioritises strongest evidence."""
from __future__ import annotations

import collections

from r303.db import VaultDB

db = VaultDB()

for label, kwargs in (
    ("DEFAULT (campur)", dict(tier=None)),
    ("ROOT-FIRST (domain dulu)", dict(tier=None, root_first=True)),
    ("STRICT (root + maks 2/host)", dict(tier=None, root_first=True, per_host_cap=2)),
):
    print(f"\n{'='*70}\n{label}\n{'='*70}")
    res = db.create_batch(size=20, notes="batch mode demo", **kwargs)
    b = res.get("batch")
    rows = res.get("urls") or []
    if not b:
        print("  tidak ada batch")
        continue
    root = [r for r in rows if not (r["path"] or "")]
    hosts = collections.Counter(r["host"] for r in rows)
    print(f"  batch#{b['id']}: {len(rows)} link, {len(hosts)} host unik, "
          f"{len(root)} domain-root / {len(rows)-len(root)} path")
    print(f"  maks per host: {max(hosts.values())}")
    for r in rows[:10]:
        kind = "ROOT" if not (r["path"] or "") else "path"
        print(f"    [{kind}] {r['canonical_key'][:52]:<52} | {(r.get('title') or '')[:30]}")
    db.mark_batch_status(int(b["id"]), "RELEASED")

print("\n(semua batch dilepas kembali, tidak ada yang terpakai)")
