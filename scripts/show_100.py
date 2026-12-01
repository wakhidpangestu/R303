"""Print the final 100 verified links in a copy-paste form."""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from r303.quality import SHORTENER_HOSTS

data = json.loads(Path("scripts/_final_verified.json").read_text(encoding="utf-8"))
print(f"TOTAL: {len(data)} link\n")

print("=== DAFTAR LENGKAP ===")
for i, e in enumerate(data, 1):
    print(f"{i:3}. {e['url']}")

print("\n=== BATCH 20 LINK (siap tempel) ===")
for b in range(0, len(data), 20):
    chunk = data[b:b + 20]
    print(f"\n--- BATCH {b // 20 + 1} ({len(chunk)} link) ---")
    for e in chunk:
        print(e["url"])

hosts = [e["url"].split("://", 1)[1].split("/")[0].lower() for e in data]
print(f"\nhost unik: {len(set(hosts))} / {len(data)}")
no_shortener = all(
    h not in SHORTENER_HOSTS and not any(h.endswith("." + sh) for sh in SHORTENER_HOSTS)
    for h in hosts
)
print(f"tanpa shortener: {no_shortener}")
