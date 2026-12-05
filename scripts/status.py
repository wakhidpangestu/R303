"""One-glance status of a running R303 instance.

Called by STATUS.bat. Read-only: never starts, stops, or writes anything.
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8787"

BAR = "=" * 60


def line(label: str, value: object) -> None:
    print(f"  {label:<16}: {value}")


def main() -> int:
    print(f"\n{BAR}\n  STATUS R303\n{BAR}\n")

    try:
        import httpx
    except Exception:
        line("Pipeline", "TIDAK BISA CEK (httpx tidak ada)")
        return 1

    try:
        d = httpx.get(f"{BASE}/api/pipeline/status", timeout=8).json()
    except Exception as exc:
        line("Pipeline", "MATI / tidak merespons di port 8787")
        print(f"  ({type(exc).__name__})")
        print("\n  Nyalakan dengan: START.bat\n")
        return 1

    line("Pipeline", "JALAN" if d.get("running") else "BERHENTI")
    line("Uptime", f"{d.get('uptime_seconds', 0):,} detik "
                  f"({d.get('uptime_seconds', 0) / 60:.0f} menit)")
    line("Siklus", d.get("cycle"))
    line("Vault total", f"{d.get('vault_total', 0):,}")
    line("SIAP SUBMIT", f"{d.get('submit_ready', 0):,}")
    line("Terverifikasi", f"{d.get('targets_ready', 0):,}")

    stages = d.get("stages") or {}
    if stages:
        print()
        for name, st in stages.items():
            err = st.get("last_error") or ""
            print(f"  tahap {name:<14}: {st.get('inserted', 0):>7,} entri "
                  f"({st.get('runs', 0)} run{', ' + err if err else ''})")

    # Direct DB truth, so the numbers are not just what the process thinks.
    try:
        c = sqlite3.connect(ROOT / "data" / "r303.db")
        ready = c.execute(
            "select count(*) from urls where status='VERIFIED' and batch_id is null"
        ).fetchone()[0]
        total = c.execute("select count(*) from urls").fetchone()[0]
        c.close()
        print()
        line("DB: total", f"{total:,}")
        line("DB: siap submit", f"{ready:,}")
    except Exception as exc:
        print(f"\n  (DB tidak terbaca: {type(exc).__name__})")

    log = ROOT / "data" / "supervisor.log"
    if log.is_file():
        print(f"\n{BAR}\n  LOG SUPERVISOR (5 terakhir)\n{BAR}")
        try:
            lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
            for ln in lines[-5:]:
                print("  " + ln)
        except Exception:
            print("  (tidak terbaca)")
    else:
        print("\n  (belum ada log supervisor)")

    print(f"\n{BAR}")
    print("  Dashboard: http://127.0.0.1:8787")
    print(f"{BAR}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
