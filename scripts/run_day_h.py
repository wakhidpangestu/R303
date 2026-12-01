"""Day-H (5 Dec 2026) Launch Controller for R303 OS v3.2.

Automates the pre-flight harvest, 3-pass verification lock, and batch partitioning
into 20-link files ready for submission.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from r303.db import VaultDB
from r303.engines.feed_harvester import run_feed_harvester
from r303.engines.goldmine_pivots import run_goldmine_pivots
from r303.engines.gov_edu_hunter import run_gov_edu_hunter
from r303.engines.mirror_expander import run_mirror_expander
from r303.engines.verifier import run_multipass_verification, run_verifier
from r303.submit_rules import MAX_LINKS_PER_POST, validate_batch
from r303.trustpositif import TrustPositifCache


def main() -> None:
    parser = argparse.ArgumentParser(description="R303 Day-H Launch Prep")
    parser.add_argument("--skip-harvest", action="store_true", help="Skip hunting, only verify and export batches")
    parser.add_argument("--batch-count", type=int, default=15, help="Number of 20-link batches to export (default: 15 = 300 links)")
    args = parser.parse_args()

    print("=" * 70)
    print(" R303 OS // v3.2 | DAY-H LAUNCH PREPARATION CONTROLLER")
    print("=" * 70)

    db = VaultDB()

    # 1. Sync TrustPositif blocklist cache
    print("\n[1/4] Syncing TrustPositif blocklist cache...")
    tp = TrustPositifCache()
    res_tp = tp.sync()
    print(f"  -> TrustPositif cache: {res_tp['count']} domains ({res_tp['status']})")

    # 2. Harvest if not skipped
    if not args.skip_harvest:
        print("\n[2/4] Running Wave Harvest (Feeds -> Gov/Edu -> Goldmines -> Verify)...")
        r_feeds = run_feed_harvester(db, limit=200)
        print(f"  - hunt-feeds: found={r_feeds['found']}, inserted={r_feeds['inserted']}")

        r_gov = run_gov_edu_hunter(db, limit=150)
        print(f"  - hunt-gov-edu: found={r_gov['found']}, inserted={r_gov['inserted']}")

        r_gold = run_goldmine_pivots(db, limit=250)
        print(f"  - hunt-goldmines: found={r_gold['found']}, inserted={r_gold['inserted']}")

        r_v1 = run_verifier(db, limit=300, use_stealth=False, use_ai=False)
        print(f"  - verify pass 1: verified={r_v1['verified']}, dead={r_v1['dead']}")

        r_mir = run_mirror_expander(db, limit=40)
        print(f"  - expand-mirrors: found={r_mir['found']}, inserted={r_mir['inserted']}")
    else:
        print("\n[2/4] Skipping harvest as requested (--skip-harvest).")

    # 3. 3-Pass Bug-Bounty Verification Lock
    print("\n[3/4] Running 3-Pass Deterministic Bug-Bounty Verification (verify-3x)...")
    r_3x = run_multipass_verification(db, limit=150, jitter_seconds=0.5, use_stealth=False, use_ai=False)
    print(
        f"  -> 3x Bounty Locked: {r_3x['bounty_locked_3x']} targets, "
        f"flaky={r_3x['flaky_transient']}, dead={r_3x['dead']}, rejected={r_3x['rejected']}"
    )

    # 4. Export Ready Batches
    print(f"\n[4/4] Exporting up to {args.batch_count} submission batches (max 20 links each)...")
    queue_dir = db.db_path.parent / "exports" / "autosubmit_queue"
    queue_dir.mkdir(parents=True, exist_ok=True)

    exported = 0
    for i in range(args.batch_count):
        batch_res = db.create_batch(size=MAX_LINKS_PER_POST, tier=1, notes=f"Day-H automatic batch #{i+1}")
        batch = batch_res.get("batch")
        urls = batch_res.get("urls")
        if not batch or not urls:
            print("  -> No more unbatched Tier 1 verified URLs available.")
            break
        batch_id = batch["id"]

        # Emit exactly one submission-ready line per accepted link: scheme included, no blanks.
        # validate_batch() is the same gate the live driver uses, so an export can never contain
        # something the form would reject (ports, credentials, IPs, >300 chars, duplicates, overflow).
        raw_links = [f"https://{u['canonical_key']}" for u in urls]
        links, violations = validate_batch(raw_links)
        for violation in violations:
            print(f"  !! dropped {violation.link} ({violation.reason})")
        if not links:
            print(f"  -> Batch #{batch_id} had no submission-safe links; skipping.")
            continue
        links = links[:MAX_LINKS_PER_POST]

        txt_path = queue_dir / f"batch_{batch_id:03d}_tier1.txt"
        json_path = queue_dir / f"batch_{batch_id:03d}_tier1.json"

        # One https://<canonical_key> per line, no leading blank line, no trailing blank line.
        txt_path.write_text("\n".join(links) + "\n", encoding="utf-8")
        json_path.write_text(
            json.dumps({"batch_id": batch_id, "size": len(links), "links": links}, indent=2),
            encoding="utf-8",
        )
        print(f"  -> Exported Batch #{batch_id} ({len(links)} links) -> {txt_path.name}")

        # Self-check: the file must be exactly what the form expects.
        written = txt_path.read_text(encoding="utf-8").splitlines()
        assert len(written) == len(links) <= MAX_LINKS_PER_POST, f"bad line count in {txt_path.name}"
        assert all(line.startswith("https://") for line in written), f"missing scheme in {txt_path.name}"
        assert all(line.strip() == line and line for line in written), f"blank/whitespace line in {txt_path.name}"
        exported += 1

    stats = db.get_stats()
    print("\n" + "=" * 70)
    print(f" LAUNCH PREP COMPLETE: {exported} batches exported ({exported * 20} links ready).")
    print(f" Vault Stats: Total={stats['total']}, Tier 1 Ready={stats['tier1_ready']}, 3x Locked={stats['bounty_locked_total']}")
    print(f" Files waiting in: {queue_dir}")
    print("=" * 70)


if __name__ == "__main__":
    main()
