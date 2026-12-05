"""Comprehensive unit & integration tests for Hackathon 303 Wave 3A Track A automation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from r303.cli import app as root_cli_app
from r303.db import VaultDB
from r303.hackathon303.autopilot import (
    MAX_FREE_UPDATES,
    MAX_FULL_WEIGHT_SUBMISSIONS,
    MAX_SUBMISSIONS_CAP,
    SUBMISSION_COOLDOWN_SEC,
    AutopilotState,
    run_24h_orchestrator,
    run_deepen,
    run_lock_first,
    run_monitor_effects,
    run_preflight_checks,
)
from r303.hackathon303.dossier_builder import validate_submission
from r303.hackathon303.vault_pipeline import (
    expand_clusters_passively,
    extract_stage1_vault_roots,
    parse_asnmap_jsonl,
    parse_cdncheck_jsonl,
    parse_dnsx_jsonl,
    parse_tlsx_jsonl,
    run_vault_verification_pipeline,
)


def _populate_test_vault(db_path: Path) -> None:
    db = VaultDB(db_path)
    db.upsert_candidates([
        {"raw_url": "https://www.hero-slot88.com/promo", "source": "feeds", "category": "JUDOL", "heuristic_score": 96},
        {"raw_url": "https://mirror1-slot88.net/", "source": "mirror", "category": "JUDOL", "heuristic_score": 90},
        {"raw_url": "https://parked-slot.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 88},
        {"raw_url": "https://thin-body.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 84},
        {"raw_url": "https://cf-challenge.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 83},
        {"raw_url": "https://not-locked.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 99},
        {"raw_url": "https://slot88.pages.dev/", "source": "cloud_amp", "category": "JUDOL", "heuristic_score": 95},
        {"raw_url": "https://heylink.me/slot88", "source": "biolink", "category": "JUDOL", "heuristic_score": 95},
        {"raw_url": "https://linktr.ee/slot88", "source": "biolink", "category": "JUDOL", "heuristic_score": 95},
        {"raw_url": "https://dinas.go.id/assets/slot-gacor", "source": "gov_edu", "category": "DEFACEMENT_JUDOL", "heuristic_score": 91},
    ])
    for key in (
        "hero-slot88.com/promo",
        "mirror1-slot88.net",
        "parked-slot.xyz",
        "thin-body.xyz",
        "cf-challenge.xyz",
        "slot88.pages.dev",
        "heylink.me/slot88",
        "linktr.ee/slot88",
        "dinas.go.id/assets/slot-gacor",
    ):
        db.update_verification(
            key,
            status="VERIFIED",
            verify_grade="BOUNTY_LOCKED_3X",
            verify_passes=3,
            http_status=200,
            title="Slot Gacor",
            evidence_snippet="slot gacor deposit qris",
        )
    db.update_verification(
        "not-locked.xyz",
        status="VERIFIED",
        verify_grade="PASS_1_HTTP",
        verify_passes=1,
        http_status=200,
    )


def test_stage1_and_stage2_resumable_vault_verification_and_parsers(tmp_path: Path, monkeypatch: Any) -> None:
    db_path = tmp_path / "r303_test.db"
    _populate_test_vault(db_path)

    # Stage 1 strict read-only extraction
    st1 = extract_stage1_vault_roots(db_path=db_path, require_bounty_locked=True)
    seed_domains = {s["root_domain"] for s in st1["seeds"]}
    assert seed_domains == {
        "hero-slot88.com",
        "mirror1-slot88.net",
        "parked-slot.xyz",
        "thin-body.xyz",
        "cf-challenge.xyz",
    }
    assert "not-locked.xyz" not in seed_domains
    assert "pages.dev" not in seed_domains
    assert "heylink.me" not in seed_domains
    assert "linktr.ee" not in seed_domains
    assert st1["defacement_target_count"] == 1
    assert st1["defacement_targets"][0]["root_domain"] == "dinas.go.id"

    # Stage 2 mock HTTP transport (Protocol #3 raw HTML, parked, <1KB, JS challenge, redirect canonical)
    rich_padding = " " + ("slot gacor rtp live pragmatic play gates of olympus " * 30)
    calls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        calls.append(f"{host}{path}")
        if host == "hero-slot88.com" and path == "/":
            return httpx.Response(
                200,
                headers={"Server": "nginx"},
                text=(
                    "<html><head><title>HERO88 | Slot Gacor Maxwin</title>"
                    '<link rel="canonical" href="https://hero-slot88.com/" />'
                    '<script>gtag("config", "G-HERO8811"); window.__lc = {license: 1234567};</script>'
                    f"</head><body><h1>Slot Gacor Deposit QRIS</h1><a href='/deposit'>Deposit</a>"
                    f"<a href='/link-alternatif'>Link Alternatif</a>{rich_padding}</body></html>"
                ),
            )
        if host == "mirror1-slot88.net" and path == "/":
            return httpx.Response(301, headers={"Location": "https://hero-slot88.com/"})
        if host == "parked-slot.xyz" and path == "/":
            return httpx.Response(
                200,
                text="<html><head><title>Domain is for sale</title></head><body>Buy this domain on sedoparking / dan.com" + (" x" * 700) + "</body></html>",
            )
        if host == "thin-body.xyz" and path == "/":
            return httpx.Response(200, text="<html><head><title>Welcome</title></head><body>Hello world</body></html>")
        if host == "cf-challenge.xyz" and path == "/":
            return httpx.Response(
                200,
                text="<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing cf-browser-verification" + (" ." * 700) + "</body></html>",
            )
        return httpx.Response(404)

    monkeypatch.setattr("r303.hackathon303.root_verifier.validate_host", lambda host, resolve_dns=True: ["45.67.89.10"])
    out_json = tmp_path / "verified.json"
    transport = httpx.MockTransport(_handler)

    # First run with limit=2 (checkpointing)
    res1 = run_vault_verification_pipeline(
        db_path=db_path,
        limit=2,
        batch_size=1,
        concurrency=2,
        resume=True,
        out_path=out_json,
        resolve_dns=False,
        async_transport=transport,
    )
    assert res1["summary"]["total_processed"] == 2
    assert out_json.is_file()

    # Resume run with limit=5: previously processed 2 must NOT be re-probed!
    calls_before_resume = len(calls)
    res2 = run_vault_verification_pipeline(
        db_path=db_path,
        limit=5,
        batch_size=2,
        concurrency=3,
        resume=True,
        out_path=out_json,
        resolve_dns=False,
        async_transport=transport,
    )
    by_dom = {r["root_domain"]: r for r in res2["results"]}
    assert res2["summary"]["total_processed"] == 5
    assert by_dom["hero-slot88.com"]["is_live_200"] is True
    assert by_dom["hero-slot88.com"]["raw_html_judol_verified"] is True
    assert "lc:1234567" in by_dom["hero-slot88.com"]["livechat_ids"]
    assert by_dom["mirror1-slot88.net"]["final_canonical_root"] == "hero-slot88.com"
    assert by_dom["parked-slot.xyz"]["is_live_200"] is False
    assert by_dom["parked-slot.xyz"]["is_parked"] is True
    assert by_dom["thin-body.xyz"]["is_live_200"] is False
    assert by_dom["thin-body.xyz"]["parked_reason"] == "THIN_BODY_LT_1024B"
    assert by_dom["cf-challenge.xyz"]["is_live_200"] is False
    assert by_dom["cf-challenge.xyz"]["js_challenge_only"] is True
    assert len(calls) > calls_before_resume
    # Check first 2 domains from res1 were skipped on resume
    first_two = {r["root_domain"] for r in res1["results"]}
    resumed_calls = calls[calls_before_resume:]
    assert not any(c.split("/")[0] in first_two for c in resumed_calls)

    # Test Go binary JSONL parsers
    dnsx_parsed = parse_dnsx_jsonl([
        json.dumps({"host": "www.hero-slot88.com", "a": ["45.67.89.10"], "ns": ["ns1.host.net."], "status_code": "NOERROR", "cdn": False, "asn": {"as-number": "AS135472"}}),
    ])
    assert dnsx_parsed["hero-slot88.com"]["asn"] == "AS135472"
    assert dnsx_parsed["hero-slot88.com"]["a"] == ["45.67.89.10"]

    cdn_parsed = parse_cdncheck_jsonl([
        json.dumps({"ip": "104.16.1.2", "cdn": True, "cdn_name": "cloudflare"}),
        json.dumps({"ip": "45.67.89.10", "cdn": False}),
    ])
    assert cdn_parsed["104.16.1.2"]["is_cdn"] is True
    assert cdn_parsed["45.67.89.10"]["is_cdn"] is False

    asn_parsed = parse_asnmap_jsonl([
        json.dumps({"input": "45.67.89.10", "as_number": "135472", "as_name": "IDCloudHost"}),
    ])
    assert asn_parsed["45.67.89.10"]["asn"] == "AS135472"

    tls_parsed = parse_tlsx_jsonl([
        json.dumps({
            "host": "hero-slot88.com",
            "subject_cn": "hero-slot88.com",
            "issuer_cn": "R10",
            "issuer_org": ["Let's Encrypt"],
            "subject_an": ["hero-slot88.com", "mirror1-slot88.net", "mirror2-slot88.vip"],
            "fingerprint_hash": {"sha256": "abc123"},
        }),
        json.dumps({
            "host": "cf-shared.xyz",
            "subject_cn": "sni.cloudflaressl.com",
            "issuer_cn": "Cloudflare TLS Issuing ECC CA 3",
            "issuer_org": ["SSL Corporation"],
            "subject_an": ["sni.cloudflaressl.com", "*.cf-shared.xyz", "unrelated.pages.dev"],
            "fingerprint_hash": {"sha256": "shared_cf_fp"},
        }),
    ])
    assert tls_parsed["hero-slot88.com"]["cert_is_shared_cdn"] is False
    assert tls_parsed["hero-slot88.com"]["cert_sha256"] == "abc123"
    assert tls_parsed["cf-shared.xyz"]["cert_is_shared_cdn"] is True
    assert tls_parsed["cf-shared.xyz"]["tls_sans"] == []
    assert tls_parsed["cf-shared.xyz"]["cert_sha256"] == ""


def test_cluster_expansion_rejects_shared_cf_sans_and_weak_infra(tmp_path: Path) -> None:
    # Build 10-domain multi-class syndicate + 2 shared-CF unrelated sites + 2 weak-infra-only sites
    records: list[dict[str, Any]] = []
    ten_domains = [f"syndicate{i}-88.xyz" for i in range(10)]
    for idx, dom in enumerate(ten_domains):
        records.append({
            "root_domain": dom,
            "status": "VERIFIED",
            "verify_grade": "BOUNTY_LOCKED_3X",
            "is_live_200": True,
            "raw_html_judol_verified": True,
            "favicon_mmh3": "-554433221",
            "livechat_ids": ["lc:9988776"],
            "has_deposit_page": idx == 0,
            "has_link_alternatif": idx == 0,
            "link_alternatif_targets": ten_domains[1:4] if idx == 0 else [],
            "final_canonical_root": "syndicate0-88.xyz" if idx in (1, 2) else None,
        })

    # Add 2 unrelated Cloudflare Universal SSL sites + 2 weak-only NS/IP sites
    records.extend([
        {
            "root_domain": "unrelated-cf1.xyz",
            "status": "VERIFIED",
            "verify_grade": "BOUNTY_LOCKED_3X",
            "is_live_200": True,
            "raw_html_judol_verified": True,
        },
        {
            "root_domain": "unrelated-cf2.xyz",
            "status": "VERIFIED",
            "verify_grade": "BOUNTY_LOCKED_3X",
            "is_live_200": True,
            "raw_html_judol_verified": True,
        },
        {
            "root_domain": "weak-ip-1.xyz",
            "status": "VERIFIED",
            "verify_grade": "BOUNTY_LOCKED_3X",
            "is_live_200": True,
            "resolved_ips": ["45.67.89.99"],
            "nameservers": ["ns1.shared.net", "ns2.shared.net"],
        },
        {
            "root_domain": "weak-ip-2.xyz",
            "status": "VERIFIED",
            "verify_grade": "BOUNTY_LOCKED_3X",
            "is_live_200": True,
            "resolved_ips": ["45.67.89.99"],
            "nameservers": ["ns1.shared.net", "ns2.shared.net"],
        },
    ])

    def _mock_tlsx(hosts: list[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for h in hosts:
            if h.startswith("syndicate"):
                out[h] = {
                    "host": h,
                    "tls_sans": ten_domains,
                    "cert_sha256": "syndicate_dedicated_cert",
                    "cert_is_shared_cdn": False,
                }
            elif h.startswith("unrelated-cf"):
                # Must be rejected by shared CDN cert flag!
                out[h] = {
                    "host": h,
                    "tls_sans": [],
                    "cert_sha256": "",
                    "cert_is_shared_cdn": True,
                }
        return out

    expanded_out = tmp_path / "expanded.json"
    manifest = expand_clusters_passively(
        verified_records=records,
        out_path=expanded_out,
        use_tlsx=True,
        tlsx_fn=_mock_tlsx,
    )
    assert expanded_out.is_file()
    assert manifest["summary"]["total_clusters"] == 1
    assert manifest["summary"]["klaster_10_clusters"] == 1
    assert manifest["summary"]["weak_only_groups_rejected"] >= 1
    assert "unrelated-cf1.xyz" in manifest["singletons"]
    assert "weak-ip-1.xyz" in manifest["singletons"]

    top = manifest["clusters"][0]
    assert top["seed_domain"] == "syndicate0-88.xyz"
    assert top["domain_count"] == 10
    assert top["klaster_10_eligible"] is True
    assert "KLASTER_10" in top["eligible_klaster_items"]


def test_autopilot_cooldown_dedup_submit_v1_gate_5x_cap_and_dry_run(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    clusters_manifest = {
        "clusters": [
            {
                "cluster_id": "CL-001",
                "seed_domain": "alpha-slot88.xyz",
                "submission_eligible": True,
                "cluster_claim": ["alpha-slot88.xyz", "alpha-mirror.net"],
                "strong_signal_classes": ["content_tracker", "certificate"],
                "eligible_klaster_items": ["KLASTER_SIG2"],
                "slot_tier": "TOP_4_FULL_WEIGHT",
            },
            {
                "cluster_id": "CL-002",
                "seed_domain": "beta-togel99.xyz",
                "submission_eligible": True,
                "cluster_claim": ["beta-togel99.xyz", "beta-mirror.net"],
                "strong_signal_classes": ["content_tracker", "mirror_graph"],
                "eligible_klaster_items": ["KLASTER_SIG2"],
                "slot_tier": "TOP_4_FULL_WEIGHT",
            },
            {
                "cluster_id": "CL-003-OVERLAP",
                "seed_domain": "alpha-mirror.net",
                "submission_eligible": True,
                "cluster_claim": ["alpha-mirror.net", "alpha-slot88.xyz"],
                "strong_signal_classes": ["content_tracker", "certificate"],
                "eligible_klaster_items": ["KLASTER_SIG2"],
                "slot_tier": "TOP_4_FULL_WEIGHT",
            },
        ]
    }
    clusters_path = tmp_path / "expanded.json"
    clusters_path.write_text(json.dumps(clusters_manifest), encoding="utf-8")
    state_path = tmp_path / "autopilot_state.json"
    subs_dir = tmp_path / "subs"

    # 1. Enforce 300s cooldown when wait_cooldown=False (2nd cluster blocked!)
    fake_now = [1_700_000_000.0]
    res_no_wait = run_lock_first(
        clusters_json_path=clusters_path,
        submissions_dir=subs_dir,
        state_path=state_path,
        top=2,
        dry_run=True,
        wait_cooldown=False,
        mark_v1_submitted=False,
        clock_fn=lambda: fake_now[0],
    )
    assert res_no_wait["prepared_count"] == 1
    assert res_no_wait["skipped_count"] == 1
    assert "COOLDOWN_ACTIVE" in res_no_wait["skipped"][0]["reason"]
    assert res_no_wait["results"][0]["lampiran_c_valid"] is True

    # 2. Enforce sleep(300) when wait_cooldown=True & verify 1-per-cluster overlap dedup
    sleeps: list[float] = []

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        fake_now[0] += sec

    res_wait = run_lock_first(
        clusters_json_path=clusters_path,
        submissions_dir=subs_dir,
        state_path=state_path,
        top=3,
        dry_run=True,
        wait_cooldown=True,
        mark_v1_submitted=False,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep,
    )
    assert res_wait["prepared_count"] == 1  # CL-002 prepared; CL-001 & CL-003-OVERLAP skipped!
    assert sleeps and sleeps[0] == pytest.approx(float(SUBMISSION_COOLDOWN_SEC))
    skip_reasons = {s["cluster_id"]: s["reason"] for s in res_wait["skipped"]}
    assert skip_reasons["CL-001"] == "DUPLICATE_CLUSTER:CL-001"
    assert skip_reasons["CL-003-OVERLAP"].startswith("DUPLICATE_DOMAIN:") or skip_reasons["CL-003-OVERLAP"].startswith("CLUSTER_DOMAIN_OVERLAP:")

    # 3. Submit-v1-First gate: deepen must HOLD while v1_submitted=False
    deepen_held = run_deepen(state_path=state_path, dry_run=True)
    assert deepen_held["updated_count"] == 0
    assert deepen_held["held_count"] == 2
    assert all(h["reason"] == "SUBMIT_V1_FIRST_GATE" for h in deepen_held["held"])

    # 4. Mark v1 submitted for SUB-000001 and verify 5x Free Update counter cap
    st = AutopilotState(state_path)
    st.mark_v1_submitted("SUB-000001")

    for expected_idx in range(1, MAX_FREE_UPDATES + 1):
        d_res = run_deepen(state_path=state_path, dry_run=True)
        assert d_res["updated_count"] == 1
        assert d_res["updated"][0]["free_updates_used"] == expected_idx
        assert d_res["updated"][0]["abuse_kit_ready"] is True

    # 6th deepen attempt must be blocked at 5/5 Free Update cap
    d_capped = run_deepen(state_path=state_path, dry_run=True)
    assert d_capped["updated_count"] == 0
    assert any(
        h["submission_id"] == "SUB-000001" and h["reason"] == f"FREE_UPDATE_CAP_REACHED:{MAX_FREE_UPDATES}/{MAX_FREE_UPDATES}"
        for h in d_capped["held"]
    )

    # 5. CLI end-to-end --dry-run on fresh paths + monitor-effects
    cli_state = tmp_path / "cli_state.json"
    cli_subs = tmp_path / "cli_subs"
    runner = CliRunner()
    r_lock = runner.invoke(
        root_cli_app,
        [
            "h303",
            "autopilot",
            "--mode",
            "lock-first",
            "--clusters-json",
            str(clusters_path),
            "--submissions-dir",
            str(cli_subs),
            "--state-file",
            str(cli_state),
            "--top",
            "2",
            "--dry-run",
            "--no-screenshots",
            "--mark-v1-submitted",
        ],
    )
    assert r_lock.exit_code == 0, r_lock.output
    assert "Prepared: 2" in r_lock.output

    r_mon = runner.invoke(
        root_cli_app,
        [
            "h303",
            "autopilot",
            "--mode",
            "monitor-effects",
            "--state-file",
            str(cli_state),
            "--dry-run",
        ],
    )
    assert r_mon.exit_code == 0, r_mon.output
    assert "alpha-slot88.xyz" in r_mon.output

    # Verify generated claims.json & dossier.pdf pass Lampiran C validator
    sub1_dir = next(cli_subs.glob("SUB-000001_*"))
    val_rep = validate_submission(sub1_dir / "claims.json", sub1_dir / "dossier.pdf")
    assert val_rep.valid is True, val_rep.errors


def test_preflight_cli_and_no_secret_leak(tmp_path: Path, monkeypatch: Any) -> None:
    db_path = tmp_path / "pf.db"
    _populate_test_vault(db_path)
    secret_val = "netra_super_secret_should_never_leak_12345"
    monkeypatch.setenv("NETRA_API_KEY", secret_val)

    rep = run_preflight_checks(db_path=db_path)
    assert rep.db_exists is True
    assert rep.db_total_rows == 10
    assert rep.db_locked_3x_rows == 9
    assert rep.netra_api_key_set is True
    assert secret_val not in json.dumps(rep.to_dict())

    runner = CliRunner()
    res = runner.invoke(root_cli_app, ["h303", "preflight", "--db", str(db_path)])
    assert res.exit_code == 0, res.output
    assert "Hackathon 303 Pre-Flight Go/No-Go Checklist" in res.output
    assert "Go Binary Readiness (12 Tools)" in res.output
    assert secret_val not in res.output


def test_autopilot_overflow_beyond_60_unlimited_and_backward_compat(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    assert MAX_FULL_WEIGHT_SUBMISSIONS == 60
    assert MAX_SUBMISSIONS_CAP == 60

    state_path = tmp_path / "overflow_state.json"
    existing_subs = {
        f"SUB-{idx:06d}": {
            "submission_id": f"SUB-{idx:06d}",
            "seed_domain": f"prior{idx:03d}.xyz",
            "cluster_id": f"CL-PRIOR-{idx:03d}",
            "v1_submitted": True,
        }
        for idx in range(1, 61)
    }
    state_payload = {
        "cooldown_sec": SUBMISSION_COOLDOWN_SEC,
        "max_submissions_cap": 60,
        "last_submission_epoch": None,
        "last_submission_at_wib": "",
        "next_seq": 61,
        "submitted_domains": [f"prior{idx:03d}.xyz" for idx in range(1, 61)],
        "submitted_clusters": [f"CL-PRIOR-{idx:03d}" for idx in range(1, 61)],
        "submissions": existing_subs,
    }
    state_path.write_text(json.dumps(state_payload), encoding="utf-8")

    cand_61 = {
        "cluster_id": "CL-OVERFLOW-061",
        "seed_domain": "overflow61-slot.xyz",
        "submission_eligible": True,
        "cluster_claim": ["overflow61-slot.xyz", "overflow61-mirror.net"],
        "strong_signal_classes": ["content_tracker", "certificate"],
        "eligible_klaster_items": ["KLASTER_SIG2"],
        "slot_tier": "VAULT_OVERFLOW",
    }

    # 1. Backward-compatible default: 60/60 blocks when no override is passed
    st = AutopilotState(state_path)
    ok_default, reason_default = st.can_submit_cluster(cand_61, ignore_cooldown=True)
    assert ok_default is False
    assert reason_default == "SUBMISSION_CAP_REACHED:60/60"

    # 2. Explicit max_submissions=220 (0.5x overflow) and max_submissions=0 (unlimited) unlock #61+
    ok_220, reason_220 = st.can_submit_cluster(cand_61, ignore_cooldown=True, max_submissions=220)
    assert ok_220 is True
    assert reason_220 == "ELIGIBLE"

    ok_unlim, reason_unlim = st.can_submit_cluster(cand_61, ignore_cooldown=True, max_submissions=0)
    assert ok_unlim is True
    assert reason_unlim == "ELIGIBLE"

    # Constructor override also works and still enforces cap at 220
    st_220 = AutopilotState(state_path, max_submissions=220)
    assert st_220.can_submit_cluster(cand_61, ignore_cooldown=True) == (True, "ELIGIBLE")
    assert st_220.can_submit_cluster(cand_61, ignore_cooldown=True, max_submissions=60) == (
        False,
        "SUBMISSION_CAP_REACHED:60/60",
    )

    # 3. run_lock_first respects default cap=60, unlocks with max_submissions=220 and max_submissions=0
    clusters_path = tmp_path / "overflow_clusters.json"
    clusters_path.write_text(
        json.dumps({
            "clusters": [
                cand_61,
                {
                    "cluster_id": "CL-OVERFLOW-062",
                    "seed_domain": "overflow62-slot.xyz",
                    "submission_eligible": True,
                    "cluster_claim": ["overflow62-slot.xyz"],
                    "strong_signal_classes": ["content_tracker", "certificate"],
                    "eligible_klaster_items": ["KLASTER_SIG2"],
                    "slot_tier": "VAULT_OVERFLOW",
                },
            ]
        }),
        encoding="utf-8",
    )
    subs_dir = tmp_path / "overflow_subs"
    outbox_dir = tmp_path / "overflow_outbox"

    res_default = run_lock_first(
        clusters_json_path=clusters_path,
        submissions_dir=subs_dir,
        state_path=state_path,
        top=1,
        dry_run=True,
        wait_cooldown=False,
        enqueue=False,
    )
    assert res_default["prepared_count"] == 0
    assert res_default["skipped"][0]["reason"] == "SUBMISSION_CAP_REACHED:60/60"

    res_220 = run_lock_first(
        clusters_json_path=clusters_path,
        submissions_dir=subs_dir,
        state_path=state_path,
        top=1,
        dry_run=True,
        wait_cooldown=False,
        enqueue=True,
        outbox_root=outbox_dir,
        max_submissions=220,
    )
    assert res_220["prepared_count"] == 1
    assert res_220["results"][0]["submission_id"] == "SUB-000061"
    assert res_220["results"][0]["seed_domain"] == "overflow61-slot.xyz"

    res_unlim = run_lock_first(
        clusters_json_path=clusters_path,
        submissions_dir=subs_dir,
        state_path=state_path,
        top=2,
        dry_run=True,
        wait_cooldown=True,
        enqueue=True,
        outbox_root=outbox_dir,
        max_submissions=0,
    )
    assert res_unlim["prepared_count"] == 1
    assert res_unlim["results"][0]["submission_id"] == "SUB-000062"

    # 4. run_24h_orchestrator preserves max_submissions=220 and 0 (no clamp to 60)
    plan_220 = run_24h_orchestrator(
        priority_targets_path=tmp_path / "no_priority.json",
        expanded_clusters_path=clusters_path,
        submissions_dir=subs_dir,
        outbox_root=outbox_dir,
        state_path=state_path,
        max_submissions=220,
        dry_run=True,
    )
    assert plan_220["ok"] is True
    assert plan_220["max_submissions"] == 220

    plan_unlim = run_24h_orchestrator(
        priority_targets_path=tmp_path / "no_priority.json",
        expanded_clusters_path=clusters_path,
        submissions_dir=subs_dir,
        outbox_root=outbox_dir,
        state_path=state_path,
        max_submissions=0,
        dry_run=True,
    )
    assert plan_unlim["ok"] is True
    assert plan_unlim["max_submissions"] == 0

    # 5. CLI smoke tests for run-24h and autopilot --max-submissions 220 / 0
    runner = CliRunner()
    r_24h_220 = runner.invoke(
        root_cli_app,
        [
            "h303",
            "run-24h",
            "--dry-run",
            "--priority-json",
            str(tmp_path / "no_priority.json"),
            "--clusters-json",
            str(clusters_path),
            "--submissions-dir",
            str(tmp_path / "cli_24h_subs"),
            "--outbox",
            str(tmp_path / "cli_24h_outbox"),
            "--state-file",
            str(state_path),
            "--max-submissions",
            "220",
        ],
    )
    assert r_24h_220.exit_code == 0, r_24h_220.output
    assert "Max Submissions: 220" in r_24h_220.output

    r_24h_0 = runner.invoke(
        root_cli_app,
        [
            "h303",
            "run-24h",
            "--dry-run",
            "--priority-json",
            str(tmp_path / "no_priority.json"),
            "--clusters-json",
            str(clusters_path),
            "--submissions-dir",
            str(tmp_path / "cli_24h_subs_0"),
            "--outbox",
            str(tmp_path / "cli_24h_outbox_0"),
            "--state-file",
            str(state_path),
            "--max-submissions",
            "0",
        ],
    )
    assert r_24h_0.exit_code == 0, r_24h_0.output
    assert "Max Submissions: UNLIMITED (0)" in r_24h_0.output

    cli_state_60 = tmp_path / "cli_overflow_state.json"
    cli_state_60.write_text(json.dumps(state_payload), encoding="utf-8")
    r_ap_220 = runner.invoke(
        root_cli_app,
        [
            "h303",
            "autopilot",
            "--mode",
            "lock-first",
            "--clusters-json",
            str(clusters_path),
            "--submissions-dir",
            str(tmp_path / "cli_ap_subs"),
            "--state-file",
            str(cli_state_60),
            "--top",
            "1",
            "--dry-run",
            "--no-screenshots",
            "--no-enqueue",
            "--max-submissions",
            "220",
        ],
    )
    assert r_ap_220.exit_code == 0, r_ap_220.output
    assert "Prepared: 1" in r_ap_220.output


def test_zero_em_dash_in_track_a_files() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    owned = (
        repo_root / "r303" / "hackathon303" / "vault_pipeline.py",
        repo_root / "r303" / "hackathon303" / "autopilot.py",
        repo_root / "r303" / "hackathon303" / "root_verifier.py",
        repo_root / "r303" / "hackathon303" / "cluster_correlator.py",
        repo_root / "r303" / "hackathon303" / "cli.py",
        Path(__file__).resolve(),
    )
    for p in owned:
        text = p.read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Forbidden em-dash found in {p}"
