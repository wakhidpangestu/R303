"""Unit tests for 33-brand trap audit, DeepSeek passive skills, Before/After takedown reports, OpSec proxy/metadata scrubbing, and run-24h dry-run."""

from __future__ import annotations

import json
from pathlib import Path

from PIL import Image
from pypdf import PdfReader
import pytest
from typer.testing import CliRunner

from r303.config import (
    mask_proxy_url,
    resolve_h303_http_proxy,
    resolve_h303_playwright_proxy,
    scrub_local_paths,
)
from r303.hackathon303.abuse_kit import EffectCheckResult, build_post_takedown_report
from r303.hackathon303.admin_trap_guard import (
    ADMIN_BROADCASTED_TRAP_BRANDS,
    check_cluster_for_admin_traps,
    is_admin_trap_domain,
    match_admin_trap_brands,
)
from r303.hackathon303.autopilot import (
    load_quality_first_queue,
    run_24h_orchestrator,
    run_lock_first,
    run_preflight_checks,
)
from r303.hackathon303.cli import app as h303_app
from r303.hackathon303.deepseek_skills import (
    DEEPSEEK_SKILL_RPM_CAP,
    DeepSeekSkillRouter,
    assert_passive_only_instruction,
    audit_three_zero_score_traps,
    load_deepseek_system_prompt,
)
from r303.hackathon303.dossier_builder import DEFAULT_AI_USED_ENTRY, build_dossier
from r303.hackathon303.evidence_collector import BaselineSnapshot, EvidenceBundle, now_wib_iso


# --------------------------------------------------------------------------- 1. 33-Brand Admin Trap Filter


def test_33_admin_trap_brands_matching_and_autopilot_exclusion(tmp_path: Path) -> None:
    assert len(ADMIN_BROADCASTED_TRAP_BRANDS) == 33

    # Case-insensitive & normalized hyphen/underscore matching
    assert "BET2SLOT" in match_admin_trap_brands("vip-bet2-slot88.com")
    assert "ROYALSLOT" in match_admin_trap_brands("Royal_Slot_Official.net")
    assert "Slotking69" in match_admin_trap_brands("slotking69gacor.xyz")
    assert match_admin_trap_brands("clean-obscure-cluster.com") == []

    hit, brands = is_admin_trap_domain("maha168vip.com")
    assert hit is True
    assert "MAHA168" in brands

    # Cluster with clean seed but colliding member domain must be flagged
    trap_cluster = {
        "cluster_id": "CL-clean-name",
        "seed_domain": "clean-front-site.com",
        "submission_eligible": True,
        "cluster_claim": ["clean-front-site.com", "alt-bola99-mirror.com"],
        "eligible_klaster_items": ["KLASTER_SIG1", "KLASTER_SIG2"],
    }
    clean_cluster = {
        "cluster_id": "CL-zero-collision",
        "seed_domain": "obscure-target-991.com",
        "submission_eligible": True,
        "cluster_claim": ["obscure-target-991.com", "obscure-target-992.com"],
        "eligible_klaster_items": ["KLASTER_SIG1", "KLASTER_SIG2"],
    }
    chk = check_cluster_for_admin_traps(trap_cluster)
    assert chk["is_trap"] is True
    assert "BOLA99" in chk["matched_brands"]

    # Autopilot excludes trap cluster by default, preserves clean cluster
    res_excl = run_lock_first(
        clusters_manifest={"clusters": [trap_cluster, clean_cluster]},
        submissions_dir=tmp_path / "subs_excl",
        state_path=tmp_path / "state_excl.json",
        top=5,
        dry_run=True,
        wait_cooldown=False,
        enqueue=False,
        exclude_admin_traps=True,
    )
    assert res_excl["prepared_count"] == 1
    assert res_excl["results"][0]["seed_domain"] == "obscure-target-991.com"
    assert any("ADMIN_TRAP_BRAND" in s["reason"] for s in res_excl["skipped"])

    # Explicit opt-out allows trap cluster if ever requested
    res_incl = run_lock_first(
        clusters_manifest={"clusters": [trap_cluster]},
        submissions_dir=tmp_path / "subs_incl",
        state_path=tmp_path / "state_incl.json",
        top=5,
        dry_run=True,
        wait_cooldown=False,
        enqueue=False,
        exclude_admin_traps=False,
    )
    assert res_incl["prepared_count"] == 1
    assert res_incl["results"][0]["seed_domain"] == "clean-front-site.com"


# --------------------------------------------------------------------------- 2. DeepSeek Skills Prompt & Rate-Limit Safety


def test_deepseek_skills_passive_guardrails_28rpm_and_three_trap_audit() -> None:
    prompt_txt = load_deepseek_system_prompt()
    assert "\u2014" not in prompt_txt
    assert "28 RPM" in prompt_txt
    assert "deepseek/deepseek-v4.1-flash:uncensored" in prompt_txt
    assert "PASSIVE OSINT" in prompt_txt.upper()

    # Clamps RPM safely <= 28.0 even if caller requests 60 RPM
    router = DeepSeekSkillRouter(api_key="", rpm_limit=60.0)
    assert router.rpm_limit == DEEPSEEK_SKILL_RPM_CAP == 28.0
    assert router.client.rate_limiter.rpm <= 28.0

    # Rejects active/offensive instructions
    for bad in ("run sqlmap against deposit form", "launch DDoS attack", "deface target homepage", "brute-force admin login"):
        with pytest.raises(ValueError, match="PASSIVE_POLICY_VIOLATION"):
            assert_passive_only_instruction(bad)
        with pytest.raises(ValueError, match="PASSIVE_POLICY_VIOLATION"):
            router.build_skill_messages("cluster_triage", "<html>ok</html>", task_instruction=bad)

    # Nonce isolation works cleanly for passive skill prompts
    msgs, nonce_tag = router.build_skill_messages(
        "payment_extraction",
        "<html><body>BCA 1234567890 a/n PT Contoh</body></html>",
        url="https://example-judol.test/",
        task_instruction="Extract public /deposit payment rails passively.",
    )
    assert nonce_tag.startswith("untrusted_page_data_")
    assert f"<{nonce_tag}>" in msgs[1]["content"]
    assert "\u2014" not in msgs[0]["content"]

    # Self-audit catches all 3 zero-score traps + fabricated ref_id
    bad_claims = {
        "ai_used": ["some-other-model"],
        "claims": [
            {"item_code": "EVID_BASIC", "evidence_page": 0},
            {"item_code": "ACT_TICKET", "evidence_page": 99, "ref_id": "TBD"},
        ],
    }
    bad_audit = audit_three_zero_score_traps(
        bad_claims,
        pdf_page_count=5,
        pdf_has_selectable_text=False,
    )
    assert bad_audit.passed is False
    assert bad_audit.ai_used_valid is False
    assert bad_audit.pdf_selectable_text_valid is False
    assert bad_audit.evidence_pages_valid is False
    assert bad_audit.no_fabricated_refs is False

    good_claims = {
        "ai_used": [DEFAULT_AI_USED_ENTRY],
        "claims": [
            {"item_code": "EVID_BASIC", "evidence_page": 1},
            {"item_code": "EVID_ACTIVE", "evidence_page": 1},
        ],
    }
    good_audit = audit_three_zero_score_traps(
        good_claims,
        pdf_page_texts=["Page 1 selectable evidence containing EVID_BASIC and EVID_ACTIVE details."],
    )
    assert good_audit.passed is True
    assert good_audit.score_capped == 2


# --------------------------------------------------------------------------- 3. Before/After Takedown Report & Submit-v1-First


def test_post_takedown_report_enforces_submit_v1_first_and_updates_score(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "SUB-000001_target-before-after.com"
    shot_dir = bundle_dir / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)
    before_img = shot_dir / "before_live.png"
    after_src = tmp_path / "after_input.png"
    Image.new("RGB", (800, 450), color=(20, 40, 80)).save(before_img, format="PNG")
    Image.new("RGB", (800, 450), color=(80, 20, 20)).save(after_src, format="PNG")

    ts = now_wib_iso()
    bundle = EvidenceBundle(
        seed_domain="target-before-after.com",
        root_domain="target-before-after.com",
        category_claim="judol",
        found_at=ts,
        captured_at_wib=ts,
        http_status=200,
        final_url="https://target-before-after.com/",
        page_title="Slot Gacor Test",
        dns_records={"A": ["93.184.216.34"]},
        cluster_id="CL-before-after",
        baseline=BaselineSnapshot(
            domain="target-before-after.com",
            dns_a=["93.184.216.34"],
            http_status=200,
            final_url="https://target-before-after.com/",
            is_active=True,
            captured_at_wib=ts,
        ),
        screenshots=[{
            "url": "https://target-before-after.com/",
            "label": "BEFORE | Live HTTP 200 OK",
            "raw_path": str(before_img),
            "bannered_path": str(before_img),
            "http_status": 200,
            "captured_at_wib": ts,
        }],
        before_evidence={
            "url": "https://target-before-after.com/",
            "label": "BEFORE | Live HTTP 200 OK",
            "raw_path": str(before_img),
            "bannered_path": str(before_img),
            "http_status": 200,
            "captured_at_wib": ts,
            "note": "HTTP 200 OK baseline before takedown.",
        },
        suggested_claims=["EVID_BASIC", "EVID_ACTIVE"],
    )
    (bundle_dir / "evidence.json").write_text(json.dumps(bundle.to_dict(), indent=2), encoding="utf-8")
    v1_res = build_dossier(
        bundle,
        bundle_dir,
        submission_id="SUB-000001",
        team="Tim R303",
        contact="lead@r303.test",
    )
    assert v1_res.score.capped_total == 2

    # Submit-v1-First Gate: MUST fail when v1_submitted=False
    with pytest.raises(ValueError, match="SUBMIT_V1_FIRST_VIOLATION"):
        build_post_takedown_report(
            bundle_dir,
            v1_submitted=False,
            rail="komdigi_trustpositif",
            ref_id="KMD-2026-99102",
            after_screenshot=after_src,
            dry_run=True,
        )

    # Succeeds once v1_submitted=True with real ref_id + AFTER screenshot + NXDOMAIN effect
    effect = EffectCheckResult(
        domain="target-before-after.com",
        checked_at_wib=now_wib_iso(),
        baseline_dns_a=["93.184.216.34"],
        current_dns_a=[],
        dns_nxdomain=True,
        baseline_http_status=200,
        current_http_status=None,
        http_5xx_detected=False,
        block_id_detected=False,
        block_reason="",
        recommended_act_claims=["ACT_NXDOMAIN"],
    )
    outbox_dir = tmp_path / "outbox"
    upd = build_post_takedown_report(
        bundle_dir,
        v1_submitted=True,
        rail="komdigi_trustpositif",
        ref_id="KMD-2026-99102",
        target="Komdigi Aduan Konten",
        after_screenshot=after_src,
        effect_result=effect,
        enqueue=True,
        outbox_root=outbox_dir,
        dry_run=True,
    )
    assert upd["valid"] is True, upd["validation_errors"]
    assert upd["seed_domain"] == "target-before-after.com"
    assert upd["new_score_capped"] > upd["previous_score_capped"]
    assert upd["score_improved"] is True
    assert upd["enqueued"] is True
    assert upd["outbox_entry"]["bucket"] == "updates"
    assert (bundle_dir / "screenshots" / "after_takedown.png").is_file()

    # Verify selectable PDF text includes Before vs After section & real ref_id
    reader = PdfReader(upd["pdf_path"])
    full_pdf_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Before vs After Verification" in full_pdf_text
    assert "KMD-2026-99102" in full_pdf_text
    assert "\u2014" not in full_pdf_text


# --------------------------------------------------------------------------- 4. OpSec Proxy Resolution & PDF Metadata Scrubbing


def test_opsec_proxy_resolution_and_pdf_metadata_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("H303_HTTP_PROXY", "socks5://user1:secretpass@127.0.0.1:1080")
    monkeypatch.delenv("H303_PLAYWRIGHT_PROXY", raising=False)
    monkeypatch.setenv("H303_SCRUB_METADATA", "true")

    http_p = resolve_h303_http_proxy()
    assert http_p == "socks5://user1:secretpass@127.0.0.1:1080"
    assert mask_proxy_url(http_p) == "socks5://****:****@127.0.0.1:1080"

    # Playwright falls back to H303_HTTP_PROXY when H303_PLAYWRIGHT_PROXY is unset
    pw_cfg = resolve_h303_playwright_proxy()
    assert pw_cfg == {"server": "socks5://127.0.0.1:1080", "username": "user1", "password": "secretpass"}

    # Explicit H303_PLAYWRIGHT_PROXY overrides fallback
    monkeypatch.setenv("H303_PLAYWRIGHT_PROXY", "http://127.0.0.1:8080")
    assert resolve_h303_playwright_proxy() == {"server": "http://127.0.0.1:8080"}

    # Invalid proxy scheme rejected
    with pytest.raises(ValueError, match="Invalid H303_HTTP_PROXY"):
        resolve_h303_http_proxy("ftp://127.0.0.1:21")

    # Local Windows and POSIX paths scrubbed cleanly
    fake_win_path = r"C:\Users\localtester99\orca\projects\secret\shot.png"
    assert "localtester99" not in scrub_local_paths(f"Saved at {fake_win_path}", force=True)
    assert "[REDACTED_LOCAL_PATH]" in scrub_local_paths(f"Saved at {fake_win_path}", force=True)
    home_str = str(Path.home())
    assert home_str not in scrub_local_paths(f"Path={home_str}\\data\\bundle", force=True)

    # PDF metadata & text layer scrub OS paths and set sanitized Author/Creator
    ts = now_wib_iso()
    bundle = EvidenceBundle(
        seed_domain="opsec-scrub.example",
        root_domain="opsec-scrub.example",
        category_claim="judol",
        found_at=ts,
        captured_at_wib=ts,
        http_status=200,
        final_url="https://opsec-scrub.example/",
        page_title=f"Leak test {home_str}\\private\\file.png",
        ai_summary_notes=f"Debug local path {fake_win_path}",
        suggested_claims=["EVID_BASIC", "EVID_ACTIVE"],
    )
    res = build_dossier(
        bundle,
        tmp_path / "opsec_bundle",
        submission_id="SUB-000099",
        team="Tim R303",
        contact="lead@r303.test",
    )
    reader = PdfReader(res.pdf_path)
    meta = reader.metadata or {}
    assert str(meta.get("/Author") or "") == "Hackathon 303 Research Team"
    assert str(meta.get("/Creator") or "") == "R303 Passive Evidence Pipeline"

    all_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "localtester99" not in all_text
    assert home_str not in all_text

    # Preflight non-blocking advisory checks proxy status cleanly
    monkeypatch.delenv("H303_HTTP_PROXY", raising=False)
    monkeypatch.delenv("H303_PLAYWRIGHT_PROXY", raising=False)
    pf = run_preflight_checks(db_path=tmp_path / "nonexistent.db")
    assert pf.http_proxy_configured is False
    assert any("VPN" in a or "WARP" in a for a in pf.opsec_advisories)


# --------------------------------------------------------------------------- 5. run-24h --dry-run Orchestration Plan


def test_run_24h_dry_run_quality_first_ordering_and_cli(tmp_path: Path) -> None:
    priority_file = tmp_path / "priority.json"
    expanded_file = tmp_path / "expanded.json"

    priority_payload = {
        "top_4_full_weight": [
            {"cluster_id": "CL-top1", "seed_domain": "alpha-clean-91.com", "capped_points": 20, "queue_slot": 1, "slot_tier": "TOP_4_FULL_WEIGHT"},
            {"cluster_id": "CL-trap-top", "seed_domain": "nusabet-vip.com", "capped_points": 20, "queue_slot": 2, "slot_tier": "TOP_4_FULL_WEIGHT"},
        ],
        "slots_5_to_60_half_weight": [
            {"cluster_id": "CL-slot5", "seed_domain": "beta-clean-92.net", "capped_points": 19, "queue_slot": 5, "slot_tier": "SLOTS_5_TO_60_HALF_WEIGHT"},
        ],
    }
    expanded_payload = {
        "clusters": [
            {"cluster_id": "CL-overflow1", "seed_domain": "gamma-overflow-93.org", "submission_eligible": True, "projected_score": 16, "domain_count": 4},
            {"cluster_id": "CL-overflow-trap", "seed_domain": "depoxito88.com", "submission_eligible": True, "projected_score": 18, "domain_count": 5},
        ]
    }
    priority_file.write_text(json.dumps(priority_payload), encoding="utf-8")
    expanded_file.write_text(json.dumps(expanded_payload), encoding="utf-8")

    q = load_quality_first_queue(
        priority_targets_path=priority_file,
        expanded_clusters_path=expanded_file,
        exclude_admin_traps=True,
    )
    assert [c["seed_domain"] for c in q["queue"]] == [
        "alpha-clean-91.com",
        "beta-clean-92.net",
        "gamma-overflow-93.org",
    ]
    assert q["excluded_admin_traps_count"] == 2

    plan = run_24h_orchestrator(
        priority_targets_path=priority_file,
        expanded_clusters_path=expanded_file,
        submissions_dir=tmp_path / "subs",
        outbox_root=tmp_path / "outbox",
        state_path=tmp_path / "state.json",
        max_hours=24.0,
        interval_sec=310,
        rpm_limit=45.0,  # clamped to 28.0
        quality_first=True,
        exclude_admin_traps=True,
        dry_run=True,
    )
    assert plan["ok"] is True
    assert plan["dry_run"] is True
    assert plan["rpm_limit"] == 28.0
    assert plan["interval_sec"] == 310
    assert plan["excluded_admin_traps_count"] == 2
    assert plan["sample_dry_run_validation"]["lampiran_c_valid"] is True
    assert plan["sample_dry_run_validation"]["self_audit_passed"] is True

    # CLI smoke test for `run-24h --dry-run`
    runner = CliRunner()
    cli_res = runner.invoke(
        h303_app,
        [
            "run-24h",
            "--dry-run",
            "--priority-json",
            str(priority_file),
            "--clusters-json",
            str(expanded_file),
            "--submissions-dir",
            str(tmp_path / "cli_subs"),
            "--outbox",
            str(tmp_path / "cli_outbox"),
            "--state-file",
            str(tmp_path / "cli_state.json"),
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert "DRY-RUN" in cli_res.output
    assert "alpha-clean-91.com" in cli_res.output
