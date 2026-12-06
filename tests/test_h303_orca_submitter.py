"""Comprehensive unit & integration tests for Orca Browser Sequential Auto-Submitter & Folder Outbox Queue."""

from __future__ import annotations

from datetime import timedelta
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
from PIL import Image
import pytest
from typer.testing import CliRunner

from r303.cli import app as root_cli_app
from r303.dashboard import create_app
from r303.db import VaultDB
from r303.hackathon303.abuse_kit import AbuseTracker
from r303.hackathon303.autopilot import AutopilotState
from r303.hackathon303.dossier_builder import build_dossier, resolve_playwright_headless
from r303.hackathon303.evidence_collector import EvidenceBundle, now_wib, now_wib_iso
from r303.hackathon303.netra_client import NETRA_ENDPOINT, NetraClient
from r303.hackathon303.orca_submitter import (
    DEFAULT_COOLDOWN_SEC,
    DEFAULT_MAX_PREVIEW_POLLS,
    DEFAULT_PORTAL_SUBMIT_URL,
    DEFAULT_POST_SUBMIT_CONFIRM_POLLS,
    DEFAULT_PREVIEW_POLL_SEC,
    MAX_FREE_UPDATES_PER_SUBMISSION,
    MIN_COOLDOWN_SEC,
    DuplicateSubmissionError,
    OrcaBrowserDriver,
    OrcaBrowserError,
    OrcaCLINotFoundError,
    OrcaQueueSubmitter,
    OutboxQueue,
    OutboxValidationError,
    UpdateCapExceededError,
    check_seed_domain_live,
    detect_exact_duplicate_saved,
    detect_portal_blocker,
    detect_portal_cooldown,
    detect_post_submit_confirmation,
    detect_preview_ignored_items,
    detect_preview_transient_error,
    detect_transient_gateway_error,
    enqueue_bundle,
    ensure_portal_page,
    extract_tab_page_id,
    inspect_submit_form,
    list_queue,
    resolve_live_refs,
    resolve_orca_cli,
    run_daemon,
    submit_next,
)


def _make_valid_bundle(
    base_dir: Path,
    *,
    seed_domain: str = "alpha-slot88.xyz",
    submission_id: str = "SUB-000001",
    cluster_id: str = "CL-0001",
    category: str = "judol",
    found_at: str | None = None,
) -> Path:
    out_dir = base_dir / f"{submission_id}_{seed_domain}"
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = found_at or now_wib_iso()
    shot = out_dir / "shot01.jpg"
    Image.new("RGB", (640, 360), color=(15, 23, 42)).save(shot, format="JPEG", quality=80)

    bundle = EvidenceBundle(
        seed_domain=seed_domain,
        root_domain=seed_domain,
        category_claim=category,
        found_at=ts,
        captured_at_wib=ts,
        final_url=f"https://{seed_domain}/",
        http_status=200,
        http_headers={"server": "nginx", "content-type": "text/html"},
        raw_html_sha256="a" * 64,
        dns_records={"A": ["45.67.89.10"], "NS": ["ns1.example-dns.net"]},
        cluster_id=cluster_id,
        cluster_signal_classes=["content_tracker", "certificate"],
        cluster_domains=[{"domain": f"mirror-{seed_domain}"}],
        screenshots=[
            {
                "label": "Screenshot 01 | Halaman Utama",
                "url": f"https://{seed_domain}/",
                "bannered_path": str(shot),
                "raw_sha256": "a" * 64,
            }
        ],
        suggested_claims=["EVID_BASIC", "EVID_ACTIVE", "EVID_KEYWORD", "KLASTER_SIG2"],
    )
    (out_dir / "evidence.json").write_text(
        json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    build_dossier(bundle, out_dir, submission_id=submission_id, team="Tim R303", contact="ketua@example.com")
    return out_dir


SAMPLE_SUBMIT_SNAPSHOT = """
@e1 textbox "Seed Domain" placeholder="contoh-slot123.xyz"
@e2 combobox "Kategori / Category Claim"
@e3 textbox "Waktu Temuan (found_at ISO-8601)"
@e4 input type="file" "Upload claims.json"
@e5 input type="file" "Upload Dossier PDF (bukti)"
@e6 button "Submit Laporan"
"""

SHIFTED_SUBMIT_SNAPSHOT = """
@e11 textbox "Seed Domain" placeholder="contoh-slot123.xyz"
@e12 combobox "Kategori / Category Claim"
@e13 textbox "Waktu Temuan (found_at ISO-8601)"
@e14 input type="file" "Upload claims.json"
@e15 input type="file" "Upload Dossier PDF (bukti)"
@e16 button "Submit Laporan"
"""


class _MockOrcaRecorder:
    def __init__(
        self,
        *,
        snapshot_text: str = SAMPLE_SUBMIT_SNAPSHOT,
        screenshot_file: Path | None = None,
        stale_once_on: str = "",
        refreshed_snapshot: str = SHIFTED_SUBMIT_SNAPSHOT,
    ) -> None:
        self.commands: list[list[str]] = []
        self.snapshot_text = snapshot_text
        self.screenshot_file = screenshot_file
        self.stale_once_on = stale_once_on
        self.refreshed_snapshot = refreshed_snapshot
        self._stale_triggered = False

    def __call__(self, cmd: list[str]) -> tuple[int, str, str]:
        self.commands.append(list(cmd))
        sub = cmd[1] if len(cmd) > 1 else ""
        if sub == "snapshot":
            text = self.refreshed_snapshot if self._stale_triggered else self.snapshot_text
            return 0, text, ""
        if sub == "screenshot":
            if self.screenshot_file is not None:
                return 0, str(self.screenshot_file) + "\n", ""
            return 0, "/tmp/orca_receipt.png\n", ""
        if sub == self.stale_once_on and not self._stale_triggered:
            self._stale_triggered = True
            return 1, json.dumps({"code": "browser_stale_ref", "error": "Element ref is stale"}), "browser_stale_ref"
        if sub == "click":
            return 0, json.dumps({"ok": True, "message": "Accepted receipt H303-998877"}), ""
        if sub in ("fill", "select", "upload", "goto", "wait"):
            return 0, json.dumps({"ok": True}), ""
        if sub == "tab" and len(cmd) > 2 and cmd[2] == "list":
            return 0, json.dumps([{"pageId": "page-abc", "active": True, "url": "https://portal.h303.example/submit"}]), ""
        if sub == "tab" and len(cmd) > 2 and cmd[2] == "create":
            return 0, json.dumps({"pageId": "page-new"}), ""
        return 0, json.dumps({"ok": True}), ""


def test_enqueue_validation_dedup_and_fifo_ordering(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    b1 = _make_valid_bundle(tmp_path / "src", seed_domain="alpha-slot88.xyz", submission_id="SUB-000001", cluster_id="CL-0001")
    b2 = _make_valid_bundle(tmp_path / "src", seed_domain="beta-togel99.xyz", submission_id="SUB-000002", cluster_id="CL-0002")

    e1 = enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    e2 = enqueue_bundle(b2, outbox_root=outbox, mode="v1")
    assert e1["queue_name"] == "001_alpha-slot88.xyz"
    assert e2["queue_name"] == "002_beta-togel99.xyz"

    q = list_queue(outbox)
    assert [x["queue_name"] for x in q["pending"]] == ["001_alpha-slot88.xyz", "002_beta-togel99.xyz"]
    assert q["submitted"] == []
    assert q["updates"] == []
    assert q["failed"] == []

    # Reject duplicate seed_domain
    b1_dup_dom = _make_valid_bundle(tmp_path / "src_dup1", seed_domain="alpha-slot88.xyz", submission_id="SUB-000003", cluster_id="CL-9999")
    with pytest.raises(DuplicateSubmissionError):
        enqueue_bundle(b1_dup_dom, outbox_root=outbox, mode="v1")

    # Reject duplicate cluster_id
    b1_dup_cl = _make_valid_bundle(tmp_path / "src_dup2", seed_domain="gamma-slot77.xyz", submission_id="SUB-000004", cluster_id="CL-0001")
    with pytest.raises(DuplicateSubmissionError):
        enqueue_bundle(b1_dup_cl, outbox_root=outbox, mode="v1")

    # Reject invalid Lampiran C bundle (missing Netra ai_used)
    bad_ai = _make_valid_bundle(tmp_path / "src_bad_ai", seed_domain="bad-ai.xyz", submission_id="SUB-000005", cluster_id="CL-0005")
    claims_p = bad_ai / "claims.json"
    c_obj = json.loads(claims_p.read_text(encoding="utf-8"))
    c_obj["ai_used"] = ["local-regex-only"]
    claims_p.write_text(json.dumps(c_obj), encoding="utf-8")
    with pytest.raises(OutboxValidationError):
        enqueue_bundle(bad_ai, outbox_root=outbox, mode="v1")

    # Reject stale found_at (> 24h)
    stale_ts = (now_wib() - timedelta(hours=26)).isoformat(timespec="seconds")
    bad_stale = _make_valid_bundle(
        tmp_path / "src_stale",
        seed_domain="stale-slot.xyz",
        submission_id="SUB-000006",
        cluster_id="CL-0006",
        found_at=stale_ts,
    )
    with pytest.raises(OutboxValidationError):
        enqueue_bundle(bad_stale, outbox_root=outbox, mode="v1")


def test_detect_portal_blocker_guards_captcha_turnstile_and_login() -> None:
    assert detect_portal_blocker(SAMPLE_SUBMIT_SNAPSHOT) is None

    for sample, expected_type in (
        ('@e1 checkbox "Verify you are human" [cf-turnstile]', "CAPTCHA"),
        ('@e1 iframe "reCAPTCHA challenge"', "CAPTCHA"),
        ('@e1 checkbox "hCaptcha I am not a robot"', "CAPTCHA"),
        ('Just a moment... Checking your browser (Cloudflare challenge)', "CAPTCHA"),
        ('@e1 textbox "Email"\n@e2 textbox "Password"\n@e3 button "Sign In"', "AUTH_LOGIN_REQUIRED"),
    ):
        blk = detect_portal_blocker(sample)
        assert blk is not None, f"Expected blocker for: {sample}"
        assert blk["blocked"] is True
        assert blk["blocker_type"] == expected_type


def test_inspect_submit_form_and_dynamic_ref_refresh(tmp_path: Path) -> None:
    profile_path = tmp_path / "h303_submit_profile.json"
    rec = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    driver = OrcaBrowserDriver(orca_bin="orca", runner=rec)

    res = inspect_submit_form(
        driver,
        "page-101",
        profile_path=profile_path,
        portal_url="https://portal.h303.example/submit",
    )
    assert res["ok"] is True
    assert res["blocked"] is False
    assert profile_path.is_file()

    fields = res["fields"]
    assert fields["seed_domain"]["ref"] == "@e1"
    assert fields["category_claim"]["ref"] == "@e2"
    assert fields["category_claim"]["action"] == "select"
    assert fields["found_at"]["ref"] == "@e3"
    assert fields["claims_file"]["ref"] == "@e4"
    assert fields["claims_file"]["action"] == "upload"
    assert fields["dossier_pdf"]["ref"] == "@e5"
    assert fields["dossier_pdf"]["action"] == "upload"
    assert fields["submit_button"]["ref"] == "@e6"
    assert fields["submit_button"]["action"] == "click"

    # Refresh live refs dynamically when portal re-renders with shifted @eN numbers
    saved_profile = json.loads(profile_path.read_text(encoding="utf-8"))
    refreshed = resolve_live_refs(saved_profile, SHIFTED_SUBMIT_SNAPSHOT)
    assert refreshed["seed_domain"]["ref"] == "@e11"
    assert refreshed["category_claim"]["ref"] == "@e12"
    assert refreshed["dossier_pdf"]["ref"] == "@e15"
    assert refreshed["submit_button"]["ref"] == "@e16"

    # Inspection aborts safely on CAPTCHA without overwriting profile
    blocker_rec = _MockOrcaRecorder(snapshot_text='@e1 checkbox "Verify you are human" turnstile')
    blocker_driver = OrcaBrowserDriver(orca_bin="orca", runner=blocker_rec)
    blocked_res = inspect_submit_form(blocker_driver, "page-101", profile_path=tmp_path / "blocked.json")
    assert blocked_res["ok"] is False
    assert blocked_res["blocked"] is True
    assert not (tmp_path / "blocked.json").exists()


def test_submit_next_dry_run_real_submit_stale_retry_and_blocker(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(tmp_path / "src", seed_domain="alpha-slot88.xyz", submission_id="SUB-000001", cluster_id="CL-0001")
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    fake_shot = tmp_path / "orca_shot.png"
    Image.new("RGB", (320, 180), color=(10, 40, 20)).save(fake_shot, format="PNG")

    # 1. Inspect once to save profile
    rec_inspect = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_inspect),
        "page-101",
        profile_path=profile_path,
        portal_url="https://portal.h303.example/submit",
    )

    # 2. Hard CAPTCHA blocker halts BEFORE any fill/upload/click and preserves pending bundle
    rec_cap = _MockOrcaRecorder(snapshot_text='@e1 checkbox "I am not a robot" recaptcha')
    cap_res = submit_next(
        "page-101",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_cap),
        dry_run=False,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert cap_res["ok"] is False
    assert cap_res["status"] == "human_action_required"
    assert cap_res["blocker"]["blocker_type"] == "CAPTCHA"
    assert not any(c[1] in ("fill", "select", "upload", "click") for c in rec_cap.commands)
    assert len(list_queue(outbox)["pending"]) == 1

    # 3. Dry-run executes fill/select/upload trace with ZERO Submit click, leaves queue intact
    rec_dry = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    dry_res = submit_next(
        "page-101",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_dry),
        dry_run=True,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert dry_res["ok"] is True
    assert dry_res["status"] == "dry_run_ready"
    assert dry_res["clicked_submit"] is False
    assert not any(c[1] == "click" for c in rec_dry.commands)
    assert any(a["field"] == "submit_button" and a.get("skipped_dry_run") is True for a in dry_res["planned_actions"])
    assert len(list_queue(outbox)["pending"]) == 1
    assert len(list_queue(outbox)["submitted"]) == 0

    # 4. Real submit with simulated browser_stale_ref on click -> auto-refreshes @e16 -> clicks -> screenshot -> receipt -> submitted/
    fake_now = [1_750_000_000.0]
    rec_real = _MockOrcaRecorder(
        snapshot_text=SAMPLE_SUBMIT_SNAPSHOT,
        screenshot_file=fake_shot,
        stale_once_on="click",
        refreshed_snapshot=SHIFTED_SUBMIT_SNAPSHOT,
    )
    real_res = submit_next(
        "page-101",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_real),
        dry_run=False,
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert real_res["ok"] is True
    assert real_res["status"] == "submitted"
    assert real_res["clicked_submit"] is True

    sub_cmds = [c[1] for c in rec_real.commands]
    assert "fill" in sub_cmds
    assert "select" in sub_cmds
    assert "upload" in sub_cmds
    assert sub_cmds.count("click") == 2  # first hit browser_stale_ref, second succeeded with refreshed @e16
    assert "screenshot" in sub_cmds
    click_cmds = [c for c in rec_real.commands if c[1] == "click"]
    assert "@e16" in click_cmds[-1]

    # Verify atomic move to submitted/ + receipt.json + autopilot state + Submit-v1-First abuse ledger unlocked
    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["submitted"]) == 1
    receipt_path = Path(real_res["receipt_path"])
    assert receipt_path.is_file()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["v1_submitted"] is True
    assert receipt["portal_submission_id"] == "H303-998877"
    assert receipt["page_id"] == "page-101"
    assert Path(receipt["receipt_screenshot"]).is_file()

    st = AutopilotState(state_path)
    assert st.data["submitted_count"] == 1
    assert st.data["last_submit_at"]
    assert st.data["submissions"]["SUB-000001"]["v1_submitted"] is True
    tracker = AbuseTracker(b1 / "abuse_ledger.json")
    assert tracker.data["v1_submitted"] is True


def test_cooldown_310s_enforced_for_v1_and_updates_cap_and_live_http_gate(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(tmp_path / "src", seed_domain="one-slot.xyz", submission_id="SUB-000001", cluster_id="CL-0001")
    b2 = _make_valid_bundle(tmp_path / "src", seed_domain="two-slot.xyz", submission_id="SUB-000002", cluster_id="CL-0002")
    b3_dead = _make_valid_bundle(tmp_path / "src", seed_domain="dead-slot.xyz", submission_id="SUB-000003", cluster_id="CL-0003")

    enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")
    enqueue_bundle(b3_dead, outbox_root=outbox, mode="v1")

    fake_now = [1_760_000_000.0]
    rec = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    driver = OrcaBrowserDriver(orca_bin="orca", runner=rec)
    inspect_submit_form(driver, "page-202", profile_path=profile_path)

    submitter = OrcaQueueSubmitter(
        driver,
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (False, "PARKED_OR_BLOCKED:sedo") if d == "dead-slot.xyz" else (True, f"LIVE_200:{d}"),
        cooldown_sec=DEFAULT_COOLDOWN_SEC,
    )

    # 1. First v1 succeeds
    r1 = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r1["status"] == "submitted"
    assert r1["seed_domain"] == "one-slot.xyz"

    # 2. Second v1 at t+100s MUST wait for remaining 210s cooldown
    fake_now[0] += 100.0
    r2_wait = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r2_wait["ok"] is False
    assert r2_wait["status"] == "cooldown_wait"
    assert r2_wait["remaining_sec"] == pytest.approx(210.0)

    # 3. Playbook p.10 & p.13: 5-minute (310s) cooldown applies to UPDATES too!
    enqueue_bundle(b1, outbox_root=outbox, mode="update", cluster_id="CL-0001")
    r_upd_wait = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r_upd_wait["ok"] is False
    assert r_upd_wait["status"] == "cooldown_wait"
    assert r_upd_wait["mode"] == "update"
    assert r_upd_wait["remaining_sec"] == pytest.approx(210.0)

    # Advance past 310s -> Update #1 succeeds AND resets cooldown!
    fake_now[0] += 215.0
    r_upd1 = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r_upd1["ok"] is True
    assert r_upd1["status"] == "submitted"
    assert r_upd1["mode"] == "update"

    # Immediately after Update #1, v1 (and next update) MUST wait full 310s cooldown!
    fake_now[0] += 50.0
    r_after_upd = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r_after_upd["ok"] is False
    assert r_after_upd["status"] == "cooldown_wait"
    assert r_after_upd["remaining_sec"] == pytest.approx(260.0)

    # Complete Updates #2..#5 with 315s spacing between each update
    for upd_idx in range(2, MAX_FREE_UPDATES_PER_SUBMISSION + 1):
        enqueue_bundle(b1, outbox_root=outbox, mode="update", cluster_id="CL-0001")
        fake_now[0] += 315.0
        r_upd = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
        assert r_upd["ok"] is True, f"Update #{upd_idx} failed: {r_upd}"
        assert r_upd["status"] == "submitted"
        assert r_upd["mode"] == "update"

    # 4. 6th free update MUST be blocked by enqueue_bundle AND by submit_next!
    with pytest.raises(UpdateCapExceededError):
        enqueue_bundle(b1, outbox_root=outbox, mode="update", cluster_id="CL-0001")

    # Simulate direct drop of a 6th update bundle into updates/ -> submit_next blocks and moves to failed/
    manual_upd = outbox / "updates" / "099_one-slot.xyz"
    manual_upd.mkdir(parents=True, exist_ok=True)
    for fname in ("claims.json", "dossier.pdf"):
        (manual_upd / fname).write_bytes((b1 / fname).read_bytes())
    (manual_upd / "queue_meta.json").write_text(
        json.dumps({"submission_id": "SUB-000001", "seed_domain": "one-slot.xyz", "mode": "update"}),
        encoding="utf-8",
    )
    r_upd6 = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r_upd6["ok"] is False
    assert r_upd6["status"] == "update_cap_reached"
    assert len(list_queue(outbox)["updates"]) == 0
    assert len(list_queue(outbox)["failed"]) == 1

    # 5. Advance clock past 310s -> second v1 succeeds; third dead/parked v1 rejected & moved to failed/
    fake_now[0] += 315.0
    r2_ok = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r2_ok["status"] == "submitted"
    assert r2_ok["seed_domain"] == "two-slot.xyz"

    fake_now[0] += 315.0
    r3_dead = submitter.submit_next("page-202", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r3_dead["ok"] is False
    assert r3_dead["status"] == "target_not_live"
    assert len(list_queue(outbox)["failed"]) == 2


def test_daemon_sequential_loop_and_orca_cli_resolution(tmp_path: Path, monkeypatch: Any) -> None:
    # Missing Orca CLI raises explicit OrcaCLINotFoundError (never silently guesses)
    monkeypatch.setenv("ORCA_CLI_COMMAND", str(tmp_path / "definitely_missing_orca_bin.exe"))
    with pytest.raises(OrcaCLINotFoundError):
        resolve_orca_cli()
    monkeypatch.delenv("ORCA_CLI_COMMAND", raising=False)

    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "profile.json"
    state_path = tmp_path / "state.json"

    b1 = _make_valid_bundle(tmp_path / "src", seed_domain="daemon-one.xyz", submission_id="SUB-000001", cluster_id="CL-D1")
    b2 = _make_valid_bundle(tmp_path / "src", seed_domain="daemon-two.xyz", submission_id="SUB-000002", cluster_id="CL-D2")
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")

    fake_now = [1_770_000_000.0]
    sleeps: list[float] = []

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        fake_now[0] += sec

    rec = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    driver = OrcaBrowserDriver(orca_bin="orca", runner=rec)
    inspect_submit_form(driver, "page-d", profile_path=profile_path)

    summary = run_daemon(
        "page-d",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=driver,
        interval_sec=310,
        max_submissions=60,
        max_cycles=4,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert summary["ok"] is True
    assert summary["submitted_v1"] == 2
    assert any(s >= 309.0 for s in sleeps)
    assert len(list_queue(outbox)["submitted"]) == 2


def test_cli_autopilot_enqueue_queue_status_and_dashboard_queue_api(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    clusters_path = tmp_path / "expanded.json"
    clusters_path.write_text(
        json.dumps({
            "clusters": [
                {
                    "cluster_id": "CL-CLI-1",
                    "seed_domain": "cli-alpha88.xyz",
                    "submission_eligible": True,
                    "cluster_claim": ["cli-alpha88.xyz", "cli-alpha-m1.net"],
                    "strong_signal_classes": ["content_tracker", "certificate"],
                    "eligible_klaster_items": ["KLASTER_SIG2"],
                    "slot_tier": "TOP_4_FULL_WEIGHT",
                },
                {
                    "cluster_id": "CL-CLI-2",
                    "seed_domain": "cli-beta99.xyz",
                    "submission_eligible": True,
                    "cluster_claim": ["cli-beta99.xyz", "cli-beta-m1.net"],
                    "strong_signal_classes": ["content_tracker", "mirror_graph"],
                    "eligible_klaster_items": ["KLASTER_SIG2"],
                    "slot_tier": "TOP_4_FULL_WEIGHT",
                },
            ]
        }),
        encoding="utf-8",
    )

    subs_dir = tmp_path / "h303_submissions"
    state_file = tmp_path / "h303_autopilot_state.json"
    outbox_dir = tmp_path / "h303_outbox"

    runner = CliRunner()
    res_ap = runner.invoke(
        root_cli_app,
        [
            "h303",
            "autopilot",
            "--mode",
            "lock-first",
            "--clusters-json",
            str(clusters_path),
            "--submissions-dir",
            str(subs_dir),
            "--state-file",
            str(state_file),
            "--outbox",
            str(outbox_dir),
            "--top",
            "2",
            "--dry-run",
            "--no-screenshots",
            "--enqueue",
        ],
    )
    assert res_ap.exit_code == 0, res_ap.output
    assert "Prepared: 2" in res_ap.output
    assert "Enqueued: 2" in res_ap.output

    res_qs = runner.invoke(root_cli_app, ["h303", "queue-status", "--outbox", str(outbox_dir)])
    assert res_qs.exit_code == 0, res_qs.output
    assert "cli-alpha88.xyz" in res_qs.output
    assert "cli-beta99.xyz" in res_qs.output
    assert "Pending (v1): 2" in res_qs.output

    # Verify Dashboard /api/h303/queue and /api/h303/overview surface outbox counts cleanly
    db = VaultDB(tmp_path / "r303.db")
    app = create_app(db=db)
    client = TestClient(app)

    r_q = client.get("/api/h303/queue")
    assert r_q.status_code == 200
    q_json = r_q.json()
    assert q_json["ok"] is True
    assert q_json["has_data"] is True
    assert q_json["counts"]["pending"] == 2

    r_ov = client.get("/api/h303/overview")
    assert r_ov.status_code == 200
    assert r_ov.json()["outbox_queue"]["pending"] == 2


def test_zero_em_dash_in_orca_submitter_files() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    files = (
        repo_root / "r303" / "hackathon303" / "orca_submitter.py",
        repo_root / "r303" / "hackathon303" / "cli.py",
        repo_root / "r303" / "hackathon303" / "autopilot.py",
        repo_root / "r303" / "hackathon303" / "__init__.py",
        repo_root / "r303" / "dashboard.py",
        repo_root / "r303" / "static" / "h303_panel.js",
        repo_root / "README.md",
        repo_root / "docs" / "HACKATHON_303_STRATEGY.md",
        Path(__file__).resolve(),
    )
    for p in files:
        txt = p.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Forbidden em-dash found in {p}"


IMPHNEN_LOCKED_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit dibuka dalam, Hackathon Berantas Web Ilegal di Indo - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e5]
- region "Submit dibuka dalam" [ref=e6]
  - heading "Submit dibuka dalam" [level=1, ref=e13]
  - radio "Satu link" [checked=true, ref=e23]
  - radio "Banyak sekaligus" [checked=false, ref=e24]
  - textbox "Link atau domain" [disabled, ref=e25]
  - textbox "Catatan (opsional) 0/140" [disabled, ref=e20]
  - button "Tambah bukti" [expanded=false, disabled, ref=e26]
  - button "Submit entri" [disabled, ref=e21]
"""

IMPHNEN_UNLOCKED_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit entri - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e5]
- region "Submit entri" [ref=e6]
  - radio "Satu link" [checked=true, ref=e23]
  - radio "Banyak sekaligus" [checked=false, ref=e24]
  - textbox "Link atau domain" [ref=e25]
  - textbox "Catatan (opsional) 0/140" [ref=e20]
  - button "Tambah bukti" [expanded=false, ref=e26]
  - button "Submit entri" [ref=e21]
"""


def test_real_imphnen_portal_snapshot_locked_and_unlocked(tmp_path: Path) -> None:
    profile_path = tmp_path / "h303_submit_profile.json"
    outbox = tmp_path / "h303_outbox"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(tmp_path / "src", seed_domain="real-portal88.xyz", submission_id="SUB-000010", cluster_id="CL-REAL-1")
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    # 1. Pre-00:00 WIB locked snapshot maps all 6 real controls and detects form_locked cleanly
    rec_locked = _MockOrcaRecorder(snapshot_text=IMPHNEN_LOCKED_SNAPSHOT)
    driver_locked = OrcaBrowserDriver(orca_bin="orca", runner=rec_locked)
    insp = inspect_submit_form(driver_locked, "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3", profile_path=profile_path)
    assert insp["ok"] is True
    assert insp["form_locked"] is True
    assert insp["portal_url"] == DEFAULT_PORTAL_SUBMIT_URL
    fields = insp["fields"]
    assert fields["mode_single"]["ref"] == "@e23"
    assert fields["mode_single"]["checked"] is True
    assert fields["mode_bulk"]["ref"] == "@e24"
    assert fields["seed_domain"]["ref"] == "@e25"
    assert fields["seed_domain"]["disabled"] is True
    assert fields["notes"]["ref"] == "@e20"
    assert fields["add_evidence_button"]["ref"] == "@e26"
    assert fields["submit_button"]["ref"] == "@e21"
    assert fields["submit_button"]["role"] == "button"
    assert fields["submit_button"]["disabled"] is True

    # 2. Attempting submit_next on locked form halts safely with form_locked and preserves pending queue
    locked_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=driver_locked,
        dry_run=True,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert locked_res["ok"] is False
    assert locked_res["status"] == "form_locked"
    assert len(list_queue(outbox)["pending"]) == 1

    # 3. Unlocked portal snapshot dry-run fills seed_domain + <=140-char notes and skips submit click
    rec_open = _MockOrcaRecorder(snapshot_text=IMPHNEN_UNLOCKED_SNAPSHOT)
    driver_open = OrcaBrowserDriver(orca_bin="orca", runner=rec_open)
    open_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=driver_open,
        dry_run=True,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert open_res["ok"] is True
    assert open_res["status"] == "dry_run_ready"
    assert open_res["clicked_submit"] is False
    fill_cmds = [c for c in rec_open.commands if c[1] == "fill"]
    assert len(fill_cmds) == 2
    assert "@e25" in fill_cmds[0] and "real-portal88.xyz" in fill_cmds[0]
    assert "@e20" in fill_cmds[1]
    note_val = fill_cmds[1][fill_cmds[1].index("--value") + 1]
    assert len(note_val) <= 140
    assert "\u2014" not in note_val


def test_orca_envelope_tab_resolution_auto_open_and_browser_config(tmp_path: Path, monkeypatch: Any) -> None:
    # 1. Verify real Orca JSON envelope unwrapping and browserPageId extraction (never JSON-RPC id)
    envelope_tabs = {
        "id": "rpc-req-999",
        "ok": True,
        "result": {
            "tabs": [
                {
                    "browserPageId": "tab-unloaded",
                    "url": DEFAULT_PORTAL_SUBMIT_URL,
                    "active": False,
                    "loaded": False,
                },
                {
                    "browserPageId": "tab-live-loaded",
                    "url": DEFAULT_PORTAL_SUBMIT_URL,
                    "active": True,
                    "loaded": True,
                },
            ]
        },
    }
    created_envelope = {
        "id": "rpc-create-777",
        "ok": True,
        "result": {"browserPageId": "tab-created-visible", "url": DEFAULT_PORTAL_SUBMIT_URL},
    }
    assert extract_tab_page_id(created_envelope) == "tab-created-visible"

    monkeypatch.delenv("H303_ORCA_PAGE_ID", raising=False)

    def _runner_existing(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1:3] == ["tab", "list"]:
            return 0, json.dumps(envelope_tabs), ""
        return 0, json.dumps({"ok": True}), ""

    driver_existing = OrcaBrowserDriver(orca_bin="orca", runner=_runner_existing)
    page_id, src = ensure_portal_page(driver_existing, portal_url=DEFAULT_PORTAL_SUBMIT_URL)
    assert page_id == "tab-live-loaded"
    assert src == "existing_portal_tab"

    # 2. When no matching tab is open, ensure_portal_page opens a visible tab with --focus
    seen_create_cmds: list[list[str]] = []

    def _runner_missing(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1:3] == ["tab", "list"]:
            return 0, json.dumps({"id": "rpc-1", "ok": True, "result": {"tabs": []}}), ""
        if cmd[1:3] == ["tab", "create"]:
            seen_create_cmds.append(list(cmd))
            return 0, json.dumps(created_envelope), ""
        return 0, json.dumps({"ok": True}), ""

    driver_missing = OrcaBrowserDriver(orca_bin="orca", runner=_runner_missing)
    created_id, src2 = ensure_portal_page(driver_missing, portal_url=DEFAULT_PORTAL_SUBMIT_URL, open_if_missing=True, focus=True)
    assert created_id == "tab-created-visible"
    assert src2 == "created_portal_tab"
    assert seen_create_cmds and "--focus" in seen_create_cmds[0]

    # 3. Verify H303_HEADLESS env resolution + explicit override
    monkeypatch.setenv("H303_HEADLESS", "false")
    assert resolve_playwright_headless() is False
    assert resolve_playwright_headless(True) is True
    monkeypatch.setenv("H303_HEADLESS", "true")
    assert resolve_playwright_headless() is True
    assert resolve_playwright_headless(False) is False

    # 4. Verify NetraClient normalizes both official Netra hosts to /v1
    nc_new = NetraClient(api_key="", base_url="https://api.netraruntime.com")
    assert nc_new.base_url == NETRA_ENDPOINT == "https://api.netraruntime.com/v1"
    nc_legacy = NetraClient(api_key="", base_url="https://api.netra.sh")
    assert nc_legacy.base_url == "https://api.netra.sh/v1"


PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e2]
- link "Kirim submission" [ref=e3]
- heading "Submit: 1 seed domain, claims.json, dan PDF dossier" [level=1, ref=e4]
- button "contoh-claims.json" [ref=e5]
- button "contoh-submission.pdf" [ref=e6]
- tab "Pilih file" [ref=e7]
- tab "Tempel isi" [ref=e8]
- button "Pilih claims.json" [ref=e9]
- button "Pilih dossier PDF" [ref=e10]
- button "Kirim submission" [disabled, ref=e11]
"""

PLAYBOOK_PREVIEW_NEW_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e2]
- link "Kirim submission" [ref=e3]
- button "contoh-claims.json" [ref=e5]
- button "contoh-submission.pdf" [ref=e6]
- tab "Pilih file" [ref=e7]
- tab "Tempel isi" [ref=e8]
- button "Pilih claims.json" [ref=e9]
- button "Pilih dossier PDF" [ref=e10]
- region "Submission baru: playbook-live88.xyz, 4 item, perkiraan 6 poin sementara" [ref=e20]
- button "Kirim submission baru" [ref=e25]
"""

PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e2]
- link "Kirim submission" [ref=e3]
- button "Pilih claims.json" [ref=e9]
- button "Pilih dossier PDF" [ref=e10]
- region "Update ke-1 dari 5 untuk playbook-live88.xyz: setelah ini sisa 4 update" [ref=e30]
- button "Kirim update ke-1 dari 5" [ref=e35]
"""

PLAYBOOK_PREVIEW_IGNORED_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Pilih claims.json" [ref=e9]
- button "Pilih dossier PDF" [ref=e10]
- region "Diabaikan (1 item)" [ref=e40]
  - ACT_TICKET: ref_id kosong atau tidak valid
- button "Kirim submission baru" [ref=e45]
"""

PLAYBOOK_COOLDOWN_BANNER_SNAPSHOT = """
page: 78a2c544-d5c9-4c4e-bc45-469a13c7f4e3
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submit berikutnya, baru atau update, bisa dikirim dalam 04:54. Pilih file dan tombol kirim dikunci sampai jeda selesai." [ref=e50]
- button "Pilih claims.json" [disabled, ref=e9]
- button "Pilih dossier PDF" [disabled, ref=e10]
- button "Kirim submission" [disabled, ref=e11]
"""


def test_playbook_dual_upload_ui_diabaikan_guard_and_cooldown_banner(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="playbook-live88.xyz",
        submission_id="SUB-000303",
        cluster_id="CL-PB-1",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    # 1. Inspect Playbook empty dual-upload UI: ignores contoh-* templates, maps upload pickers, NOT falsely form_locked!
    rec_insp = _MockOrcaRecorder(snapshot_text=PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT)
    insp = inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        profile_path=profile_path,
    )
    assert insp["ok"] is True
    assert insp["ui_mode"] == "dual_upload"
    assert insp["form_locked"] is False
    assert insp["fields"]["claims_file"]["ref"] == "@e9"
    assert insp["fields"]["claims_file"]["action"] == "upload"
    assert insp["fields"]["dossier_pdf"]["ref"] == "@e10"
    assert insp["fields"]["dossier_pdf"]["action"] == "upload"
    assert insp["fields"]["claims_paste_tab"]["ref"] == "@e8"
    assert insp["fields"]["submit_button"]["ref"] == "@e11"

    # 2. Yellow cooldown banner parser extracts exact 04:54 -> 294 seconds and halts with cooldown_wait
    cd = detect_portal_cooldown(PLAYBOOK_COOLDOWN_BANNER_SNAPSHOT)
    assert cd is not None
    assert cd["remaining_sec"] == 294
    assert cd["countdown_text"] == "04:54"

    rec_cd = _MockOrcaRecorder(snapshot_text=PLAYBOOK_COOLDOWN_BANNER_SNAPSHOT)
    cd_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_cd),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert cd_res["ok"] is False
    assert cd_res["status"] == "cooldown_wait"
    assert cd_res["cooldown_source"] == "portal_banner"
    assert cd_res["remaining_sec"] == pytest.approx(294.0)
    assert not any(c[1] in ("upload", "click") for c in rec_cd.commands)

    # 3. Preview 'Diabaikan' guard aborts BEFORE clicking Submit and preserves pending bundle
    assert detect_preview_ignored_items(PLAYBOOK_PREVIEW_NEW_SNAPSHOT) is None
    ign = detect_preview_ignored_items(PLAYBOOK_PREVIEW_IGNORED_SNAPSHOT)
    assert ign is not None
    assert "ACT_TICKET" in ign["summary"]

    snaps_ignored = [PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT, PLAYBOOK_PREVIEW_IGNORED_SNAPSHOT]
    cmds_ignored: list[list[str]] = []

    def _runner_ignored(cmd: list[str]) -> tuple[int, str, str]:
        cmds_ignored.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps_ignored.pop(0) if snaps_ignored else PLAYBOOK_PREVIEW_IGNORED_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    ign_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_ignored),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert ign_res["ok"] is False
    assert ign_res["status"] == "preview_has_ignored_items"
    assert ign_res["clicked_submit"] is False
    assert "ACT_TICKET" in ign_res["ignored_warning"]["summary"]
    assert not any(c[1] == "click" for c in cmds_ignored)
    assert len(list_queue(outbox)["pending"]) == 1

    # 4. Clean Playbook v1 flow: uploads BOTH claims.json & dossier.pdf, re-snapshots, clicks active "Kirim submission baru" (@e25)
    fake_now = [1_780_000_000.0]
    snaps_new = [PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT, PLAYBOOK_PREVIEW_NEW_SNAPSHOT]
    cmds_new: list[list[str]] = []

    def _runner_new(cmd: list[str]) -> tuple[int, str, str]:
        cmds_new.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps_new.pop(0) if snaps_new else PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True, "message": "Submission masuk"}), ""

    v1_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_new),
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert v1_res["ok"] is True
    assert v1_res["status"] == "submitted"
    upload_cmds_v1 = [c for c in cmds_new if c[1] == "upload"]
    assert len(upload_cmds_v1) == 2
    assert any("claims.json" in " ".join(c) for c in upload_cmds_v1)
    assert any("dossier.pdf" in " ".join(c) for c in upload_cmds_v1)
    click_cmds_v1 = [c for c in cmds_new if c[1] == "click"]
    assert len(click_cmds_v1) == 1
    assert "@e25" in click_cmds_v1[0]

    # 5. Clean Playbook Update flow: enforces 310s cooldown, uploads BOTH files again, clicks "Kirim update ke-1 dari 5" (@e35)
    enqueue_bundle(b1, outbox_root=outbox, mode="update", cluster_id="CL-PB-1")
    fake_now[0] += 315.0
    snaps_upd = [PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT, PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT]
    cmds_upd: list[list[str]] = []

    def _runner_upd(cmd: list[str]) -> tuple[int, str, str]:
        cmds_upd.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps_upd.pop(0) if snaps_upd else PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT, ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True, "message": "Update masuk"}), ""

    upd_res = submit_next(
        "78a2c544-d5c9-4c4e-bc45-469a13c7f4e3",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_upd),
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert upd_res["ok"] is True
    assert upd_res["status"] == "submitted"
    assert upd_res["mode"] == "update"
    upload_cmds_upd = [c for c in cmds_upd if c[1] == "upload"]
    assert len(upload_cmds_upd) == 2
    assert any("claims.json" in " ".join(c) for c in upload_cmds_upd)
    assert any("dossier.pdf" in " ".join(c) for c in upload_cmds_upd)
    click_cmds_upd = [c for c in cmds_upd if c[1] == "click"]
    assert len(click_cmds_upd) == 1
    assert "@e35" in click_cmds_upd[0]


LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT = """
Kirim Submission - Hackathon 303 - https://imphnen.dev/hackaton-anti-judol/submit
- heading "Submit: 1 seed domain, claims.json, dan PDF dossier" [level=1, ref=e14]
- link "contoh-claims.json" [ref=e18]
- link "contoh-submission.pdf" [ref=e19]
- radio "Pilih file" [checked=true, ref=e25]
- radio "Tempel isi" [checked=false, ref=e26]
- button "Pilih claims.json" [ref=e22]
- button "Pilih dossier PDF" [ref=e23]
- button "Kirim submission" [disabled, ref=e24]
"""


def test_live_unlocked_dual_upload_radio_controls_mapping_and_mode_switch(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    insp = inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )
    assert insp["ok"] is True
    assert insp["ui_mode"] == "dual_upload"
    assert insp["form_locked"] is False
    assert insp["fields"]["claims_file_tab"]["ref"] == "@e25"
    assert insp["fields"]["claims_file_tab"]["role"] == "radio"
    assert insp["fields"]["claims_file_tab"]["checked"] is True
    assert insp["fields"]["claims_paste_tab"]["ref"] == "@e26"
    assert insp["fields"]["claims_paste_tab"]["role"] == "radio"
    assert insp["fields"]["claims_paste_tab"]["checked"] is False
    assert insp["fields"]["claims_file"]["ref"] == "@e22"
    assert insp["fields"]["claims_file"]["action"] == "upload"
    assert insp["fields"]["dossier_pdf"]["ref"] == "@e23"
    assert insp["fields"]["dossier_pdf"]["action"] == "upload"
    assert insp["fields"]["submit_button"]["ref"] == "@e24"
    assert insp["fields"]["submit_button"]["disabled"] is True

    # If portal radio was left on "Tempel isi" (Pilih file checked=false), submit_next clicks @e25 first
    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="radio-live88.xyz",
        submission_id="SUB-000404",
        cluster_id="CL-RAD-1",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")
    unchecked_snap = LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT.replace(
        'radio "Pilih file" [checked=true, ref=e25]',
        'radio "Pilih file" [checked=false, ref=e25]',
    ).replace(
        'radio "Tempel isi" [checked=false, ref=e26]',
        'radio "Tempel isi" [checked=true, ref=e26]',
    )
    snaps = [unchecked_snap, PLAYBOOK_PREVIEW_NEW_SNAPSHOT]
    cmds: list[list[str]] = []

    def _runner(cmd: list[str]) -> tuple[int, str, str]:
        cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps.pop(0) if snaps else PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    dry_res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner),
        dry_run=True,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert dry_res["ok"] is True
    assert dry_res["status"] == "dry_run_ready"
    assert cmds[1][1] == "click" and "@e25" in cmds[1]
    upload_cmds = [c for c in cmds if c[1] == "upload"]
    assert len(upload_cmds) == 2
    assert any("--element" in c and "@e22" in c for c in upload_cmds)
    assert any("--element" in c and "@e23" in c for c in upload_cmds)


def test_check_seed_domain_live_handles_str_none_and_tuple_detect_block_or_parked(monkeypatch: Any) -> None:
    import r303.hackathon303.orca_submitter as orca_sub_mod

    html_ok = (
        "<html><head><title>Okebet99 Slot Resmi</title></head>"
        "<body><h1>Daftar Slot Gacor Maxwin</h1>" + ("<p>Live active content payload.</p>" * 8) + "</body></html>"
    )
    html_parked = (
        "<html><head><title>Domain For Sale - SedoParking</title></head>"
        "<body><p>Buy this domain today via Sedo domain parking marketplace.</p>" + ("<p>Info.</p>" * 12) + "</body></html>"
    )

    def _make_client(body_html: str) -> httpx.Client:
        transport = httpx.MockTransport(
            lambda req: httpx.Response(200, text=body_html, request=req)
        )
        return httpx.Client(transport=transport)

    # 1. Real detect_block_or_parked -> None (live non-parked site) and -> reason str (parked site)
    with _make_client(html_ok) as c_ok:
        ok, msg = check_seed_domain_live("okebet99apk.com", resolve_dns=False, client=c_ok)
    assert ok is True
    assert msg == "LIVE_200:https://okebet99apk.com/"

    with _make_client(html_parked) as c_parked:
        ok_p, msg_p = check_seed_domain_live("okebet99apk.com", resolve_dns=False, client=c_parked)
    assert ok_p is False
    assert msg_p.startswith("PARKED_OR_BLOCKED:")

    # 2. Explicit monkeypatch returning None -> live
    seen_kwargs: list[dict[str, Any]] = []

    def _mock_none(*args: Any, **kwargs: Any) -> None:
        seen_kwargs.append(dict(kwargs))
        return None

    monkeypatch.setattr(orca_sub_mod, "detect_block_or_parked", _mock_none)
    with _make_client(html_ok) as c_none:
        ok2, msg2 = check_seed_domain_live("okebet99apk.com", resolve_dns=False, client=c_none)
    assert ok2 is True
    assert msg2 == "LIVE_200:https://okebet99apk.com/"
    assert seen_kwargs and seen_kwargs[0]["title"] == "Okebet99 Slot Resmi"
    assert seen_kwargs[0]["final_url"] == "https://okebet99apk.com/"

    # 3. Explicit monkeypatch returning "parked_reason" -> blocked
    monkeypatch.setattr(orca_sub_mod, "detect_block_or_parked", lambda *a, **kw: "parked_reason")
    with _make_client(html_ok) as c_reason:
        ok3, msg3 = check_seed_domain_live("okebet99apk.com", resolve_dns=False, client=c_reason)
    assert ok3 is False
    assert msg3 == "PARKED_OR_BLOCKED:parked_reason"

    # 4. Defensive tuple return compatibility -> blocked
    monkeypatch.setattr(orca_sub_mod, "detect_block_or_parked", lambda *a, **kw: (True, "tuple_parked"))
    with _make_client(html_ok) as c_tup:
        ok4, msg4 = check_seed_domain_live("okebet99apk.com", resolve_dns=False, client=c_tup)
    assert ok4 is False
    assert msg4 == "PARKED_OR_BLOCKED:tuple_parked"


LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submit: 1 seed domain, claims.json, dan PDF dossier" [ref=e7]
  - heading "Submit: 1 seed domain, claims.json, dan PDF dossier" [level=1, ref=e14]
  - link "contoh-claims.json" [ref=e18]
  - link "contoh-submission.pdf" [ref=e19]
  - radio "Pilih file" [checked=true, ref=e38]
  - radio "Tempel isi" [checked=false, ref=e39]
  - button "Ganti claims.json" [ref=e33]
  - button "Hapus claims.json" [ref=e34]
  - button "Ganti dossier.pdf" [ref=e35]
  - button "Hapus dossier.pdf" [ref=e36]
  - region "Submission baru: okebet99apk.com, 12 item, perkiraan 24 poin sementara" [ref=e41]
    - heading "Submission baru: okebet99apk.com, 12 item, perkiraan 24 poin sementara" [level=2, ref=e43]
    - columnheader "ITEM" [ref=e92]
    - columnheader "POIN" [ref=e93]
    - cell "EVID_BASIC Domain aktif, screenshot ber-timestamp, ringkasan" [ref=e44]
    - cell "1" [ref=e45]
    - cell "AUTO" [ref=e46]
    - cell "5" [ref=e47]
  - button "Kirim submission baru" [ref=e42]
"""

LIVE_FULL_SNAPSHOT_MISSING_SCREENSHOTS = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submission baru: okebet99apk.com, 12 item, perkiraan 24 poin sementara" [ref=e41]
  - DescriptionList
    - term "Seed domain"
    - definition
      - StaticText "okebet99apk.com"
      - StaticText "Catatan: Halaman 7, 9 tidak memuat screenshot atau gambar: KLASTER_10, ADS_NETWORK, ADS_AUDIT, ADS_STORE, LEGAL_CLAIM, KLASTER_SIG1, KLASTER_SIG2, KLASTER_3 dapat 0 poin. Bukti wajib bergambar, tambahkan screenshot lalu kirim.."
  - button "Kirim submission baru" [ref=e42]
"""


def test_live_already_uploaded_dom_cells_ganti_buttons_zero_point_warning_and_preview_poll(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    # 1. Inspect already-uploaded live DOM: cell @e44 MUST NOT match seed_domain, Ganti buttons map cleanly, form_locked=False
    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT)
    insp = inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )
    assert insp["ok"] is True
    assert insp["ui_mode"] == "dual_upload"
    assert insp["form_locked"] is False
    assert "seed_domain" not in insp["fields"]
    assert insp["fields"]["claims_file"]["ref"] == "@e33"
    assert insp["fields"]["claims_file"]["label"] == "Ganti claims.json"
    assert insp["fields"]["dossier_pdf"]["ref"] == "@e35"
    assert insp["fields"]["dossier_pdf"]["label"] == "Ganti dossier.pdf"
    assert insp["fields"]["submit_button"]["ref"] == "@e42"

    # Even a stale profile containing a bad unknown/cell seed_domain ref MUST NOT resolve @e44
    stale_profile = {
        "fields": {
            "seed_domain": {
                "ref": "@e44",
                "role": "unknown",
                "label": "EVID_BASIC Domain aktif, screenshot ber-timestamp, ringkasan",
                "keywords": ["seed_domain", "domain"],
                "action": "fill",
            },
            "claims_file": {
                "ref": "@e22",
                "role": "button",
                "label": "Pilih claims.json",
                "keywords": ["pilih claims.json"],
                "action": "upload",
            },
            "dossier_pdf": {
                "ref": "@e23",
                "role": "button",
                "label": "Pilih dossier PDF",
                "keywords": ["pilih dossier pdf"],
                "action": "upload",
            },
            "submit_button": {
                "ref": "@e24",
                "role": "button",
                "label": "Kirim submission",
                "keywords": ["kirim submission"],
                "action": "click",
            },
        }
    }
    resolved_from_stale = resolve_live_refs(stale_profile, LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT)
    assert "seed_domain" not in resolved_from_stale
    assert resolved_from_stale["claims_file"]["ref"] == "@e33"
    assert resolved_from_stale["dossier_pdf"]["ref"] == "@e35"
    assert resolved_from_stale["submit_button"]["ref"] == "@e42"

    # 2. Zero-point missing-screenshot detector matches all three live portal phrases
    for snippet in (
        "Catatan: Halaman 7, 9 tidak memuat screenshot atau gambar: KLASTER_10 dapat 0 poin. Bukti wajib bergambar.",
        "Halaman 7 tidak memuat screenshot atau gambar",
        "KLASTER_3 dapat 0 poin",
        "Bukti wajib bergambar, tambahkan screenshot lalu kirim",
    ):
        hit = detect_preview_ignored_items(snippet)
        assert hit is not None, f"Expected zero-point preview warning for: {snippet}"

    # 3. submit_next on already-uploaded page halts BEFORE click when full snapshot contains StaticText 0-point warning
    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="okebet99apk.com",
        submission_id="SUB-000001",
        cluster_id="CL-OKE-1",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    cmds_warn: list[list[str]] = []

    def _runner_full_warning(cmd: list[str]) -> tuple[int, str, str]:
        cmds_warn.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT, ""
            return 0, LIVE_FULL_SNAPSHOT_MISSING_SCREENSHOTS, ""
        return 0, json.dumps({"ok": True}), ""

    warn_res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_full_warning),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert warn_res["ok"] is False
    assert warn_res["status"] == "preview_has_ignored_items"
    assert warn_res["clicked_submit"] is False
    assert "tidak memuat screenshot" in warn_res["ignored_warning"]["summary"]
    assert not any(c[1] == "fill" for c in cmds_warn)
    assert not any(c[1] == "click" for c in cmds_warn)
    assert len([c for c in cmds_warn if c[1] == "upload"]) == 2
    assert len(list_queue(outbox)["pending"]) == 1

    # 4. Async PDF parsing poll: initial empty dual-upload -> post-upload still disabled once -> next poll enabled -> succeeds!
    interactive_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT,
    ]
    cmds_poll: list[list[str]] = []
    sleeps_poll: list[float] = []

    def _runner_poll(cmd: list[str]) -> tuple[int, str, str]:
        cmds_poll.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT, ""
            return 0, LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT, ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True, "message": "Accepted SUB-000001"}), ""

    submitter_poll = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_poll),
        clock_fn=lambda: 1_790_000_000.0,
        sleep_fn=lambda s: sleeps_poll.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    poll_res = submitter_poll.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )
    assert poll_res["ok"] is True
    assert poll_res["status"] == "submitted"
    assert sleeps_poll == [1.0]
    click_cmds_poll = [c for c in cmds_poll if c[1] == "click"]
    assert len(click_cmds_poll) == 1 and "@e42" in click_cmds_poll[0]


PLAYBOOK_CHECKING_MISSING_SUBMIT_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e33]
- button "Ganti dossier.pdf" [ref=e35]
- region "Lagi mengecek claims.json..." [ref=e40]
"""

PLAYBOOK_CHECKING_WITH_BUTTON_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e33]
- button "Ganti dossier.pdf" [ref=e35]
- region "Lagi mengecek claims.json..." [ref=e40]
- button "Kirim submission baru" [ref=e42]
"""

PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submission baru okebet99apk.com masuk! Skor sementara: 20 poin." [ref=e60]
- region "Submit berikutnya, baru atau update, bisa dikirim dalam 04:58. Pilih file dan tombol kirim dikunci sampai jeda selesai." [ref=e61]
- button "Kirim submission lain" [ref=e62]
"""


def test_long_async_preview_poll_window_missing_button_and_post_submit_confirmation(tmp_path: Path) -> None:
    assert DEFAULT_MAX_PREVIEW_POLLS == 45
    assert DEFAULT_PREVIEW_POLL_SEC == pytest.approx(1.0)

    # Pre-submit previews must NEVER trigger post-submit confirmation
    assert detect_post_submit_confirmation(PLAYBOOK_PREVIEW_NEW_SNAPSHOT) is None
    assert detect_post_submit_confirmation(PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT) is None
    assert detect_post_submit_confirmation(LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT) is None

    # Post-submit signals MUST be detected cleanly
    conf_masuk = detect_post_submit_confirmation(PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT)
    assert conf_masuk is not None and conf_masuk["confirmed"] is True
    assert conf_masuk["signal"] == "submission_masuk"

    conf_skor = detect_post_submit_confirmation('StaticText "Skor sementara: 20/20"')
    assert conf_skor is not None and conf_skor["signal"] == "skor_sementara"

    conf_cd = detect_post_submit_confirmation(PLAYBOOK_COOLDOWN_BANNER_SNAPSHOT)
    assert conf_cd is not None and conf_cd["signal"] == "cooldown_banner"
    assert conf_cd["remaining_sec"] == 294

    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="okebet99apk.com",
        submission_id="SUB-000909",
        cluster_id="CL-OKE-909",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # Simulate 9 seconds of async validation (> old 5-poll cap!):
    # - 1 initial unlocked form snapshot
    # - 4 polls with submit button missing during "Lagi mengecek claims.json..."
    # - 3 polls with submit button disabled
    # - 2 polls with "Lagi mengecek claims.json..." still present even though button is visible
    # - 1 ready snapshot (no "Lagi mengecek", enabled "Kirim submission baru" @e42)
    # After real click (which returns plain Orca RPC {"ok": true} with no confirmation message):
    # - 1 poll still transitioning -> 1 poll with post-submit confirmation banner!
    interactive_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        PLAYBOOK_CHECKING_MISSING_SUBMIT_SNAPSHOT,
        PLAYBOOK_CHECKING_MISSING_SUBMIT_SNAPSHOT,
        PLAYBOOK_CHECKING_MISSING_SUBMIT_SNAPSHOT,
        PLAYBOOK_CHECKING_MISSING_SUBMIT_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        PLAYBOOK_CHECKING_WITH_BUTTON_SNAPSHOT,
        PLAYBOOK_CHECKING_WITH_BUTTON_SNAPSHOT,
        LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT,
        LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT,  # post-click poll 0: still submitting
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,  # post-click poll 1: confirmed!
    ]
    full_snaps = [
        LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT,  # pre-submit full check: clean, 0 warnings
        LIVE_ALREADY_UPLOADED_INTERACTIVE_SNAPSHOT,  # post-click poll 0 full check: not confirmed yet
    ]
    cmds: list[list[str]] = []
    sleeps: list[float] = []
    screenshot_index = [-1]

    def _runner_long_async(cmd: list[str]) -> tuple[int, str, str]:
        cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, full_snaps.pop(0) if full_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
        if cmd[1] == "click":
            # Realistic Orca CLI click response without portal message text
            return 0, json.dumps({"id": "rpc-click-1", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            screenshot_index[0] = len(cmds) - 1
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_long_async),
        clock_fn=lambda: 1_795_000_000.0,
        sleep_fn=lambda s: sleeps.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert submitter.max_preview_polls == 45
    assert submitter.preview_poll_sec == pytest.approx(1.0)

    res = submitter.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )
    assert res["ok"] is True
    assert res["status"] == "submitted"
    assert res["clicked_submit"] is True
    assert res["confirmed"] is True
    assert res["confirmation"]["source"] == "portal_snapshot"
    assert res["confirmation"]["signal"] == "submission_masuk"
    # 9 sleeps during pre-submit preview wait + 1 sleep during post-submit confirmation wait
    assert sleeps == [1.0] * 10
    click_cmds = [c for c in cmds if c[1] == "click"]
    assert len(click_cmds) == 1 and "@e42" in click_cmds[0]
    # Screenshot was captured AFTER post-submit confirmation snapshot
    assert screenshot_index[0] == len(cmds) - 1

    # Bundle moved cleanly from pending/ -> submitted/ and v1_submitted=True persisted in state
    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["submitted"]) == 1
    receipt = json.loads(Path(res["receipt_path"]).read_text(encoding="utf-8"))
    assert receipt["v1_submitted"] is True
    assert receipt["confirmed"] is True
    assert receipt["confirmation"]["signal"] == "submission_masuk"
    st = AutopilotState(state_path)
    assert st.data["submitted_count"] == 1
    assert st.data["submissions"]["SUB-000909"]["v1_submitted"] is True
    assert "okebet99apk.com" in st.data["orca_submitted_domains"]


LIVE_TRANSIENT_NETWORK_ERROR_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- alert "Submission belum terkirim. Cek koneksi, lalu kirim lagi. File-mu masih terpilih dan belum ada yang tersimpan." [ref=e840]
- button "Kirim submission baru" [ref=e844]
- StaticText "Coba lagi."
- region "Submission tim: 1, skor sementara 20" [ref=e711]
  - heading "Submission tim: 1, skor sementara 20" [level=2, ref=e712]
  - link "okebet99apk.com" [ref=e713]
"""

LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e722]
- button "Ganti dossier.pdf" [ref=e729]
- region "Submission baru: bioterres.com, 10 item, perkiraan 16 poin sementara" [ref=e735]
- button "Kirim submission baru" [ref=e742]
- region "Submission tim: 1, skor sementara 20" [ref=e711]
  - heading "Submission tim: 1, skor sementara 20" [level=2, ref=e712]
  - link "okebet99apk.com" [ref=e713]
"""

LIVE_TEAM_LIST_UPDATED_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submission tim: 2, skor sementara 36" [ref=e911]
  - heading "Submission tim: 2, skor sementara 36" [level=2, ref=e912]
  - link "bioterres.com" [ref=e913]
  - link "okebet99apk.com" [ref=e914]
"""


def test_detect_post_submit_confirmation_rejects_team_summary_false_positive_and_alerts() -> None:
    # 1. Transient network error alert MUST override pre-existing "Submission tim: 1, skor sementara 20"
    err = detect_post_submit_confirmation(
        LIVE_TRANSIENT_NETWORK_ERROR_SNAPSHOT,
        seed_domain="bioterres.com",
        prev_submission_count=1,
    )
    assert err is not None
    assert err["confirmed"] is False
    assert err["retryable_error"] is True
    assert err["signal"] == "submission_belum_terkirim"

    # Other transient/rejection alert phrases MUST also return confirmed=False, retryable_error=True
    for alert_line in (
        '- alert "Cek koneksi, lalu kirim lagi."',
        '- alert "Belum ada yang tersimpan."',
        '- alert "Submission ditolak oleh server."',
        '- alert "Perbaiki claims.json dulu sebelum mengirim."',
        '- alert "Gagal mengirim submission."',
    ):
        res = detect_post_submit_confirmation(
            alert_line + '\n- region "Submission tim: 1, skor sementara 20" [ref=e711]',
            seed_domain="bioterres.com",
            prev_submission_count=1,
        )
        assert res is not None, f"Expected error detection for: {alert_line}"
        assert res["confirmed"] is False
        assert res["retryable_error"] is True

    # 2. Pre-existing "Submission tim: 1, skor sementara 20" ALONE must NEVER falsely confirm
    assert detect_post_submit_confirmation(LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT) is None
    assert (
        detect_post_submit_confirmation(
            LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT,
            seed_domain="bioterres.com",
            prev_submission_count=1,
        )
        is None
    )

    # 3. Appearing inside "Submission tim" list section confirms acceptance
    conf_dom = detect_post_submit_confirmation(
        LIVE_TEAM_LIST_UPDATED_SNAPSHOT,
        seed_domain="bioterres.com",
        prev_submission_count=1,
    )
    assert conf_dom is not None
    assert conf_dom["confirmed"] is True
    assert conf_dom["signal"] == "seed_domain_in_team_list"

    # 4. Strictly increased "Submission tim: N" count confirms acceptance when prev_submission_count was parsed
    conf_cnt = detect_post_submit_confirmation(
        LIVE_TEAM_LIST_UPDATED_SNAPSHOT,
        seed_domain="",
        prev_submission_count=1,
    )
    assert conf_cnt is not None
    assert conf_cnt["confirmed"] is True
    assert conf_cnt["signal"] == "team_submission_count_increased"
    assert conf_cnt["submission_count"] == 2


def test_submit_next_keeps_bundle_pending_on_transient_belum_terkirim_alert(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="bioterres.com",
        submission_id="SUB-000002",
        cluster_id="CL-BIOTERRES",
    )
    enq = enqueue_bundle(b, outbox_root=outbox, mode="v1")
    pending_bundle_dir = Path(enq["path"])

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    interactive_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT,
        LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT,  # post-click interactive: no confirmation, falls through to full
    ]
    full_snaps = [
        LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT,  # pre-submit full preview check (clean)
        LIVE_TRANSIENT_NETWORK_ERROR_SNAPSHOT,  # post-click full snapshot shows transient alert + pre-existing team region
    ]

    def _runner_transient(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else LIVE_EXISTING_TEAM_LIST_WITHOUT_ERROR_SNAPSHOT, ""
            return 0, full_snaps.pop(0) if full_snaps else LIVE_TRANSIENT_NETWORK_ERROR_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-2", "ok": True, "result": {"clicked": True}}), ""
        return 0, json.dumps({"ok": True}), ""

    submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_transient),
        clock_fn=lambda: 1_796_000_000.0,
        sleep_fn=lambda _: None,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    res = submitter.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )

    assert res["ok"] is False
    assert res["status"] == "transient_submit_error"
    assert res["retryable"] is True
    assert res["confirmed"] is False
    assert "belum terkirim" in res["reason"].lower()

    # Bundle MUST remain clean in pending/ (NOT moved to submitted/ or failed/, NO stale receipt.json or error.json)
    q = list_queue(outbox)
    assert len(q["pending"]) == 1
    assert q["pending"][0]["seed_domain"] == "bioterres.com"
    assert len(q["submitted"]) == 0
    assert len(q["failed"]) == 0
    assert pending_bundle_dir.is_dir()
    assert not (pending_bundle_dir / "receipt.json").exists()
    assert not (pending_bundle_dir / "error.json").exists()

    # Autopilot state MUST NOT be falsely incremented
    st = AutopilotState(state_path)
    assert int(st.data.get("submitted_count") or 0) == 0


def test_outbox_move_to_submitted_and_failed_windows_permission_error_fallback(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    import r303.hackathon303.orca_submitter as orca_sub_mod

    outbox = tmp_path / "h303_outbox"
    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="locked-win1.xyz",
        submission_id="SUB-000501",
        cluster_id="CL-WIN-1",
    )
    b2 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="locked-win2.xyz",
        submission_id="SUB-000502",
        cluster_id="CL-WIN-2",
    )
    e1 = enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    e2 = enqueue_bundle(b2, outbox_root=outbox, mode="v1")
    src1 = Path(e1["path"])
    src2 = Path(e2["path"])

    queue = OutboxQueue(outbox)

    # Simulate Windows Chromium file handle lock: os.replace raises PermissionError (WinError 5)
    # and shutil.rmtree cannot delete src1/src2 while dossier.pdf is locked.
    real_replace = orca_sub_mod.os.replace

    def _mock_replace(src: Any, dst: Any) -> None:
        if Path(src) in (src1, src2):
            err = PermissionError(13, "Access is denied", str(src), 5, str(dst))
            raise err
        real_replace(src, dst)

    def _mock_rmtree(path: Any, ignore_errors: bool = False, *args: Any, **kwargs: Any) -> None:
        # Leave locked src directory on disk to verify .moved marker fallback
        if Path(path) in (src1, src2):
            return
        real_rmtree(path, ignore_errors=ignore_errors, *args, **kwargs)

    real_rmtree = orca_sub_mod.shutil.rmtree
    monkeypatch.setattr(orca_sub_mod.os, "replace", _mock_replace)
    monkeypatch.setattr(orca_sub_mod.shutil, "rmtree", _mock_rmtree)

    # 1. move_to_submitted succeeds via copytree + .moved marker; receipt.json exists ONLY in dest
    dest1 = queue.move_to_submitted(
        src1,
        {"submission_id": "SUB-000501", "seed_domain": "locked-win1.xyz", "mode": "v1", "v1_submitted": True},
    )
    assert dest1.is_dir()
    assert (dest1 / "claims.json").is_file()
    assert (dest1 / "dossier.pdf").is_file()
    assert (dest1 / "receipt.json").is_file()
    assert not (dest1 / ".moved").exists()
    assert src1.is_dir()
    assert (src1 / ".moved").is_file()
    assert (src1 / ".moved").stat().st_size == 0
    assert not (src1 / "receipt.json").exists()

    # next_item() and list_queue() MUST skip src1 because of .moved marker and advance to src2
    nxt = queue.next_item()
    assert nxt is not None
    assert nxt["seed_domain"] == "locked-win2.xyz"
    q_mid = queue.list_queue()
    assert [x["seed_domain"] for x in q_mid["pending"]] == ["locked-win2.xyz"]
    assert [x["seed_domain"] for x in q_mid["submitted"]] == ["locked-win1.xyz"]

    # 2. move_to_failed also succeeds via copytree + .moved marker and cleans any stale receipt.json
    (src2 / "receipt.json").write_text('{"stale": true}\n', encoding="utf-8")
    dest2 = queue.move_to_failed(
        src2,
        {"error_code": "TEST_FAIL", "error_message": "Simulated failure"},
    )
    assert dest2.is_dir()
    assert (dest2 / "error.json").is_file()
    assert not (dest2 / "receipt.json").exists()
    assert not (dest2 / ".moved").exists()
    assert (src2 / ".moved").is_file()
    assert not (src2 / "receipt.json").exists()
    assert not (src2 / "error.json").exists()

    assert queue.next_item() is None
    q_final = queue.list_queue()
    assert q_final["pending"] == []
    assert [x["seed_domain"] for x in q_final["submitted"]] == ["locked-win1.xyz"]
    assert [x["seed_domain"] for x in q_final["failed"]] == ["locked-win2.xyz"]


POST_SUBMIT_READY_FOR_ANOTHER_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- link "Tim saya" [ref=e2]
- region "Submission bioterres.com masuk: 0 poin sementara" [ref=e940]
- button "Kirim submission lain" [ref=e950]
- region "Submission tim: 2, skor sementara 20" [ref=e960]
  - link "bioterres.com" [ref=e961]
  - link "okebet99apk.com" [ref=e962]
"""


def test_submit_next_clicks_kirim_submission_lain_when_cooldown_expired_and_reloads_form(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="hickoryridgegrill.com",
        submission_id="SUB-000003",
        cluster_id="CL-HICKORY",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 1. If cooldown banner is STILL active alongside "Kirim submission lain", MUST halt with cooldown_wait and NOT click
    rec_cd = _MockOrcaRecorder(snapshot_text=PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT)
    cd_res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_cd),
        dry_run=True,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert cd_res["ok"] is False
    assert cd_res["status"] == "cooldown_wait"
    assert not any(c[1] == "click" for c in rec_cd.commands)

    # 2. Once cooldown expires and only "Kirim submission lain" (@e950) is shown without claims_file,
    #    submit_next clicks @e950, re-snapshots fresh dual-upload form, uploads files, and clicks Submit!
    snaps_interactive = [
        POST_SUBMIT_READY_FOR_ANOTHER_SNAPSHOT,  # initial receipt screen after prior submit
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,  # fresh dual-upload form after clicking "Kirim submission lain"
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,  # preview ready after uploads
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,  # confirmed after clicking submit
    ]
    cmds: list[list[str]] = []

    def _runner_transition(cmd: list[str]) -> tuple[int, str, str]:
        cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, snaps_interactive.pop(0) if snaps_interactive else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_transition),
        clock_fn=lambda: 1_797_000_000.0,
        sleep_fn=lambda _: None,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    res = submitter.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )
    assert res["ok"] is True
    assert res["status"] == "submitted"
    assert res["confirmed"] is True

    click_cmds = [c for c in cmds if c[1] == "click"]
    assert len(click_cmds) == 2
    assert "@e950" in click_cmds[0]  # First click: "Kirim submission lain"
    assert "@e25" in click_cmds[1]  # Second click: "Kirim submission baru"
    upload_cmds = [c for c in cmds if c[1] == "upload"]
    assert len(upload_cmds) == 2


CLOUDFLARE_502_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
imphnen.dev | 502: Bad gateway - https://imphnen.dev/hackaton-anti-judol/submit
- heading "Bad gateway Error code 502" [level=1, ref=e1]
- link "Visit cloudflare.com" [ref=e2]
- StaticText "Browser Working"
- StaticText "Cloudflare Working"
- StaticText "Host imphnen.dev Error"
- StaticText "The web server reported a bad gateway error."
"""

CLOUDFLARE_504_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
imphnen.dev | 504: Gateway time-out - https://imphnen.dev/hackaton-anti-judol/submit
- heading "Gateway time-out Error code 504" [level=1, ref=e1]
- StaticText "The web server reported a gateway time-out error."
"""


def test_cloudflare_502_504_gateway_error_reloads_and_returns_transient_submit_error(tmp_path: Path) -> None:
    # 1. Cloudflare 502/504 outage MUST be detected as transient gateway error and NOT as CAPTCHA blocker
    gw_502 = detect_transient_gateway_error(CLOUDFLARE_502_SNAPSHOT)
    assert gw_502 is not None
    assert gw_502["transient_gateway_error"] is True
    assert detect_portal_blocker(CLOUDFLARE_502_SNAPSHOT) is None

    gw_504 = detect_transient_gateway_error(CLOUDFLARE_504_SNAPSHOT)
    assert gw_504 is not None
    assert gw_504["transient_gateway_error"] is True
    assert detect_portal_blocker(CLOUDFLARE_504_SNAPSHOT) is None

    # Real Turnstile human challenge is still detected as CAPTCHA (never treated as gateway error)
    turnstile_snap = '@e1 checkbox "Verify you are human" [cf-turnstile]'
    assert detect_transient_gateway_error(turnstile_snap) is None
    blk = detect_portal_blocker(turnstile_snap)
    assert blk is not None and blk["blocker_type"] == "CAPTCHA"

    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="gateway-retry88.xyz",
        submission_id="SUB-000502",
        cluster_id="CL-GW-502",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 2. Persistent 502 Bad gateway: attempts one clean goto reload of portal_url, then returns transient_submit_error
    cmds_502: list[list[str]] = []

    def _runner_persistent_502(cmd: list[str]) -> tuple[int, str, str]:
        cmds_502.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, CLOUDFLARE_502_SNAPSHOT, ""
        if cmd[1] == "goto":
            return 0, json.dumps({"ok": True}), ""
        return 0, json.dumps({"ok": True}), ""

    res_502 = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_persistent_502),
        dry_run=False,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_502["ok"] is False
    assert res_502["status"] == "transient_submit_error"
    assert res_502["retryable"] is True
    assert res_502["status"] not in ("profile_mismatch", "human_action_required")
    goto_cmds = [c for c in cmds_502 if c[1] == "goto"]
    assert len(goto_cmds) == 1
    assert DEFAULT_PORTAL_SUBMIT_URL in goto_cmds[0]
    assert len(list_queue(outbox)["pending"]) == 1
    assert len(list_queue(outbox)["failed"]) == 0

    # 3. Clicking "Kirim submission lain" lands on 502, then goto times out -> safely returns transient_submit_error
    cmds_click_502: list[list[str]] = []
    snaps_click_502 = [
        POST_SUBMIT_READY_FOR_ANOTHER_SNAPSHOT,
        CLOUDFLARE_502_SNAPSHOT,
    ]

    def _runner_click_then_goto_timeout(cmd: list[str]) -> tuple[int, str, str]:
        cmds_click_502.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps_click_502.pop(0) if snaps_click_502 else CLOUDFLARE_502_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"ok": True}), ""
        if cmd[1] == "goto":
            return 1, json.dumps({"code": "browser_timeout", "error": "The browser page did not finish loading"}), "timeout"
        return 0, json.dumps({"ok": True}), ""

    res_timeout = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_click_then_goto_timeout),
        dry_run=False,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_timeout["ok"] is False
    assert res_timeout["status"] == "transient_submit_error"
    assert res_timeout["retryable"] is True
    assert any(c[1] == "click" and "@e950" in c for c in cmds_click_502)
    assert any(c[1] == "goto" and DEFAULT_PORTAL_SUBMIT_URL in c for c in cmds_click_502)
    assert len(list_queue(outbox)["pending"]) == 1


def test_run_daemon_recovers_after_502_transient_error_and_submits(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="recover-daemon88.xyz",
        submission_id="SUB-000504",
        cluster_id="CL-GW-RECOVER",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # Cycle 1: initial 502 -> reload goto -> still 502 -> transient_submit_error (daemon sleeps and continues!)
    # Cycle 2: initial 502 -> reload goto -> portal recovered (unlocked dual-upload form) -> uploads & submits!
    interactive_snaps = [
        CLOUDFLARE_502_SNAPSHOT,  # cycle 1 initial
        CLOUDFLARE_502_SNAPSHOT,  # cycle 1 after goto reload (still 502)
        CLOUDFLARE_502_SNAPSHOT,  # cycle 2 initial
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,  # cycle 2 after goto reload (recovered!)
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,  # cycle 2 preview after uploads
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,  # cycle 2 post-submit confirmation
    ]
    cmds: list[list[str]] = []
    sleeps: list[float] = []
    fake_now = [1_798_000_000.0]

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        fake_now[0] += sec

    def _runner_recover(cmd: list[str]) -> tuple[int, str, str]:
        cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-rec", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    summary = run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_recover),
        interval_sec=310,
        poll_sec=20.0,
        max_cycles=3,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )

    assert summary["ok"] is True
    assert summary["submitted_v1"] == 1
    assert summary["history"][0]["status"] == "transient_submit_error"
    assert summary["history"][1]["status"] == "submitted"
    assert summary["history"][2]["status"] == "queue_empty"
    assert 20.0 in sleeps
    goto_cmds = [c for c in cmds if c[1] == "goto"]
    assert len(goto_cmds) == 2
    assert len(list_queue(outbox)["pending"]) == 0
    assert len(list_queue(outbox)["submitted"]) == 1

    # Also verify run_daemon catches unexpected OrcaBrowserError navigation timeout without crashing
    b2 = _make_valid_bundle(
        tmp_path / "src2",
        seed_domain="recover-exc88.xyz",
        submission_id="SUB-000505",
        cluster_id="CL-GW-EXC",
    )
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")
    fake_now[0] += 320.0

    submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)),
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    orig_submit = submitter.submit_next
    raised_once = [False]

    def _flaky_submit(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if not raised_once[0]:
            raised_once[0] = True
            raise OrcaBrowserError("The browser page did not finish loading", code="browser_timeout")
        return orig_submit(*args, **kwargs)

    submitter.submit_next = _flaky_submit  # type: ignore[method-assign]
    summary2 = submitter.run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        interval_sec=310,
        poll_sec=15.0,
        max_cycles=2,
    )
    assert summary2["ok"] is True
    assert summary2["history"][0]["status"] == "transient_submit_error"
    assert summary2["history"][0]["retryable"] is True
    assert summary2["history"][1]["status"] == "submitted"
    assert summary2["submitted_v1"] == 1


LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- progressbar "Mengunggah dossier.pdf: 100%" [ref=e1190]
- StaticText "Mengunggah dossier.pdf: 100%"
- region "Submission tim: 2, skor sementara 36" [ref=e911]
  - heading "Submission tim: 2, skor sementara 36" [level=2, ref=e912]
  - link "bioterres.com" [ref=e913]
  - link "okebet99apk.com" [ref=e914]
"""

LIVE_TEAM_COUNT_TWO_PREVIEW_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e1061]
- button "Ganti dossier.pdf" [ref=e1073]
- region "Submission baru: hickoryridgegrill.com, 10 item, perkiraan 18 poin sementara" [ref=e1080]
- button "Kirim submission baru" [ref=e1086]
- region "Submission tim: 2, skor sementara 36" [ref=e911]
  - heading "Submission tim: 2, skor sementara 36" [level=2, ref=e912]
  - link "bioterres.com" [ref=e913]
  - link "okebet99apk.com" [ref=e914]
"""

LIVE_TEAM_COUNT_THREE_SUMMARY_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- region "Submission tim: 3, skor sementara 54" [ref=e1211]
  - heading "Submission tim: 3, skor sementara 54" [level=2, ref=e1212]
  - link "bioterres.com" [ref=e1213]
  - link "okebet99apk.com" [ref=e1214]
"""


def test_strict_post_submit_confirmation_timeout_keeps_pending_and_count_increment_confirms(tmp_path: Path) -> None:
    assert DEFAULT_POST_SUBMIT_CONFIRM_POLLS == 45

    # 1. Uploading dossier.pdf / progressbar must return None so polling continues and never confirms early
    assert (
        detect_post_submit_confirmation(
            LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,
            seed_domain="hickoryridgegrill.com",
            prev_submission_count=2,
        )
        is None
    )
    assert (
        detect_post_submit_confirmation(
            '- progressbar [ref=e900]\n- StaticText "Skor sementara: 36"',
            seed_domain="hickoryridgegrill.com",
            prev_submission_count=2,
        )
        is None
    )

    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="hickoryridgegrill.com",
        submission_id="SUB-000003",
        cluster_id="CL-HICKORY-3",
    )
    enq = enqueue_bundle(b, outbox_root=outbox, mode="v1")
    pending_bundle_dir = Path(enq["path"])

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 2. If post_submit_confirmation remains None after all polls (e.g. stuck uploading / unconfirmed),
    #    submit_next MUST return transient_submit_error (retryable=True) and keep bundle in pending/!
    timeout_interactive = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_TEAM_COUNT_TWO_PREVIEW_SNAPSHOT,
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,
    ]
    timeout_sleeps: list[float] = []

    def _runner_timeout(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, timeout_interactive.pop(0) if timeout_interactive else LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT, ""
            return 0, LIVE_TEAM_COUNT_TWO_PREVIEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-3", "ok": True, "result": {"clicked": True}}), ""
        return 0, json.dumps({"ok": True}), ""

    timeout_submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_timeout),
        clock_fn=lambda: 1_800_000_000.0,
        sleep_fn=lambda s: timeout_sleeps.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
        post_submit_confirm_polls=3,
    )
    res_timeout = timeout_submitter.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )
    assert res_timeout["ok"] is False
    assert res_timeout["status"] == "transient_submit_error"
    assert res_timeout["retryable"] is True
    assert res_timeout["clicked_submit"] is True
    assert res_timeout["confirmed"] is False
    assert res_timeout["portal_error"]["signal"] == "confirmation_timeout"
    assert timeout_sleeps == [1.0, 1.0]

    # Bundle MUST remain untouched in pending/, NOT moved to submitted/ or failed/, state NOT incremented
    q_after_timeout = list_queue(outbox)
    assert len(q_after_timeout["pending"]) == 1
    assert q_after_timeout["pending"][0]["seed_domain"] == "hickoryridgegrill.com"
    assert len(q_after_timeout["submitted"]) == 0
    assert len(q_after_timeout["failed"]) == 0
    assert pending_bundle_dir.is_dir()
    assert not (pending_bundle_dir / "receipt.json").exists()
    st_after_timeout = AutopilotState(state_path)
    assert int(st_after_timeout.data.get("submitted_count") or 0) == 0
    assert st_after_timeout.data.get("last_submit_epoch") is None
    assert "hickoryridgegrill.com" not in (st_after_timeout.data.get("orca_submitted_domains") or [])

    # 3. Retry succeeds when "Submission tim: 2" -> "Submission tim: 3" after 2 uploading progressbar polls
    inc_interactive = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_TEAM_COUNT_TWO_PREVIEW_SNAPSHOT,  # pre-submit preview parses prev_submission_count=2
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,  # post-click poll 0: uploading progressbar -> keep polling
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,  # post-click poll 1: still uploading -> keep polling
        LIVE_TEAM_COUNT_THREE_SUMMARY_SNAPSHOT,  # post-click poll 2: Submission tim: 2 -> 3 confirms!
    ]
    inc_full = [
        LIVE_TEAM_COUNT_TWO_PREVIEW_SNAPSHOT,  # pre-submit full check
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,  # post-click poll 0 full
        LIVE_UPLOADING_DOSSIER_PROGRESSBAR_SNAPSHOT,  # post-click poll 1 full
    ]
    inc_sleeps: list[float] = []

    def _runner_count_inc(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, inc_interactive.pop(0) if inc_interactive else LIVE_TEAM_COUNT_THREE_SUMMARY_SNAPSHOT, ""
            return 0, inc_full.pop(0) if inc_full else LIVE_TEAM_COUNT_THREE_SUMMARY_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-4", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    inc_submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_count_inc),
        clock_fn=lambda: 1_800_000_010.0,
        sleep_fn=lambda s: inc_sleeps.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
        post_submit_confirm_polls=5,
    )
    res_inc = inc_submitter.submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=False,
    )
    assert res_inc["ok"] is True
    assert res_inc["status"] == "submitted"
    assert res_inc["confirmed"] is True
    assert res_inc["confirmation"]["signal"] == "team_submission_count_increased"
    assert res_inc["confirmation"]["prev_submission_count"] == 2
    assert res_inc["confirmation"]["submission_count"] == 3
    assert inc_sleeps == [1.0, 1.0]

    q_final = list_queue(outbox)
    assert len(q_final["pending"]) == 0
    assert len(q_final["submitted"]) == 1
    receipt = json.loads(Path(res_inc["receipt_path"]).read_text(encoding="utf-8"))
    assert receipt["confirmed"] is True
    assert receipt["confirmation"]["signal"] == "team_submission_count_increased"
    st_final = AutopilotState(state_path)
    assert int(st_final.data.get("submitted_count") or 0) == 1
    assert "hickoryridgegrill.com" in (st_final.data.get("orca_submitted_domains") or [])


PLAYBOOK_DISABLED_INPUTS_NO_BANNER_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit - https://imphnen.dev/hackaton-anti-judol/submit
- button "Pilih claims.json" [disabled, ref=e9]
- button "Pilih dossier PDF" [disabled, ref=e10]
- button "Kirim submission" [disabled, ref=e11]
"""

PLAYBOOK_FULL_COOLDOWN_BANNER_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit - https://imphnen.dev/hackaton-anti-judol/submit
- StaticText "Submit berikutnya, baru atau update, bisa dikirim dalam 03:45. Pilih file dan tombol kirim dikunci sampai jeda selesai."
- button "Pilih claims.json" [disabled, ref=e9]
- button "Pilih dossier PDF" [disabled, ref=e10]
- button "Kirim submission" [disabled, ref=e11]
"""


def test_disabled_upload_inputs_after_open_returns_cooldown_wait_while_pre_open_returns_form_locked(
    tmp_path: Path,
) -> None:
    profile_path = tmp_path / "h303_submit_profile.json"
    outbox = tmp_path / "h303_outbox"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="cooldown-disabled88.com",
        submission_id="SUB-000099",
        cluster_id="CL-CD-DISABLED-1",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 1. Explicit pre-open countdown ("Submit dibuka dalam") MUST STILL return form_locked.
    rec_pre_open = _MockOrcaRecorder(snapshot_text=IMPHNEN_LOCKED_SNAPSHOT)
    res_pre_open = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=rec_pre_open),
        dry_run=False,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_pre_open["ok"] is False
    assert res_pre_open["status"] == "form_locked"

    # 2. Disabled Pilih claims.json + Pilih dossier PDF WITHOUT "Submit dibuka dalam" when
    #    snapshot_full reveals the yellow cooldown banner -> cooldown_wait with parsed 225s.
    def _runner_full_banner(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, PLAYBOOK_DISABLED_INPUTS_NO_BANNER_SNAPSHOT, ""
            return 0, PLAYBOOK_FULL_COOLDOWN_BANNER_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    res_full_cd = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_full_banner),
        dry_run=False,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_full_cd["ok"] is False
    assert res_full_cd["status"] == "cooldown_wait"
    assert res_full_cd["cooldown_source"] == "portal_disabled_inputs"
    assert res_full_cd["remaining_sec"] == 225.0

    # 3. Disabled Pilih claims.json + Pilih dossier PDF WITHOUT "Submit dibuka dalam" AND without
    #    any cooldown banner text -> cooldown_wait (60s fallback) so orca-daemon keeps looping!
    def _runner_no_banner(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            return 0, PLAYBOOK_DISABLED_INPUTS_NO_BANNER_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    sleeps: list[float] = []
    daemon_submitter = OrcaQueueSubmitter(
        OrcaBrowserDriver(orca_bin="orca", runner=_runner_no_banner),
        clock_fn=lambda: 1_800_000_000.0,
        sleep_fn=lambda s: sleeps.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    daemon_res = daemon_submitter.run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        interval_sec=310,
        max_cycles=2,
        dry_run=False,
    )
    assert daemon_res["ok"] is True
    assert daemon_res["stopped_reason"] == "max_cycles_reached"
    assert daemon_res["cycles_run"] == 2
    assert [h["status"] for h in daemon_res["history"]] == ["cooldown_wait", "cooldown_wait"]
    assert all(h["cooldown_source"] == "portal_disabled_inputs" for h in daemon_res["history"])
    assert all(h["remaining_sec"] == 60.0 for h in daemon_res["history"])
    assert sleeps == [60.0]


def test_orca_submitter_overflow_beyond_60_and_unlimited_zero(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify >60 (0.5x overflow) and max_submissions=0 (unlimited) work without clamping, while default 60 stays intact."""
    rec = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    driver = OrcaBrowserDriver(orca_bin="orca", runner=rec)

    # 1. OrcaQueueSubmitter preserves 0 (unlimited) and 220 without clamping 0 to 1 or 220 to 60
    sub_unlim = OrcaQueueSubmitter(driver, max_submissions=0, live_check_fn=lambda d: (True, f"LIVE_200:{d}"))
    assert sub_unlim.max_submissions == 0
    sub_220 = OrcaQueueSubmitter(driver, max_submissions=220, live_check_fn=lambda d: (True, f"LIVE_200:{d}"))
    assert sub_220.max_submissions == 220

    # 2. submit_next with max_submissions=0 at submitted_count=0 produces NO spurious cap warning
    outbox_zero = tmp_path / "outbox_zero"
    profile_path = tmp_path / "profile.json"
    state_zero = tmp_path / "state_zero.json"
    inspect_submit_form(driver, "page-ovf", profile_path=profile_path)
    b0 = _make_valid_bundle(tmp_path / "src0", seed_domain="zero-first.xyz", submission_id="SUB-000001", cluster_id="CL-Z1")
    enqueue_bundle(b0, outbox_root=outbox_zero, mode="v1")

    res_z0 = sub_unlim.submit_next(
        "page-ovf",
        outbox_root=outbox_zero,
        profile_path=profile_path,
        state_path=state_zero,
        dry_run=True,
    )
    assert res_z0["ok"] is True
    assert not any("SUBMISSION_CAP_WARNING" in w for w in (res_z0.get("warnings") or []))
    assert not any("OVERFLOW_HALF_WEIGHT_INFO" in w for w in (res_z0.get("warnings") or []))

    # 3. At submitted_count=60:
    #    - default run_daemon (max_submissions=60) stops cleanly with max_submissions_reached:60/60
    #    - max_submissions=220 submits #61 cleanly with OVERFLOW_HALF_WEIGHT_INFO (no SUBMISSION_CAP_WARNING)
    #    - max_submissions=0 (unlimited) submits #62 cleanly without stopping at 60
    outbox = tmp_path / "outbox_60"
    state_path = tmp_path / "state_60.json"
    st_init = AutopilotState(state_path)
    st_init.data["submitted_count"] = 60
    st_init.save()

    b61 = _make_valid_bundle(tmp_path / "src61", seed_domain="overflow-61.xyz", submission_id="SUB-000061", cluster_id="CL-OVF-61")
    b62 = _make_valid_bundle(tmp_path / "src62", seed_domain="overflow-62.xyz", submission_id="SUB-000062", cluster_id="CL-OVF-62")
    enqueue_bundle(b61, outbox_root=outbox, mode="v1")
    enqueue_bundle(b62, outbox_root=outbox, mode="v1")

    # Backward-compatible default cap=60 stops daemon before submitting #61
    summary_60 = run_daemon(
        "page-ovf",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=driver,
        interval_sec=310,
        max_cycles=3,
        clock_fn=lambda: 1_780_000_000.0,
        sleep_fn=lambda _s: None,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert summary_60["ok"] is True
    assert summary_60["stopped_reason"] == "max_submissions_reached:60/60"
    assert summary_60["submitted_v1"] == 0

    # OrcaQueueSubmitter(max_submissions=220).run_daemon() without explicit arg honors self.max_submissions=220
    fake_now = [1_780_000_000.0]

    def _sleep_adv(sec: float) -> None:
        fake_now[0] += sec

    submitter_220 = OrcaQueueSubmitter(
        driver,
        max_submissions=220,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep_adv,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    summary_220 = submitter_220.run_daemon(
        "page-ovf",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        interval_sec=310,
        max_cycles=1,
    )
    assert summary_220["ok"] is True
    assert summary_220["submitted_v1"] == 1
    first_hist = summary_220["history"][0]
    assert first_hist["status"] == "submitted"
    assert first_hist["seed_domain"] == "overflow-61.xyz"
    assert any("OVERFLOW_HALF_WEIGHT_INFO" in w for w in (first_hist.get("warnings") or []))
    assert not any("SUBMISSION_CAP_WARNING" in w for w in (first_hist.get("warnings") or []))

    # Advance past cooldown and submit #62 with max_submissions=0 (unlimited)
    fake_now[0] += 320.0
    summary_unlim = run_daemon(
        "page-ovf",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=driver,
        interval_sec=310,
        max_submissions=0,
        max_cycles=1,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_sleep_adv,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert summary_unlim["ok"] is True
    assert summary_unlim["submitted_v1"] == 1
    assert summary_unlim["history"][0]["seed_domain"] == "overflow-62.xyz"
    assert AutopilotState(state_path).data["submitted_count"] == 62

    # 4. CLI orca-daemon passes --max-submissions 220 and 0 without clamping
    captured_caps: list[int] = []

    def _fake_ensure_portal_page(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
        return "page-cli-ovf", "mock"

    def _fake_run_daemon(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        captured_caps.append(int(kwargs["max_submissions"]))
        return {
            "ok": True,
            "stopped_reason": "max_cycles_reached",
            "cycles_run": 0,
            "submitted_v1": 0,
            "submitted_updates": 0,
        }

    import r303.hackathon303.cli as h303_cli_mod

    monkeypatch.setattr(h303_cli_mod, "ensure_portal_page", _fake_ensure_portal_page)
    monkeypatch.setattr(h303_cli_mod, "run_daemon", _fake_run_daemon)

    runner = CliRunner()
    for cap_arg in ("220", "0"):
        cli_r = runner.invoke(
            root_cli_app,
            [
                "h303",
                "orca-daemon",
                "--outbox",
                str(outbox),
                "--profile",
                str(profile_path),
                "--state-file",
                str(state_path),
                "--max-submissions",
                cap_arg,
                "--max-cycles",
                "1",
            ],
        )
        assert cli_r.exit_code == 0, cli_r.output
    assert captured_caps == [220, 0]


PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e33]
- button "Ganti dossier.pdf" [ref=e35]
- alert "Cek claims.json belum bisa jalan. Coba lagi." [ref=e40]
- button "Coba cek lagi." [ref=e41]
- button "Kirim submission" [disabled, ref=e24]
"""

PREVIEW_TRANSIENT_ALERT_FULL_ONLY_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- StaticText "Cek claims.json belum bisa jalan. Coba lagi."
- StaticText "Coba cek lagi."
- button "Kirim submission" [disabled, ref=e24]
"""


def test_preview_transient_alert_reloads_and_daemon_retries_without_form_locked(tmp_path: Path) -> None:
    # 1. Detector matches all live transient preview-check alert phrases
    for phrase in (
        '- alert "Cek claims.json belum bisa jalan. Coba lagi."',
        '- button "Coba cek lagi."',
        '- alert "Gagal memeriksa claims.json pada server."',
    ):
        hit = detect_preview_transient_error(phrase)
        assert hit is not None, f"Expected transient preview error for: {phrase}"
        assert hit.get("transient_preview_error") is True

    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="preview-retry88.xyz",
        submission_id="SUB-000601",
        cluster_id="CL-PREV-RETRY",
    )
    enqueue_bundle(b, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 2. Interactive alert during preview polling -> reloads portal_url and returns transient_submit_error (NOT form_locked)
    cmds_inter: list[list[str]] = []
    snaps_inter = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT,
    ]

    def _runner_inter(cmd: list[str]) -> tuple[int, str, str]:
        cmds_inter.append(list(cmd))
        if cmd[1] == "snapshot":
            return 0, snaps_inter.pop(0) if snaps_inter else PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    res_inter = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_inter),
        dry_run=False,
        max_preview_polls=2,
        preview_poll_sec=0.0,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_inter["ok"] is False
    assert res_inter["status"] == "transient_submit_error"
    assert res_inter["retryable"] is True
    assert res_inter["status"] != "form_locked"
    assert any(c[1] == "goto" and DEFAULT_PORTAL_SUBMIT_URL in c for c in cmds_inter)
    assert len(list_queue(outbox)["pending"]) == 1
    assert len(list_queue(outbox)["failed"]) == 0

    # 3. Full-snapshot-only StaticText preview alert when submit remains disabled -> transient_submit_error (NOT form_locked)
    snaps_full_only = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
    ]

    def _runner_full_only(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, snaps_full_only.pop(0) if snaps_full_only else LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT, ""
            return 0, PREVIEW_TRANSIENT_ALERT_FULL_ONLY_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    res_full = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_full_only),
        dry_run=False,
        max_preview_polls=2,
        preview_poll_sec=0.0,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_full["ok"] is False
    assert res_full["status"] == "transient_submit_error"
    assert res_full["retryable"] is True
    assert res_full["status"] != "form_locked"
    assert len(list_queue(outbox)["pending"]) == 1

    # 4. run_daemon retries automatically on next cycle instead of halting as form_locked
    daemon_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 1 initial
        PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT,  # cycle 1 preview alert -> reload + transient_submit_error
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 2 initial after reload
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,                 # cycle 2 preview ready!
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,       # cycle 2 post-submit confirmation!
    ]
    daemon_sleeps: list[float] = []
    fake_now = [1_810_000_000.0]

    def _daemon_sleep(sec: float) -> None:
        daemon_sleeps.append(sec)
        fake_now[0] += sec

    def _runner_daemon(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, daemon_snaps.pop(0) if daemon_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-prev", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    summary = run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_daemon),
        interval_sec=310,
        poll_sec=10.0,
        max_cycles=2,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_daemon_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert summary["ok"] is True
    assert summary["stopped_reason"] == "max_cycles_reached"
    assert summary["submitted_v1"] == 1
    assert [h["status"] for h in summary["history"]] == ["transient_submit_error", "submitted"]
    assert 10.0 in daemon_sleeps


def test_update_mode_keeps_seed_identical_enforces_5_per_seed_and_skips_v1_duplicate_guard(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # Pre-existing seed_domain in Submission tim must NOT falsely confirm mode="update"
    existing_team_snap = """
    - region "Submission tim: 1, skor sementara 18" [ref=e711]
      - link "upd-seed88.xyz" [ref=e713]
    """
    assert detect_post_submit_confirmation(existing_team_snap, seed_domain="upd-seed88.xyz", mode="v1") is not None
    assert detect_post_submit_confirmation(existing_team_snap, seed_domain="upd-seed88.xyz", mode="update") is None

    # Record v1 already submitted for upd-seed88.xyz so v1 duplicate guard is armed
    st = AutopilotState(state_path)
    st.data["submitted_count"] = 1
    st.data["orca_submitted_domains"] = ["upd-seed88.xyz"]
    st.data["orca_submitted_clusters"] = ["CL-UPD-88"]
    st.save()

    fake_now = [1_820_000_000.0]

    # Submit 5 updates for the same seed_domain (even with varying submission_id) -> all 5 succeed without duplicate_blocked
    for idx in range(1, MAX_FREE_UPDATES_PER_SUBMISSION + 1):
        b = _make_valid_bundle(
            tmp_path / f"src_upd_{idx}",
            seed_domain="upd-seed88.xyz",
            submission_id=f"SUB-00070{idx}",
            cluster_id="CL-UPD-88",
        )
        enqueue_bundle(b, outbox_root=outbox, mode="update", cluster_id="CL-UPD-88")
        fake_now[0] += 320.0
        upd_preview = (
            PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT.replace("Kirim update ke-1 dari 5", f"Kirim update ke-{idx} dari 5")
            if idx < MAX_FREE_UPDATES_PER_SUBMISSION
            else PLAYBOOK_PREVIEW_UPDATE_SNAPSHOT.replace("Kirim update ke-1 dari 5", "Kirim update")
        )
        snaps = [LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT, upd_preview]
        cmds: list[list[str]] = []

        def _runner_u(cmd: list[str], _snaps: list[str] = snaps, _cmds: list[list[str]] = cmds, _p: str = upd_preview) -> tuple[int, str, str]:
            _cmds.append(list(cmd))
            if cmd[1] == "snapshot":
                return 0, _snaps.pop(0) if _snaps else _p, ""
            if cmd[1] == "screenshot":
                return 0, "", ""
            return 0, json.dumps({"ok": True, "message": "Update masuk"}), ""

        res_u = submit_next(
            "819b4074-ac49-4c85-88ae-810fa6d8d247",
            outbox_root=outbox,
            profile_path=profile_path,
            state_path=state_path,
            driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_u),
            clock_fn=lambda: fake_now[0],
            live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
        )
        assert res_u["ok"] is True, f"Update #{idx} failed: {res_u}"
        assert res_u["status"] == "submitted"
        assert res_u["mode"] == "update"
        assert res_u["seed_domain"] == "upd-seed88.xyz"
        assert any(c[1] == "click" and "@e35" in c for c in cmds)

    # 6th update for the same seed_domain (even with brand new submission_id) MUST hit 5-update cap!
    b6 = _make_valid_bundle(
        tmp_path / "src_upd_6",
        seed_domain="upd-seed88.xyz",
        submission_id="SUB-000799",
        cluster_id="CL-UPD-88",
    )
    with pytest.raises(UpdateCapExceededError):
        enqueue_bundle(b6, outbox_root=outbox, mode="update", cluster_id="CL-UPD-88")

    # Also verify seed_domain mismatch inside an update bundle is rejected cleanly
    b_bad = _make_valid_bundle(
        tmp_path / "src_upd_mismatch",
        seed_domain="other-seed99.xyz",
        submission_id="SUB-000800",
        cluster_id="CL-OTHER",
    )
    enq_m = enqueue_bundle(b_bad, outbox_root=outbox, mode="update", cluster_id="CL-OTHER")
    meta_p = Path(enq_m["path"]) / "queue_meta.json"
    meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
    meta_obj["seed_domain"] = "expected-seed99.xyz"
    meta_p.write_text(json.dumps(meta_obj), encoding="utf-8")
    fake_now[0] += 320.0
    res_mis = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)),
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_mis["ok"] is False
    assert res_mis["status"] == "validation_failed"
    assert any("seed_domain mismatch" in e for e in res_mis["errors"])


STICKY_HEADER_OCCLUDED_ERROR = (
    "Element '@e2565' is covered by <a.hk-brand> at its click point, so the input would land on "
    "that element instead. Dismiss or interact with the covering element first (it is often a "
    "dialog, banner, or sticky header)."
)


def test_sticky_header_click_occlusion_scrolls_resnapshots_and_retries_successfully(tmp_path: Path) -> None:
    # 1. Verify OrcaBrowserError.is_click_occluded detection and OrcaBrowserDriver.scroll() + eval fallback
    err_occ = OrcaBrowserError(STICKY_HEADER_OCCLUDED_ERROR, returncode=1, stderr=STICKY_HEADER_OCCLUDED_ERROR)
    assert err_occ.is_click_occluded is True
    assert err_occ.is_stale_ref is False

    scroll_cmds: list[list[str]] = []

    def _runner_scroll_fallback(cmd: list[str]) -> tuple[int, str, str]:
        scroll_cmds.append(list(cmd))
        if cmd[1] == "scroll":
            return 1, "", "scroll subcommand unavailable"
        if cmd[1] == "eval":
            return 0, json.dumps({"ok": True}), ""
        return 0, json.dumps({"ok": True}), ""

    drv_fb = OrcaBrowserDriver(orca_bin="orca", runner=_runner_scroll_fallback)
    drv_fb.scroll("page-scroll", direction="up", amount=320)
    assert scroll_cmds[0][1] == "scroll"
    assert "--direction" in scroll_cmds[0] and "up" in scroll_cmds[0]
    assert "--amount" in scroll_cmds[0] and "320" in scroll_cmds[0]
    assert scroll_cmds[1][1] == "eval"
    assert "window.scrollBy(0, -320)" in scroll_cmds[1]

    # 2. Submit button covered by <a.hk-brand>: scroll down 320 -> still covered -> scroll up 320 -> re-snapshot -> succeeds!
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="sticky-recover88.xyz",
        submission_id="SUB-000901",
        cluster_id="CL-STICKY-1",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    preview_snap_v1 = PLAYBOOK_PREVIEW_NEW_SNAPSHOT.replace("[ref=e25]", "[ref=e2565]")
    preview_snap_v2 = PLAYBOOK_PREVIEW_NEW_SNAPSHOT.replace("[ref=e25]", "[ref=e2570]")
    preview_snap_v3 = PLAYBOOK_PREVIEW_NEW_SNAPSHOT.replace("[ref=e25]", "[ref=e2575]")

    interactive_snaps = [
        PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT,  # initial load
        preview_snap_v1,                 # preview ready -> @e2565
        preview_snap_v2,                 # re-snapshot after scroll down 320 -> @e2570
        preview_snap_v3,                 # re-snapshot after scroll up 320 -> @e2575
    ]
    cmds_rec: list[list[str]] = []
    click_attempts = [0]

    def _runner_recover(cmd: list[str]) -> tuple[int, str, str]:
        cmds_rec.append(list(cmd))
        sub = cmd[1] if len(cmd) > 1 else ""
        if sub == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else preview_snap_v3, ""
            return 0, preview_snap_v1, ""
        if sub == "click":
            click_attempts[0] += 1
            if click_attempts[0] <= 2:
                return 1, "", STICKY_HEADER_OCCLUDED_ERROR
            return 0, json.dumps({"ok": True, "message": "Submission masuk H303-STICKY1"}), ""
        if sub == "scroll":
            return 0, json.dumps({"ok": True}), ""
        if sub == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_recover),
        dry_run=False,
        clock_fn=lambda: 1_830_000_000.0,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res["ok"] is True, res
    assert res["status"] == "submitted"
    assert res["clicked_submit"] is True

    scroll_invocations = [c for c in cmds_rec if c[1] == "scroll"]
    assert len(scroll_invocations) == 2
    assert "down" in scroll_invocations[0] and "320" in scroll_invocations[0]
    assert "up" in scroll_invocations[1] and "320" in scroll_invocations[1]

    click_invocations = [c for c in cmds_rec if c[1] == "click"]
    assert len(click_invocations) == 3
    assert "@e2565" in click_invocations[0]
    assert "@e2570" in click_invocations[1]
    assert "@e2575" in click_invocations[2]

    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["submitted"]) == 1
    assert len(q["failed"]) == 0


def test_sticky_header_click_occlusion_exhausted_returns_transient_without_moving_to_failed(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="sticky-exhaust88.xyz",
        submission_id="SUB-000902",
        cluster_id="CL-STICKY-2",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    preview_snap = PLAYBOOK_PREVIEW_NEW_SNAPSHOT.replace("[ref=e25]", "[ref=e2565]")
    interactive_snaps = [
        PLAYBOOK_EMPTY_SUBMIT_SNAPSHOT,
        preview_snap,
        preview_snap,
        preview_snap,
    ]
    cmds_exh: list[list[str]] = []

    def _runner_always_covered(cmd: list[str]) -> tuple[int, str, str]:
        cmds_exh.append(list(cmd))
        sub = cmd[1] if len(cmd) > 1 else ""
        if sub == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else preview_snap, ""
            return 0, preview_snap, ""
        if sub == "click":
            return 1, "", STICKY_HEADER_OCCLUDED_ERROR
        if sub == "scroll":
            return 0, json.dumps({"ok": True}), ""
        return 0, json.dumps({"ok": True}), ""

    res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_always_covered),
        dry_run=False,
        clock_fn=lambda: 1_831_000_000.0,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res["ok"] is False
    assert res["status"] == "transient_submit_error"
    assert res["retryable"] is True
    assert res["clicked_submit"] is False
    assert res["portal_error"]["occluded_click"] is True
    assert "covered by" in res["error"].lower()

    # Initial click + 2 scroll recovery attempts = 3 click attempts and 2 scroll calls
    assert len([c for c in cmds_exh if c[1] == "scroll"]) == 2
    assert len([c for c in cmds_exh if c[1] == "click"]) == 3

    # CRITICAL: bundle must stay in pending/, NEVER moved to failed/
    q = list_queue(outbox)
    assert len(q["pending"]) == 1
    assert len(q["failed"]) == 0
    assert len(q["submitted"]) == 0


def test_orca_submitter_respects_301s_interval_and_clamps_below_300s(tmp_path: Path) -> None:
    outbox = tmp_path / "outbox_301"
    profile_path = tmp_path / "profile_301.json"
    state_path = tmp_path / "state_301.json"

    b1 = _make_valid_bundle(tmp_path / "src_301", seed_domain="slot301-one.xyz", submission_id="SUB-000301", cluster_id="CL-3011")
    b2 = _make_valid_bundle(tmp_path / "src_301", seed_domain="slot301-two.xyz", submission_id="SUB-000302", cluster_id="CL-3012")
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")

    fake_now = [1_770_000_000.0]
    rec = _MockOrcaRecorder(snapshot_text=SAMPLE_SUBMIT_SNAPSHOT)
    driver = OrcaBrowserDriver(orca_bin="orca", runner=rec)
    inspect_submit_form(driver, "page-301", profile_path=profile_path)

    assert MIN_COOLDOWN_SEC == 300
    sub_low = OrcaQueueSubmitter(driver, cooldown_sec=120)
    assert sub_low.cooldown_sec == 300

    submitter = OrcaQueueSubmitter(
        driver,
        clock_fn=lambda: fake_now[0],
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
        cooldown_sec=301,
    )
    assert submitter.cooldown_sec == 301

    # First submission succeeds
    r1 = submitter.submit_next("page-301", outbox_root=outbox, profile_path=profile_path, state_path=state_path)
    assert r1["status"] == "submitted"

    # At t+100s with cooldown_sec=301 -> remaining_sec == 201.0 (not forced to 310s!)
    fake_now[0] += 100.0
    r_wait_301 = submitter.submit_next(
        "page-301",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        cooldown_sec=301,
    )
    assert r_wait_301["status"] == "cooldown_wait"
    assert r_wait_301["cooldown_sec"] == 301
    assert r_wait_301["remaining_sec"] == pytest.approx(201.0)

    # Attempting cooldown_sec=60 clamps cleanly to MIN_COOLDOWN_SEC (300s), never below 300s
    r_wait_clamped = submitter.submit_next(
        "page-301",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        cooldown_sec=60,
    )
    assert r_wait_clamped["status"] == "cooldown_wait"
    assert r_wait_clamped["cooldown_sec"] == 300
    assert r_wait_clamped["remaining_sec"] == pytest.approx(200.0)

    # At t+301s -> second submission proceeds cleanly without waiting for 310s!
    fake_now[0] += 201.0
    r2 = submitter.submit_next(
        "page-301",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        cooldown_sec=301,
    )
    assert r2["status"] == "submitted"
    assert r2["seed_domain"] == "slot301-two.xyz"


EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e33]
- button "Ganti dossier.pdf" [ref=e35]
- button "Kirim submission" [disabled, ref=e24]
"""

EXACT_DUPLICATE_FULL_SNAPSHOT = """
page: 819b4074-ac49-4c85-88ae-810fa6d8d247
Submit: 1 seed domain, claims.json, dan PDF dossier - https://imphnen.dev/hackaton-anti-judol/submit
- button "Ganti claims.json" [ref=e33]
- button "Ganti dossier.pdf" [ref=e35]
- StaticText "claims.json dan PDF sama persis dengan versi terakhir allforexabet88.pro. Tidak ada yang dikirim, jatah update tidak terpakai."
- button "Kirim submission" [disabled, ref=e24]
"""


def test_detect_exact_duplicate_saved_matches_indonesian_portal_notice() -> None:
    exact_msg = (
        "claims.json dan PDF sama persis dengan versi terakhir allforexabet88.pro. "
        "Tidak ada yang dikirim, jatah update tidak terpakai."
    )
    hit_exact = detect_exact_duplicate_saved(exact_msg)
    assert hit_exact is not None
    assert "sama persis dengan versi terakhir allforexabet88.pro" in hit_exact

    # Case-insensitive & individual phrase matches
    hit_upper = detect_exact_duplicate_saved("CLAIMS.JSON DAN PDF SAMA PERSIS DENGAN VERSI TERAKHIR bandardomtoto06.com.")
    assert hit_upper is not None

    hit_second_clause = detect_exact_duplicate_saved(
        '- StaticText "Tidak ada yang dikirim, jatah update tidak terpakai."'
    )
    assert hit_second_clause is not None

    # Wrapped across lines
    hit_wrapped = detect_exact_duplicate_saved(
        '- StaticText "claims.json dan PDF sama persis"\n- StaticText "dengan versi terakhir tokomain78.com."'
    )
    assert hit_wrapped is not None

    # Non-matching snapshots return None
    assert detect_exact_duplicate_saved("") is None
    assert detect_exact_duplicate_saved(PLAYBOOK_PREVIEW_NEW_SNAPSHOT) is None
    assert detect_exact_duplicate_saved(LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT) is None


def test_submit_next_reconciles_exact_duplicate_into_submitted_without_form_locked(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="allforexabet88.pro",
        submission_id="SUB-000014",
        cluster_id="CL-0014",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")

    # Seed state with an old last_submit_epoch (> 310s ago) to verify reconciliation does NOT reset it forward
    prior_epoch = 1_840_000_000.0
    now_epoch = prior_epoch + 600.0
    st_init = AutopilotState(state_path)
    st_init.data["last_submit_epoch"] = prior_epoch
    st_init.data["last_submit_at"] = "2026-12-06T00:00:00+07:00"
    st_init.data["submissions"]["SUB-000014"] = {
        "submission_id": "SUB-000014",
        "seed_domain": "allforexabet88.pro",
        "cluster_id": "CL-0014",
        "v1_submitted": False,
    }
    st_init.save()

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    # 1. dry_run=True must NOT move the bundle or mutate state
    dry_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT,
    ]
    dry_cmds: list[list[str]] = []

    def _runner_dry(cmd: list[str]) -> tuple[int, str, str]:
        dry_cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, dry_snaps.pop(0) if dry_snaps else EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT, ""
            return 0, EXACT_DUPLICATE_FULL_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    res_dry = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_dry),
        dry_run=True,
        clock_fn=lambda: now_epoch,
        sleep_fn=lambda _s: None,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res_dry["ok"] is True
    assert res_dry["status"] == "dry_run_ready"
    assert len(list_queue(outbox)["pending"]) == 1
    assert len(list_queue(outbox)["submitted"]) == 0
    assert AutopilotState(state_path).data["submissions"]["SUB-000014"]["v1_submitted"] is False

    # 2. Real submit_next reconciles exact duplicate into submitted/ instead of returning form_locked
    real_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,
        EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT,
    ]
    real_cmds: list[list[str]] = []
    real_sleeps: list[float] = []

    def _runner_dup(cmd: list[str]) -> tuple[int, str, str]:
        real_cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, real_snaps.pop(0) if real_snaps else EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT, ""
            return 0, EXACT_DUPLICATE_FULL_SNAPSHOT, ""
        return 0, json.dumps({"ok": True}), ""

    res = submit_next(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_dup),
        dry_run=False,
        clock_fn=lambda: now_epoch,
        sleep_fn=lambda s: real_sleeps.append(s),
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )
    assert res["ok"] is True
    assert res["status"] == "submitted"
    assert res["reconciled_duplicate"] is True
    assert res["clicked_submit"] is False
    assert "sama persis dengan versi terakhir allforexabet88.pro" in res["portal_notice"]
    assert res["reloaded_portal"] is True
    # Caught immediately on first preview poll without wasting 45s polling
    assert real_sleeps == []
    # Portal reloaded to clear rejected preview form
    assert any(c[1] == "goto" and DEFAULT_PORTAL_SUBMIT_URL in c for c in real_cmds)
    assert not any(c[1] == "click" for c in real_cmds)

    # Queue moved atomically to submitted/ with reconciliation receipt
    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["failed"]) == 0
    assert len(q["submitted"]) == 1
    receipt = json.loads(Path(res["receipt_path"]).read_text(encoding="utf-8"))
    assert receipt["reconciled_duplicate"] is True
    assert receipt["status"] == "reconciled_already_submitted"
    assert "sama persis dengan versi terakhir allforexabet88.pro" in receipt["portal_notice"]

    # State and AbuseTracker updated, and last_submit_epoch NOT pushed forward
    st_after = AutopilotState(state_path)
    assert st_after.data["submitted_count"] == 1
    assert st_after.data["submissions"]["SUB-000014"]["v1_submitted"] is True
    assert "allforexabet88.pro" in st_after.data["orca_submitted_domains"]
    assert "CL-0014" in st_after.data["orca_submitted_clusters"]
    assert st_after.data["last_submit_epoch"] == pytest.approx(prior_epoch)
    tracker = AbuseTracker(b1 / "abuse_ledger.json")
    assert tracker.data["v1_submitted"] is True


def test_run_daemon_continues_straight_to_next_bundle_after_reconciling_exact_duplicate(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="bandardomtoto06.com",
        submission_id="SUB-000021",
        cluster_id="CL-0021",
    )
    b2 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="tokomain78.com",
        submission_id="SUB-000022",
        cluster_id="CL-0022",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    dup_full_b1 = EXACT_DUPLICATE_FULL_SNAPSHOT.replace("allforexabet88.pro", "bandardomtoto06.com")
    interactive_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 1 initial
        EXACT_DUPLICATE_INTERACTIVE_DISABLED_SNAPSHOT, # cycle 1 preview (disabled) -> full check reconciles!
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 2 initial (immediately after goto reload)
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,                 # cycle 2 preview ready!
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,       # cycle 2 post-submit confirmation!
    ]
    full_snaps = [
        dup_full_b1,                                   # cycle 1 full snapshot -> exact duplicate notice!
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,                 # cycle 2 full snapshot -> clean preview!
    ]
    daemon_cmds: list[list[str]] = []
    daemon_sleeps: list[float] = []
    fake_now = [1_850_000_000.0]

    def _daemon_sleep(sec: float) -> None:
        daemon_sleeps.append(sec)
        fake_now[0] += sec

    def _runner_daemon(cmd: list[str]) -> tuple[int, str, str]:
        daemon_cmds.append(list(cmd))
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, full_snaps.pop(0) if full_snaps else PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-next", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    summary = run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_daemon),
        interval_sec=310,
        poll_sec=10.0,
        max_cycles=2,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_daemon_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )

    assert summary["ok"] is True
    assert summary["stopped_reason"] == "max_cycles_reached"
    assert summary["submitted_v1"] == 2
    assert len(summary["history"]) == 2
    assert summary["history"][0]["status"] == "submitted"
    assert summary["history"][0]["reconciled_duplicate"] is True
    assert summary["history"][0]["seed_domain"] == "bandardomtoto06.com"
    assert summary["history"][1]["status"] == "submitted"
    assert summary["history"][1].get("reconciled_duplicate") is None
    assert summary["history"][1]["seed_domain"] == "tokomain78.com"
    # No 310s cooldown sleep between reconciled duplicate and the next pending bundle
    assert daemon_sleeps == []
    assert any(c[1] == "goto" and DEFAULT_PORTAL_SUBMIT_URL in c for c in daemon_cmds)

    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["failed"]) == 0
    assert len(q["submitted"]) == 2
    assert AutopilotState(state_path).data["submitted_count"] == 2


def test_run_daemon_jam_guard_moves_bundle_after_two_transient_preview_errors_and_advances(tmp_path: Path) -> None:
    outbox = tmp_path / "h303_outbox"
    profile_path = tmp_path / "h303_submit_profile.json"
    state_path = tmp_path / "h303_autopilot_state.json"

    b1 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="jammed-preview1.xyz",
        submission_id="SUB-000701",
        cluster_id="CL-JAM-01",
    )
    b2 = _make_valid_bundle(
        tmp_path / "src",
        seed_domain="clean-next2.xyz",
        submission_id="SUB-000702",
        cluster_id="CL-JAM-02",
    )
    enqueue_bundle(b1, outbox_root=outbox, mode="v1")
    enqueue_bundle(b2, outbox_root=outbox, mode="v1")

    rec_insp = _MockOrcaRecorder(snapshot_text=LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT)
    inspect_submit_form(
        OrcaBrowserDriver(orca_bin="orca", runner=rec_insp),
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        profile_path=profile_path,
    )

    interactive_snaps = [
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 1 b1 initial
        PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT,  # cycle 1 b1 preview -> Coba cek lagi (attempt 1)
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 2 b1 initial after reload
        PREVIEW_TRANSIENT_ALERT_INTERACTIVE_SNAPSHOT,  # cycle 2 b1 preview -> Coba cek lagi (attempt 2 -> jam guard!)
        LIVE_UNLOCKED_RADIO_DUAL_UPLOAD_SNAPSHOT,      # cycle 3 b2 initial
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,                 # cycle 3 b2 preview ready
        PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT,       # cycle 3 b2 submitted!
    ]
    full_snaps = [
        PREVIEW_TRANSIENT_ALERT_FULL_ONLY_SNAPSHOT,    # diagnostic snapshot on jam guard
        PLAYBOOK_PREVIEW_NEW_SNAPSHOT,                 # cycle 3 b2 full preview
    ]
    daemon_sleeps: list[float] = []
    fake_now = [1_860_000_000.0]

    def _daemon_sleep(sec: float) -> None:
        daemon_sleeps.append(sec)
        fake_now[0] += sec

    def _runner_daemon(cmd: list[str]) -> tuple[int, str, str]:
        if cmd[1] == "snapshot":
            if "--interactive" in cmd:
                return 0, interactive_snaps.pop(0) if interactive_snaps else PLAYBOOK_POST_SUBMIT_CONFIRMED_SNAPSHOT, ""
            return 0, full_snaps.pop(0) if full_snaps else PLAYBOOK_PREVIEW_NEW_SNAPSHOT, ""
        if cmd[1] == "click":
            return 0, json.dumps({"id": "rpc-click-jam", "ok": True, "result": {"clicked": True}}), ""
        if cmd[1] == "screenshot":
            return 0, "", ""
        return 0, json.dumps({"ok": True}), ""

    summary = run_daemon(
        "819b4074-ac49-4c85-88ae-810fa6d8d247",
        outbox_root=outbox,
        profile_path=profile_path,
        state_path=state_path,
        driver=OrcaBrowserDriver(orca_bin="orca", runner=_runner_daemon),
        interval_sec=310,
        poll_sec=10.0,
        max_cycles=3,
        clock_fn=lambda: fake_now[0],
        sleep_fn=_daemon_sleep,
        live_check_fn=lambda d: (True, f"LIVE_200:{d}"),
    )

    assert summary["ok"] is True
    assert summary["submitted_v1"] == 1
    assert [h["status"] for h in summary["history"]] == [
        "transient_submit_error",
        "transient_submit_error",
        "submitted",
    ]
    assert summary["history"][1]["jam_guard_triggered"] is True
    assert summary["history"][2]["seed_domain"] == "clean-next2.xyz"
    assert daemon_sleeps == [10.0]

    q = list_queue(outbox)
    assert len(q["pending"]) == 0
    assert len(q["failed"]) == 1
    assert q["failed"][0]["seed_domain"] == "jammed-preview1.xyz"
    assert q["failed"][0]["error"]["error_code"] == "TRANSIENT_SUBMIT_RETRY_EXHAUSTED"
    assert q["failed"][0]["error"]["attempts"] == 2
    assert len(q["submitted"]) == 1
    assert q["submitted"][0]["seed_domain"] == "clean-next2.xyz"










