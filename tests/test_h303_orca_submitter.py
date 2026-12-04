"""Comprehensive unit & integration tests for Orca Browser Sequential Auto-Submitter & Folder Outbox Queue."""

from __future__ import annotations

from datetime import timedelta
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from PIL import Image
import pytest
from typer.testing import CliRunner

from r303.cli import app as root_cli_app
from r303.dashboard import create_app
from r303.db import VaultDB
from r303.hackathon303.abuse_kit import AbuseTracker
from r303.hackathon303.autopilot import AutopilotState
from r303.hackathon303.dossier_builder import build_dossier
from r303.hackathon303.evidence_collector import EvidenceBundle, now_wib, now_wib_iso
from r303.hackathon303.orca_submitter import (
    DEFAULT_COOLDOWN_SEC,
    MAX_FREE_UPDATES_PER_SUBMISSION,
    DuplicateSubmissionError,
    OrcaBrowserDriver,
    OrcaCLINotFoundError,
    OrcaQueueSubmitter,
    OutboxQueue,
    OutboxValidationError,
    UpdateCapExceededError,
    detect_portal_blocker,
    enqueue_bundle,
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


def test_cooldown_310s_free_update_bypass_cap_and_live_http_gate(tmp_path: Path) -> None:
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

    # 3. Free updates (1..5) for SUB-000001 bypass the 310s cooldown immediately!
    for upd_idx in range(1, MAX_FREE_UPDATES_PER_SUBMISSION + 1):
        enqueue_bundle(b1, outbox_root=outbox, mode="update", cluster_id="CL-0001")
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
    fake_now[0] += 215.0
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
