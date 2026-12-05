"""End-to-end integration tests for unified Hackathon 303 CLI, Vault-to-Dossier flow, and abuse_whois."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
from PIL import Image
from typer.testing import CliRunner

from r303.cli import app as root_cli_app
from r303.db import VaultDB
from r303.hackathon303 import (
    AbuseTracker,
    EvidenceBundle,
    NetraClient,
    audit_vault_roots,
    build_dossier,
    correlate_clusters,
    generate_abuse_kit,
    lookup_abuse_contacts,
    validate_submission,
)
from r303.hackathon303.evidence_collector import now_wib_iso


def test_unified_cli_h303_help_and_commands() -> None:
    runner = CliRunner()
    res = runner.invoke(root_cli_app, ["h303", "--help"])
    assert res.exit_code == 0, res.output
    for cmd_name in (
        "audit-vault",
        "verify-roots",
        "prepare-dossier",
        "validate-submission",
        "generate-abuse-kit",
        "attach-ticket",
        "check-effect",
    ):
        assert cmd_name in res.output, f"Missing CLI subcommand: {cmd_name}"


def test_end_to_end_vault_to_cluster_dossier_and_abuse_kit(tmp_path: Path, monkeypatch: Any) -> None:
    # 1. Populate temporary VaultDB with multi-class correlated roots + excluded records.
    db_path = tmp_path / "vault.db"
    db = VaultDB(db_path)
    db.upsert_candidates([
        {
            "raw_url": "https://gacor777.xyz/",
            "source": "feeds",
            "category": "JUDOL",
            "heuristic_score": 96,
        },
        {
            "raw_url": "https://gacor777-login.com/",
            "source": "mirror",
            "category": "JUDOL",
            "heuristic_score": 90,
        },
        {
            "raw_url": "https://gacor777-rtp.net/",
            "source": "mirror",
            "category": "JUDOL",
            "heuristic_score": 88,
        },
        {
            "raw_url": "https://dinas.go.id/assets/slot-gacor",
            "source": "gov_edu",
            "category": "DEFACEMENT_JUDOL",
            "heuristic_score": 92,
        },
    ])
    sans_json = json.dumps(["gacor777.xyz", "gacor777-login.com", "gacor777-rtp.net"])
    db.update_verification(
        "gacor777.xyz",
        status="VERIFIED",
        verify_grade="BOUNTY_LOCKED_3X",
        verify_passes=3,
        http_status=200,
        title="GACOR777 | Slot Gacor Hari Ini",
        favicon_hash="-88112233",
        tls_sans_json=sans_json,
        evidence_snippet="slot gacor deposit qris /link-alternatif",
    )
    db.update_verification(
        "gacor777-login.com",
        status="VERIFIED",
        verify_grade="BOUNTY_LOCKED_3X",
        verify_passes=3,
        http_status=200,
        title="GACOR777 Login",
        favicon_hash="-88112233",
        tls_sans_json=sans_json,
        evidence_snippet="outbound_from=gacor777.xyz",
    )
    db.update_verification(
        "gacor777-rtp.net",
        status="VERIFIED",
        verify_grade="BOUNTY_LOCKED_3X",
        verify_passes=3,
        http_status=200,
        title="GACOR777 RTP Live",
        favicon_hash="-88112233",
        tls_sans_json=sans_json,
        evidence_snippet="outbound_from=gacor777.xyz",
    )
    db.update_verification(
        "dinas.go.id/assets/slot-gacor",
        status="VERIFIED",
        verify_grade="BOUNTY_LOCKED_3X",
        verify_passes=3,
        http_status=200,
    )

    # 2. Run CLI `r303 h303 audit-vault` against temporary VaultDB.
    manifest_path = tmp_path / "clusters.json"
    runner = CliRunner()
    audit_res = runner.invoke(
        root_cli_app,
        ["h303", "audit-vault", "--db", str(db_path), "--out", str(manifest_path)],
    )
    assert audit_res.exit_code == 0, audit_res.output
    assert manifest_path.is_file()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["summary"]["multi_class_valid_clusters"] == 1
    top_cluster = manifest["clusters"][0]
    assert top_cluster["cluster_valid_multi_class"] is True
    assert top_cluster["seed_domain"] in {"gacor777.xyz", "gacor777-login.com", "gacor777-rtp.net"}
    assert "content_tracker" in top_cluster["strong_signal_classes"]
    assert "certificate" in top_cluster["strong_signal_classes"]
    assert "mirror_graph" in top_cluster["strong_signal_classes"]

    # Also verify Python API equivalence.
    vault_audit = audit_vault_roots(db_path, max_seed_examples=100)
    direct_manifest = correlate_clusters(vault_audit["eligible_seeds"], require_bounty_locked=True)
    assert direct_manifest["summary"]["total_clusters"] == 1

    # 3. Build 2-pass dossier + claims.json and validate via Lampiran C rules.
    shot_path = tmp_path / "shot1.png"
    Image.new("RGB", (640, 360), color=(24, 32, 48)).save(shot_path)
    ts = now_wib_iso()
    bundle = EvidenceBundle(
        seed_domain=str(top_cluster["seed_domain"]),
        root_domain=str(top_cluster["seed_domain"]),
        category_claim="judol",
        found_at=ts,
        captured_at_wib=ts,
        http_status=200,
        final_url=f"https://{top_cluster['seed_domain']}/",
        page_title="GACOR777 | Slot Gacor Hari Ini",
        http_headers={"server": "nginx", "content-type": "text/html"},
        raw_html_sha256="c" * 64,
        favicon_mmh3="-88112233",
        dns_records={"A": ["103.28.14.88"], "NS": ["ns1.example-host.net", "ns2.example-host.net"]},
        origin_attribution={"behind_cdn": False, "primary_origin_ip": "103.28.14.88", "primary_origin_asn": "AS135472"},
        fingerprint={"frameworks": ["Next.js"]},
        keyword_evidence={
            "page_score": 92,
            "matched_terms": ["slot gacor", "rtp live"],
            "promo_quotes": ["Slot Gacor Hari Ini"],
        },
        link_alt_mirrors=[
            {"domain": "gacor777-login.com", "url": "https://gacor777-login.com/", "http_status": 200, "is_live": True},
            {"domain": "gacor777-rtp.net", "url": "https://gacor777-rtp.net/", "http_status": 200, "is_live": True},
        ],
        cluster_id=top_cluster["cluster_id"],
        cluster_signal_classes=top_cluster["strong_signal_classes"],
        cluster_domains=[{"domain": d} for d in top_cluster["cluster_claim"] if d != top_cluster["seed_domain"]],
        payment_evidence={
            "banks": [{"bank": "BCA", "account_number": "7390118842", "account_name": "PT Digital"}],
            "ewallets": [{"provider": "DANA", "account_id": "081299001122", "account_name": "GACOR777"}],
        },
        screenshots=[{"url": f"https://{top_cluster['seed_domain']}/", "label": "Screenshot 01", "bannered_path": str(shot_path)}],
    )

    sub_dir = tmp_path / "submission"
    ev_path = sub_dir / "evidence.json"
    sub_dir.mkdir(parents=True, exist_ok=True)
    ev_path.write_text(json.dumps(bundle.to_dict(), indent=2), encoding="utf-8")

    # Test prepare-dossier with NETRA_API_KEY unset (graceful deterministic fallback + reminder).
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    monkeypatch.setattr("r303.hackathon303.cli.settings.netra_api_key", "")
    prep_res = runner.invoke(
        root_cli_app,
        [
            "h303",
            "prepare-dossier",
            "--seed-domain",
            bundle.seed_domain,
            "--out-dir",
            str(sub_dir),
            "--evidence-json",
            str(ev_path),
            "--team",
            "Tim Integrasi",
            "--contact",
            "ketua@example.com",
        ],
    )
    assert prep_res.exit_code == 0, prep_res.output
    assert "NETRA_API_KEY" in prep_res.output
    assert (sub_dir / "dossier.pdf").is_file()
    assert (sub_dir / "claims.json").is_file()

    val_rep = validate_submission(sub_dir / "claims.json", sub_dir / "dossier.pdf")
    assert val_rep.valid is True, val_rep.errors

    # 4. Verify abuse_kit abuse_whois enrichment + fallback & Free Update workflow.
    mock_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(404)), verify=True)
    contacts = lookup_abuse_contacts(
        bundle,
        client=mock_client,
        rdap_domain_fn=lambda _c, _d: {"registrar": "", "abuse_email": "", "source": ""},
        ip_asn_fn=lambda _c, _ip: {"org": "", "abuse_emails": []},
        abuse_whois_fn=lambda target: {
            "registrar_provider": "NameSilo, LLC",
            "registrar_contact": "abuse@namesilo.com",
            "hosting_provider": "IDCloudHost",
            "hosting_contact": "abuse@idcloudhost.com",
        },
    )
    by_rail = {c.rail: c for c in contacts}
    assert by_rail["registrar"].contact_email == "abuse@namesilo.com"
    assert by_rail["origin_hosting"].contact_email == "abuse@idcloudhost.com"

    # Also verify safe fallback if abuse_whois raises or returns empty.
    fallback_contacts = lookup_abuse_contacts(
        bundle,
        client=mock_client,
        rdap_domain_fn=lambda _c, _d: {"registrar": "Fallback Registrar", "abuse_email": "reg@example.com", "source": "rdap.org"},
        ip_asn_fn=lambda _c, _ip: {"org": "Fallback ASN", "abuse_emails": ["noc@example.com"]},
        abuse_whois_fn=lambda _t: (_ for _ in ()).throw(RuntimeError("offline")),
    )
    fb_by_rail = {c.rail: c for c in fallback_contacts}
    assert fb_by_rail["registrar"].contact_email == "reg@example.com"
    assert fb_by_rail["origin_hosting"].contact_email == "noc@example.com"

    kit = generate_abuse_kit(bundle, sub_dir, v1_submitted=True, reporter_team="Tim Integrasi", reporter_contact="ketua@example.com")
    assert len(kit.draft_files) == 5

    tracker = AbuseTracker(sub_dir / "abuse_ledger.json")
    tracker.mark_v1_submitted(seed_domain=bundle.seed_domain, submission_id="SUB-000001")
    tracker.record_ticket(rail="registrar", target="NameSilo", ref_id="TKT-9910")
    upd = tracker.apply_free_update(bundle, sub_dir, submission_id="SUB-000001", team="Tim Integrasi", contact="ketua@example.com")
    assert upd.pypdf_verified is True

    # Ensure zero em-dash in updated hackathon303 modules and this test file.
    for p in (
        Path(__file__).resolve().parent.parent / "r303" / "hackathon303" / "__init__.py",
        Path(__file__).resolve().parent.parent / "r303" / "hackathon303" / "cli.py",
        Path(__file__).resolve().parent.parent / "r303" / "hackathon303" / "abuse_kit.py",
        Path(__file__).resolve(),
    ):
        assert "\u2014" not in p.read_text(encoding="utf-8")
