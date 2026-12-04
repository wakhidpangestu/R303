"""Tests for Hackathon 303 templates, dossier PDF polish, dashboard readiness APIs & docs."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfReader

from r303.dashboard import create_app
from r303.db import VaultDB
from r303.hackathon303.dossier_builder import (
    MAX_PDF_BYTES,
    NumberedCanvas,
    add_provenance_banner,
    build_dossier,
    load_official_template,
    render_claims_template,
    render_dossier_markdown_from_bundle,
    validate_submission,
)
from r303.hackathon303.evidence_collector import BaselineSnapshot, EvidenceBundle, now_wib_iso
from r303.workbench_ui import WORKBENCH_HTML

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = REPO_ROOT / "templates" / "hackathon303"

EXPECTED_TEMPLATES = (
    "claims.template.json",
    "dossier_template.md",
    "abuse_origin_vps.md",
    "abuse_registrar.md",
    "abuse_cloudflare.md",
    "abuse_komdigi_trustpositif.md",
    "abuse_ads_payment.md",
    "top20_writeup_template.md",
)

EXPECTED_LAMPIRAN_B_KEYS = {
    "submission_id",
    "team",
    "seed_domain",
    "category_claim",
    "found_at",
    "claims",
    "cluster_claim",
    "tools_used",
    "ai_used",
    "contact",
}


def test_official_templates_exist_and_zero_em_dash() -> None:
    for fname in EXPECTED_TEMPLATES:
        p = TEMPLATES_DIR / fname
        assert p.is_file(), f"Missing official template: {p}"
        txt = p.read_text(encoding="utf-8")
        assert len(txt.strip()) > 100
        assert "\u2014" not in txt, f"Em-dash found in {fname}"

    claims_tpl = json.loads((TEMPLATES_DIR / "claims.template.json").read_text(encoding="utf-8"))
    assert set(claims_tpl.keys()) == EXPECTED_LAMPIRAN_B_KEYS
    assert isinstance(claims_tpl["claims"], list) and len(claims_tpl["claims"]) >= 5
    ai_joined = " ".join(claims_tpl["ai_used"]).lower()
    assert "deepseek" in ai_joined and "netra" in ai_joined


def test_docs_and_env_example_zero_em_dash_and_no_secrets() -> None:
    targets = [
        REPO_ROOT / "docs" / "HACKATHON_303_STRATEGY.md",
        REPO_ROOT / "README.md",
        REPO_ROOT / ".env.example",
        REPO_ROOT / "r303" / "static" / "h303_panel.js",
        REPO_ROOT / "r303" / "hackathon303" / "dossier_builder.py",
    ]
    for p in targets:
        assert p.is_file(), f"Missing file: {p}"
        txt = p.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Forbidden em-dash found in {p.name}"

    env_txt = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in ("NETRA_API_KEY=", "H303_TEAM_NAME=", "H303_CONTACT_EMAIL=", "URLSCAN_API_KEY="):
        assert key in env_txt
    assert not re.search(r"sk-[A-Za-z0-9_-]{20,}", env_txt)

    strategy_txt = (REPO_ROOT / "docs" / "HACKATHON_303_STRATEGY.md").read_text(encoding="utf-8")
    for expected_term in ("Submit-v1-First", "uncover", "tlsx", "cdncheck", "asnmap", "gowitness", "2x24", "3x24"):
        assert expected_term in strategy_txt


def test_dossier_builder_numbered_canvas_and_template_helpers(tmp_path: Path) -> None:
    assert NumberedCanvas is not None
    raw_img = tmp_path / "shot01_raw.png"
    bannered_img = tmp_path / "shot01.jpg"
    Image.new("RGB", (1440, 900), color=(20, 30, 48)).save(raw_img, format="PNG")
    add_provenance_banner(
        raw_img,
        bannered_img,
        url="https://contoh-slot123.xyz/",
        http_status=200,
        captured_at_wib=now_wib_iso(),
        raw_sha256="a" * 64,
        label="Screenshot 01 | Halaman Utama",
    )

    bundle = EvidenceBundle(
        seed_domain="contoh-slot123.xyz",
        root_domain="contoh-slot123.xyz",
        category_claim="judol",
        found_at=now_wib_iso(),
        captured_at_wib=now_wib_iso(),
        final_url="https://contoh-slot123.xyz/",
        http_status=200,
        http_headers={"server": "cloudflare", "content-type": "text/html"},
        raw_html_sha256="b" * 64,
        dns_records={"A": ["104.21.44.18"], "NS": ["dana.ns.cloudflare.com"]},
        asn_info={"asn": "AS13335", "org": "Cloudflare, Inc."},
        whois_info={"registrar": "Namecheap, Inc.", "abuse_email": "abuse@namecheap.com"},
        keyword_evidence={
            "category": "judol",
            "page_score": 95,
            "matched_terms": ["slot gacor", "rtp live", "deposit qris"],
            "promo_quotes": ["Bonus New Member 100%"],
            "deposit_links": ["https://contoh-slot123.xyz/deposit"],
            "pasaran_togel": ["Singapore", "Hongkong"],
            "min_amounts": ["Rp10.000"],
        },
        link_alt_page="https://contoh-slot123.xyz/link-alternatif",
        link_alt_mirrors=[
            {"domain": "slot123-login.com", "url": "https://slot123-login.com/", "http_status": 200, "is_live": True},
            {"domain": "slot123-rtp.net", "url": "https://slot123-rtp.net/", "http_status": 200, "is_live": True},
        ],
        cluster_id="CL-00441",
        cluster_signal_classes=["content_tracker", "certificate", "mirror_graph"],
        favicon_mmh3="-1288473911",
        cluster_domains=[
            {"domain": "slot123-login.com", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["content_tracker", "certificate"]},
            {"domain": "slot123-rtp.net", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["content_tracker", "mirror_graph"]},
        ],
        payment_evidence={
            "banks": [{"bank": "BCA", "account_number": "7390118842", "account_name": "PT Sinar Digital", "raw_snippet": "BCA 7390118842"}],
            "qris": [{"nmid": "ID2024339812001", "merchant_name": "PT Sinar Digital", "raw_snippet": "NMID ID2024339812001"}],
            "virtual_accounts": [{"va_number": "3901081288991122", "prefix": "3901", "bank_hint": "BCA VA", "pg_hint": "Aggregator"}],
            "min_amounts": ["Rp10.000"],
            "currency": "IDR",
        },
        ads_trackers={"ga_ids": ["G-7XK9QW2LMP"], "adsense_ids": ["ca-pub-4192837561029384"]},
        abuse_actions=[{"rail": "origin_hosting", "target": "IDCloudHost", "ref_id": "HS-2291-XYZ", "status": "Terkirim"}],
        baseline=BaselineSnapshot(domain="contoh-slot123.xyz", dns_a=["104.21.44.18"], http_status=200, is_active=True, captured_at_wib=now_wib_iso()),
        screenshots=[{"label": "Screenshot 01 | Halaman Utama", "url": "https://contoh-slot123.xyz/", "bannered_path": str(bannered_img), "raw_sha256": "a" * 64}],
        suggested_claims=["EVID_BASIC", "EVID_ACTIVE", "LINK_ALT", "KLASTER_SIG2", "KLASTER_3", "PAY_BANK", "PAY_QRIS", "ADS_NETWORK", "ACT_TICKET"],
    )

    out_dir = tmp_path / "SUB-000123"
    res = build_dossier(bundle, out_dir, submission_id="SUB-000123", team="Garuda Null", contact="ketua@example.com")
    assert res.pypdf_verified is True, f"pypdf errors: {res.pypdf_errors}"
    assert res.pdf_size_bytes <= MAX_PDF_BYTES
    assert res.total_pages >= 8

    reader = PdfReader(res.pdf_path)
    assert len(reader.pages) == res.total_pages
    for idx, page in enumerate(reader.pages, start=1):
        txt = page.extract_text() or ""
        assert f"Halaman {idx} / {res.total_pages}" in txt, f"Missing footer on page {idx}: {txt[-120:]!r}"
        assert "??" not in txt
        assert "\u2014" not in txt
        assert "SUB-000123 | contoh-slot123.xyz" in txt
        assert "Tim Garuda Null" in txt

    report = validate_submission(Path(res.claims_path), Path(res.pdf_path))
    assert report.valid is True, f"Validation failed: {report.errors}"
    assert report.score is not None and report.score.capped_total == 20

    # Template helper verification + path traversal rejection
    rendered_claims = render_claims_template("https://www.contoh-slot123.xyz/login", submission_id="SUB-000777", team="Tim Uji")
    assert rendered_claims["seed_domain"] == "contoh-slot123.xyz"
    assert rendered_claims["submission_id"] == "SUB-000777"
    md = render_dossier_markdown_from_bundle(bundle, res.claims_payload, res.score)
    assert "\u2014" not in md
    assert "SUB-000123" in md
    assert "contoh-slot123.xyz" in md
    assert "load_official_template" not in md

    tpl_content = load_official_template("dossier_template.md")
    assert "Lampiran C" in tpl_content
    try:
        load_official_template("../README.md")
        raise AssertionError("Expected ValueError on path traversal")
    except ValueError:
        pass


def test_h303_dashboard_endpoints_empty_populated_and_no_secret_leak(tmp_path: Path, monkeypatch) -> None:
    secret_val = "sk-netra-super-secret-value-9988776655"
    monkeypatch.setenv("NETRA_API_KEY", secret_val)

    db = VaultDB(tmp_path / "r303.db")
    app = create_app(db=db)
    client = TestClient(app)

    # 1. Empty state returns HTTP 200 cleanly and never leaks NETRA_API_KEY
    r_ov = client.get("/api/h303/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["ok"] is True
    assert ov["has_data"] is False
    assert ov["netra_configured"] is True
    assert ov["go_binaries_total"] == 12
    assert secret_val not in r_ov.text

    r_cl = client.get("/api/h303/clusters")
    assert r_cl.status_code == 200
    assert r_cl.json()["has_data"] is False
    assert secret_val not in r_cl.text

    r_sub = client.get("/api/h303/submissions")
    assert r_sub.status_code == 200
    assert r_sub.json()["has_data"] is False
    assert secret_val not in r_sub.text

    # 2. Populated state
    (tmp_path / "h303_root_clusters.json").write_text(
        json.dumps({
            "summary": {"total_clusters": 2, "multi_class_valid_clusters": 1, "submission_eligible_clusters": 1},
            "vault_audit": {"distinct_valid_roots_locked": {"JUDOL": 5, "PHISHING_ID": 1, "PINJOL_ILEGAL": 0}},
            "clusters": [
                {
                    "rank": 1,
                    "cluster_id": "CL-0001",
                    "seed_domain": "contoh-slot123.xyz",
                    "domain_count": 4,
                    "cluster_valid_multi_class": True,
                    "strong_signal_classes": ["content_tracker", "certificate"],
                    "projected_score": 20,
                    "slot_tier": "FULL_1X",
                    "domains": ["contoh-slot123.xyz", "slot123-login.com"],
                }
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "h303_verified_vault.json").write_text(
        json.dumps({"total_probed": 5, "live_200_count": 4, "parked_count": 1, "updated_at": now_wib_iso()}),
        encoding="utf-8",
    )
    (tmp_path / "h303_autopilot_state.json").write_text(
        json.dumps({"status": "completed", "stage": "done", "submissions_built": 1}),
        encoding="utf-8",
    )

    sub_dir = tmp_path / "h303_submissions" / "SUB-000001"
    bundle = EvidenceBundle(
        seed_domain="contoh-slot123.xyz",
        root_domain="contoh-slot123.xyz",
        category_claim="judol",
        found_at=now_wib_iso(),
        http_status=200,
        abuse_actions=[{"rail": "origin_hosting", "target": "Host", "ref_id": "HS-2291-XYZ", "status": "Terkirim"}],
        suggested_claims=["EVID_BASIC", "EVID_ACTIVE", "PAY_VA", "ADS_NETWORK", "ACT_TICKET"],
    )
    build_dossier(bundle, sub_dir, submission_id="SUB-000001", team="Garuda Null")

    ov2 = client.get("/api/h303/overview").json()
    assert ov2["has_data"] is True
    assert ov2["submissions_count"] == 1
    assert ov2["submissions_valid_count"] == 1
    assert ov2["verified_vault"]["live_200_count"] == 4
    assert ov2["cluster_summary"]["multi_class_valid_clusters"] == 1

    cl2 = client.get("/api/h303/clusters").json()
    assert cl2["has_data"] is True
    assert cl2["clusters"][0]["seed_domain"] == "contoh-slot123.xyz"

    sub2 = client.get("/api/h303/submissions").json()
    assert sub2["has_data"] is True
    assert sub2["count"] == 1
    assert sub2["valid_count"] == 1
    assert sub2["submissions"][0]["lampiran_c_valid"] is True
    assert sub2["submissions"][0]["ticket_count"] == 1

    # Home HTML renders cleanly and contains no secret
    home = client.get("/")
    assert home.status_code == 200
    assert secret_val not in home.text


def test_workbench_ui_h303_panel_and_node_syntax() -> None:
    assert 'id="view-h303"' in WORKBENCH_HTML
    assert 'data-view="h303"' in WORKBENCH_HTML
    assert "/static/h303_panel.js" in WORKBENCH_HTML
    assert "window.loadH303Panel" in WORKBENCH_HTML

    node_bin = shutil.which("node")
    if node_bin:
        panel_js = REPO_ROOT / "r303" / "static" / "h303_panel.js"
        res_panel = subprocess.run([node_bin, "--check", str(panel_js)], capture_output=True, text=True, check=False)
        assert res_panel.returncode == 0, res_panel.stderr

        scripts = re.findall(r"<script>\s*([\s\S]*?)\s*</script>", WORKBENCH_HTML)
        assert scripts
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
            fh.write(scripts[-1])
            tmp_js = Path(fh.name)
        try:
            res_inline = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True, check=False)
            assert res_inline.returncode == 0, res_inline.stderr
        finally:
            tmp_js.unlink(missing_ok=True)
