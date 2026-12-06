"""Comprehensive tests for Hackathon 303 Passive Evidence Collector, 2-Pass Dossier Builder, Abuse Kit & CLI."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import httpx
from PIL import Image
from pypdf import PdfReader
import pytest
from typer.testing import CliRunner

from r303.hackathon303.abuse_kit import (
    MAX_FREE_UPDATES,
    AbuseTracker,
    check_takedown_effect,
    generate_abuse_kit,
)
from r303.hackathon303.cli import app as h303_cli_app
from r303.hackathon303.deepseek_skills import audit_three_zero_score_traps
from r303.hackathon303.dossier_builder import (
    MAX_CLUSTER_CLAIM_DOMAINS,
    add_provenance_banner,
    build_dossier,
    calculate_submission_score,
    scan_text_for_pii_and_secrets,
    validate_submission,
    verify_dossier_pdf,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    build_cluster_evidence_from_manifest,
    collect_passive_evidence,
    extract_ads_and_trackers,
    extract_legal_claims,
    extract_payment_evidence,
    normalize_seed_domain,
    now_wib,
    now_wib_iso,
    suggest_eligible_items,
)


def _sample_evidence_bundle(seed: str = "contoh-slot123.xyz", image_path: Path | None = None) -> EvidenceBundle:
    ts = now_wib_iso()
    screenshots = []
    if image_path is not None:
        screenshots.append({
            "url": f"https://{seed}/",
            "label": "Screenshot 01 | Halaman Utama",
            "raw_path": str(image_path),
            "bannered_path": str(image_path),
            "raw_sha256": "a" * 64,
            "http_status": 200,
            "captured_at_wib": ts,
            "width": 1440,
            "height": 956,
        })

    return EvidenceBundle(
        seed_domain=seed,
        root_domain=seed,
        category_claim="judol",
        found_at=ts,
        captured_at_wib=ts,
        robots_txt_fetched=True,
        robots_txt_allows_root=True,
        sitemap_urls=[f"https://{seed}/sitemap.xml"],
        http_status=200,
        final_url=f"https://{seed}/",
        page_title="SLOT123 | Slot Gacor Hari Ini & Togel 4D",
        http_headers={"server": "cloudflare", "content-type": "text/html; charset=utf-8", "cf-ray": "8f3c21a4-SIN"},
        raw_html_sha256="b" * 64,
        favicon_mmh3="-1288473911",
        dns_records={"A": ["104.21.44.18"], "NS": ["dana.ns.cloudflare.com", "west.ns.cloudflare.com"], "MX": ["10 mail.contoh-slot123.xyz"]},
        whois_info={"registrar": "Namecheap, Inc.", "abuse_email": "abuse@namecheap.com", "source": "rdap.org"},
        asn_info={"ip": "104.21.44.18", "asn": "AS13335", "org": "Cloudflare, Inc.", "is_cdn": True},
        origin_attribution={
            "behind_cdn": True,
            "primary_origin_ip": "103.28.14.77",
            "primary_origin_asn": "AS135472",
            "primary_origin_org": "IDCloudHost",
            "origin_candidates": [{"ip": "103.28.14.77", "via": "DNS MX", "asn": "AS135472", "org": "IDCloudHost", "abuse_emails": ["abuse@idcloudhost.com"]}],
        },
        archive_permalink="https://urlscan.io/result/8f3c21a4-be0d-2f11/",
        fingerprint={"frameworks": ["Next.js", "Nexus Engine (White-Label Judol)"], "cdn": "Cloudflare"},
        keyword_evidence={
            "page_score": 88,
            "category": "JUDOL",
            "matched_terms": ["slot gacor", "maxwin", "rtp live", "togel"],
            "promo_quotes": ["Slot Gacor Hari Ini", "Bonus New Member 100%"],
            "rtp_links": [f"https://{seed}/rtp"],
            "deposit_links": [f"https://{seed}/deposit"],
            "pasaran_togel": ["Singapore", "Hongkong", "Sydney"],
            "min_amounts": ["Minimal deposit Rp10.000"],
        },
        link_alt_page=f"https://{seed}/link-alternatif",
        link_alt_mirrors=[
            {"domain": "slot123-login.com", "url": "https://slot123-login.com/", "http_status": 200, "is_live": True},
            {"domain": "slot123-rtp.net", "url": "https://slot123-rtp.net/", "http_status": 200, "is_live": True},
        ],
        cluster_id="CL-00441",
        cluster_signal_classes=["konten/pelacak", "sertifikat", "infrastruktur"],
        cluster_domains=[
            {"domain": "slot123-login.com", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["konten", "sertifikat"]},
            {"domain": "slot123-rtp.net", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["konten", "infra"]},
            {"domain": "hoki123-slot.com", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["konten", "sertifikat"]},
        ],
        cluster_san_domains=[f"*.{seed}", "slot123-login.com", "hoki123-slot.com"],
        sourcemap_findings=[
            {"js_url": f"https://{seed}/app.js", "sourcemap_url": f"https://{seed}/app.js.map", "version": 3, "sources_count": 4, "sample_sources": ["src/index.ts"]}
        ],
        deposit_page_url=f"https://{seed}/deposit",
        payment_evidence={
            "source_url": f"https://{seed}/deposit",
            "banks": [{"bank": "BCA", "account_number": "7390118842", "account_name": "PT Sinar Kemenangan Digital", "raw_snippet": "BCA 7390118842 a/n PT Sinar Kemenangan Digital"}],
            "ewallets": [{"provider": "DANA", "account_id": "0812-8899-1122", "account_name": "SLOT123", "raw_snippet": "DANA 0812-8899-1122 a/n SLOT123"}],
            "qris": [{"nmid": "ID2024339812001", "merchant_name": "PT Sinar Kemenangan Digital", "raw_snippet": "QRIS NMID ID2024339812001"}],
            "virtual_accounts": [{"prefix": "3901", "va_number": "3901081288991122", "bank_hint": "BCA Virtual Account", "pg_hint": "DANA / Aggregator VA", "account_name": "SLOT123"}],
            "min_amounts": ["Rp10.000"],
            "currency": "IDR",
        },
        ads_trackers={
            "adsense_ids": ["ca-pub-4192837561029384"],
            "ga_ids": ["G-7XK9QW2LMP"],
            "gtm_ids": ["GTM-5TQ8ZRD"],
            "meta_pixel_ids": ["112233445566778"],
            "tiktok_pixel_ids": [],
            "other_ad_networks": ["Google AdSense"],
            "affiliate_params": ["?clickid=7f31c8"],
            "sponsored_links": ["https://go.link/abc"],
            "apk_links": [],
            "play_store_ids": ["com.slot123.app"],
        },
        redirect_chain=[
            {"hop": 1, "url": "https://go.link/abc?clickid=7f31c8", "status": 302, "location": f"https://{seed}/?clickid=7f31c8"},
            {"hop": 2, "url": f"https://{seed}/?clickid=7f31c8", "status": 200, "location": ""},
        ],
        legal_claims={
            "claimed_licenses": ["PAGCOR", "Certified RNG"],
            "license_numbers": [],
            "has_18_plus_badge": True,
            "terms_links": [f"https://{seed}/terms"],
            "inconsistencies": ["Klaim lisensi (PAGCOR, Certified RNG) tercantum tanpa nomor lisensi"],
        },
        screenshots=screenshots,
        baseline=BaselineSnapshot(
            domain=seed,
            dns_a=["104.21.44.18"],
            dns_ns=["dana.ns.cloudflare.com"],
            http_status=200,
            final_url=f"https://{seed}/",
            is_active=True,
            is_blocked_id=False,
            captured_at_wib=ts,
        ),
        suggested_claims=[
            "EVID_BASIC",
            "EVID_ACTIVE",
            "EVID_KEYWORD",
            "EVID_FINGERPRINT",
            "LINK_ALT",
            "KLASTER_SIG2",
            "KLASTER_3",
            "PAY_BANK",
            "PAY_EWALLET",
            "PAY_QRIS",
            "PAY_VA",
            "ADS_NETWORK",
            "ADS_AUDIT",
            "ADS_REDIRECT",
            "ADS_STORE",
            "LEGAL_CLAIM",
            "LEGAL_INCONSISTENT",
        ],
    )


def test_normalize_seed_domain_and_safe_allowlist() -> None:
    assert normalize_seed_domain("HTTPS://WWW.Contoh-Slot123.xyz/deposit?ref=1") == "contoh-slot123.xyz"
    with pytest.raises(ValueError):
        normalize_seed_domain("https://www.kompas.com/")
    with pytest.raises(ValueError):
        normalize_seed_domain("http://127.0.0.1:8080/")


def test_payment_ads_legal_extractors() -> None:
    html = """
    <html><body>
      <div>Bank BCA 7390118842 a/n PT Sinar Kemenangan Digital</div>
      <div>E-Wallet DANA 0812-8899-1122 a/n SLOT123</div>
      <div>QRIS NMID ID2024339812001 a/n PT Sinar Kemenangan Digital</div>
      <div>Virtual Account: 3901081288991122 a/n SLOT123</div>
      <div>Minimal deposit Rp10.000</div>
      <script>gtag('config', 'G-7XK9QW2LMP'); fbq('init', '112233445566778');</script>
      <script data-ad-client="ca-pub-4192837561029384"></script>
      <a href="https://play.google.com/store/apps/details?id=com.slot123.app" rel="sponsored">App</a>
      <a href="/terms">Terms</a>
      <footer>18+ Berlisensi resmi PAGCOR & Certified RNG</footer>
    </body></html>
    """
    pay = extract_payment_evidence(html, "https://contoh-slot123.xyz/deposit")
    assert pay["banks"][0]["bank"] == "BCA"
    assert pay["banks"][0]["account_number"] == "7390118842"
    assert pay["ewallets"][0]["provider"] == "DANA"
    assert pay["qris"][0]["nmid"] == "ID2024339812001"
    assert pay["virtual_accounts"][0]["prefix"] == "3901"
    assert "DANA" in pay["virtual_accounts"][0]["pg_hint"]

    ads = extract_ads_and_trackers(html, "https://contoh-slot123.xyz/")
    assert "ca-pub-4192837561029384" in ads["adsense_ids"]
    assert "G-7XK9QW2LMP" in ads["ga_ids"]
    assert "112233445566778" in ads["meta_pixel_ids"]
    assert "com.slot123.app" in ads["play_store_ids"]
    assert len(ads["sponsored_links"]) == 1

    legal = extract_legal_claims(html, terms_links=["https://contoh-slot123.xyz/terms"])
    assert "PAGCOR" in legal["claimed_licenses"]
    assert legal["has_18_plus_badge"] is True
    assert len(legal["inconsistencies"]) >= 1


def test_passive_collector_respects_robots_and_collects_sourcemap(monkeypatch: pytest.MonkeyPatch) -> None:
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        host = request.url.host
        if host in ("mirror1-slot123.xyz", "mirror2-slot123.net"):
            return httpx.Response(200, text="<html><title>Mirror Slot123</title></html>")
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /secret-admin/\nSitemap: https://contoh-slot123.xyz/sitemap.xml\n")
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"server": "cloudflare"},
                text=(
                    "<html><head><title>SLOT123 Gacor Maxwin</title></head><body>"
                    "<h1>Slot Gacor Hari Ini & Togel HK SGP</h1>"
                    "<a href='/link-alternatif'>Link Alternatif</a>"
                    "<a href='/secret-admin/panel'>Secret Admin</a>"
                    "<a href='/deposit'>Deposit QRIS</a>"
                    "<script src='/static/app.js'></script>"
                    "</body></html>"
                ),
            )
        if request.url.path == "/link-alternatif":
            return httpx.Response(
                200,
                text=(
                    "<a href='https://mirror1-slot123.xyz/'>Mirror 1</a>"
                    "<a href='https://mirror2-slot123.net/'>Mirror 2</a>"
                    "<a href='https://www.google.com/'>Safe Allowlisted</a>"
                ),
            )
        if request.url.path == "/deposit":
            return httpx.Response(200, text="<div>Bank BCA 7390118842 a/n PT Sinar Kemenangan</div>")
        if request.url.path == "/static/app.js":
            return httpx.Response(200, text="console.log('ok');\n//# sourceMappingURL=app.js.map")
        if request.url.path == "/static/app.js.map":
            return httpx.Response(200, json={"version": 3, "sources": ["src/main.ts", "src/api.ts"]})
        if request.url.path == "/secret-admin/panel":
            raise AssertionError("Collector fetched a path disallowed by robots.txt!")
        return httpx.Response(404, text="not found")

    monkeypatch.setattr("r303.ssrf.validate_host", lambda host, resolve_dns=True: ["104.21.44.18"])
    client = httpx.Client(transport=httpx.MockTransport(handler), verify=True, follow_redirects=False)

    bundle = collect_passive_evidence(
        "contoh-slot123.xyz",
        client=client,
        dns_resolver_fn=lambda d: {"A": ["104.21.44.18"], "NS": ["dana.ns.cloudflare.com"], "MX": [], "TXT": [], "AAAA": []},
        rdap_domain_fn=lambda c, d: {"registrar": "Namecheap, Inc.", "abuse_email": "abuse@namecheap.com"},
        ip_asn_fn=lambda c, ip: {"ip": ip, "asn": "AS13335", "org": "Cloudflare, Inc.", "is_cdn": True},
        origin_fn=lambda c, d, dns_r, asn_i: {"behind_cdn": True, "primary_origin_ip": "103.28.14.77"},
        archive_fn=lambda c, d: "https://urlscan.io/result/test-uuid/",
    )
    assert "/secret-admin/panel" not in requested_paths
    # Passive sourcemap is still collected as supplementary evidence, but DEEP_* is NEVER emitted (CONTEXT.md)
    assert len(bundle.sourcemap_findings) == 1
    assert "DEEP_SOURCEMAP" not in bundle.suggested_claims
    assert not any(c.startswith("DEEP_") for c in bundle.suggested_claims)
    assert "EVID_FINGERPRINT" in bundle.suggested_claims
    assert "LINK_ALT" in bundle.suggested_claims
    assert "PAY_BANK" in bundle.suggested_claims
    assert all(m["domain"] != "google.com" for m in bundle.link_alt_mirrors)
    assert bundle.baseline is not None and bundle.baseline.is_active is True


def test_lampiran_a_scoring_math_and_gates() -> None:
    # 1. Cap 20 & highest ACT_* milestone only
    claims = [
        {"item_code": "EVID_BASIC"},   # 1 AUTO
        {"item_code": "LINK_ALT"},     # 2 AUTO
        {"item_code": "KLASTER_3"},    # 3 AUTO
        {"item_code": "PAY_BANK"},     # 4 SEMI
        {"item_code": "PAY_QRIS"},     # 4 SEMI
        {"item_code": "PAY_VA"},       # 4 AUTO
        {"item_code": "ADS_NETWORK"},  # 3 AUTO
        {"item_code": "ACT_TICKET"},   # 3 SEMI (superseded)
        {"item_code": "ACT_ACK"},      # 4 SEMI (superseded)
        {"item_code": "ACT_NXDOMAIN"}, # 5 AUTO (highest ACT_*)
    ]
    sc = calculate_submission_score(claims)
    # 1 + 2 + 3 + 4 + 4 + 4 + 3 + 5 = 26 -> capped 20
    assert sc.raw_total == 26
    assert sc.capped_total == 20
    assert sc.highest_act_item == "ACT_NXDOMAIN"

    # 2. AUTO gate for JURI
    no_auto = calculate_submission_score([{"item_code": "PAY_BANK"}, {"item_code": "PAY_DOSSIER"}])
    assert no_auto.has_valid_auto is False
    assert no_auto.raw_total == 4  # PAY_DOSSIER (JURI) zeroed

    # 3. 1-4pt gate for 5pt
    only_five = calculate_submission_score([{"item_code": "ACT_NXDOMAIN"}])
    assert only_five.has_valid_1_to_4 is False
    assert only_five.raw_total == 0


def test_2pass_dossier_pdf_and_pypdf_exact_page_sync(tmp_path: Path) -> None:
    # Create dummy screenshot PNG & composite provenance banner above it
    raw_png = tmp_path / "shot_raw.png"
    Image.new("RGB", (800, 450), color=(30, 64, 175)).save(raw_png)
    bannered_jpg = tmp_path / "shot_01.jpg"
    w, h = add_provenance_banner(
        raw_png,
        bannered_jpg,
        url="https://contoh-slot123.xyz/",
        http_status=200,
        captured_at_wib=now_wib_iso(),
        raw_sha256="a" * 64,
        label="Screenshot 01 | Halaman Utama",
    )
    assert w == 800 and h == 450 + 56

    bundle = _sample_evidence_bundle(image_path=bannered_jpg)
    out_dir = tmp_path / "dossier_out"
    res = build_dossier(
        bundle,
        out_dir,
        submission_id="SUB-000123",
        team="Garuda Null",
        contact="ketua@example.com",
    )
    assert res.pypdf_verified is True, f"pypdf errors: {res.pypdf_errors}"
    assert res.pdf_size_bytes <= 25 * 1024 * 1024
    assert res.pdf_size_bytes < 5 * 1024 * 1024
    assert res.passes_run >= 2

    # Verify every claim's evidence_page via pypdf text layer & zero em-dash
    reader = PdfReader(res.pdf_path)
    full_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "\u2014" not in full_text

    claims_obj = json.loads(Path(res.claims_path).read_text(encoding="utf-8"))
    for c in claims_obj["claims"]:
        pg = c["evidence_page"]
        pg_text = reader.pages[pg - 1].extract_text() or ""
        assert c["item_code"] in pg_text

    # Lampiran C + CISO validator must pass cleanly on valid public /deposit data
    val = validate_submission(Path(res.claims_path), Path(res.pdf_path))
    assert val.valid is True, f"Validation failed: {val.errors}"


def test_validator_catches_lampiran_c_and_ciso_pii_secret_leaks(tmp_path: Path) -> None:
    bundle = _sample_evidence_bundle()
    out_dir = tmp_path / "valid_base"
    res = build_dossier(bundle, out_dir, submission_id="SUB-000200", team="Garuda Null", contact="ketua@example.com")
    claims_obj = json.loads(Path(res.claims_path).read_text(encoding="utf-8"))

    # Bad seed_domain, stale found_at, missing ai_used, fake ref_id
    bad_claims = dict(claims_obj)
    bad_claims["seed_domain"] = "https://WWW.Slot123.xyz/login:8080"
    bad_claims["found_at"] = (now_wib() - timedelta(hours=30)).replace(microsecond=0).isoformat()
    bad_claims["ai_used"] = ["gpt-4"]
    bad_claims["claims"] = [{"item_code": "EVID_BASIC", "evidence_page": 3}, {"item_code": "ACT_TICKET", "evidence_page": 9, "ref_id": "TBD"}]
    rep = validate_submission(bad_claims)
    assert rep.valid is False
    joined = "\n".join(rep.errors)
    assert "seed_domain" in joined
    assert "24 hours" in joined
    assert "ai_used" in joined
    assert "placeholder ref_id" in joined

    # CISO/CLO PII & secret scanner: permits /deposit VA & NMID, blocks NIK, API keys, victim PII
    permitted = "VA 3901081288991122 | QRIS NMID ID2024339812001 | Bank BCA 7390118842 | AdSense ca-pub-4192837561029384"
    assert scan_text_for_pii_and_secrets(permitted) == []

    leaked = (
        "Data korban NIK 3201011505900001 hp korban 081234567890 "
        "DEEPSEEK_API_KEY=sk-1234567890abcdefghijklmno password=secretpass"
    )
    hits = scan_text_for_pii_and_secrets(leaked)
    assert len(hits) >= 4

    # Also test PDF text layer scan catches NIK injected into dossier
    bundle_pii = _sample_evidence_bundle()
    bundle_pii.ai_summary_notes = "Bocor NIK: 3174011205910002 dan sk-abcdefghijklmnopqrstuvwx"
    pii_dir = tmp_path / "pii_pdf"
    res_pii = build_dossier(bundle_pii, pii_dir, submission_id="SUB-000201", team="Garuda Null", contact="ketua@example.com")
    rep_pii = validate_submission(Path(res_pii.claims_path), Path(res_pii.pdf_path))
    assert rep_pii.valid is False
    assert any("PII/secret" in e for e in rep_pii.errors)

    # Playbook p.6 & p.14 schema guardrails: 8-key minimal schema passes, >64KB fails, >40 items fails, bool evidence_page fails
    minimal_playbook = {
        "seed_domain": "contoh-slot123.xyz",
        "category_claim": "judol",
        "found_at": now_wib_iso(),
        "claims": [
            {"item_code": "EVID_BASIC", "evidence_page": 3},
            {"item_code": "ACT_TICKET", "evidence_page": 7, "ref_id": "HS-2291-XYZ"},
        ],
        "cluster_claim": ["slot123-login.com", "slot123-rtp.net"],
        "tools_used": ["curl", "crt.sh", "urlscan.io"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"],
        "contact": "wakhidpangestu1@gmail.com",
    }
    rep_min = validate_submission(minimal_playbook)
    assert rep_min.valid is True, f"Minimal Playbook claims.json failed: {rep_min.errors}"

    # > 40 items must fail
    too_many = dict(minimal_playbook)
    too_many["claims"] = [{"item_code": "EVID_BASIC", "evidence_page": 3} for _ in range(41)]
    rep_many = validate_submission(too_many)
    assert rep_many.valid is False
    assert any("40-item" in e for e in rep_many.errors)

    # > 64 KB must fail
    oversized = dict(minimal_playbook)
    oversized["tools_used"] = ["tool_" + ("x" * 2000) for _ in range(40)]
    rep_big = validate_submission(oversized)
    assert rep_big.valid is False
    assert any("64 KB" in e for e in rep_big.errors)

    # Non-list ai_used and boolean evidence_page must fail
    bad_types = dict(minimal_playbook)
    bad_types["ai_used"] = "deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"
    bad_types["claims"] = [{"item_code": "EVID_BASIC", "evidence_page": True}]
    rep_types = validate_submission(bad_types)
    assert rep_types.valid is False
    assert any("non-empty array" in e for e in rep_types.errors)
    assert any("invalid evidence_page" in e for e in rep_types.errors)


def test_abuse_kit_submit_v1_first_5x_updates_and_effect_diff(tmp_path: Path) -> None:
    bundle = _sample_evidence_bundle()
    out_dir = tmp_path / "sub_abuse"

    # 1. Submit-v1-First flag when v1_submitted=False
    kit_hold = generate_abuse_kit(bundle, out_dir, v1_submitted=False, reporter_team="Garuda Null", reporter_contact="ketua@example.com")
    assert kit_hold.ready_to_send_immediately is False
    assert len(kit_hold.draft_files) == 5
    origin_draft = Path(kit_hold.draft_files["origin_hosting"]).read_text(encoding="utf-8")
    assert "HOLD DISPATCH - SUBMIT-V1-FIRST RULE" in origin_draft
    assert "\u2014" not in origin_draft

    # 2. Ready to dispatch when v1_submitted=True
    kit_ready = generate_abuse_kit(bundle, out_dir, v1_submitted=True, reporter_team="Garuda Null", reporter_contact="ketua@example.com")
    assert kit_ready.ready_to_send_immediately is True
    assert "V1 BASELINE LOCKED" in Path(kit_ready.draft_files["registrar"]).read_text(encoding="utf-8")

    # 3. Build v1 dossier first
    v1_res = build_dossier(bundle, out_dir, submission_id="SUB-000123", team="Garuda Null", contact="ketua@example.com")
    v1_codes = {c["item_code"] for c in v1_res.claims_payload["claims"]}

    # 4. Tracker refuses placeholder ref_id, accepts real tickets & applies Free Updates up to 5
    tracker = AbuseTracker(out_dir / "abuse_ledger.json")
    tracker.mark_v1_submitted(seed_domain=bundle.seed_domain, submission_id="SUB-000123")
    with pytest.raises(ValueError):
        tracker.record_ticket(rail="origin_hosting", target="IDCloudHost", ref_id="FAKE")

    tracker.record_ticket(rail="origin_hosting", target="IDCloudHost", ref_id="HS-2291-XYZ")
    tracker.record_ticket(rail="komdigi_trustpositif", target="Aduan Konten Komdigi", ref_id="ADU-2026-9918")
    tracker.record_ack("HS-2291-XYZ", "Ticket received and suspended")

    # Free update #1
    upd_res = tracker.apply_free_update(
        bundle,
        out_dir,
        submission_id="SUB-000123",
        team="Garuda Null",
        contact="ketua@example.com",
        existing_claims=list(v1_codes),
    )
    upd_codes = {c["item_code"] for c in upd_res.claims_payload["claims"]}
    assert v1_codes.issubset(upd_codes)  # Handbook 9.2 #13: prior evidence never deleted
    assert {"ACT_TICKET", "ACT_ADUAN", "ACT_ACK", "ACT_MULTIRAIL"}.issubset(upd_codes)
    assert upd_res.pypdf_verified is True

    # Apply updates #2..#5 and ensure #6 is blocked
    for _ in range(MAX_FREE_UPDATES - 1):
        tracker.apply_free_update(bundle, out_dir, submission_id="SUB-000123", team="Garuda Null", contact="ketua@example.com")
    with pytest.raises(ValueError, match="limit reached"):
        tracker.apply_free_update(bundle, out_dir, submission_id="SUB-000123", team="Garuda Null", contact="ketua@example.com")

    # 5. Passive Effect Checker (NXDOMAIN & Indonesian blockpage)
    baseline = BaselineSnapshot(domain="contoh-slot123.xyz", dns_a=["104.21.44.18"], http_status=200, is_active=True, is_blocked_id=False)
    nx_res = check_takedown_effect(baseline, dns_query_fn=lambda d: ([], True))
    assert nx_res.dns_nxdomain is True
    assert "ACT_NXDOMAIN" in nx_res.recommended_act_claims

    def block_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><title>Internet Positif</title><body>Situs ini telah diblokir oleh Komdigi TrustPositif</body></html>")

    block_client = httpx.Client(transport=httpx.MockTransport(block_handler), verify=True, follow_redirects=False)
    blk_res = check_takedown_effect(
        baseline,
        client=block_client,
        dns_query_fn=lambda d: (["103.10.10.10"], False),
    )
    assert blk_res.block_id_detected is True
    assert "ACT_BLOCK" in blk_res.recommended_act_claims


def test_zero_em_dash_across_hackathon303_modules() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "r303" / "hackathon303"
    for fname in ("evidence_collector.py", "dossier_builder.py", "abuse_kit.py", "cli.py"):
        content = (pkg_dir / fname).read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Em-dash found in {fname}"


def test_cli_smoke_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    monkeypatch.setattr("r303.hackathon303.cli.settings.netra_api_key", "")
    runner = CliRunner()
    sub_dir = tmp_path / "cli_sub"
    ev_path = sub_dir / "evidence.json"
    sub_dir.mkdir(parents=True, exist_ok=True)
    bundle = _sample_evidence_bundle()
    ev_path.write_text(json.dumps(bundle.to_dict(), indent=2), encoding="utf-8")

    r1 = runner.invoke(
        h303_cli_app,
        ["prepare-dossier", "--seed-domain", "contoh-slot123.xyz", "--out-dir", str(sub_dir), "--evidence-json", str(ev_path), "--team", "Garuda Null"],
    )
    assert r1.exit_code == 0, r1.output
    assert (sub_dir / "dossier.pdf").is_file()
    assert (sub_dir / "claims.json").is_file()

    r2 = runner.invoke(h303_cli_app, ["validate-submission", str(sub_dir / "claims.json"), "--pdf", str(sub_dir / "dossier.pdf")])
    assert r2.exit_code == 0, r2.output

    r3 = runner.invoke(h303_cli_app, ["generate-abuse-kit", "--out-dir", str(sub_dir), "--no-v1-submitted"])
    assert r3.exit_code == 0, r3.output
    assert "SUBMIT-V1-FIRST" in r3.output

    r4 = runner.invoke(
        h303_cli_app,
        ["attach-ticket", "--out-dir", str(sub_dir), "--rail", "origin_hosting", "--ref-id", "HS-2291-XYZ", "--target", "IDCloudHost"],
    )
    assert r4.exit_code == 0, r4.output
    assert "Free Update #1/5" in r4.output


def test_context_md_official_constraints_and_examples(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    official_dir = repo_root / "docs" / "official"

    # 1. Official files archived cleanly in docs/official/ (not repo root)
    for fname in ("CONTEXT.md", "AGENTS.md", "CLAUDE.md", "contoh-claims.json", "contoh-submission.pdf"):
        assert (official_dir / fname).is_file(), f"Missing archived official file: {fname}"
    assert not (repo_root / "CLAUDE.md").exists()
    assert not (repo_root / "AGENTS.md").exists()

    # 2. DEEP_* exclusion across scoring, build_dossier, validate_submission, and DeepSeek self-audit
    deep_score = calculate_submission_score([
        {"item_code": "EVID_BASIC", "evidence_page": 3},
        {"item_code": "DEEP_SOURCEMAP", "evidence_page": 8},
        {"item_code": "DEEP_ENV", "evidence_page": 8},
    ])
    assert deep_score.raw_total == 1
    assert any(r.item_code == "DEEP_SOURCEMAP" and r.status == "unsupported_deep" for r in deep_score.items)

    bundle = _sample_evidence_bundle()
    bundle.seed_domain = "WWW.Contoh-Slot123.xyz"
    # Supply 215 cluster domains (with duplicates, www., and seed) to verify dedup & 200-domain cap
    bundle.cluster_domains = (
        [{"domain": "www.contoh-slot123.xyz"}, {"domain": "WWW.mirror-001.xyz"}]
        + [{"domain": f"mirror-{i:03d}.xyz"} for i in range(1, 216)]
    )
    res = build_dossier(
        bundle,
        tmp_path / "deep_filtered",
        submission_id="SUB-000500",
        team="Garuda Null",
        contact="ketua@example.com",
        claim_codes=["EVID_BASIC", "EVID_ACTIVE", "DEEP_SOURCEMAP", "DEEP_ENV", "PAY_BANK"],
        extra_claim_entries=[{"item_code": "DEEP_GIT", "evidence_page": 8}],
    )
    claims_out = res.claims_payload
    assert claims_out["seed_domain"] == "contoh-slot123.xyz"
    assert not any(c["item_code"].startswith("DEEP_") for c in claims_out["claims"])
    assert len(claims_out["cluster_claim"]) == MAX_CLUSTER_CLAIM_DOMAINS == 200
    assert "contoh-slot123.xyz" not in claims_out["cluster_claim"]
    assert all(not d.startswith("www.") for d in claims_out["cluster_claim"])

    # Generated PDF must contain explicit Metode & Integrity section mentioning DeepSeek and Netra (Page 1 & Section 10)
    reader = PdfReader(res.pdf_path)
    p1_text = reader.pages[0].extract_text() or ""
    all_text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "deepseek/deepseek-v4.1-flash:uncensored" in p1_text and "Netra" in p1_text
    assert "Metode AI & Integritas" in all_text
    assert "10. Metode Penggunaan AI" in all_text
    assert "\u2014" not in all_text
    val_built = validate_submission(Path(res.claims_path), Path(res.pdf_path))
    assert val_built.valid is True, val_built.errors

    # 3. validate_submission rejects DEEP_*, duplicate item_code, cluster_claim > 200, www. seed_domain, missing ACT_ADUAN/ACT_ACK ref_id
    base_valid = {
        "submission_id": "SUB-000501",
        "team": "Garuda Null",
        "seed_domain": "contoh-slot123.xyz",
        "category_claim": "judol",
        "found_at": now_wib_iso(),
        "claims": [{"item_code": "EVID_BASIC", "evidence_page": 3}],
        "cluster_claim": ["slot123-login.com"],
        "tools_used": ["curl"],
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"],
        "contact": "ketua@example.com",
    }

    bad_deep = dict(base_valid, claims=[
        {"item_code": "EVID_BASIC", "evidence_page": 3},
        {"item_code": "DEEP_ENV", "evidence_page": 7},
    ])
    rep_deep = validate_submission(bad_deep)
    assert rep_deep.valid is False
    assert any("DEEP_ENV" in e for e in rep_deep.errors)
    sa_deep = audit_three_zero_score_traps(bad_deep, pdf_page_count=8)
    assert sa_deep.passed is False
    assert any("UNSUPPORTED_DEEP_ITEM" in i for i in sa_deep.issues)

    bad_dup = dict(base_valid, claims=[
        {"item_code": "EVID_BASIC", "evidence_page": 3},
        {"item_code": "EVID_BASIC", "evidence_page": 3},
    ])
    rep_dup = validate_submission(bad_dup)
    assert rep_dup.valid is False
    assert any("duplicate item_code" in e for e in rep_dup.errors)
    sa_dup = audit_three_zero_score_traps(bad_dup, pdf_page_count=8)
    assert sa_dup.passed is False
    assert any("DUPLICATE_ITEM_CODE" in i for i in sa_dup.issues)

    bad_cluster = dict(base_valid, cluster_claim=[f"dom-{i:03d}.xyz" for i in range(201)])
    rep_cluster = validate_submission(bad_cluster)
    assert rep_cluster.valid is False
    assert any("200-domain" in e for e in rep_cluster.errors)
    sa_cluster = audit_three_zero_score_traps(bad_cluster, pdf_page_count=8)
    assert sa_cluster.passed is False
    assert any("CLUSTER_CLAIM_OVER_LIMIT" in i for i in sa_cluster.issues)

    bad_www = dict(base_valid, seed_domain="www.contoh-slot123.xyz")
    rep_www = validate_submission(bad_www)
    assert rep_www.valid is False
    assert any("seed_domain" in e for e in rep_www.errors)
    assert normalize_seed_domain("www.www.Contoh-Slot123.xyz/login") == "contoh-slot123.xyz"

    bad_acts = dict(base_valid, claims=[
        {"item_code": "EVID_BASIC", "evidence_page": 3},
        {"item_code": "ACT_ADUAN", "evidence_page": 7},
        {"item_code": "ACT_ACK", "evidence_page": 7, "ref_id": "NONE"},
    ])
    rep_acts = validate_submission(bad_acts)
    assert rep_acts.valid is False
    assert any("ACT_ADUAN requires real ref_id" in e for e in rep_acts.errors)
    assert any("ACT_ACK has placeholder ref_id" in e for e in rep_acts.errors)

    # found_at approaching 24h (22h old) emits warning while remaining valid
    aging = dict(base_valid, found_at=(now_wib() - timedelta(hours=22)).replace(microsecond=0).isoformat())
    rep_aging = validate_submission(aging)
    assert rep_aging.valid is True
    assert any("approaching 24h" in w for w in rep_aging.warnings)

    # 4. Official archived contoh-claims.json + contoh-submission.pdf (text-only template) pass when require_evidence_images=False,
    #    and strictly fail default require_evidence_images=True because its pages have 0 embedded images.
    official_submit_time = datetime.fromisoformat("2026-12-05T15:02:00+07:00")
    rep_official = validate_submission(
        official_dir / "contoh-claims.json",
        official_dir / "contoh-submission.pdf",
        submit_time=official_submit_time,
        require_item_code_marker=False,
        require_evidence_images=False,
    )
    assert rep_official.valid is True, f"Official example failed validation: {rep_official.errors}"
    assert rep_official.score is not None
    assert rep_official.score.raw_total == 29
    assert rep_official.score.capped_total == 20

    rep_official_strict = validate_submission(
        official_dir / "contoh-claims.json",
        official_dir / "contoh-submission.pdf",
        submit_time=official_submit_time,
        require_item_code_marker=False,
    )
    assert rep_official_strict.valid is False
    assert any("has 0 embedded images; portal requires >=1 screenshot/image per cited evidence page" in e for e in rep_official_strict.errors)


def test_every_cited_evidence_page_has_embedded_image_and_offline_fallback(tmp_path: Path) -> None:
    # 1. With only shot_01 and shot_04_footer_ads, EVERY cited section (basic, keyword, klaster, pay, ads, legal, act)
    #    must embed >=1 image on its exact cited evidence_page!
    shot01 = tmp_path / "before_live.jpg"
    shot04 = tmp_path / "shot_04_footer_ads.jpg"
    Image.new("RGB", (960, 540), color=(20, 40, 90)).save(shot01, format="JPEG", quality=80)
    Image.new("RGB", (960, 540), color=(40, 20, 90)).save(shot04, format="JPEG", quality=80)

    bundle = _sample_evidence_bundle(image_path=shot01)
    bundle.screenshots.append({
        "url": f"https://{bundle.seed_domain}/",
        "label": "Screenshot 04 | Footer, Iklan & Klaim Legal",
        "raw_path": str(shot04),
        "bannered_path": str(shot04),
        "raw_sha256": "c" * 64,
        "http_status": 200,
        "captured_at_wib": now_wib_iso(),
        "width": 960,
        "height": 540,
    })
    bundle.cluster_domains = [
        {"domain": f"cluster-member-{i:02d}.xyz", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signal_classes": ["konten", "sertifikat"]}
        for i in range(1, 14)
    ]
    bundle.abuse_actions = [
        {"rail": "origin_hosting", "target": "IDCloudHost", "ref_id": "HS-8899-LIVE", "status": "sent"},
    ]
    all_codes = list(dict.fromkeys([
        *bundle.suggested_claims,
        "KLASTER_SIG1",
        "KLASTER_10",
        "ACT_TICKET",
    ]))

    res = build_dossier(
        bundle,
        tmp_path / "with_live_shots",
        submission_id="SUB-000777",
        team="Garuda Null",
        contact="ketua@example.com",
        claim_codes=all_codes,
    )
    assert res.pypdf_verified is True, f"pypdf errors: {res.pypdf_errors}"
    val = validate_submission(Path(res.claims_path), Path(res.pdf_path))
    assert val.valid is True, f"Validation errors: {val.errors}"
    assert not any("offline fallback card" in w for w in val.warnings)

    reader = PdfReader(res.pdf_path)
    cited_pages = sorted({int(c["evidence_page"]) for c in res.claims_payload["claims"]})
    assert len(cited_pages) >= 5
    for pg in cited_pages:
        assert len(reader.pages[pg - 1].images) >= 1, f"Cited page {pg} missing embedded image"

    # 2. When sec_legal overflows onto a separate page from sec_ads, BOTH pages must still have >=1 embedded image
    bundle_overflow = _sample_evidence_bundle(image_path=shot01)
    bundle_overflow.redirect_chain = [
        {"hop": i, "url": f"https://hop-{i}.example.net/redirect/path/segment?clickid=abc{i}", "status": 302, "location": f"https://hop-{i+1}.example.net/next"}
        for i in range(1, 18)
    ]
    res_ov = build_dossier(
        bundle_overflow,
        tmp_path / "legal_overflow",
        submission_id="SUB-000778",
        team="Garuda Null",
        contact="ketua@example.com",
        claim_codes=["EVID_BASIC", "ADS_NETWORK", "LEGAL_CLAIM", "LEGAL_INCONSISTENT"],
    )
    assert res_ov.pypdf_verified is True, f"Overflow pypdf errors: {res_ov.pypdf_errors}"
    reader_ov = PdfReader(res_ov.pdf_path)
    for c in res_ov.claims_payload["claims"]:
        pg = int(c["evidence_page"])
        assert len(reader_ov.pages[pg - 1].images) >= 1, f"Overflow claim {c['item_code']} page {pg} missing image"

    # 3. Offline / --no-screenshots bundle renders compact Pillow fallback card and emits warning while passing image check
    bundle_no_shot = _sample_evidence_bundle(image_path=None)
    res_off = build_dossier(
        bundle_no_shot,
        tmp_path / "offline_card",
        submission_id="SUB-000779",
        team="Garuda Null",
        contact="ketua@example.com",
    )
    assert res_off.pypdf_verified is True, f"Offline card pypdf errors: {res_off.pypdf_errors}"
    val_off = validate_submission(Path(res_off.claims_path), Path(res_off.pdf_path))
    assert val_off.valid is True, f"Offline card validation failed: {val_off.errors}"
    assert any("offline fallback card" in w for w in val_off.warnings)


def test_cluster_section4_renders_concrete_signals_and_strict_klaster_gating(tmp_path: Path) -> None:
    shot01 = tmp_path / "shot01.jpg"
    Image.new("RGB", (960, 540), color=(25, 45, 95)).save(shot01, format="JPEG", quality=80)

    seed = "bioterres-test.com"
    members = [f"member-{i:02d}-slot.xyz" for i in range(1, 12)]
    manifest_cluster = {
        "cluster_id": "CL-BIOTERRES-TEST",
        "seed_domain": seed,
        "cluster_claim": [seed, *members],
        "strong_signal_classes": ["apk", "content_tracker"],
        "signals_by_class": {
            "apk": ["apk_pkg:okebet99.apk", "apk_pkg:com.vind.app"],
            "content_tracker": ["favicon_mmh3:-1138287222", "tracker_id:G-1ZSW0Y3FWP"],
        },
    }

    cl_ev = build_cluster_evidence_from_manifest(manifest_cluster, seed)
    assert len(cl_ev["cluster_domains"]) == 11
    for m in cl_ev["cluster_domains"]:
        assert m["favicon_mmh3"] == "-1138287222"
        assert m["tracker_id"] == "G-1ZSW0Y3FWP"
        assert "apk" in m["signal_classes"] and "content_tracker" in m["signal_classes"]
        assert m["shared_signals"]

    # 1. Rich 12-domain multi-class cluster renders explicit summary + concrete member signals + >=10 domains
    bundle = _sample_evidence_bundle(seed=seed, image_path=shot01)
    bundle.cluster_id = "CL-BIOTERRES-TEST"
    bundle.cluster_domains = cl_ev["cluster_domains"]
    bundle.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    bundle.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    bundle.cluster_san_domains = cl_ev["cluster_san_domains"]
    bundle.suggested_claims = suggest_eligible_items(bundle)

    res = build_dossier(
        bundle,
        tmp_path / "rich_klaster",
        submission_id="SUB-000801",
        team="Tim R303",
        contact="ketua@example.com",
    )
    codes = {c["item_code"] for c in res.claims_payload["claims"]}
    assert {"KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3", "KLASTER_10"}.issubset(codes)
    assert res.pypdf_verified is True, res.pypdf_errors

    reader = PdfReader(res.pdf_path)
    kl_page = next(c["evidence_page"] for c in res.claims_payload["claims"] if c["item_code"] == "KLASTER_10")
    kl_text = "\n".join((reader.pages[p].extract_text() or "") for p in range(kl_page - 1, min(len(reader.pages), kl_page + 1)))
    assert "Ringkasan Bukti Sinyal Klaster per Kelas Independen" in kl_text
    assert "apk_pkg:okebet99.apk" in kl_text
    assert "G-1ZSW0Y3FWP" in kl_text
    assert "-1138287222" in kl_text
    assert sum(1 for d in [seed, *members] if d in kl_text) >= 10
    assert "- | - | -" not in kl_text
    assert "\u2014" not in kl_text

    # 2. Bare {"domain": d} cluster with NO concrete signals MUST NOT auto-claim KLASTER_*
    bare_bundle = _sample_evidence_bundle(seed=seed, image_path=shot01)
    bare_bundle.cluster_domains = [{"domain": d} for d in members]
    bare_bundle.cluster_signal_classes = ["apk", "content_tracker"]
    bare_bundle.cluster_signals_by_class = {}
    bare_bundle.cluster_san_domains = []
    bare_bundle.link_alt_mirrors = []
    bare_bundle.ads_trackers = {
        "adsense_ids": [],
        "ga_ids": [],
        "gtm_ids": [],
        "meta_pixel_ids": [],
        "tiktok_pixel_ids": [],
        "other_ad_networks": [],
        "affiliate_params": [],
        "sponsored_links": [],
        "apk_links": [],
        "play_store_ids": [],
    }
    bare_bundle.suggested_claims = ["EVID_BASIC", "EVID_ACTIVE", "KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3", "KLASTER_10"]
    res_bare = build_dossier(
        bare_bundle,
        tmp_path / "bare_klaster",
        submission_id="SUB-000802",
        team="Tim R303",
        contact="ketua@example.com",
    )
    bare_codes = {c["item_code"] for c in res_bare.claims_payload["claims"]}
    assert not (bare_codes & {"KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3", "KLASTER_10"})

    # 3. Only 1 strong signal class (+ weak infra) allows KLASTER_SIG1, refuses KLASTER_SIG2/3/10
    one_cls_bundle = _sample_evidence_bundle(seed=seed, image_path=shot01)
    one_cls_bundle.cluster_domains = [{"domain": d, "favicon_mmh3": "-1138287222", "signal_classes": ["content_tracker"]} for d in members]
    one_cls_bundle.cluster_signal_classes = ["content_tracker", "infrastructure"]
    one_cls_bundle.cluster_signals_by_class = {
        "content_tracker": ["favicon_mmh3:-1138287222"],
        "infrastructure": ["origin_ip:103.28.14.77"],
    }
    one_cls_bundle.cluster_san_domains = []
    one_cls_bundle.link_alt_mirrors = []
    one_cls_bundle.suggested_claims = suggest_eligible_items(one_cls_bundle)
    assert "KLASTER_SIG1" in one_cls_bundle.suggested_claims
    assert "KLASTER_SIG2" not in one_cls_bundle.suggested_claims
    assert "KLASTER_3" not in one_cls_bundle.suggested_claims
    assert "KLASTER_10" not in one_cls_bundle.suggested_claims

    # 4. Two strong classes with only 5 total domains allows KLASTER_3 but refuses KLASTER_10
    small_bundle = _sample_evidence_bundle(seed=seed, image_path=shot01)
    small_bundle.cluster_domains = cl_ev["cluster_domains"][:4]
    small_bundle.cluster_signal_classes = ["apk", "content_tracker"]
    small_bundle.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    small_bundle.cluster_san_domains = []
    small_suggested = suggest_eligible_items(small_bundle)
    assert {"KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3"}.issubset(set(small_suggested))
    assert "KLASTER_10" not in small_suggested


def test_strict_gating_for_legal_claim_evid_keyword_ads_audit_and_ads_network(tmp_path: Path) -> None:
    shot01 = tmp_path / "shot_gate.jpg"
    Image.new("RGB", (960, 540), color=(30, 50, 100)).save(shot01, format="JPEG", quality=80)

    # 1. Thin LEGAL_CLAIM (no license, no official contact, only 18+ bool + ToS URL),
    #    empty EVID_KEYWORD quotes (promo_quotes=[] & keyword_snippets=[]),
    #    and thin ADS_AUDIT (only ?ref= param, zero concrete tracker IDs) MUST ALL be refused!
    thin = _sample_evidence_bundle(seed="thin-gate88.xyz", image_path=shot01)
    thin.keyword_evidence = {
        "page_score": 40,
        "category": "JUDOL",
        "matched_terms": ["slot_game"],
        "promo_quotes": [],
        "keyword_snippets": [],
        "rtp_links": [],
        "deposit_links": [],
        "pasaran_togel": [],
        "min_amounts": [],
    }
    thin.legal_claims = {
        "claimed_licenses": [],
        "license_numbers": [],
        "has_18_plus_badge": True,
        "terms_links": ["https://thin-gate88.xyz/desktop/terms-of-use"],
        "official_contacts": [],
        "age_gate_snippets": [],
        "inconsistencies": [],
    }
    thin.ads_trackers = {
        "adsense_ids": [],
        "ga_ids": [],
        "gtm_ids": [],
        "meta_pixel_ids": [],
        "tiktok_pixel_ids": [],
        "other_ad_networks": [],
        "affiliate_params": ["?ref=prm818/"],
        "sponsored_links": [],
        "apk_links": [],
        "play_store_ids": [],
    }

    thin_suggested = suggest_eligible_items(thin)
    assert "EVID_KEYWORD" not in thin_suggested
    assert "LEGAL_CLAIM" not in thin_suggested
    assert "LEGAL_INCONSISTENT" not in thin_suggested
    assert "ADS_AUDIT" not in thin_suggested
    assert "ADS_NETWORK" not in thin_suggested

    # Even if unbacked claims are pre-populated in bundle.suggested_claims, build_dossier auto-claim gate refuses them
    thin.suggested_claims = ["EVID_BASIC", "EVID_ACTIVE", "EVID_KEYWORD", "LEGAL_CLAIM", "ADS_AUDIT", "ADS_NETWORK"]
    res_thin = build_dossier(
        thin,
        tmp_path / "thin_gated",
        submission_id="SUB-000810",
        team="Tim R303",
        contact="ketua@example.com",
    )
    emitted_thin = {c["item_code"] for c in res_thin.claims_payload["claims"]}
    assert "EVID_BASIC" in emitted_thin
    assert "EVID_KEYWORD" not in emitted_thin
    assert "LEGAL_CLAIM" not in emitted_thin
    assert "ADS_AUDIT" not in emitted_thin
    assert "ADS_NETWORK" not in emitted_thin

    # 2. Rich verbatim legal evidence (official contact + ToS URL + verbatim 18+ snippet),
    #    verbatim keyword snippets + meta description, and concrete GA/TikTok Pixel IDs ARE emitted and rendered!
    rich = _sample_evidence_bundle(seed="rich-gate88.xyz", image_path=shot01)
    rich.keyword_evidence = {
        "page_score": 95,
        "category": "JUDOL",
        "page_title": "RICH88 | Situs Slot Gacor & Togel Online",
        "meta_description": "Daftar situs slot gacor RTP live tinggi deposit QRIS 24 jam.",
        "matched_terms": ["slot gacor", "rtp live"],
        "promo_quotes": [],
        "keyword_snippets": ["Situs Slot Gacor RTP Live 98% Minimal Deposit QRIS 10rb"],
        "rtp_links": [],
        "deposit_links": [],
        "pasaran_togel": [],
        "min_amounts": [],
    }
    rich.legal_claims = {
        "claimed_licenses": [],
        "license_numbers": [],
        "has_18_plus_badge": True,
        "age_gate_snippets": ["18+ Responsible Gaming Only"],
        "official_contacts": ["support@rich-gate88.xyz", "Copyright 2026 Rich88 N.V."],
        "terms_links": ["https://rich-gate88.xyz/terms"],
        "inconsistencies": [],
    }
    rich.ads_trackers = {
        "adsense_ids": [],
        "ga_ids": ["G-HN6RL82S54"],
        "gtm_ids": [],
        "meta_pixel_ids": [],
        "tiktok_pixel_ids": ["DBS1MI3C77UCDH70KGD0"],
        "other_ad_networks": [],
        "affiliate_params": [],
        "sponsored_links": [],
        "apk_links": [],
        "play_store_ids": [],
    }
    rich.suggested_claims = suggest_eligible_items(rich)
    assert {"EVID_KEYWORD", "LEGAL_CLAIM", "ADS_AUDIT", "ADS_NETWORK"}.issubset(set(rich.suggested_claims))

    res_rich = build_dossier(
        rich,
        tmp_path / "rich_gated",
        submission_id="SUB-000811",
        team="Tim R303",
        contact="ketua@example.com",
    )
    emitted_rich = {c["item_code"] for c in res_rich.claims_payload["claims"]}
    assert {"EVID_KEYWORD", "LEGAL_CLAIM", "ADS_AUDIT", "ADS_NETWORK"}.issubset(emitted_rich)
    reader_rich = PdfReader(res_rich.pdf_path)
    full_rich_text = "\n".join((p.extract_text() or "") for p in reader_rich.pages)
    assert "Situs Slot Gacor RTP Live 98%" in full_rich_text
    assert "support@rich-gate88.xyz" in full_rich_text
    assert "18+ Responsible Gaming Only" in full_rich_text
    assert "DBS1MI3C77UCDH70KGD0" in full_rich_text
    assert "\u2014" not in full_rich_text


def test_klaster_dossier_rendering_and_strict_auto_gating(tmp_path: Path) -> None:
    shot01 = tmp_path / "shot_kd.jpg"
    Image.new("RGB", (960, 540), color=(18, 38, 88)).save(shot01, format="JPEG", quality=80)

    seed = "klaster-dossier88.xyz"
    members = ["kd-mirror01.xyz", "kd-mirror02.net", "kd-mirror03.org"]
    manifest_cluster = {
        "cluster_id": "CL-KD-88",
        "seed_domain": seed,
        "cluster_claim": [seed, *members],
        "strong_signal_classes": ["apk", "content_tracker"],
        "signals_by_class": {
            "apk": ["apk_pkg:com.kd88.slot"],
            "content_tracker": ["favicon_mmh3:-774411223", "tracker_id:G-KD88TRACK1"],
        },
    }
    cl_ev = build_cluster_evidence_from_manifest(manifest_cluster, seed)

    # 1. Valid >=3-domain, >=2-strong-class cluster with capture metadata emits KLASTER_DOSSIER & renders concrete Section 4 subsection
    bundle = _sample_evidence_bundle(seed=seed, image_path=shot01)
    bundle.cluster_id = "CL-KD-88"
    bundle.cluster_domains = cl_ev["cluster_domains"]
    bundle.cluster_domains[0]["cert_not_before"] = "2026-11-20T09:15:00+07:00"
    bundle.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    bundle.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    bundle.cluster_san_domains = [seed, "kd-mirror01.xyz", "kd-mirror02.net"]
    bundle.whois_info = {
        "registrar": "Namecheap, Inc.",
        "abuse_email": "abuse@namecheap.com",
        "created_at": "2026-10-01T10:00:00Z",
        "updated_at": "2026-11-15T14:30:00Z",
        "source": "rdap.org",
    }
    bundle.http_headers = {
        "server": "cloudflare",
        "content-type": "text/html; charset=utf-8",
        "date": "Sun, 06 Dec 2026 02:10:00 GMT",
    }
    bundle.link_alt_mirrors = [
        {"domain": "kd-mirror01.xyz", "url": "https://kd-mirror01.xyz/", "http_status": 200, "is_live": True},
        {"domain": "kd-mirror02.net", "url": "https://kd-mirror02.net/", "http_status": 200, "is_live": True},
    ]
    bundle.suggested_claims = suggest_eligible_items(bundle)
    assert {"KLASTER_SIG1", "KLASTER_SIG2", "KLASTER_3", "KLASTER_DOSSIER"}.issubset(set(bundle.suggested_claims))

    res = build_dossier(
        bundle,
        tmp_path / "kd_valid",
        submission_id="SUB-000820",
        team="Tim R303",
        contact="ketua@example.com",
    )
    assert res.pypdf_verified is True, res.pypdf_errors
    val = validate_submission(Path(res.claims_path), Path(res.pdf_path))
    assert val.valid is True, val.errors

    kd_claim = next((c for c in res.claims_payload["claims"] if c["item_code"] == "KLASTER_DOSSIER"), None)
    assert kd_claim is not None
    assert kd_claim["evidence_page"] == res.anchor_pages["sec_klaster"]

    reader = PdfReader(res.pdf_path)
    sec_pg = kd_claim["evidence_page"]
    # Verify subsection stays inside AI panitia +/-1 page window from sec_klaster
    window_text = "\n".join(
        (reader.pages[idx].extract_text() or "")
        for idx in range(sec_pg - 1, min(len(reader.pages), sec_pg + 1))
    )
    assert "Timeline Rotasi Domain, Peta Jaringan & Arsip Bukti [KLASTER_DOSSIER]" in window_text
    assert "a) Timeline Rotasi Domain" in window_text
    assert "Registrasi WHOIS" in window_text
    assert "Update WHOIS/DNS" in window_text
    assert "Sertifikat crt.sh" in window_text
    assert "Verifikasi Live HTTP" in window_text
    assert "b) Peta Jaringan Klaster" in window_text
    assert f"{seed} -> [apk: apk_pkg:com.kd88.slot" in window_text
    assert f"{seed} -> [content_tracker:" in window_text
    assert f"{seed} -> [infra:" in window_text
    assert "c) Arsip Bukti & Reproducibility" in window_text
    assert ("b" * 32) in window_text  # HTML SHA-256
    assert ("a" * 32) in window_text  # Screenshot SHA-256
    assert "https://urlscan.io/result/8f3c21a4-be0d-2f11/" in window_text
    assert f"curl -sSI https://{seed}/" in window_text
    assert f"dig +short A {seed}" in window_text
    assert f"whois {seed}" in window_text
    assert "\u2014" not in window_text

    # 2. Without external archive_permalink, subsection renders explicit local capture hash + HTTP header date
    bundle_local = _sample_evidence_bundle(seed=seed, image_path=shot01)
    bundle_local.cluster_domains = cl_ev["cluster_domains"]
    bundle_local.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    bundle_local.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    bundle_local.archive_permalink = ""
    bundle_local.http_headers = {"server": "cloudflare", "date": "Sun, 06 Dec 2026 02:15:00 GMT"}
    bundle_local.suggested_claims = suggest_eligible_items(bundle_local)
    assert "KLASTER_DOSSIER" in bundle_local.suggested_claims
    res_local = build_dossier(
        bundle_local,
        tmp_path / "kd_local_archive",
        submission_id="SUB-000821",
        team="Tim R303",
        contact="ketua@example.com",
    )
    reader_local = PdfReader(res_local.pdf_path)
    local_sec_pg = res_local.anchor_pages["sec_klaster"]
    local_window = "\n".join(
        (reader_local.pages[idx].extract_text() or "")
        for idx in range(local_sec_pg - 1, min(len(reader_local.pages), local_sec_pg + 1))
    )
    assert "Arsip pasif lokal terverifikasi" in local_window
    assert "Sun, 06 Dec 2026 02:15:00 GMT" in local_window

    # 3. <3 total domains (seed + 1 member, even with 2 strong classes) MUST NOT emit KLASTER_DOSSIER or render subsection
    two_dom = _sample_evidence_bundle(seed=seed, image_path=shot01)
    two_dom.cluster_domains = cl_ev["cluster_domains"][:1]
    two_dom.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    two_dom.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    two_dom.cluster_san_domains = []
    two_dom_suggested = suggest_eligible_items(two_dom)
    assert "KLASTER_SIG2" in two_dom_suggested
    assert "KLASTER_3" not in two_dom_suggested
    assert "KLASTER_DOSSIER" not in two_dom_suggested

    two_dom.suggested_claims = [*two_dom_suggested, "KLASTER_DOSSIER"]
    res_two = build_dossier(
        two_dom,
        tmp_path / "kd_two_dom",
        submission_id="SUB-000822",
        team="Tim R303",
        contact="ketua@example.com",
    )
    assert "KLASTER_DOSSIER" not in {c["item_code"] for c in res_two.claims_payload["claims"]}
    two_text = "\n".join((p.extract_text() or "") for p in PdfReader(res_two.pdf_path).pages)
    assert "Timeline Rotasi Domain, Peta Jaringan & Arsip Bukti [KLASTER_DOSSIER]" not in two_text

    # 4. <2 strong signal classes (only 1 strong class + weak infra, even with 4 domains) MUST NOT emit KLASTER_DOSSIER
    one_cls = _sample_evidence_bundle(seed=seed, image_path=shot01)
    one_cls.cluster_domains = [{"domain": d, "favicon_mmh3": "-774411223", "signal_classes": ["content_tracker"]} for d in members]
    one_cls.cluster_signal_classes = ["content_tracker", "infrastructure"]
    one_cls.cluster_signals_by_class = {
        "content_tracker": ["favicon_mmh3:-774411223"],
        "infrastructure": ["origin_ip:103.28.14.77"],
    }
    one_cls.cluster_san_domains = []
    one_cls.link_alt_mirrors = []
    one_cls_suggested = suggest_eligible_items(one_cls)
    assert "KLASTER_SIG1" in one_cls_suggested
    assert "KLASTER_DOSSIER" not in one_cls_suggested

    # 5. Missing capture/archive metadata (empty found_at OR missing raw_html_sha256 with non-200 HTTP) MUST NOT emit KLASTER_DOSSIER
    no_found_at = _sample_evidence_bundle(seed=seed, image_path=shot01)
    no_found_at.cluster_domains = cl_ev["cluster_domains"]
    no_found_at.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    no_found_at.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    no_found_at.found_at = ""
    assert "KLASTER_3" in suggest_eligible_items(no_found_at)
    assert "KLASTER_DOSSIER" not in suggest_eligible_items(no_found_at)

    no_artifact = _sample_evidence_bundle(seed=seed, image_path=shot01)
    no_artifact.cluster_domains = cl_ev["cluster_domains"]
    no_artifact.cluster_signal_classes = cl_ev["cluster_signal_classes"]
    no_artifact.cluster_signals_by_class = cl_ev["cluster_signals_by_class"]
    no_artifact.raw_html_sha256 = ""
    no_artifact.http_status = 302
    assert "KLASTER_3" in suggest_eligible_items(no_artifact)
    assert "KLASTER_DOSSIER" not in suggest_eligible_items(no_artifact)

