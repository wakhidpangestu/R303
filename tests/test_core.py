"""Comprehensive unit & API tests for R303 OS v3.1: IMPHNEN rules, Anti-Edu Guard, 12-Tool Arsenal, Bounded Subprocess, Local Deep DOM Second-Opinion, Auto-Clustered Connected Syndicate Graph, and Workbench APIs."""

from __future__ import annotations

import base64
import math
import re
import sys
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from r303.ai_verifier import (
    run_deep_forensic_second_opinion,
    test_second_opinion_health as check_second_opinion_health,
)
from r303.arsenal import TOOL_ID_ALIASES, get_arsenal_status, sanitize_target_lines
from r303.config import run_bounded_subprocess
from r303.dashboard import create_app
from r303.db import SHARED_PUBLIC_PLATFORMS, VaultDB, extract_syndicate_brand_stem
from r303.engines.verifier import run_multipass_verification
from r303.lexicon import (
    detect_block_or_parked,
    extract_link_alternatif_urls,
    is_allowlisted,
    score_domain,
    score_page,
)
from r303.normalize import canonicalize_url, unwrap_redirect_url
from r303.trustpositif import TrustPositifCache
from r303.workbench_ui import WORKBENCH_HTML

_EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")


def test_canonicalization_rules_and_subdomains() -> None:
    n1 = canonicalize_url("HTTPS://WWW.SlotGacor88.XYZ/Slot-Gacor/?ref=abc#promo")
    assert n1 is not None
    assert n1.canonical_key == "slotgacor88.xyz/Slot-Gacor"
    assert n1.host == "slotgacor88.xyz"
    assert n1.root_domain == "slotgacor88.xyz"
    assert n1.path == "/Slot-Gacor"

    for sub in ("m", "vip", "link", "rtp"):
        n = canonicalize_url(f"https://{sub}.slotmania99.com/")
        assert n is not None
        assert n.canonical_key == f"{sub}.slotmania99.com"
        assert n.host == f"{sub}.slotmania99.com"
        assert n.root_domain == "slotmania99.com"

    a = canonicalize_url("https://site.id/Slot")
    b = canonicalize_url("https://site.id/slot")
    c = canonicalize_url("https://site.id/")
    assert a is not None and b is not None and c is not None
    assert len({a.canonical_key, b.canonical_key, c.canonical_key}) == 3


def test_canonicalization_rejections() -> None:
    invalid_inputs = [
        "",
        "   ",
        "http://site.id:8080/slot",
        "https://site.id:443",
        "https://user:pass@slot88.xyz",
        "admin@slot88.xyz",
        "http://127.0.0.1/slot",
        "192.168.1.1",
        "http://[::1]/slot",
        "http://localhost/slot",
        "http://server.local/slot",
        "slotgacor",
        "ftp://slotgacor.xyz/file",
        "javascript:alert(1)",
        "https://slot.xyz/white space",
    ]
    for raw in invalid_inputs:
        assert canonicalize_url(raw) is None, f"Should reject {raw!r}"

    base = "a" * 20 + ".xyz/"
    ok_300 = base + ("x" * (300 - len(base)))
    too_long_301 = base + ("x" * (301 - len(base)))
    assert canonicalize_url(ok_300) is not None
    assert len(canonicalize_url(ok_300).canonical_key) == 300
    assert canonicalize_url(too_long_301) is None


def test_lexicon_obfuscation_and_allowlist_protection() -> None:
    for legit in (
        "https://www.kompas.com/tren/read/2026/01/01/berita-slot-gacor",
        "https://www.bri.co.id/promo",
        "https://ib.bri.co.id/ib-bri/Login.html",
        "https://ui.ac.id/",
        "https://kemdikbud.go.id",
        "https://pesantren.ponpes.id/",
        "https://tni.mil.id/",
    ):
        norm = canonicalize_url(legit)
        assert norm is not None
        assert is_allowlisted(norm.host, norm.root_domain, norm.path) is True
        ps = score_page(
            norm.host,
            norm.path,
            title="Berita Slot Gacor Maxwin",
            body="slot gacor maxwin rtp live pragmatic play",
            root_domain=norm.root_domain,
        )
        assert ps.category == "SAFE"
        assert ps.score == 0

    defaced = canonicalize_url("https://kampus.ac.id/assets/slot-gacor-maxwin")
    assert defaced is not None
    assert defaced.is_gov_edu is True
    assert is_allowlisted(defaced.host, defaced.root_domain, defaced.path) is False
    ps = score_page(
        defaced.host,
        defaced.path,
        title="SITUS SL0T G4C0R M4XW1N",
        body="RTP Live Pragmatic Play Gates of Olympus deposit QRIS & DANA",
        root_domain=defaced.root_domain,
    )
    assert ps.category == "DEFACEMENT_JUDOL"
    assert ps.score >= 65

    obf_title = "S\u200bl0t G4c\u200b0r Hari Ini"
    obf_body = "B0c0r4n R7P L1v3 M4xw1n P4st1 Cuan deposit pulsa tanpa potongan"
    ps_judol = score_page("vip.cuan99.xyz", "/daftar", title=obf_title, body=obf_body, root_domain="cuan99.xyz")
    assert ps_judol.category == "JUDOL"
    assert ps_judol.score >= 65

    assert detect_block_or_parked(title="Internet Positif - Situs Ini Diblokir", body="") is not None
    assert detect_block_or_parked(title="Domain For Sale - SedoParking", body="Buy this domain") is not None


def test_anti_educational_and_news_false_positive_guard() -> None:
    edu_cases = [
        (
            "https://kampus.ac.id/berita/sosialisasi-bahaya-judi-online",
            "Sosialisasi Bahaya Judi Online dan Slot Gacor bagi Generasi Muda",
            "Mahasiswa KKN mengadakan penyuluhan edukasi pemberantasan judi online serta dampak negatif judi slot.",
        ),
        (
            "https://repository.kampus.ac.id/12901/skripsi-judi-online",
            "Analisis Kriminologi Pemberantasan Judi Online Slot di Indonesia",
            "Penelitian skripsi ini membahas fenomena kecanduan judi online dan penegakan hukum UU ITE.",
        ),
        (
            "https://humas.polri.go.id/berita/polisi-tangkap-tersangka-bandar-judi-online",
            "Polisi Tangkap 4 Tersangka Bandar Situs Judi Online Slot Gacor",
            "Bareskrim Polri berhasil mengungkap jaringan judi online dan membekukan rekening tersangka.",
        ),
        (
            "https://kampus.ac.id/dokumen/panduan-anti-judol.pdf",
            "Modul Edukasi Anti Judol",
            "slot gacor maxwin",
        ),
    ]
    for raw_url, title, body in edu_cases:
        norm = canonicalize_url(raw_url)
        assert norm is not None
        ds = score_domain(norm.host, norm.path, norm.root_domain)
        assert ds.category == "SAFE" and ds.score == 0
        ps = score_page(norm.host, norm.path, title=title, body=body, root_domain=norm.root_domain)
        assert ps.category == "SAFE"
        assert ps.score == 0


def test_biolink_root_rejection_and_redirect_unwrapping() -> None:
    for blocked_hub in (
        "https://heylink.me/",
        "https://www.linktr.ee",
        "https://mez.ink/",
        "https://heylink.me/login",
        "https://sites.google.com/",
        "https://pages.dev/",
        "https://vercel.app/",
    ):
        norm = canonicalize_url(blocked_hub)
        assert norm is not None
        assert is_allowlisted(norm.host, norm.root_domain, norm.path) is True

    assert unwrap_redirect_url("https://heylink.me/out?url=https%3A%2F%2Fslotgacor88.xyz%2Fdaftar") == "https://slotgacor88.xyz/daftar"
    b64_target = base64.urlsafe_b64encode(b"https://berlintoto88.vip/register").decode("ascii")
    assert unwrap_redirect_url(f"https://redirector.xyz/go?to={b64_target}") == "https://berlintoto88.vip/register"

    sample_html = """
    <html><body>
      <a href="https://heylink.me/out?url=https%3A%2F%2Flogin.neng4d.vip%2Fdaftar">DAFTAR VIP</a>
      <script id="__NEXT_DATA__" type="application/json">
        {"props":{"links":[{"url":"https:\\/\\/alt.malitoto88.xyz\\/login"}]}}
      </script>
    </body></html>
    """
    extracted = extract_link_alternatif_urls(sample_html, "https://heylink.me/neng4d", aggressive=True)
    canon_extracted = {canonicalize_url(u).canonical_key for u in extracted if canonicalize_url(u)}
    assert "login.neng4d.vip/daftar" in canon_extracted
    assert "alt.malitoto88.xyz/login" in canon_extracted


def test_multipass_3x_bounty_verification_and_flaky_transient(tmp_path: Path) -> None:
    db = VaultDB(tmp_path / "bounty_3x.db")
    db.upsert_candidates([
        {"raw_url": "https://www.solidgacor88.pages.dev/?utm=1", "source": "cloud_amp", "category": "JUDOL", "heuristic_score": 85},
        {"raw_url": "https://flakyrotator77.xyz", "source": "urlscan_feed", "category": "JUDOL", "heuristic_score": 75},
        {"raw_url": "https://benignflip99.xyz", "source": "urlscan_feed", "category": "JUDOL", "heuristic_score": 70},
        {"raw_url": "https://kampus.ac.id/artikel/edukasi-judol", "source": "urlscan_gov_edu", "category": "DEFACEMENT_JUDOL", "heuristic_score": 45},
    ])

    def _mock_pass1(urls: list[str]) -> dict[str, dict[str, Any]]:
        return {
            "https://solidgacor88.pages.dev": {
                "status_code": 200,
                "title": "SOLID88: Situs Slot Gacor Maxwin Hari Ini",
                "final_url": "https://solidgacor88.pages.dev/",
                "favicon": "-1815857377",
                "webserver": "cloudflare",
                "tls": {"subject_an": ["solidgacor88.pages.dev", "*.pages.dev"]},
            },
            "https://flakyrotator77.xyz": {
                "status_code": 200,
                "title": "ROTATOR77: Link Slot Gacor Maxwin",
                "final_url": "https://flakyrotator77.xyz/",
            },
            "https://benignflip99.xyz": {
                "status_code": 200,
                "title": "FLIP99: Situs Slot Gacor RTP Live Maxwin",
                "final_url": "https://benignflip99.xyz/",
            },
            "https://kampus.ac.id/artikel/edukasi-judol": {
                "status_code": 200,
                "title": "Sosialisasi Bahaya Judi Online Bagi Mahasiswa",
                "final_url": "https://kampus.ac.id/artikel/edukasi-judol",
            },
        }

    def _mock_pass2(survivors: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {
            "solidgacor88.pages.dev": {
                "status_code": 200,
                "final_url": "https://solidgacor88.pages.dev/",
                "title": "SOLID88: Situs Slot Gacor Maxwin Hari Ini",
                "body_text": "Daftar sekarang minimal deposit 10rb deposit QRIS RTP live hari ini pragmatic play gates of olympus.",
                "html_raw": '<html><title>SOLID88</title><body><a href="https://vip.solid88mirror.vip/daftar">DAFTAR VIP</a></body></html>',
                "server": "cloudflare",
            },
            "flakyrotator77.xyz": {
                "status_code": 404,
                "final_url": "https://flakyrotator77.xyz/",
                "title": "404 Not Found",
                "body_text": "",
                "html_raw": "",
            },
            "benignflip99.xyz": {
                "status_code": 200,
                "final_url": "https://benignflip99.xyz/",
                "title": "Welcome to Company Blog",
                "body_text": "Hello world corporate photography portfolio.",
                "html_raw": "<html><body>Hello world</body></html>",
            },
            "kampus.ac.id/artikel/edukasi-judol": {
                "status_code": 200,
                "final_url": "https://kampus.ac.id/artikel/edukasi-judol",
                "title": "Sosialisasi Bahaya Judi Online Bagi Mahasiswa",
                "body_text": "Mahasiswa KKN menggelar edukasi pemberantasan judi online dan bahaya judi bagi masyarakat.",
                "html_raw": "<html><body>Edukasi anti judi</body></html>",
            },
        }

    res = run_multipass_verification(
        db,
        limit=10,
        jitter_seconds=0.0,
        use_ai=False,
        pass1_probe_fn=_mock_pass1,
        pass2_probe_fn=_mock_pass2,
    )
    assert res["bounty_locked_3x"] == 1
    assert res["flaky_transient"] == 2
    assert res["rejected"] == 1
    assert res["mirrors_added"] == 1


def test_create_batch_keeps_paths_and_mirrors_as_separate_entries(tmp_path: Path) -> None:
    """Official IMPHNEN rule: path is kept and case-sensitive, so site.com/a and site.com/b are separate
    claimable entries, and two different domains serving identical HTML are also separate entries.
    A batch must therefore NOT collapse by host or content hash (that would throw away scoreable entries)."""
    db = VaultDB(tmp_path / "batch_rules.db")
    db.upsert_candidates([
        {"raw_url": "https://site-a.pages.dev/", "source": "cloud_amp", "category": "JUDOL", "heuristic_score": 95},
        {"raw_url": "https://site-a.pages.dev/amp.html", "source": "cloud_amp", "category": "JUDOL", "heuristic_score": 94},
        {"raw_url": "https://mirror-one.xyz/", "source": "cluster_pivot", "category": "JUDOL", "heuristic_score": 93},
        {"raw_url": "https://mirror-two.info/", "source": "cluster_pivot", "category": "JUDOL", "heuristic_score": 92},
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")
        # Byte-identical mirrored template: still two claimable IMPHNEN entries (different domains).
        conn.execute("UPDATE urls SET content_hash='same-template' WHERE canonical_key IN ('mirror-one.xyz','mirror-two.info')")
        conn.execute("UPDATE urls SET content_hash='hash-a' WHERE canonical_key LIKE 'site-a.pages.dev%'")

    res = db.create_batch(size=20, tier=1)
    keys = {u["canonical_key"] for u in res["urls"]}
    assert keys == {
        "site-a.pages.dev",
        "site-a.pages.dev/amp.html",
        "mirror-one.xyz",
        "mirror-two.info",
    }, f"path-level or mirror entries were wrongly collapsed: {keys}"
    # Same host, different path => two distinct submissions, per the official normalization.
    assert len([k for k in keys if k.startswith("site-a.pages.dev")]) == 2


def test_auto_clustered_syndicate_graph_disjoint_islands_and_zero_leaks(tmp_path: Path) -> None:
    """Verify connected-component syndicate clustering: 0 false hubs, 0 cross-cluster leaks, non-overlapping islands."""
    db = VaultDB(tmp_path / "syndicates.db")
    db.upsert_candidates([
        # Syndicate A: NENG4D (connected via bio-link outbound + shared favicon + dedicated root)
        {"raw_url": "https://hub-neng4d.pages.dev", "source": "cloud_amp", "category": "JUDOL", "heuristic_score": 92},
        {"raw_url": "https://mirror1.neng4d.vip", "source": "scrapling_link_alt", "category": "JUDOL", "heuristic_score": 95, "evidence_snippet": "outbound_from=hub-neng4d.pages.dev"},
        {"raw_url": "https://mirror2.neng4d.vip", "source": "scrapling_link_alt", "category": "JUDOL", "heuristic_score": 90, "evidence_snippet": "outbound_from=hub-neng4d.pages.dev"},
        # Syndicate B: SUPER88 (connected via shared brand stem + shared TLS SAN across distinct domains, ALSO on pages.dev — MUST NOT merge with Syndicate A via pages.dev!)
        {"raw_url": "https://super88-akses.pages.dev", "source": "urlscan_feed", "category": "JUDOL", "heuristic_score": 89},
        {"raw_url": "https://super88-resmi.solutions", "source": "urlscan_feed", "category": "JUDOL", "heuristic_score": 91},
        # Isolated singleton on pages.dev — MUST NOT merge with A or B, and MUST be hidden by default!
        {"raw_url": "https://lone-singleton.pages.dev", "source": "urlscan_feed", "category": "JUDOL", "heuristic_score": 80},
    ])
    db.update_verification("hub-neng4d.pages.dev", status="VERIFIED", tier=1, http_status=200, heuristic_score=92, favicon_hash="-1815857377", verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="NENG4D: Link Resmi")
    db.update_verification("mirror1.neng4d.vip", status="VERIFIED", tier=1, http_status=200, heuristic_score=95, favicon_hash="-1815857377", verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="NENG4D: Login VIP")
    db.update_verification("mirror2.neng4d.vip", status="VERIFIED", tier=1, http_status=200, heuristic_score=90, favicon_hash="-1815857377", verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="NENG4D: Alternatif")
    db.update_verification("super88-akses.pages.dev", status="VERIFIED", tier=1, http_status=200, heuristic_score=89, verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="SUPER88: RTP Slot Gacor", tls_sans_json='["*.situsgacor288.com"]')
    db.update_verification("super88-resmi.solutions", status="VERIFIED", tier=1, http_status=200, heuristic_score=91, verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="SUPER88: Daftar Resmi", tls_sans_json='["*.situsgacor288.com"]')
    db.update_verification("lone-singleton.pages.dev", status="VERIFIED", tier=1, http_status=200, heuristic_score=80, verify_passes=1, verify_grade="PASS_1_HTTP", title="Slot Gacor Hari Ini")

    assert "pages.dev" in SHARED_PUBLIC_PLATFORMS
    assert "it.com" in SHARED_PUBLIC_PLATFORMS
    assert extract_syndicate_brand_stem("super88-resmi.solutions", "super88-resmi.solutions", "SUPER88: Daftar Resmi") == "super88"
    assert extract_syndicate_brand_stem("x.pages.dev", "pages.dev", "SLOT777: Situs Slot Gacor") is None  # generic numeric excluded!

    graph = db.get_network_graph(limit_targets=100, include_singletons=False)
    clusters = graph["clusters"]
    assert len(clusters) == 2
    assert graph["summary"]["hidden_singletons"] == 1

    # Zero OSINT-engine super-hubs or raw root:pages.dev dedicated-root hubs; singleton hidden
    node_ids = {n["id"] for n in graph["nodes"]}
    node_types = {n["type"] for n in graph["nodes"]}
    assert "SOURCE_ENGINE" not in node_types
    assert "root:pages.dev" not in node_ids
    assert "lone-singleton.pages.dev" not in node_ids

    # v3.2 Unified 3-Tier Connected Network: Tier-0 Cloud AMP Backbone bridges both syndicates (>= 85% LCC)
    assert "backbone:gw_cf_pages" in node_ids
    assert graph["summary"]["backbone_count"] >= 1
    assert graph["summary"]["largest_component_ratio"] >= 0.85
    assert graph["summary"]["min_inter_node_distance"] > 0.0
    for n in graph["nodes"]:
        assert not math.isnan(n["x"]) and not math.isnan(n["y"]) and not math.isnan(n["z"])

    # Cluster filter in VaultDB.query_urls still returns exact local syndicate members without cross-contamination!
    c0 = clusters[0]
    c0_rows = db.query_urls(cluster_id=c0["cluster_id"], status="ALL")
    assert {r["canonical_key"] for r in c0_rows} == {"hub-neng4d.pages.dev", "mirror1.neng4d.vip", "mirror2.neng4d.vip"}


def test_bounded_subprocess_and_local_deep_dom_second_opinion(tmp_path: Path, monkeypatch) -> None:
    for env_k in ("NETRA_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(env_k, raising=False)
    monkeypatch.setattr("r303.ai_verifier.settings.netra_api_key", "")
    monkeypatch.setattr("r303.ai_verifier.settings.deepseek_api_key", "")
    monkeypatch.setattr("r303.ai_verifier.settings.gemini_api_key", "")
    # 1. Bounded subprocess UTF-8 + hard timeout check on Windows Python
    fast_proc = run_bounded_subprocess(
        [sys.executable, "-c", "print('🎰_UTF8_SAFE_LINE')"],
        timeout_sec=5.0,
    )
    assert fast_proc.timed_out is False
    assert "🎰_UTF8_SAFE_LINE" in fast_proc.lines[0]

    slow_proc = run_bounded_subprocess(
        [sys.executable, "-c", "import time; print('FIRST_LINE', flush=True); time.sleep(30)"],
        timeout_sec=1.5,
    )
    assert slow_proc.timed_out is True
    assert slow_proc.lines == ["FIRST_LINE"]
    assert slow_proc.elapsed_ms < 4500

    # 2. Local Deep DOM Second-Opinion Verifier works 100% without external API keys
    health = check_second_opinion_health()
    assert health["ok"] is True
    assert health["status"] == "PASS"
    assert health["category"] == "JUDOL"

    opinion = run_deep_forensic_second_opinion(
        {
            "canonical_key": "berlintoto-vip.pages.dev",
            "host": "berlintoto-vip.pages.dev",
            "root_domain": "pages.dev",
            "path": "",
            "title": "BERLINTOTO: Link Daftar Resmi Situs Toto Slot Gacor Deposit QRIS",
            "evidence_snippet": "Daftar sekarang minimal deposit 5k via QRIS dan DANA rtp live pragmatic play.",
            "http_status": 200,
        },
        fetch_live=False,
    )
    assert opinion["ok"] is True
    assert opinion["verdict"] == "CONFIRMED_JUDOL"
    assert opinion["confidence"] >= 0.70

    # 3. Verify UI HTML zero-emoji rule + all 12 tool aliases + API endpoints
    assert not _EMOJI_RE.search(WORKBENCH_HTML), "UI HTML must contain zero emojis!"
    for alias in ("subfinder", "pd_httpx", "katana", "dnsx", "gau", "xurlfind3r", "certstream", "scrapling", "dnstwist", "crawl4ai", "osint_xray", "goldmine_pivots"):
        assert alias in TOOL_ID_ALIASES

    arsenal_st = get_arsenal_status()
    assert arsenal_st["total_count"] == 12
    assert arsenal_st["ready_count"] == 12
    assert sanitize_target_lines("-malicious-flag\nhttps://www.Slot88.xyz/login?x=1\nrm -rf /") == ["slot88.xyz/login"]

    db = VaultDB(tmp_path / "v31_api.db")
    db.upsert_candidates([
        {"raw_url": "https://kampus.ac.id/slot-gacor", "source": "urlscan_gov_edu", "category": "DEFACEMENT_JUDOL", "heuristic_score": 90},
    ])
    db.update_verification("kampus.ac.id/slot-gacor", status="VERIFIED", tier=1, http_status=200, heuristic_score=90, verify_passes=3, verify_grade="BOUNTY_LOCKED_3X", title="SLOT88: Situs Slot Gacor Deposit QRIS")

    client = TestClient(create_app(db))
    assert client.get("/").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    assert client.post("/api/settings/test-ai").json()["ok"] is True
    piv_ai = client.post("/api/urls/pivot", json={"canonical_key": "kampus.ac.id/slot-gacor", "action": "ai_opinion"}).json()
    assert piv_ai["ok"] is True


def test_trustpositif_shared_cloud_subdomain_tier_accuracy(tmp_path: Path) -> None:
    tp_file = tmp_path / "tp.txt"
    tp_file.write_text("pages.dev\nvercel.app\nblocked88.pages.dev\nslotlama99.com\n", encoding="utf-8")
    tp = TrustPositifCache(tp_file)
    tp.load()
    assert tp.is_blocked("freshgacor88.pages.dev", "pages.dev") is False
    assert tp.is_blocked("rtplive77.vercel.app", "vercel.app") is False
    assert tp.is_blocked("blocked88.pages.dev", "pages.dev") is True
    assert tp.is_blocked("vip.slotlama99.com", "slotlama99.com") is True


def test_submit_rules_enforce_official_imphnen_limits() -> None:
    """Hard limits from /hackaton-anti-judol/info must be enforced client-side before any POST."""
    from r303.submit_rules import (
        MAX_LINKS_PER_POST,
        MIN_SECONDS_BETWEEN_POSTS,
        note_violation,
        spacing_ok,
        validate_batch,
        violated_rules,
    )

    # Accepted forms
    assert violated_rules("https://site.pages.dev/x") is None
    assert violated_rules("site.pages.dev") is None
    assert violated_rules("HTTP://Site.COM/A") is None

    # Rejected forms: port, credentials, IP, localhost, non-FQDN, empty, >300 chars
    assert "port" in (violated_rules("https://site.com:8080/x") or "")
    assert "kata sandi" in (violated_rules("https://user:pw@site.com") or "")
    assert "IP" in (violated_rules("http://1.2.3.4/a") or "")
    assert "localhost" in (violated_rules("localhost") or "")
    assert violated_rules("site") is not None
    assert violated_rules("") is not None
    assert "300" in (violated_rules("https://site.com/" + "a" * 350) or "")

    # 20-link ceiling per post; overflow is reported, never posted
    ok, bad = validate_batch([f"https://site{i}.com/a" for i in range(25)])
    assert len(ok) == MAX_LINKS_PER_POST == 20
    assert len(bad) == 5

    # Same recorded form twice in one post is a self-duplicate (path kept, trailing slash dropped)
    ok2, bad2 = validate_batch(["https://a.com/x", "a.com/x/", "https://b.com/x"])
    assert len(ok2) == 2 and len(bad2) == 1 and "duplikat" in bad2[0].reason

    # Notes: single-link posts only, max 140 chars
    assert note_violation("catatan", 1) is None
    assert note_violation("catatan", 2) is not None
    assert note_violation("x" * 141, 1) is not None

    # Mandatory 3-second gap between posts
    allowed, wait = spacing_ok(100.0, 101.0)
    assert allowed is False and round(wait, 1) == MIN_SECONDS_BETWEEN_POSTS - 1.0
    assert spacing_ok(100.0, 103.0)[0] is True


def test_autosubmit_controller_parks_payloads_and_caps_each_post(tmp_path: Path) -> None:
    """Without a mapped login session the loop must never post: it parks 20-link payloads for a human."""
    import asyncio

    from r303.autosubmitter import AutosubmitController
    from r303.submit_rules import MAX_LINKS_PER_POST

    db = VaultDB(tmp_path / "autosubmit.db")
    db.upsert_candidates([
        {"raw_url": f"https://judolcandidate{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(45)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    async def scenario() -> tuple[dict[str, Any], dict[str, Any]]:
        ctrl = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
        ctrl.start(duration_minutes=1)           # no form -> manual-park mode
        await asyncio.sleep(0.35)
        status = ctrl.status()
        stopped = await ctrl.stop()
        return status, stopped

    status, stopped = asyncio.run(scenario())
    assert status["mode"] == "manual"
    assert status["sent_posts"] == 0, "manual mode must never mark anything as sent"
    assert status["manual_pending"] >= 1
    assert status["recent_payloads"], "controller must reserve payloads from the verified queue"
    for payload in status["recent_payloads"]:
        assert payload["count"] <= MAX_LINKS_PER_POST
        assert payload["state"] in ("MANUAL", "QUEUED")  # QUEUED = waiting out the 3s gap
    assert any(p["state"] == "MANUAL" for p in status["recent_payloads"])
    # The mandatory 3s gap is visibly enforced between consecutive posts.
    assert status["next_post_in_seconds"] > 0
    assert stopped["running"] is False

    queue_dir = tmp_path / "exports" / "autosubmit_queue"
    written = sorted(queue_dir.glob("post_*.txt"))
    assert written, "parked payloads must be written for manual paste"
    lines = written[0].read_text(encoding="utf-8").splitlines()
    assert lines and all(line.startswith("https://") for line in lines)
    assert len(lines) <= MAX_LINKS_PER_POST
    # Vault must not claim a manual park as submitted
    assert db.get_stats()["submitted"] == 0


def test_submit_rules_never_raise_on_adversarial_input() -> None:
    """BUG #1: `parts.port` used to raise ValueError and kill the whole 24-hour submit loop.

    violated_rules()/validate_batch() must return a per-link violation reason for ANY input and never
    raise, so one malformed URL can never abort a bulk post or the running loop.
    """
    from r303.submit_rules import validate_batch, violated_rules

    adversarial = [
        "https://site.com:abc/x",          # ValueError: Port could not be cast to integer
        "https://site.com:99999999/x",     # ValueError: Port out of range 0-65535
        "https:\\site.com\\x",             # backslash authority
        "https:\\\\site.com\\\\x",         # escaped variant seen in JSON-encoded feeds
        "https://",                        # empty authority
        "http://[::1]/",                   # IPv6 literal
        "https://a:b@c/",                  # credentials, not an FQDN host
        "https://site.com/" + "a" * 380,   # > 300 chars
        "https://ex\u00e9mple.com/caf\u00e9",  # unicode / IDN
        "https://site.com:8080/x",
        "http://1.2.3.4/a",
        "localhost",
        "site",
        "",
        "   ",
        "\x00\x01\x02",
        "https://site.com/a b",
        None,                      # type: ignore[list-item]
        12345,                     # type: ignore[list-item]
    ]
    for raw in adversarial:
        reason = violated_rules(raw)  # type: ignore[arg-type]
        assert reason is None or isinstance(reason, str), f"violated_rules({raw!r}) must return str|None"
    # Malformed port/backslash are violations, never exceptions.
    assert "port" in (violated_rules("https://site.com:abc/x") or "").lower()
    assert "port" in (violated_rules("https://site.com:99999999/x") or "").lower()
    assert violated_rules("https:\\site.com\\x") is not None

    # A malformed link mixed into a batch must not prevent the good links from being posted.
    ok, bad = validate_batch([
        "https://ok-one.com/x",
        "https://site.com:abc/x",
        "https://ok-two.com/y",
        "https:\\bad\\x",
        None,  # type: ignore[list-item]
    ])
    assert ok == ["https://ok-one.com/x", "https://ok-two.com/y"]
    assert len(bad) == 3

    # A per-host cap stops ONE portal from inflating the whole post.
    ok_host, bad_host = validate_batch([f"https://sameportal.com/p{i}" for i in range(7)])
    assert len(ok_host) == 4
    assert len(bad_host) == 3
    assert all("per host" in v.reason for v in bad_host)


def test_autosubmit_restart_restores_payloads_without_leaking_rows(tmp_path: Path) -> None:
    """BUG #2: a restart dropped in-memory QUEUED payloads, leaving their rows reserved and invisible."""
    import asyncio

    from r303.autosubmitter import AutosubmitController

    db = VaultDB(tmp_path / "restart.db")
    db.upsert_candidates([
        {"raw_url": f"https://restartcand{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(12)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    # First process reserves a batch, then "crashes" without stop() (no release).
    first = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
    payload = first._reserve_next_payload()
    assert payload is not None
    reserved = payload.batch_id
    with db._connect() as conn:
        dangling = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id = ? AND status = 'VERIFIED'", (reserved,)
        ).fetchone()[0]
    assert dangling > 0, "the batch must have reserved rows before the simulated crash"

    # Second process (fresh construction) must recover the queued payload, links included.
    second = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
    queued = [p for p in second._payloads if p.state == "QUEUED"]
    assert queued, "restart must restore queued payloads from the state file"
    recovered = next(p for p in queued if p.batch_id == reserved)
    assert recovered.links, "restored payload must carry its links, not just the batch id"
    assert all(link.startswith("https://") for link in recovered.links)
    assert second.status()["recent_payloads"]

    # The recovered payload is real work: it is delivered (parked for manual paste), not lost.
    async def run_once() -> None:
        second.start(duration_minutes=1)
        await asyncio.sleep(0.3)
        await second.stop()

    asyncio.run(run_once())

    # Default stop() keeps already-exported MANUAL batches reserved so they are not duplicated.
    with db._connect() as conn:
        still_reserved = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL AND status = 'VERIFIED'"
        ).fetchone()[0]
    assert still_reserved == 12, "default stop() must keep exported MANUAL batches reserved"

    # Explicit stop(release_manual=True) returns every reserved row back to the pool.
    asyncio.run(second.stop(release_manual=True))
    with db._connect() as conn:
        still_reserved_after = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL AND status = 'VERIFIED'"
        ).fetchone()[0]
        available = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED' AND batch_id IS NULL"
        ).fetchone()[0]
    assert still_reserved_after == 0, "stop(release_manual=True) must release reserved rows"
    assert available == 12, f"all 12 verified links must return to the pool, got {available}"


def test_autosubmit_stop_releases_parked_manual_and_failed_payloads(tmp_path: Path) -> None:
    """BUG #3 + Audit #2: exported MANUAL batches stay reserved on default stop(), release on explicit release_manual=True, and FAILED payloads always release."""
    import asyncio

    from r303.autosubmitter import AutosubmitController

    db = VaultDB(tmp_path / "release.db")
    db.upsert_candidates([
        {"raw_url": f"https://parked{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(8)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    ctrl = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")

    async def park() -> dict[str, Any]:
        ctrl.start(duration_minutes=1)  # manual-park mode
        await asyncio.sleep(0.35)       # let the loop park at least one payload
        return await ctrl.stop()

    stopped = asyncio.run(park())
    assert stopped["running"] is False

    # Parking must NOT have mutated urls.status (the old bug wrote 'STAGED'), and default stop()
    # preserves already-exported MANUAL batches to prevent duplicate manual submissions.
    with db._connect() as conn:
        staged = conn.execute("SELECT COUNT(*) FROM urls WHERE status = 'STAGED'").fetchone()[0]
        reserved_manual = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL AND status = 'VERIFIED'"
        ).fetchone()[0]
        verified = conn.execute("SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED'").fetchone()[0]
    assert staged == 0, "parking must never write urls.status='STAGED' (it strands links outside the pool)"
    assert reserved_manual == 8, "default stop() must not re-queue exported MANUAL batches"
    assert verified == 8, f"all links must stay VERIFIED, got {verified}"

    # Explicit release_manual=True releases the exported manual batch back to the pool.
    asyncio.run(ctrl.stop(release_manual=True))
    with db._connect() as conn:
        stranded = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL AND status = 'VERIFIED'"
        ).fetchone()[0]
    assert stranded == 0, "stop(release_manual=True) must release exported manual payloads"

    # Also covers FAILED: a payload that failed twice is still non-terminal work until released.
    payload = ctrl._reserve_next_payload()
    assert payload is not None
    payload.attempted = 1
    ctrl._fail_payload(payload, "synthetic failure")
    assert payload.state == "QUEUED", "first failure must stay QUEUED so it is retried, not silently dropped"
    payload.attempted = 2
    ctrl._fail_payload(payload, "synthetic failure")
    assert payload.state == "FAILED"
    ctrl._release_unsent_payloads()
    with db._connect() as conn:
        stranded2 = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL AND status = 'VERIFIED'"
        ).fetchone()[0]
    assert stranded2 == 0, "a FAILED payload must still be released by stop()"


def test_http_form_driver_duplicate_200_is_failure_not_success(tmp_path: Path) -> None:
    """BUG #4: a 200 page saying "Duplicate"/"sudah diambil" was marked SUBMITTED and burned the rows."""
    import asyncio

    from r303.autosubmitter import AutosubmitController, HttpFormDriver, SubmitFormConfig

    def _config() -> SubmitFormConfig:
        return SubmitFormConfig(
            form_action="https://imphnen.example/submit",
            links_field="links",
            submit_field="submit",
            submit_value="1",
            cookie="session=abc",
        )

    class _StubResponse:
        def __init__(self, text: str, status_code: int = 200) -> None:
            self.text = text
            self.status_code = status_code

    class _StubClient:
        def __init__(self, response: _StubResponse) -> None:
            self._response = response

        async def __aenter__(self) -> "_StubClient":
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def post(self, *_args: Any, **_kwargs: Any) -> _StubResponse:
            return self._response

    def _driver(text: str, status_code: int = 200) -> HttpFormDriver:
        return HttpFormDriver(_config(), client_factory=lambda: _StubClient(_StubResponse(text, status_code)))

    # 1. A 200 duplicate page is a definitive failure, never a success.
    dup = asyncio.run(_driver("<html>Duplicate entry — link sudah diambil</html>").post(["https://a.com/x"]))
    assert dup.ok is False
    assert dup.duplicate is True

    # A success marker alone is not enough when duplicate wording is present: duplicate always wins.
    mix = asyncio.run(_driver("<html>Terima kasih. Tapi link sudah diambil.</html>").post(["https://a.com/x"]))
    assert mix.ok is False and mix.duplicate is True

    # 2. A 200 with no positive marker must not be claimed as submitted.
    bare = asyncio.run(_driver("<html><body>OK</body></html>").post(["https://a.com/x"]))
    assert bare.ok is False
    assert bare.duplicate is False
    assert bare.needs_human is True  # park it for a human instead of burning the rows

    # 3. A genuine success marker is accepted.
    win = asyncio.run(_driver("<html>Terima kasih, link berhasil dikirim.</html>").post(["https://a.com/x"]))
    assert win.ok is True
    assert win.duplicate is False

    # 4. End-to-end: the controller must RELEASE the rows on a duplicate answer, not mark them submitted.
    db = VaultDB(tmp_path / "dup.db")
    db.upsert_candidates([
        {"raw_url": f"https://dupcand{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(3)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    ctrl = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
    ctrl._driver = _driver("<html>Duplicate: sudah diambil sebelumnya</html>")
    payload = ctrl._reserve_next_payload()
    assert payload is not None
    asyncio.run(ctrl._deliver(payload))

    assert payload.state == "DUPLICATE"
    assert db.get_stats()["submitted"] == 0, "a duplicate answer must never be recorded as submitted"
    with db._connect() as conn:
        stranded = conn.execute(
            "SELECT COUNT(*) FROM urls WHERE batch_id IS NOT NULL"
        ).fetchone()[0]
        claimed = conn.execute("SELECT COUNT(*) FROM urls WHERE status = 'CLAIMED_OTHER'").fetchone()[0]
    assert stranded == 0, "duplicate rows must be released (batch_id cleared), never left reserved"
    assert claimed == len(payload.links), "released duplicate rows are marked CLAIMED_OTHER so they are not re-sent"


def test_autosubmit_3s_gap_survives_restart(tmp_path: Path) -> None:
    """BUG #5: the 3s gap lived only in process memory; a restart reset it and two posts could land <3s apart."""
    import asyncio
    import time as _time

    from r303.autosubmitter import AutosubmitController
    from r303.submit_rules import MIN_SECONDS_BETWEEN_POSTS

    db = VaultDB(tmp_path / "gap.db")
    db.upsert_candidates([
        {"raw_url": f"https://gapcand{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(4)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    async def park_one() -> None:
        ctrl = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
        ctrl.start(duration_minutes=1)
        await asyncio.sleep(0.35)  # one park happens
        await ctrl.stop()

    asyncio.run(park_one())

    # Fresh "process" after the restart: the wall-clock post time is restored.
    restarted = AutosubmitController(db, state_dir=tmp_path, export_dir=tmp_path / "exports")
    assert restarted._last_post_wall is not None, "the last post time must be persisted to the state file"
    assert restarted._last_post_monotonic is not None, "restored wall clock must be converted to monotonic"
    remaining = restarted._seconds_until_next_post()
    assert remaining > 0.0, "after a restart the 3s gap must still be in force"
    assert remaining <= MIN_SECONDS_BETWEEN_POSTS

    # And once the gap has genuinely elapsed, posting is allowed again.
    restarted._last_post_monotonic = _time.monotonic() - (MIN_SECONDS_BETWEEN_POSTS + 0.2)
    assert restarted._seconds_until_next_post() == 0.0

    # A stale (very old) timestamp must not block posting forever.
    restarted._last_post_wall = _time.time() - 7200
    restarted._restore_last_post_monotonic()
    assert restarted._seconds_until_next_post() == 0.0


def test_day_h_export_emits_scheme_links_without_blank_lines(tmp_path: Path) -> None:
    """BUG #8: the exporter wrote bare keys (no scheme), a leading blank line, and 21 lines for 20 links.

    A file pasted into the form must be exactly one `https://<canonical_key>` per line, no blank
    lines anywhere, and never more than 20 lines.
    """
    import subprocess
    import sys as _sys

    from r303.submit_rules import MAX_LINKS_PER_POST

    # The exporter's shape is what matters; drive it against a throwaway DB via the real script.
    db_path = tmp_path / "dayh.db"
    db = VaultDB(db_path)
    db.upsert_candidates([
        {"raw_url": f"https://exportcand{i}.com/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for i in range(30)
    ])
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='VERIFIED', tier=1, verify_grade='BOUNTY_LOCKED_3X'")

    script = Path(__file__).resolve().parent.parent / "scripts" / "run_day_h.py"
    env = {"R303_DB_PATH": str(db_path), "R303_DATA_DIR": str(tmp_path)}
    import os as _os

    run_env = {**_os.environ, **env}
    proc = subprocess.run(
        [
            _sys.executable,
            str(script),
            "--skip-harvest",
            "--batch-count",
            "2",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=run_env,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, f"exporter failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    queue_dir = tmp_path / "exports" / "autosubmit_queue"
    exports = sorted(queue_dir.glob("batch_*_tier1.txt"))
    assert exports, f"no batch export written; output was:\n{proc.stdout}"

    for path in exports:
        raw = path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        assert lines, f"{path.name} is empty"
        assert all(line.startswith("https://") for line in lines), (
            f"{path.name} must contain scheme-ful https:// links, got {lines[:3]}"
        )
        assert all(line.strip() == line and line for line in lines), f"{path.name} has blank/whitespace lines"
        assert len(lines) <= MAX_LINKS_PER_POST, f"{path.name} has {len(lines)} lines (max {MAX_LINKS_PER_POST})"
        assert "\n\n" not in raw, f"{path.name} contains a blank line"
        assert not raw.startswith("\n"), f"{path.name} starts with a blank line"
        # Every key must be the canonical form, never a raw URL with query/port.
        for line in lines:
            assert "?" not in line and "#" not in line, f"{path.name} leaked query/fragment: {line}"


def test_verifier_403_and_none_are_retryable_not_terminal(tmp_path: Path) -> None:
    """BUG #6: 403 / http_status=None / 429 / 5xx were graded terminal DEAD/REJECTED.

    Evidence: 122 of 204 DEAD rows had http_status IS NULL, and re-probing "unreachable" rows found
    ~26% live again (10 with strong judol content). Those must stay CANDIDATE with a retry counter.
    """
    from r303.engines.verifier import run_verifier

    db = VaultDB(tmp_path / "retry.db")
    targets = {
        "https://blocked403.xyz": 403,
        "https://timeoutnone.xyz": None,
        "https://ratelimit429.xyz": 429,
        "https://server5xx.xyz": 503,
        "https://gone404.xyz": 404,
        "https://gone410.xyz": 410,
    }
    db.upsert_candidates([
        {"raw_url": url, "source": "feeds", "category": "JUDOL", "heuristic_score": 90}
        for url in targets
    ])

    def _probe(urls: list[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for url in urls:
            key = url.removeprefix("https://")
            status = targets.get(f"https://{key}")
            out[url] = {
                "status_code": status,
                "title": "",
                "final_url": url,
                "body": "" if status != 200 else "<html>slot gacor</html>",
            }
        return out

    import r303.engines.verifier as verifier_mod

    original_fetch = verifier_mod._scrapling_fetch
    verifier_mod._scrapling_fetch = lambda *_a, **_kw: (None, "", "")  # type: ignore[assignment]
    try:
        # pd-httpx is not used: inject the probe map through the module-level stage function.
        original_stage = verifier_mod._stage_a_pd_httpx
        verifier_mod._stage_a_pd_httpx = lambda urls, resolvers="1.1.1.1": _probe(urls)  # type: ignore[assignment]
        try:
            res = run_verifier(db, limit=20, use_stealth=False, use_ai=False)
        finally:
            verifier_mod._stage_a_pd_httpx = original_stage
    finally:
        verifier_mod._scrapling_fetch = original_fetch

    assert res["processed"] == 6
    rows = {r["canonical_key"]: r for r in db.query_urls(status="ALL", limit=50)}

    # Transient statuses stay in the pool with a retry counter.
    for key in ("blocked403.xyz", "timeoutnone.xyz", "ratelimit429.xyz", "server5xx.xyz"):
        row = rows[key]
        assert row["status"] != "DEAD", f"{key} must NOT be burned as DEAD for a transient answer"
        assert row["status"] != "REJECTED", f"{key} must NOT be rejected for a transient answer"
        assert row["status"] == "CANDIDATE", f"{key} must stay CANDIDATE for a later retry"
        history = __import__("json").loads(row["verify_history_json"] or "[]")
        assert any(str(h.get("result", "")).startswith("RETRY") for h in history), "retry counter missing"

    # Only a definitive 404/410 is terminal.
    for key in ("gone404.xyz", "gone410.xyz"):
        assert rows[key]["status"] == "DEAD", f"{key} is definitively gone and may be DEAD"
    assert res["retry"] == 4
    assert res["dead"] == 2


def test_verifier_never_downgrades_a_locked_row_or_fakes_pass_count(tmp_path: Path) -> None:
    """BUG #7: verify_passes was hardcoded to 3, and include_verified=True could demote a locked row."""
    from r303.engines.verifier import run_verifier

    db = VaultDB(tmp_path / "locked.db")
    db.upsert_candidates([
        {"raw_url": "https://lockedhero99.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 95},
        {"raw_url": "https://freshverify.xyz/", "source": "feeds", "category": "JUDOL", "heuristic_score": 90},
    ])
    # A proven, submission-grade row that the lock must protect.
    db.update_verification(
        "lockedhero99.xyz",
        status="VERIFIED",
        tier=1,
        http_status=200,
        heuristic_score=95,
        verify_passes=3,
        verify_grade="BOUNTY_LOCKED_3X",
        title="LOCKEDHERO99: Situs Slot Gacor Maxwin",
    )
    with db._connect() as conn:
        conn.execute("UPDATE urls SET status='CANDIDATE' WHERE canonical_key='freshverify.xyz'")

    def _probe(urls: list[str]) -> dict[str, dict[str, Any]]:
        # The locked row now answers 404 on a fresh single pass; the fresh row answers 200 with a body.
        out: dict[str, dict[str, Any]] = {}
        for url in urls:
            if "lockedhero99" in url:
                out[url] = {"status_code": 404, "title": "", "final_url": url}
            else:
                out[url] = {
                    "status_code": 200,
                    "title": "FRESHVERIFY: Situs Slot Gacor Maxwin Hari Ini",
                    "final_url": url,
                    "body": "Daftar sekarang deposit QRIS RTP live pragmatic play gates of olympus.",
                }
        return out

    import r303.engines.verifier as verifier_mod

    fresh_html = (
        "<html><title>FRESHVERIFY: Situs Slot Gacor Maxwin Hari Ini</title>"
        "<body>Daftar sekarang deposit QRIS RTP live pragmatic play gates of olympus "
        "minimal deposit 10rb bonus new member.</body></html>"
    )

    def _fetch(url: str, *_a: Any, **_kw: Any) -> tuple[int | None, str, str]:
        if "lockedhero99" in url:
            return 404, url, ""
        return 200, url, fresh_html

    original_fetch = verifier_mod._scrapling_fetch
    original_stage = verifier_mod._stage_a_pd_httpx
    verifier_mod._scrapling_fetch = _fetch  # type: ignore[assignment]
    verifier_mod._stage_a_pd_httpx = lambda urls, resolvers="1.1.1.1": _probe(urls)  # type: ignore[assignment]
    try:
        run_verifier(db, limit=10, use_stealth=False, use_ai=False, include_verified=True)
    finally:
        verifier_mod._scrapling_fetch = original_fetch
        verifier_mod._stage_a_pd_httpx = original_stage

    rows = {r["canonical_key"]: r for r in db.query_urls(status="ALL", limit=50)}
    locked = rows["lockedhero99.xyz"]
    # A locked row must never be demoted by a re-verify (it is worth a point; a 404 could be a hiccup).
    assert locked["status"] == "VERIFIED", "a BOUNTY_LOCKED_3X row must never be downgraded on re-verify"
    assert locked["verify_grade"] == "BOUNTY_LOCKED_3X", "the lock grade must survive re-verification"
    assert locked["verify_passes"] >= 3, "a locked row keeps at least its 3 proven passes"

    fresh = rows["freshverify.xyz"]
    # A genuine single/two-pass verify must record the REAL pass count, not a hardcoded 3.
    assert fresh["status"] == "VERIFIED"
    assert fresh["verify_passes"] < 3, f"expected a real pass count (<3), got {fresh['verify_passes']}"
    assert fresh["verify_grade"] in ("PASS_1_HTTP", "PASS_2_CONSISTENT")


def test_resizable_live_terminal_drawer_contracts() -> None:
    """The live terminal log drawer must expose an accessible drag/keyboard resizer with persisted height."""
    assert 'id="terminal-resizer"' in WORKBENCH_HTML
    assert 'class="terminal-resizer"' in WORKBENCH_HTML
    assert 'role="separator"' in WORKBENCH_HTML
    assert 'aria-orientation="horizontal"' in WORKBENCH_HTML
    for fn in ("initTerminalResizer", "setTerminalHeight", "expandTerminalDrawer", "toggleTerminalDrawer"):
        assert f"function {fn}(" in WORKBENCH_HTML, f"{fn} missing from terminal drawer script"
    assert "localStorage.getItem('r303.termHeight')" in WORKBENCH_HTML
    assert "localStorage.setItem('r303.termHeight'" in WORKBENCH_HTML
    assert "ArrowUp" in WORKBENCH_HTML and "ArrowDown" in WORKBENCH_HTML
    # Collapsed strip stays 34px, open drawer is bounded so it can never cover the whole viewport
    assert ".terminal-drawer.collapsed" in WORKBENCH_HTML
    assert "max-height: 85vh" in WORKBENCH_HTML
    assert "touch-action: none" in WORKBENCH_HTML


def test_instant_autopilot_cancel_and_3d_orbit_ui_contracts(tmp_path: Path, monkeypatch: Any) -> None:
    import time
    import r303.dashboard as dash_mod

    # Simulate a slow Stage 1 step (2.5s blocking call) so we prove instant asyncio.Task cancellation (< 0.8s)
    def _slow_harvester(*_args: Any, **_kwargs: Any) -> dict[str, int]:
        time.sleep(2.5)
        return {"found": 0, "inserted": 0}

    monkeypatch.setattr(dash_mod, "run_feed_harvester", _slow_harvester)
    monkeypatch.setattr(dash_mod, "run_gov_edu_hunter", _slow_harvester)

    db = VaultDB(tmp_path / "cancel_test.db")
    with TestClient(create_app(db)) as client:
        start_res = client.post("/api/autopilot/start")
        assert start_res.status_code == 200
        assert client.get("/api/jobs").json()["running"] is True

        t0 = time.perf_counter()
        stop_res = client.post("/api/autopilot/stop")
        dt = time.perf_counter() - t0
        assert stop_res.status_code == 200
        assert dt < 0.8, f"Expected instant stop < 0.8s, took {dt:.3f}s"

        j_after = client.get("/api/jobs").json()
        assert j_after["running"] is False
        assert j_after["stage"] == 0
        assert j_after["finished_at"] is not None

        logs = client.get("/api/logs?since=0&limit=50").json()
        assert any("[autopilot] Task cancelled immediately by user." in x["msg"] for x in logs)

        # Static Three.js vendor & 3D Game Engine bundles served locally (< 15ms, zero CDN dependency)
        r_three = client.get("/static/vendor/three.min.js")
        assert r_three.status_code == 200 and len(r_three.content) > 400_000
        r_game3d = client.get("/static/game3d_network.js")
        assert r_game3d.status_code == 200 and b"WebGLRenderer" in r_game3d.content

    # UI template contracts for WebGL Three.js 3D Game Network + Pathway Explorer + Mobile wrappers
    assert "/static/vendor/three.min.js" in WORKBENCH_HTML
    assert "/static/game3d_network.js" in WORKBENCH_HTML
    assert "resetGraphCamera()" in WORKBENCH_HTML
    assert "toggleGraphFullscreen()" in WORKBENCH_HTML
    assert "runDemoCrossSyndicateRoute()" in WORKBENCH_HTML
    assert 'class="top-actions"' in WORKBENCH_HTML
    assert 'class="graph-canvas-wrap"' in WORKBENCH_HTML
    assert not _EMOJI_RE.search(WORKBENCH_HTML)
