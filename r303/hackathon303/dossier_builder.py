"""Playwright Evidence Capture, 2-Pass ReportLab Dossier Builder & Lampiran C/CISO Validator.

Strict Safety & Compliance Rules:
- Zero DOM tampering during Playwright screenshot capture.
- Untouched raw PNG preserved alongside provenance-bannered JPEG/PNG for PDF embedding.
- 2-Pass ReportLab build guarantees every `evidence_page` in `claims.json`, Page 1 Table,
  and Page 2 verbatim JSON block matches the exact 1-indexed PDF page verified by `pypdf`.
- Strict PDF cap <= 25 MB (target < 5 MB), mandatory searchable text layer on every page,
  and zero em-dash characters anywhere.
- CISO/CLO Pre-Submit Validator scans `claims.json` and the PDF text layer for 16-digit
  NIK patterns, raw API key/secret leaks, and victim personal PII while permitting public
  /deposit bank, e-wallet, QRIS NMID, and VA merchant details (Handbook Section 12).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    Flowable,
    HRFlowable,
    Image as RLImage,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from r303.config import (
    is_metadata_scrubbing_enabled,
    resolve_h303_playwright_proxy,
    scrub_local_paths,
)
from r303.hackathon303.evidence_collector import (
    WIB_TZ,
    EvidenceBundle,
    format_wib_human,
    is_auto_claim_supported,
    normalize_cluster_signal_class,
    now_wib,
    now_wib_iso,
    summarize_cluster_evidence,
)
from r303.normalize import canonicalize_url
from r303.ssrf import validate_target_url

MAX_PDF_BYTES = 25 * 1024 * 1024  # 25 MB hard limit
MAX_CLAIMS_BYTES = 64 * 1024  # 64 KB hard limit (Playbook p.6 / CONTEXT.md)
MAX_CLAIMS_ITEMS = 40  # 40 items hard limit (Playbook p.6 / CONTEXT.md)
MAX_CLUSTER_CLAIM_DOMAINS = 200  # 200 cluster_claim domains hard limit (CONTEXT.md)
CLUSTER_SCORE_CAP = 20
DEFAULT_AI_USED_ENTRY = "deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"


def is_unsupported_deep_item(code: str) -> bool:
    """Return True for handbook DEEP_* codes rejected/ignored on live imphnen.dev (CONTEXT.md)."""
    return str(code or "").strip().upper().startswith("DEEP_")

VALID_CATEGORIES: frozenset[str] = frozenset({
    "judol",
    "penipuan",
    "ilegal_lain",
    "tidak_yakin",
})

_PLACEHOLDER_REF_TOKENS: frozenset[str] = frozenset({
    "TBD",
    "TODO",
    "NONE",
    "NULL",
    "N/A",
    "NA",
    "FAKE",
    "DUMMY",
    "EXAMPLE",
    "PLACEHOLDER",
    "XXXX",
    "0000",
    "TEST",
})


@dataclass(frozen=True, slots=True)
class ItemSpec:
    code: str
    points: int
    verification_class: str  # AUTO | SEMI | JURI
    anchor_id: str
    default_basis: str
    is_milestone: bool = False


# Exact Lampiran A catalog (v1.0)
ITEM_CATALOG: dict[str, ItemSpec] = {
    # A.1 Bukti dasar
    "EVID_BASIC": ItemSpec("EVID_BASIC", 1, "AUTO", "sec_evid_basic", "Domain aktif, screenshot ber-timestamp, ringkasan"),
    "EVID_ACTIVE": ItemSpec("EVID_ACTIVE", 1, "AUTO", "sec_evid_active", "Bukti aktif: header HTTP, IP, ASN, DNS, permalink arsip"),
    "EVID_KEYWORD": ItemSpec("EVID_KEYWORD", 1, "AUTO", "sec_evid_keyword", "Elemen judol/ilegal terverifikasi: kata kunci, RTP, depo/WD"),
    "EVID_FINGERPRINT": ItemSpec("EVID_FINGERPRINT", 1, "AUTO", "sec_evid_fingerprint", "Framework, vendor, hosting, registrar, CDN"),
    "LINK_ALT": ItemSpec("LINK_ALT", 2, "AUTO", "sec_link_alt", "Halaman link alternatif dengan >=2 mirror aktif"),
    # A.2 Klaster
    "KLASTER_SIG1": ItemSpec("KLASTER_SIG1", 1, "AUTO", "sec_klaster", "Satu sinyal klaster (favicon/tracker/cert/APK/infra)"),
    "KLASTER_SIG2": ItemSpec("KLASTER_SIG2", 2, "AUTO", "sec_klaster", ">=2 sinyal dari >=2 kelas independen"),
    "KLASTER_3": ItemSpec("KLASTER_3", 3, "AUTO", "sec_klaster", ">=3 domain dengan >=2 kelas sinyal, dedup rapi"),
    "KLASTER_10": ItemSpec("KLASTER_10", 3, "AUTO", "sec_klaster", ">=10 domain terverifikasi"),
    "KLASTER_DOSSIER": ItemSpec("KLASTER_DOSSIER", 3, "SEMI", "sec_klaster", "Timeline rotasi domain, peta jaringan, arsip lengkap"),
    # A.3 Akses lebih dalam
    "DEEP_DIRLIST": ItemSpec("DEEP_DIRLIST", 2, "AUTO", "sec_deep", "Directory listing atau bucket CDN terbuka"),
    "DEEP_SOURCEMAP": ItemSpec("DEEP_SOURCEMAP", 2, "AUTO", "sec_deep", "Sourcemap atau JS bundle terbaca pasif"),
    "DEEP_GIT": ItemSpec("DEEP_GIT", 3, "AUTO", "sec_deep", ".git terbuka (config, HEAD)"),
    "DEEP_LOG": ItemSpec("DEEP_LOG", 3, "AUTO", "sec_deep", "Log viewer / /telescope / /horizon terbaca"),
    "DEEP_ENV": ItemSpec("DEEP_ENV", 3, "AUTO", "sec_deep", ".env terbaca, nama dan nilai variabel dilampirkan"),
    "DEEP_PMA": ItemSpec("DEEP_PMA", 3, "SEMI", "sec_deep", "phpMyAdmin/Adminer terbuka, dibaca saja"),
    "DEEP_SQL": ItemSpec("DEEP_SQL", 3, "AUTO", "sec_deep", "Backup .sql atau .zip terbaca"),
    "DEEP_SOURCE": ItemSpec("DEEP_SOURCE", 3, "SEMI", "sec_deep", "Source direkonstruksi dari .git, diarsipkan dengan hash"),
    "DEEP_DATA": ItemSpec("DEEP_DATA", 4, "SEMI", "sec_deep", "Isi data benar-benar terbaca"),
    "DEEP_WRITE": ItemSpec("DEEP_WRITE", 4, "SEMI", "sec_deep", "Write access terbukti, before-after, sudah dikembalikan"),
    # A.4 Uang dan legal
    "LEGAL_CLAIM": ItemSpec("LEGAL_CLAIM", 2, "AUTO", "sec_legal", "Klaim lisensi, ToS, badge 18+, kontak resmi didokumentasikan"),
    "LEGAL_INCONSISTENT": ItemSpec("LEGAL_INCONSISTENT", 3, "SEMI", "sec_legal", "Inkonsistensi klaim terbukti (lisensi tanpa nomor/entitas)"),
    "ADS_NETWORK": ItemSpec("ADS_NETWORK", 3, "AUTO", "sec_ads", "Ad network / AdSense / Meta ad teridentifikasi"),
    "ADS_REDIRECT": ItemSpec("ADS_REDIRECT", 3, "AUTO", "sec_ads", "Rantai redirect iklan ke mirror terdokumentasi (<=5 hop)"),
    "ADS_AUDIT": ItemSpec("ADS_AUDIT", 3, "AUTO", "sec_ads", "Audit pelacak lengkap: GA/GTM/Pixel/affiliate/sponsored"),
    "ADS_STORE": ItemSpec("ADS_STORE", 3, "AUTO", "sec_ads", "APK atau Play Store listing teridentifikasi"),
    "PAY_BANK": ItemSpec("PAY_BANK", 4, "SEMI", "sec_pay", "Rekening bank deposit: bank, nomor, nama terpampang"),
    "PAY_EWALLET": ItemSpec("PAY_EWALLET", 4, "SEMI", "sec_pay", "E-wallet deposit dan nama terpampang"),
    "PAY_QRIS": ItemSpec("PAY_QRIS", 4, "SEMI", "sec_pay", "QRIS merchant / NMID"),
    "PAY_VA": ItemSpec("PAY_VA", 4, "AUTO", "sec_pay", "Prefix VA menandakan payment gateway"),
    "PAY_MAP": ItemSpec("PAY_MAP", 4, "SEMI", "sec_pay", "Peta pembayaran lengkap: instrumen, PG, minimum, jam"),
    "PAY_DOSSIER": ItemSpec("PAY_DOSSIER", 4, "JURI", "sec_pay", "Paket pembayaran siap kirim ke PG atau bank"),
    # A.5 Tindakan terverifikasi (milestone, diambil tertinggi)
    "ACT_TICKET": ItemSpec("ACT_TICKET", 3, "SEMI", "sec_act", "Laporan abuse terkirim dan punya nomor tiket", is_milestone=True),
    "ACT_ADUAN": ItemSpec("ACT_ADUAN", 3, "SEMI", "sec_act", "Aduan Komdigi/TrustPositif terkirim dan punya nomor aduan", is_milestone=True),
    "ACT_ACK": ItemSpec("ACT_ACK", 4, "SEMI", "sec_act", "Abuse desk membalas secara resmi", is_milestone=True),
    "ACT_AD": ItemSpec("ACT_AD", 5, "JURI", "sec_act", "Iklan dicabut, app di-remove, atau PG suspend", is_milestone=True),
    "ACT_NXDOMAIN": ItemSpec("ACT_NXDOMAIN", 5, "AUTO", "sec_act", "Domain NXDOMAIN atau 5xx permanen setelah tindakan", is_milestone=True),
    "ACT_BLOCK": ItemSpec("ACT_BLOCK", 5, "AUTO", "sec_act", "Blokir terverifikasi dari jejaring Indonesia", is_milestone=True),
    "ACT_MULTIRAIL": ItemSpec("ACT_MULTIRAIL", 5, "SEMI", "sec_act", ">=2 jalur tindakan aktif sekaligus", is_milestone=True),
    "ACT_FULL": ItemSpec("ACT_FULL", 5, "JURI", "sec_act", "Klaster >=10 + payment rail + >=2 takedown + dossier reproducible", is_milestone=True),
}


@dataclass(slots=True)
class ScoreItemResult:
    item_code: str
    catalog_points: int
    effective_points: int
    verification_class: str
    status: str  # counted | superseded_milestone | gated_no_auto | gated_no_1_4 | unknown | duplicate
    note: str = ""


@dataclass(slots=True)
class ScoreBreakdown:
    items: list[ScoreItemResult]
    raw_total: int
    capped_total: int
    has_valid_auto: bool
    has_valid_1_to_4: bool
    highest_act_item: str
    warnings: list[str] = field(default_factory=list)


def calculate_submission_score(claims: list[dict[str, Any]]) -> ScoreBreakdown:
    """Compute Handbook Section 6.1 score with AUTO/JURI gate, 1-4pt/5pt gate, ACT_* milestone, and cap 20."""
    warnings: list[str] = []
    seen: set[str] = set()
    unique_specs: list[ItemSpec] = []
    dup_codes: list[str] = []
    unknown_codes: list[str] = []
    unsupported_deep_codes: list[str] = []

    for entry in claims or []:
        code = str(entry.get("item_code") or "").strip()
        if not code:
            continue
        if is_unsupported_deep_item(code):
            unsupported_deep_codes.append(code)
            warnings.append(f"Unsupported DEEP_* item_code ignored on imphnen.dev (CONTEXT.md): {code}")
            continue
        if code not in ITEM_CATALOG:
            unknown_codes.append(code)
            warnings.append(f"Unknown item_code ignored: {code}")
            continue
        if code in seen:
            dup_codes.append(code)
            warnings.append(f"Duplicate item_code ignored in scoring: {code}")
            continue
        seen.add(code)
        unique_specs.append(ITEM_CATALOG[code])

    # Rule: JURI items only scored if >=1 valid AUTO item exists
    has_valid_auto = any(spec.verification_class == "AUTO" for spec in unique_specs)
    if not has_valid_auto and any(spec.verification_class == "JURI" for spec in unique_specs):
        warnings.append("JURI item(s) zeroed because submission has no valid AUTO item (Handbook 6.1)")

    # Eligible items after AUTO gate
    after_auto = [
        spec for spec in unique_specs
        if not (spec.verification_class == "JURI" and not has_valid_auto)
    ]

    # Rule: 5pt items only valid if >=1 valid 1-4pt item exists
    has_valid_1_to_4 = any(1 <= spec.points <= 4 for spec in after_auto)
    if not has_valid_1_to_4 and any(spec.points == 5 for spec in after_auto):
        warnings.append("5-point item(s) zeroed because submission has no valid 1-4pt item (Handbook 6.1)")

    # Determine highest eligible ACT_* milestone
    eligible_act = [
        spec for spec in after_auto
        if spec.is_milestone and not (spec.points == 5 and not has_valid_1_to_4)
    ]
    highest_act: ItemSpec | None = None
    if eligible_act:
        # Prefer highest points, then deterministic order (AUTO > SEMI > JURI, then list order)
        class_rank = {"AUTO": 3, "SEMI": 2, "JURI": 1}
        highest_act = max(eligible_act, key=lambda s: (s.points, class_rank.get(s.verification_class, 0)))

    results: list[ScoreItemResult] = []
    raw_total = 0
    for code in unsupported_deep_codes:
        results.append(ScoreItemResult(code, 0, 0, "UNSUPPORTED", "unsupported_deep", "Item DEEP_* tidak diterima di imphnen.dev (CONTEXT.md)"))
    for code in unknown_codes:
        results.append(ScoreItemResult(code, 0, 0, "UNKNOWN", "unknown", "Kode tidak dikenali"))

    for spec in unique_specs:
        if spec.verification_class == "JURI" and not has_valid_auto:
            results.append(ScoreItemResult(spec.code, spec.points, 0, spec.verification_class, "gated_no_auto", "Butuh >=1 item AUTO"))
            continue
        if spec.points == 5 and not has_valid_1_to_4:
            results.append(ScoreItemResult(spec.code, spec.points, 0, spec.verification_class, "gated_no_1_4", "Butuh >=1 item poin 1-4"))
            continue
        if spec.is_milestone:
            if highest_act is not None and spec.code == highest_act.code:
                raw_total += spec.points
                results.append(ScoreItemResult(spec.code, spec.points, spec.points, spec.verification_class, "counted", "Milestone ACT_* tertinggi"))
            else:
                results.append(ScoreItemResult(spec.code, spec.points, 0, spec.verification_class, "superseded_milestone", f"Digantikan {highest_act.code if highest_act else '-'}"))
            continue
        raw_total += spec.points
        results.append(ScoreItemResult(spec.code, spec.points, spec.points, spec.verification_class, "counted"))

    capped_total = min(CLUSTER_SCORE_CAP, raw_total)
    return ScoreBreakdown(
        items=results,
        raw_total=raw_total,
        capped_total=capped_total,
        has_valid_auto=has_valid_auto,
        has_valid_1_to_4=has_valid_1_to_4,
        highest_act_item=highest_act.code if highest_act else "",
        warnings=warnings,
    )


@dataclass(slots=True)
class CaptureResult:
    url: str
    label: str
    raw_path: str
    bannered_path: str
    raw_sha256: str
    http_status: int | None
    captured_at_wib: str
    width: int
    height: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def add_provenance_banner(
    raw_image_path: Path,
    bannered_output_path: Path,
    *,
    url: str,
    http_status: int | None,
    captured_at_wib: str,
    raw_sha256: str,
    label: str = "Screenshot Bukti",
    jpeg_quality: int = 82,
    max_width: int = 1440,
) -> tuple[int, int]:
    """Composite a clean provenance banner ABOVE (never overlapping or editing) the raw capture."""
    banner_h = 56
    with Image.open(raw_image_path) as img:
        rgb = img.convert("RGB")
        if rgb.width > max_width:
            ratio = max_width / float(rgb.width)
            rgb = rgb.resize((max_width, max(1, int(rgb.height * ratio))), Image.Resampling.LANCZOS)

        # Cap extreme vertical height so PDF stays crisp and under 25 MB
        max_body_h = 3600
        if rgb.height > max_body_h:
            rgb = rgb.crop((0, 0, rgb.width, max_body_h))

        canvas_img = Image.new("RGB", (rgb.width, rgb.height + banner_h), color=(15, 23, 42))
        draw = ImageDraw.Draw(canvas_img)
        font = ImageFont.load_default()
        status_txt = str(http_status) if http_status is not None else "N/A"
        clean_label = _sanitize_plain(label)
        clean_url = _sanitize_plain(url)
        line1 = f"{clean_label} | URL: {clean_url[:95]} | HTTP {status_txt} | {format_wib_human(captured_at_wib)}"
        line2 = f"SHA-256 (raw): {raw_sha256[:40]}... | Viewport: 1440x900 | Passive Read-Only (No DOM Edit)"
        draw.text((14, 10), line1, fill=(248, 250, 252), font=font)
        draw.text((14, 30), line2, fill=(148, 163, 184), font=font)
        draw.line([(0, banner_h - 1), (rgb.width, banner_h - 1)], fill=(51, 65, 85), width=1)
        canvas_img.paste(rgb, (0, banner_h))

        bannered_output_path.parent.mkdir(parents=True, exist_ok=True)
        suffix = bannered_output_path.suffix.lower()
        if suffix in (".jpg", ".jpeg"):
            canvas_img.save(bannered_output_path, format="JPEG", quality=jpeg_quality, optimize=True)
        else:
            canvas_img.save(bannered_output_path, format="PNG", optimize=True)
        return canvas_img.width, canvas_img.height


def resolve_playwright_headless(headless: bool | None = None) -> bool:
    """Resolve Playwright headless mode from explicit flag or H303_HEADLESS env (default True)."""
    if headless is not None:
        return bool(headless)
    raw = os.getenv("H303_HEADLESS", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    return True


def capture_evidence_screenshot(
    url: str,
    out_dir: Path,
    *,
    filename_stem: str = "screenshot_01",
    label: str = "Screenshot 01 | Halaman Utama",
    timeout_ms: int = 20000,
    full_page: bool = True,
    headless: bool | None = None,
    proxy: str | None = None,
) -> CaptureResult:
    """Capture a passive 1440x900 Chromium screenshot WITHOUT modifying target DOM.

    Saves both the untouched raw PNG (for panitia audit requests per Handbook 8 #8) and a
    provenance-bannered JPEG for compact embedding inside `dossier.pdf`.
    Set `headless=False` or `H303_HEADLESS=false` to launch a visible Chromium window.
    Honors `H303_PLAYWRIGHT_PROXY` (or fallback `H303_HTTP_PROXY`) when set.
    """
    safe_url = validate_target_url(url)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / f"{filename_stem}_raw.png"
    bannered_path = out_dir / f"{filename_stem}.jpg"
    ts_wib = now_wib_iso()
    http_status: int | None = None
    use_headless = resolve_playwright_headless(headless)
    proxy_cfg = resolve_h303_playwright_proxy(proxy)

    from playwright.sync_api import sync_playwright

    launch_kwargs: dict[str, Any] = {"headless": use_headless}
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        try:
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                ignore_https_errors=False,
                locale="id-ID",
            )
            page = context.new_page()
            response = page.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if response is not None:
                http_status = response.status
            try:
                page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            page.screenshot(path=str(raw_path), full_page=full_page)
        finally:
            browser.close()

    raw_bytes = raw_path.read_bytes()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    # Also save canonical .png alias when capturing before_live or after_takedown
    if filename_stem in ("before_live", "after_takedown"):
        canonical_png = out_dir / f"{filename_stem}.png"
        canonical_png.write_bytes(raw_bytes)
    width, height = add_provenance_banner(
        raw_path,
        bannered_path,
        url=safe_url,
        http_status=http_status,
        captured_at_wib=ts_wib,
        raw_sha256=raw_sha256,
        label=label,
    )
    return CaptureResult(
        url=safe_url,
        label=label,
        raw_path=str(raw_path),
        bannered_path=str(bannered_path),
        raw_sha256=raw_sha256,
        http_status=http_status,
        captured_at_wib=ts_wib,
        width=width,
        height=height,
    )


def capture_homepage_screenshots(
    url: str,
    out_dir: Path,
    *,
    filename_stem: str = "before_live",
    label: str = "BEFORE | Screenshot 01 | Halaman Utama (HTTP 200 OK)",
    footer_filename_stem: str = "shot_04_footer_ads",
    footer_label: str = "Screenshot 04 | Footer, Iklan & Klaim Legal",
    timeout_ms: int = 20000,
    full_page: bool = True,
    headless: bool | None = None,
    proxy: str | None = None,
) -> tuple[CaptureResult, CaptureResult | None]:
    """Capture homepage full screenshot AND scrolled bottom/footer/ads screenshot in one navigation.

    Zero extra navigation and zero DOM edits: scrolls the already-loaded viewport to the bottom
    footer/ads region and captures `shot_04_footer_ads.png` (+ bannered JPEG) if not yet captured.
    """
    safe_url = validate_target_url(url)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / f"{filename_stem}_raw.png"
    bannered_path = out_dir / f"{filename_stem}.jpg"
    footer_raw_path = out_dir / f"{footer_filename_stem}.png"
    footer_bannered_path = out_dir / f"{footer_filename_stem}.jpg"
    ts_wib = now_wib_iso()
    http_status: int | None = None
    use_headless = resolve_playwright_headless(headless)
    proxy_cfg = resolve_h303_playwright_proxy(proxy)
    footer_captured = False

    from playwright.sync_api import sync_playwright

    launch_kwargs: dict[str, Any] = {"headless": use_headless}
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        try:
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                ignore_https_errors=False,
                locale="id-ID",
            )
            page = context.new_page()
            response = page.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            if response is not None:
                http_status = response.status
            try:
                page.wait_for_load_state("networkidle", timeout=5000)
            except Exception:
                pass
            page.screenshot(path=str(raw_path), full_page=full_page)

            # Scroll already-loaded page to bottom/footer/ads region (read-only, zero DOM mutation)
            if not footer_raw_path.is_file():
                try:
                    page.evaluate(
                        "() => window.scrollTo(0, Math.max(0, (document.body ? document.body.scrollHeight : 0) - window.innerHeight))"
                    )
                    page.wait_for_timeout(350)
                    page.screenshot(path=str(footer_raw_path), full_page=False)
                    footer_captured = footer_raw_path.is_file()
                except Exception:
                    footer_captured = False
            else:
                footer_captured = True
        finally:
            browser.close()

    raw_bytes = raw_path.read_bytes()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if filename_stem in ("before_live", "after_takedown"):
        canonical_png = out_dir / f"{filename_stem}.png"
        canonical_png.write_bytes(raw_bytes)
    width, height = add_provenance_banner(
        raw_path,
        bannered_path,
        url=safe_url,
        http_status=http_status,
        captured_at_wib=ts_wib,
        raw_sha256=raw_sha256,
        label=label,
    )
    main_cap = CaptureResult(
        url=safe_url,
        label=label,
        raw_path=str(raw_path),
        bannered_path=str(bannered_path),
        raw_sha256=raw_sha256,
        http_status=http_status,
        captured_at_wib=ts_wib,
        width=width,
        height=height,
    )

    footer_cap: CaptureResult | None = None
    if footer_captured and footer_raw_path.is_file():
        f_bytes = footer_raw_path.read_bytes()
        f_sha256 = hashlib.sha256(f_bytes).hexdigest()
        fw, fh = add_provenance_banner(
            footer_raw_path,
            footer_bannered_path,
            url=safe_url,
            http_status=http_status,
            captured_at_wib=ts_wib,
            raw_sha256=f_sha256,
            label=footer_label,
        )
        footer_cap = CaptureResult(
            url=safe_url,
            label=footer_label,
            raw_path=str(footer_raw_path),
            bannered_path=str(footer_bannered_path),
            raw_sha256=f_sha256,
            http_status=http_status,
            captured_at_wib=ts_wib,
            width=fw,
            height=fh,
        )

    return main_cap, footer_cap


def prepare_evidence_image_from_file(
    source_image_path: Path | str,
    out_dir: Path,
    *,
    filename_stem: str = "after_takedown",
    url: str,
    http_status: int | None,
    label: str = "AFTER Takedown Verification",
    captured_at_wib: str | None = None,
) -> CaptureResult:
    """Copy an existing screenshot into the bundle as raw PNG + provenance-bannered JPEG."""
    src = Path(source_image_path)
    if not src.is_file():
        raise FileNotFoundError(f"Evidence screenshot not found: {src}")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_wib = captured_at_wib or now_wib_iso()
    raw_path = out_dir / f"{filename_stem}.png"
    bannered_path = out_dir / f"{filename_stem}.jpg"

    with Image.open(src) as im:
        im.convert("RGB").save(raw_path, format="PNG")
    raw_bytes = raw_path.read_bytes()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    width, height = add_provenance_banner(
        raw_path,
        bannered_path,
        url=url,
        http_status=http_status,
        captured_at_wib=ts_wib,
        raw_sha256=raw_sha256,
        label=label,
    )
    return CaptureResult(
        url=url,
        label=label,
        raw_path=str(raw_path),
        bannered_path=str(bannered_path),
        raw_sha256=raw_sha256,
        http_status=http_status,
        captured_at_wib=ts_wib,
        width=width,
        height=height,
    )


class _SectionAnchor(Flowable):
    """Zero-height marker flowable whose exact rendered PDF page is captured during Pass 1/2."""

    def __init__(self, anchor_id: str) -> None:
        super().__init__()
        self.anchor_id = anchor_id
        self.width = 0
        self.height = 0

    def draw(self) -> None:
        return None


class _DossierDocTemplate(SimpleDocTemplate):
    """Custom DocTemplate recording exact 1-indexed page numbers for every `_SectionAnchor`."""

    def __init__(self, filename: Any, **kwargs: Any) -> None:
        super().__init__(filename, **kwargs)
        self.anchor_pages: dict[str, int] = {}

    def afterFlowable(self, flowable: Flowable) -> None:
        if isinstance(flowable, _SectionAnchor):
            self.anchor_pages.setdefault(flowable.anchor_id, int(self.page))


class _NumberedCanvas(rl_canvas.Canvas):
    """Canvas emitting Swiss running header and exact `Halaman X / N` footer without em-dash."""

    def __init__(self, *args: Any, header_left: str = "", header_right: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []
        self._header_left = header_left
        self._header_right = header_right

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        if is_metadata_scrubbing_enabled():
            self.setAuthor("Hackathon 303 Research Team")
            self.setCreator("R303 Passive Evidence Pipeline")
            if hasattr(self, "setProducer"):
                try:
                    self.setProducer("R303 Passive Evidence Pipeline")
                except Exception:
                    pass
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages: int) -> None:
        page_num = self._pageNumber
        width, height = A4
        left_x = 18 * mm
        right_x = width - 18 * mm

        self.saveState()
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)

        # Running header
        hdr_y = height - 12 * mm
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#475569"))
        self.drawString(left_x, hdr_y + 2.5, self._header_left)
        self.drawRightString(right_x, hdr_y + 2.5, self._header_right)
        self.line(left_x, hdr_y, right_x, hdr_y)

        # Running footer
        ftr_y = 12 * mm
        self.line(left_x, ftr_y + 7, right_x, ftr_y + 7)
        self.drawString(left_x, ftr_y - 3, "Hackathon 303 | IMPHNEN | Netra Runtime")
        self.drawRightString(right_x, ftr_y - 3, f"Halaman {page_num} / {total_pages}")
        self.restoreState()


NumberedCanvas = _NumberedCanvas


def _sanitize_pdf_text(text: Any) -> str:
    """Ensure zero em-dash (\u2014), scrub local OS paths, and safe XML escaping for ReportLab Paragraphs."""
    s = str(text if text is not None else "")
    s = scrub_local_paths(s)
    s = s.replace("\u2014", "-").replace("\u2013", "-")
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _sanitize_plain(text: Any) -> str:
    """Plain string without em-dash or local OS path leaks for Preformatted / canvas strings."""
    s = scrub_local_paths(str(text if text is not None else ""))
    return s.replace("\u2014", "-").replace("\u2013", "-")


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "kicker": ParagraphStyle(
            "R303Kicker",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#475569"),
            alignment=1,
            spaceAfter=2,
        ),
        "title": ParagraphStyle(
            "R303Title",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.HexColor("#0F172A"),
            alignment=1,
            spaceAfter=3,
        ),
        "subtitle": ParagraphStyle(
            "R303Subtitle",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=11.5,
            leading=15,
            textColor=colors.HexColor("#334155"),
            alignment=1,
            spaceAfter=10,
        ),
        "h2": ParagraphStyle(
            "R303H2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=colors.HexColor("#0F172A"),
            spaceBefore=10,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "R303Body",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=12.5,
            textColor=colors.HexColor("#1E293B"),
            spaceAfter=5,
        ),
        "note": ParagraphStyle(
            "R303Note",
            parent=base["Normal"],
            fontName="Helvetica-Oblique",
            fontSize=8.2,
            leading=11,
            textColor=colors.HexColor("#475569"),
            spaceAfter=5,
        ),
        "cell": ParagraphStyle(
            "R303Cell",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.2,
            leading=10.5,
            textColor=colors.HexColor("#0F172A"),
        ),
        "cell_bold": ParagraphStyle(
            "R303CellBold",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.2,
            leading=10.5,
            textColor=colors.HexColor("#0F172A"),
        ),
        "mono": ParagraphStyle(
            "R303Mono",
            parent=base["Code"],
            fontName="Courier",
            fontSize=7.5,
            leading=9.5,
            textColor=colors.HexColor("#0F172A"),
        ),
    }


def _swiss_table(
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    has_header: bool = True,
) -> Table:
    tbl = Table(rows, colWidths=col_widths, repeatRows=1 if has_header else 0)
    cmds: list[Any] = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, -1), (-1, -1), 0.75, colors.HexColor("#0F172A")),
    ]
    if has_header:
        cmds.extend([
            ("LINEABOVE", (0, 0), (-1, 0), 0.9, colors.HexColor("#0F172A")),
            ("LINEBELOW", (0, 0), (-1, 0), 0.75, colors.HexColor("#0F172A")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F8FAFC")),
        ])
    else:
        cmds.extend([
            ("LINEABOVE", (0, 0), (-1, 0), 0.75, colors.HexColor("#0F172A")),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.HexColor("#FFFFFF"), colors.HexColor("#F8FAFC")]),
        ])
    tbl.setStyle(TableStyle(cmds))
    return tbl


def _image_flowable(img_path: str, max_width: float, max_height: float) -> RLImage | None:
    p = Path(img_path)
    if not p.is_file():
        return None
    try:
        with Image.open(p) as im:
            w, h = im.size
        if w <= 0 or h <= 0:
            return None
        scale = min(max_width / float(w), max_height / float(h), 1.0)
        return RLImage(str(p), width=w * scale, height=h * scale)
    except Exception:
        return None


def _valid_screenshot_path(entry: dict[str, Any] | None) -> str:
    """Return an existing bannered or raw image path from a screenshot metadata dict."""
    if not isinstance(entry, dict):
        return ""
    for key in ("bannered_path", "raw_path"):
        cand = str(entry.get(key) or "").strip()
        if cand and Path(cand).is_file():
            return cand
    return ""


def _resolve_bundle_screenshots(bundle: EvidenceBundle) -> dict[str, dict[str, Any] | None]:
    """Resolve categorized live screenshots (shot_01..shot_05) with existing files on disk."""
    shots = [s for s in (bundle.screenshots or []) if _valid_screenshot_path(s)]

    def _find_by_tokens(*tokens: str) -> dict[str, Any] | None:
        for s in shots:
            lbl = str(s.get("label") or "").lower()
            path_l = _valid_screenshot_path(s).lower()
            if any(tok in lbl or tok in path_l for tok in tokens):
                return s
        return None

    before_ev = bundle.before_evidence if _valid_screenshot_path(bundle.before_evidence) else None
    after_ev = bundle.after_evidence if _valid_screenshot_path(bundle.after_evidence) else None

    shot_01 = _find_by_tokens("01", "utama", "before_live") or before_ev or (shots[0] if shots else None)
    shot_02 = _find_by_tokens("02", "alternatif", "mirror")
    shot_03 = _find_by_tokens("03", "deposit", "payment")
    shot_04 = _find_by_tokens("04", "footer", "shot_04", "iklan", "ads")
    shot_05 = after_ev or _find_by_tokens("05", "takedown", "ticket", "aduan", "after_takedown")

    return {
        "shot_01": shot_01,
        "shot_02": shot_02,
        "shot_03": shot_03,
        "shot_04": shot_04,
        "shot_05": shot_05,
    }


def _render_fallback_evidence_card(bundle: EvidenceBundle, out_dir: Path) -> Path:
    """Render a clean compact Pillow fallback evidence card PNG when live screenshots are unavailable."""
    card_dir = Path(out_dir) / "screenshots"
    card_dir.mkdir(parents=True, exist_ok=True)
    card_path = card_dir / "evidence_card_fallback.png"

    w, h = 960, 320
    img = Image.new("RGB", (w, h), color=(248, 250, 252))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default()

    # Header bar
    draw.rectangle([(0, 0), (w, 54)], fill=(15, 23, 42))
    draw.text((18, 12), "Fallback Evidence Card (Offline / Dry-Run | No Live Playwright Screenshot)", fill=(248, 250, 252), font=font)
    draw.text(
        (18, 32),
        _sanitize_plain(f"Target: {bundle.seed_domain} | HTTP {bundle.http_status or 'N/A'} | {format_wib_human(bundle.captured_at_wib)}"),
        fill=(148, 163, 184),
        font=font,
    )
    draw.rectangle([(12, 66), (w - 12, h - 12)], outline=(203, 213, 225), width=2)

    dns_a = ", ".join((bundle.dns_records or {}).get("A") or ["-"])
    dns_ns = ", ".join((bundle.dns_records or {}).get("NS") or ["-"])
    asn_txt = f"{(bundle.asn_info or {}).get('asn', '-')} {(bundle.asn_info or {}).get('org', '')}".strip()
    lines = [
        f"Seed Domain  : {bundle.seed_domain}",
        f"Final URL    : {bundle.final_url or f'https://{bundle.seed_domain}/'}",
        f"Page Title   : {(bundle.page_title or '-')[:85]}",
        f"DNS A / NS   : A={dns_a[:40]} | NS={dns_ns[:40]}",
        f"ASN / Edge   : {asn_txt[:80]}",
        f"HTML SHA-256 : {(bundle.raw_html_sha256 or '-')[:64]}",
        f"Cluster Size : {len(bundle.cluster_domains or []) + 1} domain(s) | Category: {bundle.category_claim}",
        "Note         : Rendered offline when live browser screenshot is absent (dry-run / --no-screenshots).",
    ]
    y = 84
    for ln in lines:
        draw.text((26, y), _sanitize_plain(ln)[:115], fill=(30, 41, 59), font=font)
        y += 26

    img.save(card_path, format="PNG", optimize=True)
    return card_path


def _append_section_evidence_image(
    story: list[Flowable],
    st: dict[str, ParagraphStyle],
    *,
    preferred: dict[str, Any] | None,
    fallback_primary: dict[str, Any] | None,
    fallback_card_path: Path | None,
    section_caption: str,
    usable_w: float,
    preferred_max_h: float,
    fallback_max_h: float = 58 * mm,
) -> str:
    """Embed a guaranteed evidence image for a cited section and return the embedded path."""
    chosen_path = _valid_screenshot_path(preferred)
    chosen_meta = preferred if chosen_path else None
    max_h = preferred_max_h
    is_fallback_card = False

    if not chosen_path:
        chosen_path = _valid_screenshot_path(fallback_primary)
        chosen_meta = fallback_primary if chosen_path else None
        max_h = fallback_max_h

    if not chosen_path and fallback_card_path is not None and Path(fallback_card_path).is_file():
        chosen_path = str(fallback_card_path)
        chosen_meta = None
        max_h = min(fallback_max_h, 52 * mm)
        is_fallback_card = True

    if not chosen_path:
        return ""

    img_fl = _image_flowable(chosen_path, usable_w, max_h)
    if img_fl is None:
        return ""

    story.append(Spacer(1, 2 * mm))
    story.append(img_fl)
    if is_fallback_card:
        cap_txt = f"{section_caption} | Fallback Evidence Card (mode offline / tanpa screenshot live)"
    else:
        meta_url = str((chosen_meta or {}).get("url") or "")
        meta_sha = str((chosen_meta or {}).get("raw_sha256") or "")[:24]
        meta_lbl = str((chosen_meta or {}).get("label") or "")
        parts = [section_caption]
        if meta_lbl:
            parts.append(meta_lbl)
        if meta_url:
            parts.append(meta_url)
        if meta_sha:
            parts.append(f"SHA-256 raw: {meta_sha}...")
        cap_txt = " | ".join(parts)
    story.append(Paragraph(_sanitize_pdf_text(cap_txt), st["note"]))
    return chosen_path


def _wrap_json_lines(payload: dict[str, Any], max_cols: int = 88) -> str:
    """Format JSON cleanly without horizontal overflow in Courier block."""
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    out_lines: list[str] = []
    for line in raw.splitlines():
        clean = _sanitize_plain(line)
        if len(clean) <= max_cols:
            out_lines.append(clean)
        else:
            while len(clean) > max_cols:
                out_lines.append(clean[:max_cols])
                clean = "    " + clean[max_cols:]
            if clean:
                out_lines.append(clean)
    return "\n".join(out_lines)


def _wrap_mono_lines(lines: list[str], max_cols: int = 86) -> str:
    """Wrap plain mono lines cleanly without horizontal overflow or em-dash."""
    out: list[str] = []
    for raw in lines:
        clean = _sanitize_plain(raw)
        if len(clean) <= max_cols:
            out.append(clean)
            continue
        cur = clean
        while len(cur) > max_cols:
            split_at = cur.rfind(" ", 0, max_cols)
            if split_at < max_cols // 2:
                split_at = max_cols
            out.append(cur[:split_at].rstrip())
            cur = "    " + cur[split_at:].lstrip()
        if cur.strip():
            out.append(cur)
    return "\n".join(out)


def _append_klaster_dossier_subsection(
    story: list[Flowable],
    st: dict[str, ParagraphStyle],
    bundle: EvidenceBundle,
    kl_sum: dict[str, Any],
    *,
    usable_w: float,
    san_display: list[str],
) -> None:
    """Render compact, concrete KLASTER_DOSSIER evidence in Section 4 using only real observed bundle data."""
    strong_cls_list: list[str] = kl_sum["concrete_strong_classes"]
    if int(kl_sum["total_domains"]) < 3 or len(strong_cls_list) < 2:
        return

    seed = str(bundle.seed_domain or "").strip().lower()
    concrete_by_class: dict[str, list[str]] = kl_sum["concrete_by_class"]
    unique_members: list[dict[str, Any]] = kl_sum["unique_members"]
    whois_info = bundle.whois_info or {}
    dns_records = bundle.dns_records or {}
    http_headers = bundle.http_headers or {}
    base = bundle.baseline

    story.append(Spacer(1, 2.5 * mm))
    story.append(Paragraph(
        "Timeline Rotasi Domain, Peta Jaringan &amp; Arsip Bukti [KLASTER_DOSSIER]",
        st["h2"],
    ))

    # (a) Timeline Rotasi Domain
    timeline_rows: list[list[Any]] = [[
        Paragraph("<b>Waktu (WIB / Sumber)</b>", st["cell_bold"]),
        Paragraph("<b>Tahap Rotasi</b>", st["cell_bold"]),
        Paragraph("<b>Bukti Kronologis Terobservasi</b>", st["cell_bold"]),
    ]]

    created_raw = str(whois_info.get("created_at") or whois_info.get("creation_date") or "").strip()
    updated_raw = str(whois_info.get("updated_at") or whois_info.get("updated_date") or "").strip()
    reg_name = str(whois_info.get("registrar") or "-").strip() or "-"
    whois_src = str(whois_info.get("source") or "WHOIS/RDAP").strip()
    if created_raw:
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(created_raw)), st["cell"]),
            Paragraph("Registrasi WHOIS", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"{seed} terdaftar via {reg_name} ({whois_src})"), st["cell"]),
        ])
    if updated_raw and updated_raw != created_raw:
        ns_list = dns_records.get("NS") or whois_info.get("nameservers") or []
        ns_txt = ", ".join(str(x) for x in ns_list[:3]) or "-"
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(updated_raw)), st["cell"]),
            Paragraph("Update WHOIS/DNS", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"Pembaruan catatan domain {seed} | NS: {ns_txt}"), st["cell"]),
        ])

    # Extract real crt.sh / certificate dates if present on bundle or member metadata
    cert_dates: list[str] = []
    for key in ("cert_not_before", "not_before", "cert_date"):
        val = str(whois_info.get(key) or (bundle.fingerprint or {}).get(key) or "").strip()
        if val and val not in cert_dates:
            cert_dates.append(val)
    for m in unique_members:
        for key in ("cert_not_before", "not_before", "cert_date", "first_seen"):
            val = str(m.get(key) or "").strip()
            if val and val not in cert_dates:
                cert_dates.append(val)
    if cert_dates:
        cert_detail = f"Sertifikat crt.sh teramati ({len(san_display)} SAN): {', '.join(san_display[:4]) or seed}"
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(cert_dates[0])), st["cell"]),
            Paragraph("Sertifikat crt.sh", st["cell"]),
            Paragraph(_sanitize_pdf_text(cert_detail), st["cell"]),
        ])
    elif san_display:
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(bundle.captured_at_wib or bundle.found_at)), st["cell"]),
            Paragraph("Observasi crt.sh SAN", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"SAN bersama ({len(san_display)}): {', '.join(san_display[:4])}"), st["cell"]),
        ])

    if bundle.found_at:
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(bundle.found_at)), st["cell"]),
            Paragraph("Temuan Klaster", st["cell"]),
            Paragraph(
                _sanitize_pdf_text(
                    f"Klaster {bundle.cluster_id or 'CL-PASSIVE'}: {kl_sum['total_domains']} domain "
                    f"({len(strong_cls_list)} kelas kuat: {', '.join(strong_cls_list)})"
                ),
                st["cell"],
            ),
        ])

    live_ts = str((base.captured_at_wib if base else "") or bundle.captured_at_wib or bundle.found_at or "")
    hdr_date = str(http_headers.get("date") or http_headers.get("Date") or "").strip()
    live_detail = f"HTTP {bundle.http_status or 'N/A'} pada {bundle.final_url or f'https://{seed}/'}"
    if hdr_date:
        live_detail += f" | Header Date: {hdr_date}"
    timeline_rows.append([
        Paragraph(_sanitize_pdf_text(format_wib_human(live_ts)), st["cell"]),
        Paragraph("Verifikasi Live HTTP", st["cell"]),
        Paragraph(_sanitize_pdf_text(live_detail), st["cell"]),
    ])

    live_mirrors = [m for m in (bundle.link_alt_mirrors or []) if m.get("is_live")]
    rot_parts: list[str] = []
    if live_mirrors:
        mir_sample = ", ".join(
            f"{m.get('domain')} (HTTP {m.get('http_status') or '-'})"
            for m in live_mirrors[:4]
            if m.get("domain")
        )
        rot_parts.append(f"Mirror aktif ({len(live_mirrors)}/{len(bundle.link_alt_mirrors)}): {mir_sample}")
    if bundle.redirect_chain:
        first_hop = str(bundle.redirect_chain[0].get("url") or "")
        last_hop = str(bundle.redirect_chain[-1].get("url") or "")
        rot_parts.append(f"Redirect chain ({len(bundle.redirect_chain)} hop): {first_hop} -> {last_hop}")
    if not rot_parts and unique_members:
        mem_sample = ", ".join(m["domain"] for m in unique_members[:4])
        extra = f" (+{len(unique_members) - 4} lainnya)" if len(unique_members) > 4 else ""
        rot_parts.append(f"Rotasi domain anggota terpetakan ({len(unique_members)}): {mem_sample}{extra}")
    if rot_parts:
        timeline_rows.append([
            Paragraph(_sanitize_pdf_text(format_wib_human(live_ts)), st["cell"]),
            Paragraph("Status Rotasi/Mirror", st["cell"]),
            Paragraph(_sanitize_pdf_text(" | ".join(rot_parts)), st["cell"]),
        ])

    story.append(Paragraph("a) Timeline Rotasi Domain", st["cell_bold"]))
    story.append(Spacer(1, 1 * mm))
    story.append(_swiss_table(timeline_rows, [36 * mm, 32 * mm, usable_w - 68 * mm], has_header=True))
    story.append(Spacer(1, 2 * mm))

    # (b) Peta Jaringan Klaster (strictly observed edges)
    edge_lines: list[str] = []
    for cls_key in ("apk", "content_tracker", "certificate", "mirror_graph"):
        vals = concrete_by_class.get(cls_key) or []
        if not vals:
            continue
        matched_doms: list[str] = []
        for m in unique_members:
            m_cls = {normalize_cluster_signal_class(c) for c in (m.get("signal_classes") or [])}
            if cls_key in m_cls:
                matched_doms.append(m["domain"])
        if not matched_doms:
            matched_doms = [m["domain"] for m in unique_members]
        shown_doms = matched_doms[:4]
        extra_doms = len(matched_doms) - len(shown_doms)
        target_txt = ", ".join(shown_doms) + (f" (+{extra_doms} lainnya)" if extra_doms > 0 else "")
        ind_txt = ", ".join(str(v)[:55] for v in vals[:2])
        edge_lines.append(f"{seed} -> [{cls_key}: {ind_txt}] -> {target_txt}")

    if live_mirrors:
        mir_txt = ", ".join(
            f"{m.get('domain')}[HTTP {m.get('http_status') or '-'}]"
            for m in live_mirrors[:4]
            if m.get("domain")
        )
        if mir_txt:
            edge_lines.append(f"{seed} -> [link_alt_mirrors: {len(live_mirrors)} aktif] -> {mir_txt}")

    if len(bundle.redirect_chain or []) >= 2:
        hop_txt = " -> ".join(
            f"{h.get('url')}[{h.get('status') or '-'}]"
            for h in (bundle.redirect_chain or [])[:3]
        )
        edge_lines.append(f"redirect_chain -> {hop_txt}")

    infra_parts: list[str] = []
    ns_vals = [str(x) for x in (dns_records.get("NS") or [])[:2] if x]
    a_vals = [str(x) for x in (dns_records.get("A") or [])[:2] if x]
    asn_id = str((bundle.asn_info or {}).get("asn") or "").strip()
    asn_org = str((bundle.asn_info or {}).get("org") or "").strip()
    orig_ip = str((bundle.origin_attribution or {}).get("primary_origin_ip") or "").strip()
    if ns_vals:
        infra_parts.append(f"NS={','.join(ns_vals)}")
    if asn_id or asn_org:
        infra_parts.append(f"ASN={asn_id} {asn_org}".strip())
    if orig_ip:
        infra_parts.append(f"OriginIP={orig_ip}")
    elif a_vals:
        infra_parts.append(f"A={','.join(a_vals)}")
    for inf_sig in (concrete_by_class.get("infrastructure") or [])[:2]:
        if inf_sig not in " ".join(infra_parts):
            infra_parts.append(inf_sig)
    if infra_parts:
        edge_lines.append(
            f"{seed} -> [infra: {' | '.join(infra_parts)}] -> {kl_sum['total_domains']} domain klaster"
        )

    story.append(Paragraph("b) Peta Jaringan Klaster", st["cell_bold"]))
    story.append(Spacer(1, 1 * mm))
    story.append(Preformatted(_wrap_mono_lines(edge_lines, max_cols=86), st["mono"]))
    story.append(Spacer(1, 2 * mm))

    # (c) Arsip Bukti & Reproducibility
    shot_hashes: list[str] = []
    seen_shot_sha: set[str] = set()
    for sc in [*(bundle.screenshots or []), bundle.before_evidence or {}, bundle.after_evidence or {}]:
        if not isinstance(sc, dict):
            continue
        sha = str(sc.get("raw_sha256") or "").strip()
        if not sha or sha in seen_shot_sha:
            continue
        seen_shot_sha.add(sha)
        lbl = str(sc.get("label") or "Screenshot").strip().split("|")[0].strip()
        shot_hashes.append(f"{lbl}: {sha}")

    if bundle.archive_permalink:
        archive_txt = f"{bundle.archive_permalink} | Capture lokal: {format_wib_human(live_ts)}"
    else:
        hdr_ts = hdr_date or format_wib_human(live_ts)
        archive_txt = (
            f"Arsip pasif lokal terverifikasi | HTTP Date/Capture: {hdr_ts} | "
            f"HTML SHA-256: {bundle.raw_html_sha256 or '-'}"
        )

    cli_cmds = [
        f"curl -sSI https://{seed}/",
        f"dig +short A {seed} ; dig +short NS {seed}",
        f"whois {seed}",
    ]
    if unique_members:
        cli_cmds.append(f"curl -sSI https://{unique_members[0]['domain']}/")

    archive_rows = [
        [
            Paragraph("<b>SHA-256 HTML mentah</b>", st["cell"]),
            Paragraph(_sanitize_pdf_text(bundle.raw_html_sha256 or f"Tidak tersedia (HTTP {bundle.http_status or 'N/A'})"), st["cell"]),
        ],
        [
            Paragraph("<b>SHA-256 Screenshot</b>", st["cell"]),
            Paragraph(_sanitize_pdf_text(" | ".join(shot_hashes[:3]) or "Tidak ada hash screenshot eksternal"), st["cell"]),
        ],
        [
            Paragraph("<b>Arsip / Permalink</b>", st["cell"]),
            Paragraph(_sanitize_pdf_text(archive_txt), st["cell"]),
        ],
        [
            Paragraph("<b>Reproduksi Pasif (CLI)</b>", st["cell"]),
            Paragraph(_sanitize_pdf_text(" ; ".join(cli_cmds)), st["cell"]),
        ],
    ]
    story.append(Paragraph("c) Arsip Bukti &amp; Reproducibility", st["cell_bold"]))
    story.append(Spacer(1, 1 * mm))
    story.append(_swiss_table(archive_rows, [40 * mm, usable_w - 40 * mm], has_header=False))


def _build_story(
    bundle: EvidenceBundle,
    claims_payload: dict[str, Any],
    score: ScoreBreakdown,
    *,
    submission_id: str,
    team: str,
    contact: str,
    summary_text: str,
    submit_time_wib: str,
    team_size_label: str = "",
    fallback_card_path: Path | None = None,
    separate_legal_image: bool = False,
) -> list[Flowable]:
    st = _styles()
    usable_w = A4[0] - 36 * mm
    story: list[Flowable] = []
    resolved_shots = _resolve_bundle_screenshots(bundle)
    shot_01 = resolved_shots["shot_01"]
    shot_02 = resolved_shots["shot_02"]
    shot_03 = resolved_shots["shot_03"]
    shot_04 = resolved_shots["shot_04"]
    shot_05 = resolved_shots["shot_05"]

    cat_map = {
        "judol": "Judi daring",
        "penipuan": "Penipuan digital",
        "ilegal_lain": "Aktivitas ilegal lain",
        "tidak_yakin": "Perlu verifikasi lanjut (tidak_yakin)",
    }

    # --- SECTION 1: SAMPUL (Page 1) ---
    story.append(_SectionAnchor("sec_cover"))
    banner_tbl = Table(
        [
            [Paragraph("HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO", st["kicker"])],
            [Paragraph("IMPHNEN | didukung AMD dan Netra Runtime", st["kicker"])],
        ],
        colWidths=[usable_w],
    )
    banner_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
        ("LINEABOVE", (0, 0), (-1, 0), 1.4, colors.HexColor("#0F172A")),
        ("LINEBELOW", (0, -1), (-1, -1), 0.75, colors.HexColor("#94A3B8")),
        ("TOPPADDING", (0, 0), (-1, 0), 5),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(banner_tbl)
    story.append(Spacer(1, 3.5 * mm))
    story.append(Paragraph("Dossier Temuan", st["title"]))
    story.append(Paragraph(_sanitize_pdf_text(bundle.seed_domain), st["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#CBD5E1"), spaceBefore=0, spaceAfter=4 * mm))

    cluster_count = max(1, 1 + len(claims_payload.get("cluster_claim") or []))
    cluster_label = f"{bundle.cluster_id or 'CL-PASSIVE'} ({cluster_count} domain terverifikasi)"
    tim_label = _sanitize_pdf_text(f"{team} ({team_size_label})" if team_size_label else team)

    meta_rows = [
        [Paragraph("<b>Submission ID</b>", st["cell"]), Paragraph(_sanitize_pdf_text(submission_id), st["cell"])],
        [Paragraph("<b>Tim</b>", st["cell"]), Paragraph(tim_label, st["cell"])],
        [Paragraph("<b>Seed domain</b>", st["cell"]), Paragraph(_sanitize_pdf_text(bundle.seed_domain), st["cell"])],
        [Paragraph("<b>Kategori</b>", st["cell"]), Paragraph(_sanitize_pdf_text(cat_map.get(bundle.category_claim, bundle.category_claim)), st["cell"])],
        [Paragraph("<b>Waktu temuan</b>", st["cell"]), Paragraph(_sanitize_pdf_text(format_wib_human(bundle.found_at)), st["cell"])],
        [Paragraph("<b>Waktu submit</b>", st["cell"]), Paragraph(_sanitize_pdf_text(format_wib_human(submit_time_wib)), st["cell"])],
        [Paragraph("<b>Klaster</b>", st["cell"]), Paragraph(_sanitize_pdf_text(cluster_label), st["cell"])],
        [Paragraph("<b>Klasifikasi data</b>", st["cell"]), Paragraph("Publik (tidak ada data pribadi di luar nama pemilik rekening halaman /deposit)", st["cell"])],
    ]
    story.append(_swiss_table(meta_rows, [42 * mm, usable_w - 42 * mm], has_header=False))
    story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Ringkasan", st["h2"]))
    story.append(Paragraph(_sanitize_pdf_text(summary_text), st["body"]))

    story.append(Paragraph("Klaim item dan poin", st["h2"]))
    claim_rows: list[list[Any]] = [
        [
            Paragraph("<b>item_code</b>", st["cell_bold"]),
            Paragraph("<b>Kelas</b>", st["cell_bold"]),
            Paragraph("<b>Dasar klaim</b>", st["cell_bold"]),
            Paragraph("<b>Poin</b>", st["cell_bold"]),
            Paragraph("<b>Bukti</b>", st["cell_bold"]),
        ]
    ]
    score_map = {r.item_code: r for r in score.items}
    for c in claims_payload.get("claims") or []:
        code = str(c.get("item_code") or "")
        spec = ITEM_CATALOG.get(code)
        sr = score_map.get(code)
        basis = c.get("basis") or (spec.default_basis if spec else "-")
        if c.get("ref_id"):
            basis = f"{basis} (Ref: {c['ref_id']})"
        pts_txt = str(sr.effective_points if sr else (spec.points if spec else 0))
        if sr and sr.status == "superseded_milestone":
            pts_txt = f"0 ({spec.points if spec else 0}*)"
        cls_txt = spec.verification_class if spec else "-"
        pg_txt = f"Hal. {int(c.get('evidence_page') or 1)}"
        claim_rows.append([
            Paragraph(_sanitize_pdf_text(code), st["cell"]),
            Paragraph(_sanitize_pdf_text(cls_txt), st["cell"]),
            Paragraph(_sanitize_pdf_text(basis), st["cell"]),
            Paragraph(_sanitize_pdf_text(pts_txt), st["cell"]),
            Paragraph(_sanitize_pdf_text(pg_txt), st["cell"]),
        ])

    claim_rows.append([
        Paragraph("", st["cell"]),
        Paragraph("", st["cell"]),
        Paragraph("<b>Total klaim (aturan milestone &amp; gate)</b>", st["cell_bold"]),
        Paragraph(f"<b>{score.raw_total}</b>", st["cell_bold"]),
        Paragraph("", st["cell"]),
    ])
    claim_rows.append([
        Paragraph("", st["cell"]),
        Paragraph("", st["cell"]),
        Paragraph("<b>Setelah cap 20 poin/klaster</b>", st["cell_bold"]),
        Paragraph(f"<b>{score.capped_total}</b>", st["cell_bold"]),
        Paragraph("", st["cell"]),
    ])
    story.append(_swiss_table(claim_rows, [32 * mm, 14 * mm, usable_w - 74 * mm, 13 * mm, 15 * mm], has_header=True))
    story.append(Spacer(1, 2 * mm))
    if score.raw_total > CLUSTER_SCORE_CAP:
        story.append(Paragraph("Total di atas batas cap. Sesuai Handbook Bagian 6, skor yang berlaku per klaster adalah 20.", st["note"]))

    story.append(Paragraph("Pernyataan integritas", st["h2"]))
    integrity_bullets = [
        "Seluruh bukti diambil pasif (GET/HEAD) langsung dari situs apa adanya tanpa manipulasi atau pemotongan selektif.",
        "Screenshot diambil oleh Chromium 1440x900 tanpa mengubah elemen DOM target; banner metadata diletakkan di atas gambar mentah.",
        "Tidak ada NIK korban, nomor HP pribadi korban, atau kredensial pengguna bocor. Data rekening/QRIS/VA berasal dari halaman /deposit publik.",
        f"DeepSeek Uncensored via Netra ({DEFAULT_AI_USED_ENTRY}) digunakan sebagai alat bantu; seluruh klaim diverifikasi deterministik.",
    ]
    for b in integrity_bullets:
        story.append(Paragraph(f"* {_sanitize_pdf_text(b)}", st["body"]))

    # --- SECTION 2: BLOK CLAIMS.JSON VERBATIM ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_claims_json"))
    story.append(Paragraph("1. Blok klaim terstruktur (claims.json)", st["h2"]))
    story.append(Paragraph(
        "Blok berikut disalin persis dari claims.json yang dikirim bersama dossier. "
        "Setiap evidence_page disinkronkan otomatis pada Pass 2 dan cocok dengan halaman bukti di dokumen ini.",
        st["body"],
    ))
    story.append(Preformatted(_wrap_json_lines(claims_payload), st["mono"]))
    story.append(Spacer(1, 2.5 * mm))
    story.append(Paragraph(
        _sanitize_pdf_text(
            f"Metode AI & Integritas (Ringkasan Halaman 2): Seluruh bukti diambil 100% pasif dari halaman publik tanpa login "
            f"dan tanpa item DEEP_*. Model {DEFAULT_AI_USED_ENTRY} digunakan untuk klasifikasi kategori, ekstraksi struktur "
            "pembayaran, dan peringkasan; semua klaim diverifikasi deterministik terhadap respons HTTP mentah."
        ),
        st["note"],
    ))

    # --- SECTION 3: BUKTI AKTIF (EVID_BASIC, EVID_ACTIVE, EVID_FINGERPRINT) ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_evid_basic"))
    story.append(_SectionAnchor("sec_evid_active"))
    story.append(_SectionAnchor("sec_evid_fingerprint"))
    story.append(Paragraph("2. Bukti situs aktif saat diperiksa [EVID_BASIC | EVID_ACTIVE | EVID_FINGERPRINT]", st["h2"]))
    story.append(Paragraph(
        f"Pengambilan pasif GET/HEAD terhadap https://{_sanitize_pdf_text(bundle.seed_domain)}/ "
        f"pada {_sanitize_pdf_text(format_wib_human(bundle.captured_at_wib))}.",
        st["body"],
    ))

    hdr_lines = [f"HTTP Status: {bundle.http_status or 'N/A'} | Final URL: {bundle.final_url or '-'}"]
    for k, v in list((bundle.http_headers or {}).items())[:8]:
        hdr_lines.append(f"{k}: {v}")
    hdr_lines.append(f"SHA-256 HTML mentah: {bundle.raw_html_sha256 or '-'}")
    story.append(Preformatted(_sanitize_plain("\n".join(hdr_lines)), st["mono"]))
    story.append(Spacer(1, 2 * mm))

    dns_a = ", ".join((bundle.dns_records or {}).get("A") or []) or "-"
    dns_ns = ", ".join((bundle.dns_records or {}).get("NS") or []) or "-"
    dns_mx = ", ".join((bundle.dns_records or {}).get("MX") or []) or "-"
    asn_lbl = f"{bundle.asn_info.get('asn', '-')} ({bundle.asn_info.get('org', '-')})" if bundle.asn_info else "-"
    origin_lbl = (
        f"{bundle.origin_attribution.get('primary_origin_ip')} "
        f"({bundle.origin_attribution.get('primary_origin_asn', '')} {bundle.origin_attribution.get('primary_origin_org', '')})"
        if bundle.origin_attribution and bundle.origin_attribution.get("primary_origin_ip")
        else "Tidak terekspos secara pasif (dibalik CDN)"
    )
    reg_lbl = bundle.whois_info.get("registrar") or "-"
    if bundle.whois_info.get("abuse_email"):
        reg_lbl = f"{reg_lbl} | {bundle.whois_info['abuse_email']}"
    fp = bundle.fingerprint or {}
    fp_lbl = f"Frameworks: {', '.join(fp.get('frameworks') or ['-'])} | CDN: {fp.get('cdn', '-')}"

    evid_rows = [
        [Paragraph("<b>DNS A / NS</b>", st["cell"]), Paragraph(_sanitize_pdf_text(f"A: {dns_a} | NS: {dns_ns}"), st["cell"])],
        [Paragraph("<b>DNS MX</b>", st["cell"]), Paragraph(_sanitize_pdf_text(dns_mx), st["cell"])],
        [Paragraph("<b>ASN Edge</b>", st["cell"]), Paragraph(_sanitize_pdf_text(asn_lbl), st["cell"])],
        [Paragraph("<b>Atribusi Origin Pasif</b>", st["cell"]), Paragraph(_sanitize_pdf_text(origin_lbl), st["cell"])],
        [Paragraph("<b>Registrar / WHOIS</b>", st["cell"]), Paragraph(_sanitize_pdf_text(reg_lbl), st["cell"])],
        [Paragraph("<b>Fingerprint</b>", st["cell"]), Paragraph(_sanitize_pdf_text(fp_lbl), st["cell"])],
        [Paragraph("<b>Permalink arsip</b>", st["cell"]), Paragraph(_sanitize_pdf_text(bundle.archive_permalink or "Belum tersedia di urlscan/Wayback"), st["cell"])],
    ]
    story.append(_swiss_table(evid_rows, [38 * mm, usable_w - 38 * mm], has_header=False))
    story.append(Spacer(1, 2 * mm))

    _append_section_evidence_image(
        story,
        st,
        preferred=shot_01,
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Screenshot 01 | Bukti Aktif Halaman Utama",
        usable_w=usable_w,
        preferred_max_h=88 * mm,
        fallback_max_h=58 * mm,
    )

    # --- SECTION 4: ELEMEN JUDI DARING & LINK ALTERNATIF ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_evid_keyword"))
    story.append(_SectionAnchor("sec_link_alt"))
    story.append(Paragraph("3. Elemen ilegal terverifikasi &amp; Link Alternatif [EVID_KEYWORD | LINK_ALT]", st["h2"]))

    kw = bundle.keyword_evidence or {}
    merged_quotes = list(
        dict.fromkeys(
            q.strip()
            for q in [*(kw.get("promo_quotes") or []), *(kw.get("keyword_snippets") or [])]
            if str(q or "").strip() and str(q or "").strip() != "-"
        )
    )
    kw_title = str(kw.get("page_title") or bundle.page_title or "").strip() or "-"
    kw_meta_desc = str(kw.get("meta_description") or "").strip()
    kw_rows = [
        [Paragraph("<b>Judul halaman (Title)</b>", st["cell"]), Paragraph(_sanitize_pdf_text(kw_title), st["cell"])],
        [Paragraph("<b>Skor &amp; Kategori Lexicon</b>", st["cell"]), Paragraph(_sanitize_pdf_text(f"{kw.get('category', '-')} (skor {kw.get('page_score', 0)}) | terms: {', '.join(kw.get('matched_terms') or ['-'])}"), st["cell"])],
        [Paragraph("<b>Kutipan kata kunci</b>", st["cell"]), Paragraph(_sanitize_pdf_text(" | ".join(merged_quotes[:8]) or "-"), st["cell"])],
        [Paragraph("<b>Tabel RTP / Tautan</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(kw.get("rtp_links") or ["Tidak ditemukan tautan /rtp terpisah"])), st["cell"])],
        [Paragraph("<b>Deposit / Withdraw</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(kw.get("deposit_links") or ["-"])), st["cell"])],
        [Paragraph("<b>Pasaran togel</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(kw.get("pasaran_togel") or ["-"])), st["cell"])],
        [Paragraph("<b>Minimal transaksi</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(kw.get("min_amounts") or ["-"])), st["cell"])],
    ]
    if kw_meta_desc:
        kw_rows.insert(
            1,
            [Paragraph("<b>Meta description</b>", st["cell"]), Paragraph(_sanitize_pdf_text(kw_meta_desc[:260]), st["cell"])],
        )
    story.append(_swiss_table(kw_rows, [40 * mm, usable_w - 40 * mm], has_header=False))
    _append_section_evidence_image(
        story,
        st,
        preferred=shot_02,
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Screenshot 02 | Elemen Judol & Link Alternatif",
        usable_w=usable_w,
        preferred_max_h=68 * mm,
        fallback_max_h=58 * mm,
    )
    story.append(Spacer(1, 2 * mm))

    story.append(Paragraph(
        _sanitize_pdf_text(f"Halaman link alternatif: {bundle.link_alt_page or 'Diekstrak dari halaman utama'} ({len(bundle.link_alt_mirrors)} mirror)"),
        st["body"],
    ))
    if bundle.link_alt_mirrors:
        m_rows: list[list[Any]] = [[
            Paragraph("<b>Domain Mirror</b>", st["cell_bold"]),
            Paragraph("<b>URL</b>", st["cell_bold"]),
            Paragraph("<b>HTTP</b>", st["cell_bold"]),
            Paragraph("<b>Status</b>", st["cell_bold"]),
        ]]
        for m in bundle.link_alt_mirrors[:10]:
            m_rows.append([
                Paragraph(_sanitize_pdf_text(m.get("domain", "")), st["cell"]),
                Paragraph(_sanitize_pdf_text(m.get("url", "")), st["cell"]),
                Paragraph(_sanitize_pdf_text(str(m.get("http_status") or "-")), st["cell"]),
                Paragraph("Aktif" if m.get("is_live") else "Tidak aktif/skip", st["cell"]),
            ])
        story.append(_swiss_table(m_rows, [42 * mm, usable_w - 82 * mm, 16 * mm, 24 * mm], has_header=True))

    # --- SECTION 5: KLASTER OPERATOR ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_klaster"))
    story.append(Paragraph("4. Klaster operator [KLASTER_SIG1 | KLASTER_SIG2 | KLASTER_3 | KLASTER_10 | KLASTER_DOSSIER]", st["h2"]))
    kl_sum = summarize_cluster_evidence(bundle)
    concrete_by_class: dict[str, list[str]] = kl_sum["concrete_by_class"]
    strong_cls_list: list[str] = kl_sum["concrete_strong_classes"]
    weak_cls_list: list[str] = kl_sum["concrete_weak_classes"]
    all_obs_classes: list[str] = kl_sum["default_classes"] or list(bundle.cluster_signal_classes or [])
    sig_classes_txt = ", ".join(all_obs_classes) if all_obs_classes else "Tidak ada sinyal klaster terverifikasi"
    story.append(Paragraph(
        _sanitize_pdf_text(
            f"Kelas sinyal independen kuat terverifikasi ({len(strong_cls_list)} kelas): "
            f"{', '.join(strong_cls_list) if strong_cls_list else 'Tidak ada'}. "
            f"Total domain klaster: {kl_sum['total_domains']} (seed + {kl_sum['member_count']} anggota). "
            "Tidak ada klaster yang dibentuk dari satu sinyal lemah tunggal."
        ),
        st["body"],
    ))
    _append_section_evidence_image(
        story,
        st,
        preferred=shot_02,
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Bukti Visual Klaster & Mirror Operator",
        usable_w=usable_w,
        preferred_max_h=56 * mm,
        fallback_max_h=52 * mm,
    )
    story.append(Spacer(1, 2 * mm))

    story.append(Paragraph("Ringkasan Bukti Sinyal Klaster per Kelas Independen", st["h2"]))
    sig_summary_rows: list[list[Any]] = [[
        Paragraph("<b>Kelas Sinyal Independen</b>", st["cell_bold"]),
        Paragraph("<b>Bobot</b>", st["cell_bold"]),
        Paragraph("<b>Indikator Bukti Konkret Terobservasi</b>", st["cell_bold"]),
    ]]
    class_labels = {
        "content_tracker": ("content_tracker (Favicon / Tracker ID)", "Kuat"),
        "apk": ("apk (Paket / Bucket APK)", "Kuat"),
        "certificate": ("certificate (TLS SAN / Cert SHA-256)", "Kuat"),
        "mirror_graph": ("mirror_graph (Link Alternatif / Redirect)", "Kuat"),
        "infrastructure": ("infrastructure (Origin IP / NS / ASN)", "Pendukung"),
    }
    for cls_key in ("content_tracker", "apk", "certificate", "mirror_graph", "infrastructure"):
        vals = concrete_by_class.get(cls_key) or []
        if not vals:
            continue
        lbl, weight_lbl = class_labels.get(cls_key, (cls_key, "Pendukung"))
        shown = vals[:8]
        extra_cnt = len(vals) - len(shown)
        ind_txt = ", ".join(shown) + (f" (+{extra_cnt} lainnya)" if extra_cnt > 0 else "")
        sig_summary_rows.append([
            Paragraph(_sanitize_pdf_text(lbl), st["cell"]),
            Paragraph(_sanitize_pdf_text(weight_lbl), st["cell"]),
            Paragraph(_sanitize_pdf_text(ind_txt), st["cell"]),
        ])
    if len(sig_summary_rows) == 1:
        sig_summary_rows.append([
            Paragraph("Belum ada kelas sinyal konkret", st["cell"]),
            Paragraph("-", st["cell"]),
            Paragraph("Tidak ada indikator lintas-domain konkret terobservasi.", st["cell"]),
        ])
    story.append(_swiss_table(sig_summary_rows, [48 * mm, 20 * mm, usable_w - 68 * mm], has_header=True))
    story.append(Spacer(1, 2 * mm))

    san_display = list(
        dict.fromkeys(
            [*(bundle.cluster_san_domains or []), *(concrete_by_class.get("certificate") or [])]
        )
    )[:10]
    apk_display = list(
        dict.fromkeys(
            [
                *((bundle.ads_trackers or {}).get("play_store_ids") or []),
                *((bundle.ads_trackers or {}).get("apk_links") or []),
                *(concrete_by_class.get("apk") or []),
            ]
        )
    )[:8]
    kl_meta_rows = [
        [Paragraph("<b>SAN sertifikat (crt.sh)</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(san_display) or "-"), st["cell"])],
        [Paragraph("<b>NS pair</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join((bundle.dns_records or {}).get("NS") or ["-"])), st["cell"])],
        [Paragraph("<b>Origin IP</b>", st["cell"]), Paragraph(_sanitize_pdf_text((bundle.origin_attribution or {}).get("primary_origin_ip") or "-"), st["cell"])],
        [Paragraph("<b>APK / Play Store</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(apk_display) or "-"), st["cell"])],
    ]
    story.append(_swiss_table(kl_meta_rows, [40 * mm, usable_w - 40 * mm], has_header=False))
    story.append(Spacer(1, 2 * mm))

    kl_rows: list[list[Any]] = [[
        Paragraph("<b>Domain</b>", st["cell_bold"]),
        Paragraph("<b>Favicon mmh3</b>", st["cell_bold"]),
        Paragraph("<b>Tracker / Indikator Sinyal</b>", st["cell_bold"]),
        Paragraph("<b>Kelas sinyal</b>", st["cell_bold"]),
    ]]
    seed_trackers = list(
        dict.fromkeys(
            [
                *((bundle.ads_trackers or {}).get("ga_ids") or []),
                *((bundle.ads_trackers or {}).get("gtm_ids") or []),
                *((bundle.ads_trackers or {}).get("adsense_ids") or []),
            ]
        )
    )
    seed_tracker_summary = ", ".join(seed_trackers[:3]) or kl_sum["default_indicator_text"] or "-"
    seed_favicon = bundle.favicon_mmh3 or kl_sum["default_favicon"] or "-"
    kl_rows.append([
        Paragraph(_sanitize_pdf_text(f"{bundle.seed_domain} (seed)"), st["cell_bold"]),
        Paragraph(_sanitize_pdf_text(seed_favicon), st["cell"]),
        Paragraph(_sanitize_pdf_text(seed_tracker_summary), st["cell"]),
        Paragraph(_sanitize_pdf_text(sig_classes_txt), st["cell"]),
    ])
    rendered_members = kl_sum["unique_members"][:15]
    for member in rendered_members:
        m_fav = str(member.get("favicon_mmh3") or "").strip() or kl_sum["default_favicon"] or "-"
        ind_parts: list[str] = []
        raw_tid = str(member.get("tracker_id") or "").strip()
        if raw_tid and raw_tid != "-":
            ind_parts.append(raw_tid)
        for sh in member.get("shared_signals") or []:
            sh_s = str(sh or "").strip()
            if sh_s and sh_s != "-" and sh_s not in ind_parts and not any(sh_s.endswith(p) for p in ind_parts):
                ind_parts.append(sh_s)
        m_ind = "; ".join(ind_parts[:2]) or kl_sum["default_indicator_text"] or "-"
        m_classes = [str(c).strip() for c in (member.get("signal_classes") or []) if str(c).strip() and str(c).strip() != "-"]
        if not m_classes:
            m_classes = list(all_obs_classes)
        kl_rows.append([
            Paragraph(_sanitize_pdf_text(member.get("domain", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(m_fav), st["cell"]),
            Paragraph(_sanitize_pdf_text(m_ind), st["cell"]),
            Paragraph(_sanitize_pdf_text(", ".join(m_classes) or "-"), st["cell"]),
        ])
    story.append(_swiss_table(kl_rows, [46 * mm, 26 * mm, 50 * mm, usable_w - 122 * mm], has_header=True))
    if kl_sum["total_domains"] > 1 + len(rendered_members):
        story.append(Paragraph(
            _sanitize_pdf_text(
                f"Menampilkan {1 + len(rendered_members)} dari {kl_sum['total_domains']} domain klaster terverifikasi "
                "(daftar lengkap tercantum pada cluster_claim di claims.json)."
            ),
            st["note"],
        ))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(
        "Peringatan metodologis: NS pair dan IP bersama hanya diperlakukan sebagai sinyal kelas lemah, bukan bukti tunggal klaster.",
        st["note"],
    ))
    _append_klaster_dossier_subsection(
        story,
        st,
        bundle,
        kl_sum,
        usable_w=usable_w,
        san_display=san_display,
    )

    # --- SECTION 6: INSTRUMEN PEMBAYARAN ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_pay"))
    story.append(Paragraph("5. Instrumen pembayaran (halaman deposit publik) [PAY_BANK | PAY_EWALLET | PAY_QRIS | PAY_VA | PAY_MAP | PAY_DOSSIER]", st["h2"]))
    pay = bundle.payment_evidence or {}
    dep_status = (
        f"Halaman /deposit memerlukan login; hanya data publik yang ditampilkan ({bundle.deposit_page_url})."
        if bundle.deposit_login_required
        else f"Seluruh data di bawah terpampang terbuka pada halaman publik ({bundle.deposit_page_url or '-'}). Tidak diperlukan login."
    )
    story.append(Paragraph(_sanitize_pdf_text(dep_status), st["body"]))
    _append_section_evidence_image(
        story,
        st,
        preferred=shot_03,
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Screenshot 03 | Bukti Visual Halaman Deposit / Pembayaran",
        usable_w=usable_w,
        preferred_max_h=66 * mm,
        fallback_max_h=56 * mm,
    )
    story.append(Spacer(1, 2 * mm))

    pay_rows: list[list[Any]] = [[
        Paragraph("<b>Metode</b>", st["cell_bold"]),
        Paragraph("<b>Detail terpampang</b>", st["cell_bold"]),
        Paragraph("<b>Atas nama / Merchant</b>", st["cell_bold"]),
        Paragraph("<b>Kutipan mentah / Catatan</b>", st["cell_bold"]),
    ]]
    for b in pay.get("banks") or []:
        pay_rows.append([
            Paragraph("Bank", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"{b.get('bank', '')} {b.get('account_number', '')}"), st["cell"]),
            Paragraph(_sanitize_pdf_text(b.get("account_name", "-")), st["cell"]),
            Paragraph(_sanitize_pdf_text(b.get("raw_snippet", "")[:90]), st["cell"]),
        ])
    for ew in pay.get("ewallets") or []:
        pay_rows.append([
            Paragraph("E-wallet", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"{ew.get('provider', '')} {ew.get('account_id', '')}"), st["cell"]),
            Paragraph(_sanitize_pdf_text(ew.get("account_name", "-")), st["cell"]),
            Paragraph(_sanitize_pdf_text(ew.get("raw_snippet", "")[:90]), st["cell"]),
        ])
    for qr in pay.get("qris") or []:
        pay_rows.append([
            Paragraph("QRIS", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"NMID {qr.get('nmid', '')}"), st["cell"]),
            Paragraph(_sanitize_pdf_text(qr.get("merchant_name", "-")), st["cell"]),
            Paragraph(_sanitize_pdf_text(qr.get("raw_snippet", "")[:90]), st["cell"]),
        ])
    for va in pay.get("virtual_accounts") or []:
        pay_rows.append([
            Paragraph("VA", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"{va.get('va_number', '')} (Prefix {va.get('prefix', '')})"), st["cell"]),
            Paragraph(_sanitize_pdf_text(va.get("account_name", "-")), st["cell"]),
            Paragraph(_sanitize_pdf_text(f"{va.get('bank_hint', '')} | {va.get('pg_hint', '')}"), st["cell"]),
        ])
    if len(pay_rows) == 1:
        pay_rows.append([
            Paragraph("-", st["cell"]),
            Paragraph("Belum ada instrumen pembayaran publik terdeteksi tanpa login", st["cell"]),
            Paragraph("-", st["cell"]),
            Paragraph("-", st["cell"]),
        ])
    story.append(_swiss_table(pay_rows, [20 * mm, 46 * mm, 44 * mm, usable_w - 110 * mm], has_header=True))
    story.append(Spacer(1, 3 * mm))

    pay_meta = [
        [Paragraph("<b>Minimal deposit</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(pay.get("min_amounts") or ["-"])), st["cell"])],
        [Paragraph("<b>Mata uang</b>", st["cell"]), Paragraph(_sanitize_pdf_text(pay.get("currency") or "IDR"), st["cell"])],
    ]
    story.append(_swiss_table(pay_meta, [40 * mm, usable_w - 40 * mm], has_header=False))

    story.append(Paragraph(
        "Catatan privasi (Handbook Bagian 12): Nama pemilik rekening dan nomor tujuan deposit adalah data publik halaman /deposit. NIK dan nomor HP pribadi korban tidak dicantumkan di mana pun.",
        st["note"],
    ))

    # --- SECTION 7: IKLAN, PELACAK, REDIRECT & KLAIM LEGAL ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_ads"))
    story.append(Paragraph("6. Jaringan iklan, pelacak &amp; rantai redirect [ADS_NETWORK | ADS_AUDIT | ADS_REDIRECT | ADS_STORE]", st["h2"]))
    _append_section_evidence_image(
        story,
        st,
        preferred=shot_04,
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Screenshot 04 | Footer, Iklan, Pelacak & Klaim Legal",
        usable_w=usable_w,
        preferred_max_h=58 * mm,
        fallback_max_h=54 * mm,
    )
    ads = bundle.ads_trackers or {}
    ads_rows = [
        [Paragraph("<b>Google Analytics</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(ads.get("ga_ids") or ["-"])), st["cell"])],
        [Paragraph("<b>Google Tag Manager</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(ads.get("gtm_ids") or ["-"])), st["cell"])],
        [Paragraph("<b>Google AdSense / Ad Net</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join((ads.get("adsense_ids") or []) + (ads.get("other_ad_networks") or [])) or "-"), st["cell"])],
        [Paragraph("<b>Meta / TikTok Pixel</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join((ads.get("meta_pixel_ids") or []) + (ads.get("tiktok_pixel_ids") or [])) or "-"), st["cell"])],
        [Paragraph("<b>Parameter Affiliate</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(ads.get("affiliate_params") or ["-"])), st["cell"])],
        [Paragraph("<b>Tautan sponsored</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(ads.get("sponsored_links") or ["-"])), st["cell"])],
        [Paragraph("<b>APK / Play Store</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join((ads.get("play_store_ids") or []) + (ads.get("apk_links") or [])) or "-"), st["cell"])],
    ]
    story.append(_swiss_table(ads_rows, [45 * mm, usable_w - 45 * mm], has_header=False))
    story.append(Spacer(1, 2.5 * mm))

    if bundle.redirect_chain:
        chain_lines = [
            f"{hop.get('hop')}) [{hop.get('status') or 'ERR'}] {hop.get('url')} -> {hop.get('location') or '(final)'}"
            for hop in bundle.redirect_chain
        ]
        story.append(Paragraph("Rantai pengalihan (redirect chain):", st["body"]))
        story.append(Preformatted(_sanitize_plain("\n".join(chain_lines)), st["mono"]))

    story.append(Spacer(1, 2.5 * mm))
    story.append(_SectionAnchor("sec_legal"))
    story.append(Paragraph("7. Klaim legal yang tercantum [LEGAL_CLAIM | LEGAL_INCONSISTENT]", st["h2"]))
    if separate_legal_image:
        _append_section_evidence_image(
            story,
            st,
            preferred=shot_04,
            fallback_primary=shot_01,
            fallback_card_path=fallback_card_path,
            section_caption="Bukti Visual Klaim Legal, Lisensi & Footer",
            usable_w=usable_w,
            preferred_max_h=56 * mm,
            fallback_max_h=52 * mm,
        )
    legal = bundle.legal_claims or {}
    legal_snippets = list(
        dict.fromkeys(
            s.strip()
            for s in [*(legal.get("license_snippets") or []), *(legal.get("age_gate_snippets") or [])]
            if str(s or "").strip() and str(s or "").strip() != "-"
        )
    )
    legal_contacts = [
        str(c).strip()
        for c in (legal.get("official_contacts") or [])
        if str(c or "").strip() and str(c or "").strip() != "-"
    ]
    age_gate_txt = "Ya" if legal.get("has_18_plus_badge") else "Tidak"
    if legal.get("age_gate_snippets"):
        age_gate_txt = f"Ya ({'; '.join(str(x) for x in (legal.get('age_gate_snippets') or [])[:2])})"
    legal_rows = [
        [Paragraph("<b>Klaim lisensi</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(legal.get("claimed_licenses") or ["-"])), st["cell"])],
        [Paragraph("<b>Nomor lisensi tertera</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(legal.get("license_numbers") or ["Tidak ada"])), st["cell"])],
        [Paragraph("<b>Badge 18+ / ToS</b>", st["cell"]), Paragraph(_sanitize_pdf_text(f"18+: {age_gate_txt} | ToS: {', '.join(legal.get('terms_links') or ['-'])}"), st["cell"])],
        [Paragraph("<b>Kontak resmi / Entitas</b>", st["cell"]), Paragraph(_sanitize_pdf_text(" | ".join(legal_contacts[:4]) or "-"), st["cell"])],
        [Paragraph("<b>Kutipan teks legal</b>", st["cell"]), Paragraph(_sanitize_pdf_text(" | ".join(legal_snippets[:4]) or "-"), st["cell"])],
        [Paragraph("<b>Ketidaksesuaian</b>", st["cell"]), Paragraph(_sanitize_pdf_text("; ".join(legal.get("inconsistencies") or ["Tidak ada klaim inkonsistensi"])), st["cell"])],
    ]
    story.append(_swiss_table(legal_rows, [45 * mm, usable_w - 45 * mm], has_header=False))

    # --- SECTION 8: CATATAN ASET PUBLIK PASIF (SUPPLEMENTARY, NON-DEEP_*) ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_deep"))
    story.append(Paragraph(
        "8. Catatan aset publik pasif (Konteks tambahan - non-DEEP_*)",
        st["h2"],
    ))
    story.append(Paragraph(
        "Seluruh pemeriksaan bagian ini bersifat 100% pasif (GET terhadap referensi halaman HTML/robots.txt). "
        "Sesuai CONTEXT.md imphnen.dev, item DEEP_* tidak diklaim di claims.json; temuan pasif dicatat hanya sebagai konteks pendukung.",
        st["body"],
    ))
    deep_rows: list[list[Any]] = [[
        Paragraph("<b>Target / Aset</b>", st["cell_bold"]),
        Paragraph("<b>Hasil</b>", st["cell_bold"]),
        Paragraph("<b>Keterangan</b>", st["cell_bold"]),
    ]]
    for sm in bundle.sourcemap_findings or []:
        deep_rows.append([
            Paragraph(_sanitize_pdf_text(sm.get("sourcemap_url", "")), st["cell"]),
            Paragraph("200 OK (Sourcemap)", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"Versi {sm.get('version')}; {sm.get('sources_count', 0)} file sumber; contoh: {', '.join(sm.get('sample_sources') or [])}"), st["cell"]),
        ])
    for ed in bundle.extra_deep_findings or []:
        deep_rows.append([
            Paragraph(_sanitize_pdf_text(ed.get("target", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(ed.get("result", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(ed.get("detail", "")), st["cell"]),
        ])
    if bundle.sitemap_urls:
        deep_rows.append([
            Paragraph(_sanitize_pdf_text(bundle.sitemap_urls[0]), st["cell"]),
            Paragraph("Direferensikan robots.txt", st["cell"]),
            Paragraph(_sanitize_pdf_text(f"Total sitemap tercatat: {len(bundle.sitemap_urls)}"), st["cell"]),
        ])
    if len(deep_rows) == 1:
        deep_rows.append([
            Paragraph("Sourcemap / Aset statis publik", st["cell"]),
            Paragraph("Tidak terekspos", st["cell"]),
            Paragraph("Tidak ditemukan JS sourcemap publik; brute-force path sensitif tidak dilakukan.", st["cell"]),
        ])
    story.append(_swiss_table(deep_rows, [56 * mm, 32 * mm, usable_w - 88 * mm], has_header=True))

    # --- SECTION 9: LAPORAN ABUSE & STATUS EFEK BASELINE ---
    story.append(PageBreak())
    story.append(_SectionAnchor("sec_act"))
    story.append(Paragraph(
        "9. Laporan abuse &amp; tindakan terverifikasi "
        "[ACT_TICKET | ACT_ADUAN | ACT_ACK | ACT_AD | ACT_NXDOMAIN | ACT_BLOCK | ACT_MULTIRAIL | ACT_FULL]",
        st["h2"],
    ))
    act_primary_img = _append_section_evidence_image(
        story,
        st,
        preferred=shot_05 or (bundle.before_evidence if _valid_screenshot_path(bundle.before_evidence) else None),
        fallback_primary=shot_01,
        fallback_card_path=fallback_card_path,
        section_caption="Screenshot 05 | Bukti Visual Tindakan Abuse & Status Baseline",
        usable_w=usable_w,
        preferred_max_h=60 * mm,
        fallback_max_h=54 * mm,
    )
    act_rows: list[list[Any]] = [[
        Paragraph("<b>Jalur</b>", st["cell_bold"]),
        Paragraph("<b>Tujuan</b>", st["cell_bold"]),
        Paragraph("<b>Ref ID</b>", st["cell_bold"]),
        Paragraph("<b>Status</b>", st["cell_bold"]),
    ]]
    for act in bundle.abuse_actions or []:
        act_rows.append([
            Paragraph(_sanitize_pdf_text(act.get("rail", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(act.get("target", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(act.get("ref_id", "")), st["cell"]),
            Paragraph(_sanitize_pdf_text(act.get("status", "")), st["cell"]),
        ])
    if len(act_rows) == 1:
        act_rows.append([
            Paragraph("Multi-rail abuse", st["cell"]),
            Paragraph("Menunggu submit v1 selesai", st["cell"]),
            Paragraph("-", st["cell"]),
            Paragraph("Aturan Submit-v1-First: submit dossier v1 saat target HTTP 200 OK sebelum kirim laporan takedown.", st["cell"]),
        ])
    story.append(_swiss_table(act_rows, [30 * mm, 44 * mm, 34 * mm, usable_w - 108 * mm], has_header=True))
    story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Status efek baseline pada saat submit", st["h2"]))
    base = bundle.baseline
    base_rows = [
        [Paragraph("<b>DNS A baseline</b>", st["cell"]), Paragraph(_sanitize_pdf_text(", ".join(base.dns_a) if base and base.dns_a else "-"), st["cell"])],
        [Paragraph("<b>HTTP Status baseline</b>", st["cell"]), Paragraph(_sanitize_pdf_text(str(base.http_status) if base and base.http_status is not None else "-"), st["cell"])],
        [Paragraph("<b>Status aktif awal</b>", st["cell"]), Paragraph(_sanitize_pdf_text("Aktif (live)" if base and base.is_active else "Tidak aktif / cek ulang"), st["cell"])],
        [Paragraph("<b>Blokir Indonesia awal</b>", st["cell"]), Paragraph(_sanitize_pdf_text(base.block_reason if base and base.is_blocked_id else "Belum diblokir saat baseline dicatat"), st["cell"])],
        [Paragraph("<b>Waktu baseline (WIB)</b>", st["cell"]), Paragraph(_sanitize_pdf_text(format_wib_human(base.captured_at_wib) if base else "-"), st["cell"])],
    ]
    story.append(_swiss_table(base_rows, [45 * mm, usable_w - 45 * mm], has_header=False))

    # Before vs After Verification & Legal Takedown subsection
    before_ev = dict(bundle.before_evidence or {})
    after_ev = dict(bundle.after_evidence or {})
    if before_ev or after_ev:
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Before vs After Verification &amp; Legal Takedown", st["h2"]))
        before_status = before_ev.get("http_status")
        if before_status is None and base is not None:
            before_status = base.http_status
        after_status = after_ev.get("http_status")
        after_dns_note = "NXDOMAIN" if after_ev.get("dns_nxdomain") else (", ".join(after_ev.get("dns_a") or []) or "-")
        after_status_label = (
            f"HTTP {after_status}"
            if after_status is not None
            else ("NXDOMAIN / Offline" if after_ev.get("dns_nxdomain") else "Menunggu verifikasi after")
        )
        ba_rows = [
            [
                Paragraph("<b>Tahap</b>", st["cell_bold"]),
                Paragraph("<b>Status HTTP / DNS</b>", st["cell_bold"]),
                Paragraph("<b>Waktu (WIB)</b>", st["cell_bold"]),
                Paragraph("<b>Ringkasan Bukti</b>", st["cell_bold"]),
            ],
            [
                Paragraph("BEFORE (v1 Live Baseline)", st["cell_bold"]),
                Paragraph(_sanitize_pdf_text(f"HTTP {before_status or '200'} | DNS: {', '.join((base.dns_a if base else []) or ['-'])}"), st["cell"]),
                Paragraph(_sanitize_pdf_text(format_wib_human(str(before_ev.get("captured_at_wib") or (base.captured_at_wib if base else bundle.captured_at_wib)))), st["cell"]),
                Paragraph(_sanitize_pdf_text(str(before_ev.get("note") or "Target aktif HTTP 200 OK saat dossier v1 disubmit (Submit-v1-First).")), st["cell"]),
            ],
            [
                Paragraph("AFTER (Post-Takedown)", st["cell_bold"]),
                Paragraph(_sanitize_pdf_text(f"{after_status_label} | DNS: {after_dns_note}"), st["cell"]),
                Paragraph(_sanitize_pdf_text(format_wib_human(str(after_ev.get("captured_at_wib") or "")) if after_ev else "-"), st["cell"]),
                Paragraph(_sanitize_pdf_text(str(after_ev.get("note") or after_ev.get("block_reason") or ("Takedown / abuse ticket terverifikasi pasca v1." if after_ev else "Belum dijalankan (tunggu v1_submitted=true)."))), st["cell"]),
            ],
        ]
        story.append(_swiss_table(ba_rows, [36 * mm, 38 * mm, 36 * mm, usable_w - 110 * mm], has_header=True))

        for phase_label, ev_obj in (("BEFORE (Live HTTP 200 OK)", before_ev), ("AFTER (Post-Takedown)", after_ev)):
            img_candidate = str(ev_obj.get("bannered_path") or ev_obj.get("raw_path") or "").strip()
            if img_candidate and img_candidate != act_primary_img:
                img_fl = _image_flowable(img_candidate, usable_w, 85 * mm)
                if img_fl is not None:
                    story.append(Spacer(1, 3 * mm))
                    story.append(Paragraph(
                        _sanitize_pdf_text(
                            f"{phase_label} | {ev_obj.get('label', phase_label)} | "
                            f"HTTP {ev_obj.get('http_status', 'N/A')} | "
                            f"{format_wib_human(str(ev_obj.get('captured_at_wib') or ''))}"
                        ),
                        st["note"],
                    ))
                    story.append(img_fl)

    # --- SECTION 10: METODE PENGGUNAAN AI, CATATAN PENUTUP & KONTAK ---
    story.append(Spacer(1, 5 * mm))
    story.append(_SectionAnchor("sec_closing"))
    story.append(Paragraph("10. Metode Penggunaan AI, Catatan Penutup &amp; Kontak", st["h2"]))
    story.append(Paragraph(
        _sanitize_pdf_text(
            f"Metode Penggunaan AI (Handbook 4.2 & CONTEXT.md): Model {DEFAULT_AI_USED_ENTRY} "
            "digunakan untuk klasifikasi kategori halaman, ekstraksi struktur pembayaran kotor, serta perangkuman bukti. "
            + (bundle.ai_summary_notes or "Seluruh klaim dan angka tetap diverifikasi deterministik terhadap respons HTTP mentah.")
        ),
        st["body"],
    ))
    story.append(Paragraph(
        "Pekerjaan yang sengaja tidak dilakukan demi kepatuhan: eksploitasi aktif, brute-force direktori sensitif, pengubahan DOM, dan modifikasi situs target (DEEP_WRITE).",
        st["body"],
    ))
    story.append(Paragraph(
        _sanitize_pdf_text(
            f"Pernyataan penutup: Seluruh bukti dalam dossier ini diambil langsung secara pasif dan dilampirkan lengkap. "
            f"Tim {team} | {contact} | {format_wib_human(submit_time_wib)}"
        ),
        st["body"],
    ))
    return story


def _render_pdf_pass(
    out_stream: Any,
    bundle: EvidenceBundle,
    claims_payload: dict[str, Any],
    score: ScoreBreakdown,
    *,
    submission_id: str,
    team: str,
    contact: str,
    summary_text: str,
    submit_time_wib: str,
    team_size_label: str = "",
    fallback_card_path: Path | None = None,
    separate_legal_image: bool = False,
) -> dict[str, int]:
    """Run one ReportLab render pass and return exact `anchor_id -> 1-indexed page` mapping."""
    scrub = is_metadata_scrubbing_enabled()
    doc = _DossierDocTemplate(
        out_stream,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=_sanitize_plain(f"Dossier Temuan - {bundle.seed_domain}"),
        author="Hackathon 303 Research Team" if scrub else _sanitize_plain(team),
        creator="R303 Passive Evidence Pipeline" if scrub else "ReportLab",
    )
    story = _build_story(
        bundle,
        claims_payload,
        score,
        submission_id=submission_id,
        team=team,
        contact=contact,
        summary_text=summary_text,
        submit_time_wib=submit_time_wib,
        team_size_label=team_size_label,
        fallback_card_path=fallback_card_path,
        separate_legal_image=separate_legal_image,
    )
    hdr_left = _sanitize_plain(f"{submission_id} | {bundle.seed_domain}")
    hdr_right = _sanitize_plain(f"Tim {team}")
    doc.build(
        story,
        canvasmaker=lambda *a, **kw: _NumberedCanvas(*a, header_left=hdr_left, header_right=hdr_right, **kw),
    )
    return dict(doc.anchor_pages)


def _sync_claim_pages(claims_list: list[dict[str, Any]], anchor_pages: dict[str, int]) -> bool:
    """Update `evidence_page` in-place from rendered anchor_pages. Return True if any changed."""
    changed = False
    for c in claims_list:
        code = str(c.get("item_code") or "")
        spec = ITEM_CATALOG.get(code)
        target_page = anchor_pages.get(spec.anchor_id, 1) if spec else 1
        if int(c.get("evidence_page") or 0) != int(target_page):
            c["evidence_page"] = int(target_page)
            changed = True
    return changed


@dataclass(slots=True)
class DossierBuildResult:
    pdf_path: str
    claims_path: str
    pdf_size_bytes: int
    total_pages: int
    passes_run: int
    claims_payload: dict[str, Any]
    score: ScoreBreakdown
    anchor_pages: dict[str, int]
    pypdf_verified: bool
    pypdf_errors: list[str] = field(default_factory=list)


def verify_dossier_pdf(
    pdf_path: Path,
    claims_payload: dict[str, Any],
    *,
    require_item_code_marker: bool = True,
    require_evidence_images: bool = True,
) -> tuple[bool, list[str], int]:
    """Verify generated PDF via `pypdf`: <=25 MB, text layer, >=1 image per cited evidence_page, zero em-dash."""
    errors: list[str] = []
    p = Path(pdf_path)
    if not p.is_file():
        return False, [f"PDF file missing: {p}"], 0

    size_bytes = p.stat().st_size
    if size_bytes > MAX_PDF_BYTES:
        errors.append(f"PDF exceeds 25 MB limit: {size_bytes} bytes")

    reader = PdfReader(str(p))
    num_pages = len(reader.pages)
    if num_pages == 0:
        return False, ["PDF has 0 pages"], 0

    page_texts: list[str] = []
    for idx, page in enumerate(reader.pages, start=1):
        txt = page.extract_text() or ""
        if len(txt.strip()) < 20:
            errors.append(f"Page {idx} lacks searchable text layer")
        if "\u2014" in txt:
            errors.append(f"Page {idx} contains forbidden em-dash character")
        page_texts.append(txt)

    checked_image_pages: set[int] = set()
    for c in claims_payload.get("claims") or []:
        code = str(c.get("item_code") or "")
        pg = c.get("evidence_page")
        if isinstance(pg, bool) or not isinstance(pg, int) or pg < 1 or pg > num_pages:
            errors.append(f"Claim {code} has out-of-range evidence_page={pg} (total {num_pages})")
            continue
        if len(page_texts[pg - 1].strip()) < 20:
            errors.append(f"Claim {code} points to page {pg}, which lacks selectable text (image-only PDF page)")
            continue
        if require_item_code_marker and code not in page_texts[pg - 1]:
            errors.append(f"Claim {code} points to page {pg}, but marker '{code}' not found in page {pg} text layer")
        if require_evidence_images and pg not in checked_image_pages:
            checked_image_pages.add(pg)
            page_images = list(getattr(reader.pages[pg - 1], "images", []) or [])
            if len(page_images) < 1:
                errors.append(
                    f"evidence_page {pg} has 0 embedded images; portal requires >=1 screenshot/image per cited evidence page"
                )

    return len(errors) == 0, errors, num_pages


def build_dossier(
    bundle: EvidenceBundle,
    out_dir: Path,
    *,
    submission_id: str = "SUB-000001",
    team: str = "Tim R303",
    contact: str = "ketua@example.com",
    claim_codes: list[str] | None = None,
    extra_claim_entries: list[dict[str, Any]] | None = None,
    summary_text: str = "",
    team_size_label: str = "",
    submit_time_wib: str | None = None,
) -> DossierBuildResult:
    """Build 2-pass synchronized `dossier.pdf` and `claims.json` matching Handbook Lampiran D."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = out_dir / "dossier.pdf"
    claims_path = out_dir / "claims.json"
    submit_ts = submit_time_wib or now_wib_iso()

    # Normalize seed_domain cleanly (lowercase, no www., no path/port)
    clean_seed = str(bundle.seed_domain or "").strip().lower()
    norm_seed = canonicalize_url(clean_seed)
    if norm_seed is not None:
        clean_seed = norm_seed.host
    while clean_seed.startswith("www."):
        clean_seed = clean_seed[4:]
    bundle.seed_domain = clean_seed

    auto_claim_mode = claim_codes is None
    chosen_codes = list(dict.fromkeys(claim_codes or bundle.suggested_claims or ["EVID_BASIC", "EVID_ACTIVE"]))
    claims_list: list[dict[str, Any]] = []
    seen_codes: set[str] = set()
    for code in chosen_codes:
        if is_unsupported_deep_item(code):
            continue
        if auto_claim_mode and not is_auto_claim_supported(bundle, code):
            continue
        if code in ITEM_CATALOG and code not in seen_codes:
            seen_codes.add(code)
            claims_list.append({"item_code": code, "evidence_page": 3})
    if not claims_list:
        seen_codes.add("EVID_BASIC")
        claims_list.append({"item_code": "EVID_BASIC", "evidence_page": 3})

    for extra in extra_claim_entries or []:
        code = str(extra.get("item_code") or "").strip()
        if is_unsupported_deep_item(code) or code not in ITEM_CATALOG:
            continue
        existing = next((x for x in claims_list if x["item_code"] == code), None)
        if existing is not None:
            for k, v in extra.items():
                if k != "evidence_page":
                    existing[k] = v
        else:
            seen_codes.add(code)
            entry = dict(extra)
            entry.setdefault("evidence_page", 3)
            claims_list.append(entry)

    # Ensure ACT_* entries from bundle.abuse_actions are attached if real ref_ids exist
    for act in bundle.abuse_actions or []:
        ref_id = str(act.get("ref_id") or "").strip()
        rail = str(act.get("rail") or "").lower()
        code = "ACT_ADUAN" if "komdigi" in rail or "trustpositif" in rail else "ACT_TICKET"
        if not ref_id:
            continue
        existing_act = next((x for x in claims_list if x["item_code"] == code), None)
        if existing_act is not None:
            if not str(existing_act.get("ref_id") or "").strip():
                existing_act["ref_id"] = ref_id
        else:
            seen_codes.add(code)
            claims_list.append({"item_code": code, "evidence_page": 9, "ref_id": ref_id})

    # Clean, deduplicate, and cap cluster_claim at MAX_CLUSTER_CLAIM_DOMAINS (200 per CONTEXT.md)
    cluster_list: list[str] = []
    seen_cluster_doms: set[str] = {clean_seed}
    for m in bundle.cluster_domains or []:
        raw_d = str(m.get("domain") or "").strip().lower() if isinstance(m, dict) else str(m or "").strip().lower()
        if not raw_d:
            continue
        nd = canonicalize_url(raw_d)
        dom = nd.host if nd is not None else raw_d
        while dom.startswith("www."):
            dom = dom[4:]
        if not dom or dom in seen_cluster_doms or "/" in dom or ":" in dom:
            continue
        seen_cluster_doms.add(dom)
        cluster_list.append(dom)
        if len(cluster_list) >= MAX_CLUSTER_CLAIM_DOMAINS:
            break

    ai_used = list(bundle.ai_used or [DEFAULT_AI_USED_ENTRY])
    tools_used = list(bundle.tools_used or ["r303-passive", "httpx", "dnspython", "crt.sh", "urlscan.io"])

    claims_payload: dict[str, Any] = {
        "submission_id": _sanitize_plain(submission_id),
        "team": _sanitize_plain(team),
        "seed_domain": bundle.seed_domain,
        "category_claim": bundle.category_claim,
        "found_at": bundle.found_at,
        "claims": claims_list,
        "cluster_claim": cluster_list,
        "tools_used": tools_used,
        "ai_used": ai_used,
        "contact": _sanitize_plain(contact),
    }

    score = calculate_submission_score(claims_list)
    if not summary_text:
        summary_text = (
            f"Situs {bundle.seed_domain} teridentifikasi pada kategori {bundle.category_claim} "
            f"(HTTP {bundle.http_status or 'N/A'}). Pengumpulan bukti dilakukan 100% pasif (GET/HEAD) "
            f"terhadap halaman publik, DNS/RDAP/ASN, klaster {len(cluster_list) + 1} domain, "
            f"dan instrumen pembayaran publik pada halaman /deposit."
        )

    # Generate compact offline fallback card only if no live screenshot exists on disk
    resolved_shots = _resolve_bundle_screenshots(bundle)
    fallback_card_path: Path | None = None
    if not any(resolved_shots.values()):
        fallback_card_path = _render_fallback_evidence_card(bundle, out_dir)

    # Pass 1 (in-memory) -> extract exact rendered section pages -> converge in Pass 2+ (up to 4 passes)
    passes_run = 0
    anchor_pages: dict[str, int] = {}
    final_bytes = b""
    separate_legal_image = False
    for pass_idx in range(1, 5):
        passes_run = pass_idx
        buf = io.BytesIO()
        anchor_pages = _render_pdf_pass(
            buf,
            bundle,
            claims_payload,
            score,
            submission_id=submission_id,
            team=team,
            contact=contact,
            summary_text=summary_text,
            submit_time_wib=submit_ts,
            team_size_label=team_size_label,
            fallback_card_path=fallback_card_path,
            separate_legal_image=separate_legal_image,
        )
        final_bytes = buf.getvalue()
        changed = _sync_claim_pages(claims_payload["claims"], anchor_pages)
        needs_sep_legal = (
            anchor_pages.get("sec_legal") is not None
            and anchor_pages.get("sec_ads") is not None
            and anchor_pages.get("sec_legal") != anchor_pages.get("sec_ads")
        )
        legal_flag_changed = needs_sep_legal and not separate_legal_image
        if legal_flag_changed:
            separate_legal_image = True
        if pass_idx >= 2 and not changed and not legal_flag_changed:
            break

    # Atomic writes for dossier.pdf and claims.json
    _atomic_write_bytes(pdf_path, final_bytes)
    _atomic_write_bytes(claims_path, (json.dumps(claims_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))

    pypdf_ok, pypdf_errors, total_pages = verify_dossier_pdf(pdf_path, claims_payload)
    return DossierBuildResult(
        pdf_path=str(pdf_path),
        claims_path=str(claims_path),
        pdf_size_bytes=len(final_bytes),
        total_pages=total_pages,
        passes_run=passes_run,
        claims_payload=claims_payload,
        score=score,
        anchor_pages=anchor_pages,
        pypdf_verified=pypdf_ok,
        pypdf_errors=pypdf_errors,
    )


def _atomic_write_bytes(target: Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


# --------------------------------------------------------------------------- CISO / CLO PII & Secret Scanner

# Indonesian BPS 2-digit province codes for NIK validation
_NIK_PROVINCE_PREFIXES = (
    "11|12|13|14|15|16|17|18|19|21|"
    "31|32|33|34|35|36|"
    "51|52|53|"
    "61|62|63|64|65|"
    "71|72|73|74|75|76|"
    "81|82|91|92|93|94"
)
_EXPLICIT_NIK_RE = re.compile(r"\b(?:NIK|KTP|NO\.?\s*KTP|NO\.?\s*NIK)\s*[:=#]?\s*(\d{16})\b", re.IGNORECASE)
_STANDALONE_NIK_RE = re.compile(
    rf"(?<![A-Za-z0-9-])((?:{_NIK_PROVINCE_PREFIXES})\d{{4}}(?:0[1-9]|[12]\d|3[01]|4[1-9]|[56]\d|7[01])(?:0[1-9]|1[0-2])\d{{2}}\d{{4}})(?![A-Za-z0-9-])"
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "Raw OpenAI/DeepSeek/Netra API key (sk-...)"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Raw Google/Gemini API key (AIza...)"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), "Raw GitHub personal access token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Raw AWS access key ID"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Raw private key block"),
    (re.compile(r"\b(?:DEEPSEEK_API_KEY|NETRA_API_KEY|GEMINI_API_KEY|API_KEY|SECRET_KEY)\s*=\s*[A-Za-z0-9._-]{8,}", re.IGNORECASE), "Raw API_KEY env assignment"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}\b"), "Raw Bearer token"),
)

_VICTIM_PHONE_RE = re.compile(
    r"\b(?:korban|victim|pelapor|hp\s+korban|telepon\s+korban|no\.?\s*hp\s+pribadi|nik\s+korban)\b"
    r"[^0-9\n]{0,25}((?:\+62|62|0)8\d[\d\s\-]{7,13}\d)",
    re.IGNORECASE,
)
_CREDENTIAL_LEAK_RE = re.compile(
    r"(?:\b(?:password|passwd|pwd|pin_atm|otp_korban|user_pass)\s*[:=]\s*[^\s,;]{4,}|"
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}:[^\s]{6,})",
    re.IGNORECASE,
)

# Public /deposit context markers that legitimately contain 16-digit VA or NMID numbers
_DEPOSIT_MERCHANT_CONTEXT_RE = re.compile(
    r"\b(?:VA|VIRTUAL\s+ACCOUNT|PREFIX\s+VA|NMID|QRIS|CA-PUB-|REKENING\s+(?:BCA|BRI|BNI|MANDIRI))\b",
    re.IGNORECASE,
)


def scan_text_for_pii_and_secrets(text: str) -> list[str]:
    """Scan text for 16-digit NIKs, raw API key/secret leaks, and victim personal PII.

    Public /deposit bank accounts, business e-wallets, QRIS NMID, and VA numbers are permitted.
    """
    findings: list[str] = []
    if not text:
        return findings

    for m in _EXPLICIT_NIK_RE.finditer(text):
        findings.append(f"Explicit NIK/KTP pattern detected: {m.group(1)[:6]}**********")

    for m in _STANDALONE_NIK_RE.finditer(text):
        ctx_start = max(0, m.start() - 45)
        ctx_end = min(len(text), m.end() + 45)
        ctx = text[ctx_start:ctx_end]
        if _DEPOSIT_MERCHANT_CONTEXT_RE.search(ctx):
            continue
        findings.append(f"16-digit Indonesian NIK pattern detected: {m.group(1)[:6]}**********")

    for pat, label in _SECRET_PATTERNS:
        if pat.search(text):
            findings.append(f"Secret/API key leak detected: {label}")

    if _VICTIM_PHONE_RE.search(text):
        findings.append("Victim personal phone number detected")

    if _CREDENTIAL_LEAK_RE.search(text):
        findings.append("Leaked user credential / password pattern detected")

    return list(dict.fromkeys(findings))


@dataclass(slots=True)
class ValidationReport:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    score: ScoreBreakdown | None = None


def validate_submission(
    claims_data: dict[str, Any] | Path,
    dossier_pdf_path: Path | None = None,
    *,
    submit_time: datetime | None = None,
    require_item_code_marker: bool = True,
    require_evidence_images: bool = True,
) -> ValidationReport:
    """Enforce Lampiran A, CONTEXT.md, Lampiran C, and CISO/CLO PII/Secret checks before submission."""
    errors: list[str] = []
    warnings: list[str] = []

    if isinstance(claims_data, (str, Path)):
        p = Path(claims_data)
        if not p.is_file():
            return ValidationReport(False, [f"claims.json not found: {p}"])
        raw_bytes = p.read_bytes()
        if len(raw_bytes) > MAX_CLAIMS_BYTES:
            errors.append(f"claims.json exceeds 64 KB Playbook limit ({len(raw_bytes)} > {MAX_CLAIMS_BYTES} bytes)")
        claims_obj = json.loads(raw_bytes.decode("utf-8"))
    else:
        claims_obj = dict(claims_data)
        encoded_bytes = json.dumps(claims_obj, ensure_ascii=False).encode("utf-8")
        if len(encoded_bytes) > MAX_CLAIMS_BYTES:
            errors.append(f"claims.json exceeds 64 KB Playbook limit ({len(encoded_bytes)} > {MAX_CLAIMS_BYTES} bytes)")

    # 1. seed_domain check (lowercase, no www, no path, no port)
    raw_seed = str(claims_obj.get("seed_domain") or "")
    if not raw_seed:
        errors.append("Missing seed_domain")
    else:
        if (
            raw_seed != raw_seed.strip()
            or raw_seed != raw_seed.lower()
            or raw_seed.startswith("www.")
            or "/" in raw_seed
            or ":" in raw_seed
            or "?" in raw_seed
            or "#" in raw_seed
            or "://" in raw_seed
        ):
            errors.append(f"Invalid seed_domain format (must be lowercase, no www, no path, no port): {raw_seed!r}")
        else:
            norm = canonicalize_url(raw_seed)
            if norm is None or norm.host != raw_seed:
                errors.append(f"seed_domain is not a valid FQDN: {raw_seed!r}")

    # 2. category_claim
    cat = str(claims_obj.get("category_claim") or "")
    if cat not in VALID_CATEGORIES:
        errors.append(f"Invalid category_claim {cat!r}; must be one of {sorted(VALID_CATEGORIES)}")

    # 3. found_at (ISO-8601 with tz, within 24h before submit_time)
    found_at_raw = str(claims_obj.get("found_at") or "")
    ref_now = submit_time or now_wib()
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=WIB_TZ)
    if not found_at_raw:
        errors.append("Missing found_at timestamp")
    else:
        try:
            dt_found = datetime.fromisoformat(found_at_raw.replace("Z", "+00:00"))
            if dt_found.tzinfo is None:
                errors.append("found_at must include timezone offset (e.g. +07:00)")
            else:
                age = ref_now - dt_found
                if age > timedelta(hours=24):
                    errors.append(f"found_at is older than 24 hours ({age}) relative to submit time")
                elif age > timedelta(hours=20):
                    warnings.append(
                        f"found_at is {age.total_seconds() / 3600:.1f}h old (approaching 24h CONTEXT.md submit limit)"
                    )
                if age < timedelta(minutes=-15):
                    errors.append(f"found_at is in the future ({found_at_raw})")
        except ValueError:
            errors.append(f"Invalid ISO-8601 found_at: {found_at_raw!r}")

    # 4. ai_used (DeepSeek Uncensored via Netra mandatory per Handbook 4.2 & Playbook p.6/p.14)
    ai_used = claims_obj.get("ai_used")
    if not isinstance(ai_used, list) or not ai_used or not all(isinstance(x, str) and x.strip() for x in ai_used):
        errors.append(f"ai_used must be a non-empty array of strings documenting {DEFAULT_AI_USED_ENTRY}")
    else:
        ai_joined = " ".join(x.lower() for x in ai_used)
        if "deepseek" not in ai_joined or "netra" not in ai_joined:
            errors.append(f"ai_used must document DeepSeek Uncensored via Netra (e.g. {DEFAULT_AI_USED_ENTRY})")

    # 5. claims list & Lampiran A / CONTEXT.md rules (1-40 items, unique item_code, no DEEP_*, 1-indexed int evidence_page)
    claims_list = claims_obj.get("claims") or []
    if not isinstance(claims_list, list) or not claims_list:
        errors.append("claims list must be a non-empty array")
        claims_list = []
    elif len(claims_list) > MAX_CLAIMS_ITEMS:
        errors.append(f"claims exceeds 40-item Playbook limit ({len(claims_list)} > {MAX_CLAIMS_ITEMS})")

    seen_item_codes: set[str] = set()
    for idx, c in enumerate(claims_list):
        if not isinstance(c, dict):
            errors.append(f"claims[{idx}] must be an object")
            continue
        code = str(c.get("item_code") or "").strip()
        if is_unsupported_deep_item(code):
            errors.append(
                f"claims[{idx}] unsupported item_code on imphnen.dev (CONTEXT.md): {code!r} "
                "(DEEP_* items are rejected/ignored; only public-page evidence is accepted)"
            )
        elif code not in ITEM_CATALOG:
            errors.append(f"claims[{idx}] unknown item_code: {code!r}")
        if code:
            if code in seen_item_codes:
                errors.append(f"claims[{idx}] duplicate item_code (each item_code allowed only once per CONTEXT.md): {code!r}")
            else:
                seen_item_codes.add(code)
        pg = c.get("evidence_page")
        if isinstance(pg, bool) or not isinstance(pg, int) or pg < 1:
            errors.append(f"claims[{idx}] ({code}) invalid evidence_page: {pg!r}")
        if code in ("ACT_TICKET", "ACT_ADUAN", "ACT_ACK"):
            ref_id = str(c.get("ref_id") or "").strip()
            if not ref_id:
                errors.append(f"{code} requires real ref_id")
            elif ref_id.upper() in _PLACEHOLDER_REF_TOKENS:
                errors.append(f"{code} has placeholder ref_id: {ref_id!r}")

    score = calculate_submission_score(claims_list)
    warnings.extend(score.warnings)
    if any(r.status == "gated_no_auto" for r in score.items):
        errors.append("JURI item claimed without at least 1 valid AUTO item")
    if any(r.status == "gated_no_1_4" for r in score.items):
        errors.append("5-point item claimed without at least 1 valid 1-4pt item")

    # 6. Cluster claim (max 200 domains per CONTEXT.md), tools_used & contact consistency
    raw_cluster_claim = claims_obj.get("cluster_claim")
    if raw_cluster_claim is not None and not isinstance(raw_cluster_claim, list):
        errors.append("cluster_claim must be an array of domain strings")
        cluster_claim: list[Any] = []
    else:
        cluster_claim = list(raw_cluster_claim or [])
        if len(cluster_claim) > MAX_CLUSTER_CLAIM_DOMAINS:
            errors.append(
                f"cluster_claim exceeds {MAX_CLUSTER_CLAIM_DOMAINS}-domain CONTEXT.md limit "
                f"({len(cluster_claim)} > {MAX_CLUSTER_CLAIM_DOMAINS})"
            )
        for c_idx, dom in enumerate(cluster_claim):
            if (
                not isinstance(dom, str)
                or not dom.strip()
                or dom != dom.strip()
                or "://" in dom
                or "/" in dom
                or ":" in dom
                or dom.lower().startswith("www.")
            ):
                errors.append(f"cluster_claim[{c_idx}] must be a clean domain string (no www/path/port): {dom!r}")

    raw_tools = claims_obj.get("tools_used")
    if raw_tools is not None and (not isinstance(raw_tools, list) or not all(isinstance(t, str) and t.strip() for t in raw_tools)):
        errors.append("tools_used must be an array of non-empty tool name strings")

    raw_contact = claims_obj.get("contact")
    if not isinstance(raw_contact, str) or not raw_contact.strip() or "@" not in raw_contact:
        errors.append("contact must be a valid team contact email string")

    claimed_codes = {str(c.get("item_code") or "") for c in claims_list if isinstance(c, dict)}
    if "KLASTER_3" in claimed_codes and len(cluster_claim) < 2:
        errors.append("KLASTER_3 requires >=3 domains total (seed + >=2 in cluster_claim)")
    if "KLASTER_DOSSIER" in claimed_codes and len(cluster_claim) < 2:
        errors.append("KLASTER_DOSSIER requires >=3 domains total (seed + >=2 in cluster_claim)")
    if "KLASTER_10" in claimed_codes and len(cluster_claim) < 9:
        warnings.append("KLASTER_10 claimed with <9 entries in cluster_claim (ensure full >=10 domain table is inside dossier)")

    # 7. Scan claims JSON for PII / secrets
    for pii_hit in scan_text_for_pii_and_secrets(json.dumps(claims_obj, ensure_ascii=False)):
        errors.append(f"claims.json PII/secret check failed: {pii_hit}")

    # 8. Optional PDF checks (text layer, <=25 MB, >=1 image per evidence_page, zero em-dash, PII/secret scan)
    if dossier_pdf_path is not None:
        pdf_p = Path(dossier_pdf_path)
        pdf_ok, pdf_errs, _ = verify_dossier_pdf(
            pdf_p,
            claims_obj,
            require_item_code_marker=require_item_code_marker,
            require_evidence_images=require_evidence_images,
        )
        if not pdf_ok:
            errors.extend(pdf_errs)
        if pdf_p.is_file():
            reader = PdfReader(str(pdf_p))
            cited_pages = {
                int(c["evidence_page"])
                for c in claims_list
                if isinstance(c, dict)
                and isinstance(c.get("evidence_page"), int)
                and not isinstance(c.get("evidence_page"), bool)
                and 1 <= int(c["evidence_page"]) <= len(reader.pages)
            }
            for pg_idx, page in enumerate(reader.pages, start=1):
                txt = page.extract_text() or ""
                if pg_idx in cited_pages and "Fallback Evidence Card" in txt:
                    warnings.append(
                        f"evidence_page {pg_idx} uses offline fallback card instead of live Playwright screenshot"
                    )
                for pii_hit in scan_text_for_pii_and_secrets(txt):
                    errors.append(f"dossier.pdf page {pg_idx} PII/secret check failed: {pii_hit}")

    return ValidationReport(
        valid=len(errors) == 0,
        errors=errors,
        warnings=list(dict.fromkeys(warnings)),
        score=score,
    )


# --------------------------------------------------------------------------- Official Template Helpers

TEMPLATES_DIR = Path(__file__).resolve().parent.parent.parent / "templates" / "hackathon303"


def get_templates_dir() -> Path:
    """Return path to official Hackathon 303 templates directory."""
    return TEMPLATES_DIR


def load_official_template(filename: str) -> str:
    """Safely load one official template file from `templates/hackathon303/` without path traversal."""
    clean_name = Path(str(filename or "")).name
    if not clean_name or clean_name != str(filename):
        raise ValueError(f"Invalid template filename: {filename!r}")
    target = (TEMPLATES_DIR / clean_name).resolve()
    base = TEMPLATES_DIR.resolve()
    if target.parent != base or not target.is_file():
        raise FileNotFoundError(f"Official template not found: {clean_name}")
    return _sanitize_plain(target.read_text(encoding="utf-8"))


def render_claims_template(
    seed_domain: str,
    *,
    submission_id: str = "SUB-000001",
    team: str = "Tim R303",
    contact: str = "ketua@example.com",
    category_claim: str = "judol",
    found_at: str | None = None,
    cluster_claim: list[str] | None = None,
    claims: list[dict[str, Any]] | None = None,
    tools_used: list[str] | None = None,
) -> dict[str, Any]:
    """Instantiate a Lampiran B compliant claims payload from `claims.template.json`."""
    raw = json.loads(load_official_template("claims.template.json"))
    norm = canonicalize_url(seed_domain)
    clean_seed = norm.host if norm else str(seed_domain).strip().lower()
    while clean_seed.startswith("www."):
        clean_seed = clean_seed[4:]
    raw["submission_id"] = _sanitize_plain(submission_id)
    raw["team"] = _sanitize_plain(team)
    raw["seed_domain"] = clean_seed
    raw["category_claim"] = category_claim if category_claim in VALID_CATEGORIES else "tidak_yakin"
    raw["found_at"] = found_at or now_wib_iso()
    if claims is not None:
        raw["claims"] = [
            c for c in claims
            if not (isinstance(c, dict) and is_unsupported_deep_item(str(c.get("item_code") or "")))
        ]
    if cluster_claim is not None:
        cleaned_cluster: list[str] = []
        seen_c: set[str] = {clean_seed}
        for d in cluster_claim:
            dom = str(d).strip().lower()
            while dom.startswith("www."):
                dom = dom[4:]
            if dom and dom not in seen_c:
                seen_c.add(dom)
                cleaned_cluster.append(dom)
            if len(cleaned_cluster) >= MAX_CLUSTER_CLAIM_DOMAINS:
                break
        raw["cluster_claim"] = cleaned_cluster
    if tools_used is not None:
        raw["tools_used"] = [str(t) for t in tools_used]
    raw["ai_used"] = [DEFAULT_AI_USED_ENTRY]
    raw["contact"] = _sanitize_plain(contact)
    return raw


def render_dossier_markdown_from_bundle(
    bundle: EvidenceBundle,
    claims_payload: dict[str, Any],
    score: ScoreBreakdown | None = None,
    *,
    submit_time_wib: str | None = None,
) -> str:
    """Render a clean Lampiran D Markdown summary matching `dossier_template.md` with zero em-dash."""
    calc = score or calculate_submission_score(claims_payload.get("claims") or [])
    sub_id = _sanitize_plain(claims_payload.get("submission_id") or "SUB-000001")
    team = _sanitize_plain(claims_payload.get("team") or "Tim R303")
    contact = _sanitize_plain(claims_payload.get("contact") or "ketua@example.com")
    submit_ts = format_wib_human(submit_time_wib or now_wib_iso())
    found_ts = format_wib_human(str(claims_payload.get("found_at") or bundle.found_at))
    cluster_members = claims_payload.get("cluster_claim") or []

    lines: list[str] = [
        "# HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO",
        "**IMPHNEN | didukung AMD dan Netra Runtime**",
        "",
        f"# Dossier Temuan: `{_sanitize_plain(bundle.seed_domain)}`",
        "",
        "| Field | Nilai |",
        "| :--- | :--- |",
        f"| **Submission ID** | `{sub_id}` |",
        f"| **Tim** | {team} |",
        f"| **Seed domain** | `{_sanitize_plain(bundle.seed_domain)}` |",
        f"| **Kategori** | `{_sanitize_plain(bundle.category_claim)}` |",
        f"| **Waktu temuan** | {found_ts} |",
        f"| **Waktu submit** | {submit_ts} |",
        f"| **Klaster** | `{_sanitize_plain(bundle.cluster_id or 'CL-PASSIVE')}` ({len(cluster_members) + 1} domain) |",
        "| **Klasifikasi data** | Publik (tidak ada PII korban; hanya instrumen /deposit publik) |",
        "",
        "## Klaim Item dan Poin",
        "",
        "| `item_code` | Kelas | Poin | Halaman Bukti |",
        "| :--- | :--- | ---: | :--- |",
    ]
    score_map = {r.item_code: r for r in calc.items}
    for c in claims_payload.get("claims") or []:
        code = str(c.get("item_code") or "")
        spec = ITEM_CATALOG.get(code)
        sr = score_map.get(code)
        pts = sr.effective_points if sr else (spec.points if spec else 0)
        cls = spec.verification_class if spec else "-"
        pg = int(c.get("evidence_page") or 1)
        lines.append(f"| `{code}` | {cls} | {pts} | Hal. {pg} |")
    lines.extend([
        f"| **Total (setelah cap 20)** | | **{calc.capped_total}** | (raw: {calc.raw_total}) |",
        "",
        "## 1. Blok `claims.json`",
        "",
        "```json",
        _wrap_json_lines(claims_payload),
        "```",
        "",
        "## 10. Penutup & Kontak",
        "",
        f"- **AI Wajib:** {', '.join(claims_payload.get('ai_used') or [DEFAULT_AI_USED_ENTRY])}",
        f"- **Kontak Tim:** {team} | {contact}",
        "",
    ])
    return _sanitize_plain("\n".join(lines))
