"""Legal Multi-Rail Abuse Takedown Kit, Ticket Ledger & Passive Effect Verification (ACT_*).

Strict Safety & Compliance Rules:
- 100% passive lookup & report drafting only; zero automated spam or offensive probing.
- NEVER fabricate ticket IDs (`ref_id`), aduan numbers, screenshots, or takedown statuses.
- Submit-v1-First Timing Rule (CISO/CLO Hardening Addendum #2):
  Always submit `dossier.pdf` (v1) + `claims.json` while the target is still HTTP 200 OK
  so panitia Protocol #1 captures the live baseline, THEN dispatch multi-rail abuse reports
  and attach real `ref_id` values via Free Update #1..#5 (max 5 updates, never deleting
  prior evidence per Handbook Section 5.3 & 9.2 #13).
- Zero em-dash characters anywhere in generated templates, manifests, or code.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
import tempfile
import warnings
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import dns.exception
import dns.resolver
import httpx

from r303.hackathon303.dossier_builder import (
    DossierBuildResult,
    build_dossier,
    calculate_submission_score,
    capture_evidence_screenshot,
    prepare_evidence_image_from_file,
    validate_submission,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    _create_passive_client,
    _lookup_domain_rdap_whois,
    _lookup_ip_rdap_asn,
    format_wib_human,
    now_wib_iso,
)
from r303.lexicon import detect_block_or_parked
from r303.normalize import registrable_domain
from r303.ssrf import SSRFBlockedError, safe_sync_get
from r303.trustpositif import TrustPositifCache

MAX_FREE_UPDATES = 5

VALID_RAILS: tuple[str, ...] = (
    "origin_hosting",
    "registrar",
    "cloudflare",
    "ad_network",
    "komdigi_trustpositif",
)

SUBMIT_V1_FIRST_ADVISORY = (
    "SUBMIT-V1-FIRST TIMING RULE: Submit dossier v1 + claims.json to the hackathon portal "
    "WHILE target still returns HTTP 200 OK so panitia Protocol #1 captures the live baseline. "
    "Only AFTER v1 is submitted, dispatch multi-rail abuse reports and attach real ref_id "
    "values via Free Update #1..#5 (Handbook Section 5.3 & 7.1)."
)

_FORBIDDEN_PLACEHOLDER_IDS: frozenset[str] = frozenset({
    "",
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


def validate_real_ref_id(ref_id: str) -> str:
    """Validate that a supplied `ref_id` is a non-empty, non-placeholder real ticket/aduan ID."""
    cleaned = str(ref_id or "").strip()
    if len(cleaned) < 3 or cleaned.upper() in _FORBIDDEN_PLACEHOLDER_IDS:
        raise ValueError(
            f"Refusing invalid/placeholder ref_id {ref_id!r}. Only real abuse-desk ticket or aduan numbers are permitted."
        )
    return cleaned


@dataclass(slots=True)
class AbuseContact:
    rail: str
    provider_name: str
    contact_email: str = ""
    portal_url: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AbuseKitBundle:
    seed_domain: str
    v1_submitted: bool
    ready_to_send_immediately: bool
    timing_advisory: str
    contacts: list[AbuseContact]
    draft_files: dict[str, str]
    manifest_path: str
    generated_at_wib: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_domain": self.seed_domain,
            "v1_submitted": self.v1_submitted,
            "ready_to_send_immediately": self.ready_to_send_immediately,
            "timing_advisory": self.timing_advisory,
            "contacts": [c.to_dict() for c in self.contacts],
            "draft_files": dict(self.draft_files),
            "manifest_path": self.manifest_path,
            "generated_at_wib": self.generated_at_wib,
        }


def _lookup_abuse_whois_sync(target: str, *, timeout_sec: float = 10.0) -> dict[str, str]:
    """Optional passive lookup via abuse_whois with safe fallback if unavailable or failing."""
    clean = str(target or "").strip()
    if not clean:
        return {}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            import abuse_whois  # type: ignore

        async def _query() -> Any:
            return await asyncio.wait_for(abuse_whois.get_abuse_contacts(clean), timeout=timeout_sec)

        try:
            asyncio.get_running_loop()
            with ThreadPoolExecutor(max_workers=1) as pool:
                contacts = pool.submit(lambda: asyncio.run(_query())).result(timeout=timeout_sec + 1.0)
        except RuntimeError:
            contacts = asyncio.run(_query())
    except Exception:
        return {}

    out: dict[str, str] = {}
    if contacts is None:
        return out
    reg = getattr(contacts, "registrar", None)
    if reg is not None:
        if getattr(reg, "provider", None):
            out["registrar_provider"] = str(reg.provider).strip()
        if getattr(reg, "address", None):
            out["registrar_contact"] = str(reg.address).strip()
            out["registrar_type"] = str(getattr(reg, "type", "email") or "email")
    host = getattr(contacts, "hosting_provider", None) or getattr(contacts, "shared_hosting_provider", None)
    if host is not None:
        if getattr(host, "provider", None):
            out["hosting_provider"] = str(host.provider).strip()
        if getattr(host, "address", None):
            out["hosting_contact"] = str(host.address).strip()
            out["hosting_type"] = str(getattr(host, "type", "email") or "email")
    return out


def lookup_abuse_contacts(
    bundle: EvidenceBundle,
    *,
    client: httpx.Client | None = None,
    rdap_domain_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
    ip_asn_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
    abuse_whois_fn: Callable[[str], dict[str, str]] | None = None,
) -> list[AbuseContact]:
    """Passively look up official abuse contacts across all 5 takedown rails."""
    owns_client = client is None
    http_client = client or _create_passive_client(timeout=8.0)
    contacts: list[AbuseContact] = []
    try:
        whois_info = dict(bundle.whois_info or {})
        if not whois_info.get("abuse_email") and not whois_info.get("registrar"):
            whois_info = (rdap_domain_fn or _lookup_domain_rdap_whois)(http_client, bundle.seed_domain)

        origin_attr = dict(bundle.origin_attribution or {})
        origin_ip = str(origin_attr.get("primary_origin_ip") or "").strip()
        origin_org = str(origin_attr.get("primary_origin_org") or "").strip()
        origin_email = ""
        cands = origin_attr.get("origin_candidates") or []
        if cands and isinstance(cands[0], dict):
            ems = cands[0].get("abuse_emails") or []
            if ems:
                origin_email = str(ems[0])
        if origin_ip and not origin_email:
            ip_meta = (ip_asn_fn or _lookup_ip_rdap_asn)(http_client, origin_ip)
            origin_org = origin_org or str(ip_meta.get("org") or "")
            if ip_meta.get("abuse_emails"):
                origin_email = str(ip_meta["abuse_emails"][0])

        # Optional abuse_whois enrichment when live (or explicitly injected), falling back safely to RDAP/WHOIS.
        use_abuse_whois = abuse_whois_fn is not None or (rdap_domain_fn is None and ip_asn_fn is None)
        if use_abuse_whois and (not whois_info.get("abuse_email") or (origin_ip and not origin_email)):
            aw_fn = abuse_whois_fn or _lookup_abuse_whois_sync
            aw_dom = aw_fn(bundle.seed_domain) or {}
            if aw_dom:
                if not whois_info.get("registrar") and aw_dom.get("registrar_provider"):
                    whois_info["registrar"] = aw_dom["registrar_provider"]
                if not whois_info.get("abuse_email") and aw_dom.get("registrar_contact"):
                    whois_info["abuse_email"] = aw_dom["registrar_contact"]
                    whois_info["source"] = f"{whois_info.get('source') or 'RDAP/WHOIS'} + abuse_whois"
                if not origin_org and aw_dom.get("hosting_provider"):
                    origin_org = aw_dom["hosting_provider"]
                if not origin_email and aw_dom.get("hosting_contact"):
                    origin_email = aw_dom["hosting_contact"]
            if origin_ip and not origin_email:
                aw_ip = aw_fn(origin_ip) or {}
                if aw_ip:
                    if not origin_org and aw_ip.get("hosting_provider"):
                        origin_org = aw_ip["hosting_provider"]
                    if not origin_email and aw_ip.get("hosting_contact"):
                        origin_email = aw_ip["hosting_contact"]

        # 1. Origin Hosting
        contacts.append(AbuseContact(
            rail="origin_hosting",
            provider_name=origin_org or str((bundle.asn_info or {}).get("org") or "Origin Hosting Provider"),
            contact_email=origin_email,
            portal_url="",
            notes=(
                f"Origin IP: {origin_ip} ({origin_attr.get('primary_origin_asn', '')})"
                if origin_ip
                else "Origin IP belum terekspos secara pasif (cek MX/SPF/urlscan); gunakan abuse email ASN/hosting bila tersedia."
            ),
        ))

        # 2. Registrar
        contacts.append(AbuseContact(
            rail="registrar",
            provider_name=str(whois_info.get("registrar") or "Domain Registrar"),
            contact_email=str(whois_info.get("abuse_email") or ""),
            portal_url="",
            notes=f"Registrar lookup via {whois_info.get('source') or 'RDAP/WHOIS'}",
        ))

        # 3. Cloudflare / CDN
        cdn_name = str((bundle.fingerprint or {}).get("cdn") or "")
        contacts.append(AbuseContact(
            rail="cloudflare",
            provider_name="Cloudflare Trust & Safety" if "cloudflare" in cdn_name.lower() or origin_attr.get("behind_cdn") else (cdn_name or "CDN Abuse Portal"),
            contact_email="abusereply@cloudflare.com" if "cloudflare" in cdn_name.lower() else "",
            portal_url="https://abuse.cloudflare.com/",
            notes="Gunakan form resmi Cloudflare Abuse untuk melaporkan situs ilegal dibalik proxy CDN.",
        ))

        # 4. Ad Network / Play Store / Safe Browsing
        ads = bundle.ads_trackers or {}
        ad_notes: list[str] = []
        if ads.get("adsense_ids"):
            ad_notes.append(f"AdSense: {', '.join(ads['adsense_ids'])}")
        if ads.get("meta_pixel_ids"):
            ad_notes.append(f"Meta Pixel: {', '.join(ads['meta_pixel_ids'])}")
        if ads.get("play_store_ids"):
            ad_notes.append(f"Play Store: {', '.join(ads['play_store_ids'])}")
        contacts.append(AbuseContact(
            rail="ad_network",
            provider_name="Google AdSense / Safe Browsing / Meta Ads / Play Store",
            contact_email="",
            portal_url="https://safebrowsing.google.com/safebrowsing/report_phish/ | https://support.google.com/adsense/troubleshooter/1190500",
            notes="; ".join(ad_notes) or "Pelaporan iklan berbayar, AdSense, Safe Browsing, dan listing aplikasi.",
        ))

        # 5. Komdigi Aduan Konten / TrustPositif
        contacts.append(AbuseContact(
            rail="komdigi_trustpositif",
            provider_name="Kementerian Komunikasi dan Digital (Komdigi) - Aduan Konten / TrustPositif",
            contact_email="aduankonten@komdigi.go.id",
            portal_url="https://aduankonten.id/ | https://trustpositif.komdigi.go.id/",
            notes="Pelaporan resmi konten perjudian online / penipuan digital ke otoritas Indonesia.",
        ))
    finally:
        if owns_client:
            http_client.close()
    return contacts


def _format_rail_draft(
    rail: str,
    contact: AbuseContact,
    bundle: EvidenceBundle,
    *,
    v1_submitted: bool,
    reporter_team: str,
    reporter_contact: str,
) -> str:
    """Render a clean factual abuse report draft for one rail (zero em-dash, zero fabricated IDs)."""
    timing_banner = (
        "[V1 BASELINE LOCKED - READY TO DISPATCH]\n"
        "Status: Dossier v1 sudah dikirim saat target aktif. Kirim laporan ini lalu catat ref_id asli ke Free Update #1."
        if v1_submitted
        else "[HOLD DISPATCH - SUBMIT-V1-FIRST RULE]\n"
        "PERINGATAN: JANGAN kirim laporan takedown ini sebelum dossier v1 disubmit ke portal lomba saat target masih HTTP 200 OK!\n"
        + SUBMIT_V1_FIRST_ADVISORY
    )

    cluster_domains = [bundle.seed_domain] + [
        str(m.get("domain"))
        for m in (bundle.cluster_domains or [])
        if m.get("domain") and m.get("domain") != bundle.seed_domain
    ]
    pay = bundle.payment_evidence or {}
    pay_lines: list[str] = []
    for b in (pay.get("banks") or [])[:5]:
        pay_lines.append(f"- Bank {b.get('bank', '')}: {b.get('account_number', '')} a/n {b.get('account_name', '-')}")
    for ew in (pay.get("ewallets") or [])[:5]:
        pay_lines.append(f"- E-Wallet {ew.get('provider', '')}: {ew.get('account_id', '')} a/n {ew.get('account_name', '-')}")
    for qr in (pay.get("qris") or [])[:3]:
        pay_lines.append(f"- QRIS NMID: {qr.get('nmid', '')} ({qr.get('merchant_name', '-')})")
    for va in (pay.get("virtual_accounts") or [])[:3]:
        pay_lines.append(f"- Virtual Account: {va.get('va_number', '')} (Prefix {va.get('prefix', '')}, {va.get('bank_hint', '')})")

    kw = bundle.keyword_evidence or {}
    ads = bundle.ads_trackers or {}
    origin = bundle.origin_attribution or {}

    lines = [
        timing_banner,
        "",
        "=" * 72,
        f"ABUSE REPORT DRAFT - RAIL: {rail.upper()}",
        f"Recipient : {contact.provider_name}",
        f"Email     : {contact.contact_email or '(gunakan portal resmi)'}",
        f"Portal    : {contact.portal_url or '(via email abuse)'}",
        "=" * 72,
        "",
        f"Subject: [Abuse Report] Illegal Online Gambling / Fraud Infrastructure: {bundle.seed_domain}",
        "",
        "Dear Trust & Safety / Abuse Team,",
        "",
        f"We are reporting an active illegal online gambling / cyber-fraud operation hosted or routed via your infrastructure:",
        f"- Primary Seed Domain : {bundle.seed_domain}",
        f"- Category            : {bundle.category_claim}",
        f"- Observed Active At  : {format_wib_human(bundle.captured_at_wib)} ({bundle.captured_at_wib})",
        f"- HTTP Status / Final : {bundle.http_status or 'N/A'} | {bundle.final_url or ('https://' + bundle.seed_domain + '/')}",
        f"- Public DNS A        : {', '.join((bundle.dns_records or {}).get('A') or ['-'])}",
        f"- Public DNS NS       : {', '.join((bundle.dns_records or {}).get('NS') or ['-'])}",
        f"- Passive Origin IP   : {origin.get('primary_origin_ip') or 'Behind CDN'} ({origin.get('primary_origin_asn', '')} {origin.get('primary_origin_org', '')})",
        f"- Archive Permalink   : {bundle.archive_permalink or 'Pending / Local raw SHA-256 archived'}",
        f"- Raw HTML SHA-256    : {bundle.raw_html_sha256 or '-'}",
        "",
        "Correlated Cluster / Mirror Domains (Passive Multi-Signal):",
    ]
    for dom in cluster_domains[:15]:
        lines.append(f"- {dom}")

    lines.extend([
        "",
        "Observed Illegal Content & Gambling Markers:",
        f"- Matched Terms : {', '.join(kw.get('matched_terms') or ['-'])}",
        f"- Promo Quotes  : {', '.join(kw.get('promo_quotes') or ['-'])}",
        "",
        "Publicly Displayed Payment Instruments (/deposit):",
    ])
    lines.extend(pay_lines or ["- None observed without authentication"])

    if rail == "ad_network":
        lines.extend([
            "",
            "Advertising, Tracker & App Indicators:",
            f"- AdSense IDs   : {', '.join(ads.get('adsense_ids') or ['-'])}",
            f"- Meta Pixels   : {', '.join(ads.get('meta_pixel_ids') or ['-'])}",
            f"- GA / GTM IDs  : {', '.join((ads.get('ga_ids') or []) + (ads.get('gtm_ids') or [])) or '-'}",
            f"- Play Store ID : {', '.join(ads.get('play_store_ids') or ['-'])}",
            f"- APK Links     : {', '.join(ads.get('apk_links') or ['-'])}",
        ])

    lines.extend([
        "",
        "Please investigate and suspend the violating domain/service/account in accordance with your Acceptable Use Policy and applicable Indonesian law (UU ITE / Komdigi regulations).",
        "",
        "Regards,",
        f"{reporter_team} ({reporter_contact})",
        "",
    ])
    return "\n".join(lines).replace("\u2014", "-")


def generate_abuse_kit(
    bundle: EvidenceBundle,
    out_dir: Path,
    *,
    v1_submitted: bool = False,
    reporter_team: str = "Tim R303",
    reporter_contact: str = "ketua@example.com",
    client: httpx.Client | None = None,
    rdap_domain_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
    ip_asn_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
) -> AbuseKitBundle:
    """Generate multi-rail abuse report drafts and manifest with Submit-v1-First enforcement."""
    kit_dir = Path(out_dir) / "abuse_kit"
    kit_dir.mkdir(parents=True, exist_ok=True)
    contacts = lookup_abuse_contacts(
        bundle,
        client=client,
        rdap_domain_fn=rdap_domain_fn,
        ip_asn_fn=ip_asn_fn,
    )

    draft_files: dict[str, str] = {}
    for contact in contacts:
        draft_text = _format_rail_draft(
            contact.rail,
            contact,
            bundle,
            v1_submitted=v1_submitted,
            reporter_team=reporter_team,
            reporter_contact=reporter_contact,
        )
        draft_path = kit_dir / f"report_{contact.rail}.txt"
        _atomic_write_text(draft_path, draft_text)
        draft_files[contact.rail] = str(draft_path)

    ts_wib = now_wib_iso()
    manifest_path = kit_dir / "abuse_kit_manifest.json"
    kit_bundle = AbuseKitBundle(
        seed_domain=bundle.seed_domain,
        v1_submitted=v1_submitted,
        ready_to_send_immediately=bool(v1_submitted),
        timing_advisory=SUBMIT_V1_FIRST_ADVISORY,
        contacts=contacts,
        draft_files=draft_files,
        manifest_path=str(manifest_path),
        generated_at_wib=ts_wib,
    )
    _atomic_write_text(manifest_path, json.dumps(kit_bundle.to_dict(), indent=2, ensure_ascii=False) + "\n")
    return kit_bundle


class AbuseTracker:
    """Local JSON ledger managing real abuse tickets and up to 5 Free Evidence Updates."""

    def __init__(self, ledger_path: Path) -> None:
        self.ledger_path = Path(ledger_path)
        self.data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if self.ledger_path.is_file():
            # utf-8-sig tolerates a BOM. Operators edit these ledgers by hand and
            # Windows editors (Notepad, PowerShell Out-File) write one by default;
            # a BOM must never take down the takedown pipeline.
            try:
                return json.loads(self.ledger_path.read_text(encoding="utf-8-sig"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Corrupt abuse ledger at {self.ledger_path}: {exc}") from exc
        return {
            "seed_domain": "",
            "submission_id": "",
            "v1_submitted": False,
            "v1_submitted_at_wib": "",
            "free_updates_used": 0,
            "max_free_updates": MAX_FREE_UPDATES,
            "tickets": [],
            "effect_checks": [],
            "update_history": [],
        }

    def save(self) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(self.ledger_path, json.dumps(self.data, indent=2, ensure_ascii=False) + "\n")

    def mark_v1_submitted(self, *, seed_domain: str = "", submission_id: str = "", submitted_at_wib: str = "") -> None:
        """Record that v1 baseline submission succeeded while target was live."""
        if seed_domain:
            self.data["seed_domain"] = seed_domain
        if submission_id:
            self.data["submission_id"] = submission_id
        self.data["v1_submitted"] = True
        self.data["v1_submitted_at_wib"] = submitted_at_wib or now_wib_iso()
        self.save()

    def record_ticket(
        self,
        *,
        rail: str,
        target: str,
        ref_id: str,
        submitted_at_wib: str = "",
        confirmation_screenshot: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        """Store one real submitted ticket/aduan number (never fabricated)."""
        if rail not in VALID_RAILS:
            raise ValueError(f"Unsupported rail {rail!r}; expected one of {VALID_RAILS}")
        clean_ref = validate_real_ref_id(ref_id)
        ts = submitted_at_wib or now_wib_iso()

        tickets: list[dict[str, Any]] = self.data.setdefault("tickets", [])
        existing = next((t for t in tickets if t.get("ref_id") == clean_ref and t.get("rail") == rail), None)
        if existing is not None:
            if confirmation_screenshot:
                existing["confirmation_screenshot"] = confirmation_screenshot
            if notes:
                existing["notes"] = notes
            self.save()
            return existing

        entry = {
            "rail": rail,
            "target": str(target or "").strip() or rail,
            "ref_id": clean_ref,
            "submitted_at_wib": ts,
            "confirmation_screenshot": confirmation_screenshot,
            "ack_received": False,
            "ack_at_wib": "",
            "ack_summary": "",
            "status": f"Terkirim {format_wib_human(ts)}",
            "notes": notes,
        }
        tickets.append(entry)
        self.save()
        return entry

    def record_ack(self, ref_id: str, ack_summary: str, *, ack_at_wib: str = "") -> dict[str, Any]:
        """Record an official abuse-desk reply for an existing real ticket (ACT_ACK)."""
        clean_ref = validate_real_ref_id(ref_id)
        tickets: list[dict[str, Any]] = self.data.get("tickets") or []
        for t in tickets:
            if t.get("ref_id") == clean_ref:
                t["ack_received"] = True
                t["ack_at_wib"] = ack_at_wib or now_wib_iso()
                t["ack_summary"] = ack_summary
                t["status"] = f"Dibalas resmi ({format_wib_human(t['ack_at_wib'])})"
                self.save()
                return t
        raise KeyError(f"Ticket ref_id {clean_ref!r} not found in ledger")

    def derive_act_claims(self, effect_result: "EffectCheckResult | None" = None, extra_act_codes: list[str] | None = None) -> list[dict[str, Any]]:
        """Derive non-fabricated ACT_* claim entries from recorded real tickets and verified effects."""
        tickets: list[dict[str, Any]] = self.data.get("tickets") or []
        claims: list[dict[str, Any]] = []
        seen: set[str] = set()

        non_komdigi = [t for t in tickets if t.get("rail") != "komdigi_trustpositif"]
        komdigi = [t for t in tickets if t.get("rail") == "komdigi_trustpositif"]
        acked = [t for t in tickets if t.get("ack_received")]
        distinct_rails = {t.get("rail") for t in tickets if t.get("rail")}

        if non_komdigi:
            claims.append({"item_code": "ACT_TICKET", "ref_id": non_komdigi[0]["ref_id"]})
            seen.add("ACT_TICKET")
        if komdigi:
            claims.append({"item_code": "ACT_ADUAN", "ref_id": komdigi[0]["ref_id"]})
            seen.add("ACT_ADUAN")
        if acked:
            claims.append({"item_code": "ACT_ACK", "ref_id": acked[0]["ref_id"]})
            seen.add("ACT_ACK")
        if len(distinct_rails) >= 2:
            claims.append({"item_code": "ACT_MULTIRAIL"})
            seen.add("ACT_MULTIRAIL")

        if effect_result is not None:
            for code in effect_result.recommended_act_claims:
                if code not in seen:
                    claims.append({"item_code": code})
                    seen.add(code)

        for code in extra_act_codes or []:
            if code.startswith("ACT_") and code not in seen:
                claims.append({"item_code": code})
                seen.add(code)
        return claims

    def apply_free_update(
        self,
        bundle: EvidenceBundle,
        out_dir: Path,
        *,
        submission_id: str,
        team: str,
        contact: str,
        existing_claims: list[str] | None = None,
        effect_result: "EffectCheckResult | None" = None,
        extra_act_codes: list[str] | None = None,
        summary_text: str = "",
    ) -> DossierBuildResult:
        """Merge newly obtained ACT_* evidence without deleting prior claims, enforce <=5 Free Updates, and rebuild 2-pass PDF."""
        used = int(self.data.get("free_updates_used") or 0)
        if used >= MAX_FREE_UPDATES:
            raise ValueError(f"Free evidence update limit reached ({used}/{MAX_FREE_UPDATES} per Handbook 5.3)")

        tickets = self.data.get("tickets") or []
        if not tickets and effect_result is None and not extra_act_codes:
            raise ValueError("Cannot apply free update with zero real tickets or verified effect changes")

        # Never delete prior evidence per Handbook 9.2 #13: merge into bundle.abuse_actions
        existing_actions = list(bundle.abuse_actions or [])
        existing_keys = {(a.get("rail"), a.get("ref_id")) for a in existing_actions}
        for t in tickets:
            key = (t.get("rail"), t.get("ref_id"))
            if key not in existing_keys:
                existing_actions.append(dict(t))
                existing_keys.add(key)
            else:
                for idx, item in enumerate(existing_actions):
                    if (item.get("rail"), item.get("ref_id")) == key:
                        existing_actions[idx] = dict(t)
        bundle.abuse_actions = existing_actions

        base_claims = list(dict.fromkeys([*(existing_claims or []), *(bundle.suggested_claims or [])]))
        act_entries = self.derive_act_claims(effect_result=effect_result, extra_act_codes=extra_act_codes)

        res = build_dossier(
            bundle,
            out_dir,
            submission_id=submission_id,
            team=team,
            contact=contact,
            claim_codes=base_claims,
            extra_claim_entries=act_entries,
            summary_text=summary_text,
        )

        self.data["free_updates_used"] = used + 1
        self.data.setdefault("update_history", []).append({
            "update_number": used + 1,
            "updated_at_wib": now_wib_iso(),
            "act_claims": [c["item_code"] for c in act_entries],
            "capped_score": res.score.capped_total,
            "pdf_path": res.pdf_path,
        })
        self.save()
        return res


@dataclass(slots=True)
class EffectCheckResult:
    domain: str
    checked_at_wib: str
    baseline_dns_a: list[str]
    current_dns_a: list[str]
    dns_nxdomain: bool
    baseline_http_status: int | None
    current_http_status: int | None
    http_5xx_detected: bool
    block_id_detected: bool
    block_reason: str
    recommended_act_claims: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_takedown_effect(
    baseline: BaselineSnapshot,
    *,
    client: httpx.Client | None = None,
    dns_query_fn: Callable[[str], tuple[list[str], bool]] | None = None,
    trustpositif_cache: TrustPositifCache | None = None,
) -> EffectCheckResult:
    """Passively compare current DNS + HTTP + Indonesian block status against submit-time BaselineSnapshot."""
    domain = baseline.domain

    def _default_dns_check(dom: str) -> tuple[list[str], bool]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        try:
            ans = resolver.resolve(dom, "A")
            return [str(r) for r in ans], False
        except dns.resolver.NXDOMAIN:
            return [], True
        except dns.resolver.NoAnswer:
            return [], False
        except dns.exception.DNSException:
            return [], False

    current_a, is_nxdomain = (dns_query_fn or _default_dns_check)(domain)

    owns_client = client is None
    http_client = client or _create_passive_client(timeout=10.0)
    curr_status: int | None = None
    final_u = ""
    title = ""
    body_head = ""
    http_5xx = False
    try:
        if not is_nxdomain:
            try:
                resp = safe_sync_get(http_client, f"https://{domain}/", max_redirects=5, timeout=10.0)
                curr_status = resp.status_code
                final_u = str(resp.url)
                body_head = (resp.text or "")[:8000]
                if 500 <= curr_status < 600:
                    http_5xx = True
            except SSRFBlockedError:
                pass
            except Exception:
                pass
    finally:
        if owns_client:
            http_client.close()

    block_reason = detect_block_or_parked(title=title, body=body_head, final_url=final_u) or ""
    tp_hit = False
    try:
        tp = trustpositif_cache or TrustPositifCache()
        tp_hit = tp.is_blocked(domain, registrable_domain(domain))
    except Exception:
        tp_hit = False

    block_id_detected = bool(
        (block_reason and ("BLOCK" in block_reason or "KOMDIGI" in block_reason or "ISP" in block_reason))
        or (tp_hit and not baseline.is_blocked_id)
    )
    if tp_hit and not block_reason:
        block_reason = "TrustPositif blocklist match"

    # Only recommend ACT_NXDOMAIN when domain previously resolved/was active and now returns NXDOMAIN or 5xx
    nx_or_5xx = bool((is_nxdomain or http_5xx) and (baseline.dns_a or baseline.is_active))
    recommended: list[str] = []
    if nx_or_5xx:
        recommended.append("ACT_NXDOMAIN")
    if block_id_detected:
        recommended.append("ACT_BLOCK")

    return EffectCheckResult(
        domain=domain,
        checked_at_wib=now_wib_iso(),
        baseline_dns_a=list(baseline.dns_a),
        current_dns_a=current_a,
        dns_nxdomain=is_nxdomain,
        baseline_http_status=baseline.http_status,
        current_http_status=curr_status,
        http_5xx_detected=http_5xx,
        block_id_detected=block_id_detected,
        block_reason=block_reason,
        recommended_act_claims=recommended,
    )


def build_post_takedown_report(
    bundle_dir: Path | str,
    *,
    v1_submitted: bool = False,
    rail: str = "",
    ref_id: str = "",
    target: str = "",
    ack_summary: str = "",
    after_screenshot: Path | str | None = None,
    after_http_status: int | None = None,
    after_note: str = "",
    capture_live_after: bool = False,
    check_live_effect: bool = False,
    effect_result: EffectCheckResult | None = None,
    submission_id: str = "",
    team: str = "",
    contact: str = "",
    headless: bool | None = None,
    enqueue: bool = True,
    force_enqueue: bool = False,
    outbox_root: Path | str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build a post-takedown v2 update dossier with Before vs After verification, strictly gated by v1_submitted=True."""
    bdir = Path(bundle_dir)
    if not bdir.is_dir():
        raise FileNotFoundError(f"Submission bundle directory not found: {bdir}")

    tracker = AbuseTracker(bdir / "abuse_ledger.json")
    if not v1_submitted:
        raise ValueError(
            "SUBMIT_V1_FIRST_VIOLATION: Post-takedown report and AFTER screenshot require v1_submitted=True. "
            + SUBMIT_V1_FIRST_ADVISORY
        )

    ev_path = bdir / "evidence.json"
    if not ev_path.is_file():
        raise FileNotFoundError(f"evidence.json not found in {bdir}")
    bundle = EvidenceBundle.from_dict(json.loads(ev_path.read_text(encoding="utf-8")))

    claims_path = bdir / "claims.json"
    old_claims_obj: dict[str, Any] = {}
    if claims_path.is_file():
        old_claims_obj = json.loads(claims_path.read_text(encoding="utf-8"))

    # Preserve exact seed_domain and previous claims/score
    locked_seed = str(old_claims_obj.get("seed_domain") or bundle.seed_domain).strip().lower()
    if locked_seed and locked_seed != bundle.seed_domain:
        raise ValueError(f"seed_domain mismatch between claims.json ({locked_seed}) and evidence.json ({bundle.seed_domain})")
    existing_claim_entries = list(old_claims_obj.get("claims") or [])
    existing_codes = [str(c.get("item_code") or "") for c in existing_claim_entries if isinstance(c, dict) and c.get("item_code")]
    prev_score = calculate_submission_score(existing_claim_entries).capped_total if existing_claim_entries else 0

    eff_sub_id = str(submission_id or old_claims_obj.get("submission_id") or tracker.data.get("submission_id") or "SUB-000001")
    eff_team = str(team or old_claims_obj.get("team") or os.getenv("H303_TEAM_NAME", "Tim R303") or "Tim R303")
    eff_contact = str(contact or old_claims_obj.get("contact") or os.getenv("H303_CONTACT_EMAIL", "ketua@example.com") or "ketua@example.com")

    tracker.mark_v1_submitted(seed_domain=bundle.seed_domain, submission_id=eff_sub_id)

    # Ensure BEFORE evidence metadata is populated from baseline / existing v1 screenshot
    if not bundle.before_evidence:
        first_shot = (bundle.screenshots or [{}])[0] if bundle.screenshots else {}
        base = bundle.baseline
        bundle.before_evidence = {
            "url": str(first_shot.get("url") or bundle.final_url or f"https://{bundle.seed_domain}/"),
            "label": str(first_shot.get("label") or "BEFORE | Live HTTP 200 OK Baseline"),
            "raw_path": str(first_shot.get("raw_path") or ""),
            "bannered_path": str(first_shot.get("bannered_path") or ""),
            "http_status": base.http_status if base and base.http_status is not None else (bundle.http_status or 200),
            "captured_at_wib": str(first_shot.get("captured_at_wib") or (base.captured_at_wib if base else bundle.captured_at_wib)),
            "note": "Captured while target returned HTTP 200 OK prior to legal takedown (Submit-v1-First).",
        }

    # Record optional real abuse ticket / aduan ref_id (never fabricated)
    if ref_id:
        eff_rail = rail.strip() or "komdigi_trustpositif"
        tracker.record_ticket(
            rail=eff_rail,
            target=target or eff_rail,
            ref_id=ref_id,
            confirmation_screenshot=str(after_screenshot or ""),
        )
        if ack_summary:
            tracker.record_ack(ref_id, ack_summary)

    # Passive post-takedown effect check if requested (never runs live network in dry_run)
    eff_result = effect_result
    if eff_result is None and check_live_effect and not dry_run:
        baseline = bundle.baseline or BaselineSnapshot(domain=bundle.seed_domain, http_status=bundle.http_status, is_active=True)
        eff_result = check_takedown_effect(baseline)
        tracker.data.setdefault("effect_checks", []).append(eff_result.to_dict())
        tracker.save()

    # Attach or capture AFTER takedown screenshot
    shot_dir = bdir / "screenshots"
    target_url = bundle.final_url or f"https://{bundle.seed_domain}/"
    after_status = after_http_status
    if after_status is None and eff_result is not None:
        after_status = eff_result.current_http_status

    after_cap_dict: dict[str, Any] = {}
    if after_screenshot is not None and str(after_screenshot).strip():
        cap = prepare_evidence_image_from_file(
            after_screenshot,
            shot_dir,
            filename_stem="after_takedown",
            url=target_url,
            http_status=after_status,
            label="AFTER | Post-Takedown Verification",
        )
        after_cap_dict = cap.to_dict()
    elif capture_live_after and not dry_run:
        try:
            cap = capture_evidence_screenshot(
                target_url,
                shot_dir,
                filename_stem="after_takedown",
                label="AFTER | Post-Takedown Verification",
                headless=headless,
            )
            after_cap_dict = cap.to_dict()
            if after_status is None:
                after_status = cap.http_status
        except Exception:
            after_cap_dict = {}

    bundle.after_evidence = {
        "url": target_url,
        "label": after_cap_dict.get("label") or "AFTER | Post-Takedown Verification",
        "raw_path": after_cap_dict.get("raw_path") or "",
        "bannered_path": after_cap_dict.get("bannered_path") or "",
        "raw_sha256": after_cap_dict.get("raw_sha256") or "",
        "http_status": after_status,
        "dns_nxdomain": bool(eff_result.dns_nxdomain) if eff_result is not None else False,
        "dns_a": list(eff_result.current_dns_a) if eff_result is not None else [],
        "block_id_detected": bool(eff_result.block_id_detected) if eff_result is not None else False,
        "block_reason": eff_result.block_reason if eff_result is not None else "",
        "captured_at_wib": after_cap_dict.get("captured_at_wib") or now_wib_iso(),
        "note": after_note or (
            f"Post-takedown verification with {len(tracker.data.get('tickets') or [])} recorded legal abuse ticket(s)."
        ),
    }

    # Rebuild dossier via Free Update (<= 5 cap), preserving exact seed_domain and all prior evidence
    build_res = tracker.apply_free_update(
        bundle,
        bdir,
        submission_id=eff_sub_id,
        team=eff_team,
        contact=eff_contact,
        existing_claims=existing_codes,
        effect_result=eff_result,
    )
    _atomic_write_text(ev_path, json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False) + "\n")

    val = validate_submission(Path(build_res.claims_path), Path(build_res.pdf_path))
    new_score = build_res.score.capped_total
    new_codes = {str(c.get("item_code") or "") for c in (build_res.claims_payload.get("claims") or [])}
    old_codes_set = set(existing_codes)
    added_act_claims = sorted(c for c in (new_codes - old_codes_set) if c.startswith("ACT_"))
    score_improved = new_score > prev_score

    enqueued_entry: dict[str, Any] | None = None
    enqueue_reason = ""
    if enqueue:
        if not val.valid:
            enqueue_reason = f"VALIDATION_FAILED:{len(val.errors)}"
        elif not score_improved and not added_act_claims and not force_enqueue:
            enqueue_reason = f"NO_SCORE_IMPROVEMENT:{prev_score}->{new_score}"
        else:
            from r303.hackathon303.orca_submitter import DEFAULT_OUTBOX_ROOT, OutboxError, enqueue_bundle

            resolved_outbox = Path(outbox_root) if outbox_root is not None else DEFAULT_OUTBOX_ROOT
            try:
                enqueued_entry = enqueue_bundle(
                    bdir,
                    outbox_root=resolved_outbox,
                    mode="update",
                    require_valid=True,
                    cluster_id=bundle.cluster_id,
                )
                enqueue_reason = "ENQUEUED_UPDATE"
            except OutboxError as exc:
                enqueue_reason = f"OUTBOX_REJECTED:{exc}"
    else:
        enqueue_reason = "ENQUEUE_DISABLED"

    return {
        "seed_domain": bundle.seed_domain,
        "submission_id": eff_sub_id,
        "v1_submitted": True,
        "free_updates_used": int(tracker.data.get("free_updates_used") or 0),
        "max_free_updates": MAX_FREE_UPDATES,
        "previous_score_capped": prev_score,
        "new_score_capped": new_score,
        "score_improved": score_improved,
        "added_act_claims": added_act_claims,
        "pdf_path": build_res.pdf_path,
        "claims_path": build_res.claims_path,
        "total_pages": build_res.total_pages,
        "valid": val.valid,
        "validation_errors": val.errors,
        "enqueued": enqueued_entry is not None,
        "enqueue_reason": enqueue_reason,
        "outbox_entry": enqueued_entry,
        "before_evidence": bundle.before_evidence,
        "after_evidence": bundle.after_evidence,
    }


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
