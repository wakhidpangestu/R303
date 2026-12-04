"""Hackathon 303 Independent Multi-Class Cluster Correlator and Ranker."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from r303.lexicon import SAFE_ROOT_DOMAINS
from r303.normalize import is_gov_edu_host
from r303.hackathon303.root_verifier import (
    EXCLUDED_SHARED_ROOTS,
    RootProbeResult,
    normalize_root_domain,
    select_primary_roots,
)

MAX_CLUSTER_SCORE = 20
TOP_FULL_WEIGHT_SLOTS = 4
HALF_WEIGHT_MAX_SLOT = 60
MAX_SHARED_CERT_SANS = 50
MAX_SHARED_FAVICON_SPREAD = 80

# Known generic CMS/server/CDN default favicon mmh3 hashes to ignore.
GENERIC_FAVICON_HASHES: frozenset[str] = frozenset({
    "",
    "0",
    "None",
    "null",
    "-1",
    "116323821",   # Apache default
    "-1293291408", # Nginx default
    "708578229",   # Generic empty
    "-1588080585", # Cloudflare error/challenge icon
})

# Cloudflare IPv4/IPv6 ranges (not origin leaks, must be excluded from shared Origin IP signals).
_CLOUDFLARE_CIDRS: tuple[ipaddress._BaseNetwork, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

_SHARED_CDN_CERT_SUFFIXES: tuple[str, ...] = (
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "cloudfront.net",
    "fastly.net",
    "ssl.fastly.net",
    "herokuapp.com",
    "cloudflaressl.com",
    "cloudflare.com",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "azurewebsites.net",
    "amazonaws.com",
    "github.io",
)

STRONG_SIGNAL_CLASSES: frozenset[str] = frozenset({
    "content_tracker",
    "certificate",
    "apk",
    "mirror_graph",
})
WEAK_SIGNAL_CLASSES: frozenset[str] = frozenset({"infrastructure"})

ITEM_POINTS: dict[str, int] = {
    "EVID_BASIC": 1,
    "EVID_ACTIVE": 1,
    "EVID_KEYWORD": 1,
    "EVID_FINGERPRINT": 1,
    "LINK_ALT": 2,
    "KLASTER_SIG1": 1,
    "KLASTER_SIG2": 2,
    "KLASTER_3": 3,
    "KLASTER_10": 3,
    "KLASTER_DOSSIER": 3,
    "ADS_AUDIT": 3,
    "ADS_STORE": 3,
    "PAY_MAP": 4,
}


_OUTBOUND_FROM_RE = re.compile(r"(?:outbound_from|biolink_hub)=([^\s|]+)")


def is_cdn_or_shared_ip(ip_str: str) -> bool:
    """Return True if IP belongs to Cloudflare/shared CDN ranges or is invalid/non-public."""
    try:
        addr = ipaddress.ip_address(str(ip_str).strip("[]"))
    except ValueError:
        return True
    if not addr.is_global:
        return True
    return any(addr in net for net in _CLOUDFLARE_CIDRS)


def _is_shared_cdn_san(san_entry: str) -> bool:
    clean = str(san_entry or "").strip().lower().lstrip("*.").rstrip(".")
    if not clean or clean in EXCLUDED_SHARED_ROOTS or clean in SAFE_ROOT_DOMAINS:
        return True
    return any(clean == suf or clean.endswith("." + suf) for suf in _SHARED_CDN_CERT_SUFFIXES)


def _is_generic_ns_pair(ns_list: list[str]) -> bool:
    if not ns_list:
        return True
    low = [str(n).strip().lower().rstrip(".") for n in ns_list if str(n).strip()]
    if len(low) < 2:
        return True
    # Cloudflare generic nameservers are shared by millions of unrelated domains.
    if all(n.endswith(".ns.cloudflare.com") for n in low):
        return True
    return False


def _parse_list_field(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except json.JSONDecodeError:
                pass
        return [p.strip() for p in s.split(",") if p.strip()]
    return []


@dataclass(slots=True)
class CorrelatedCluster:
    cluster_id: str
    seed_domain: str | None
    submission_eligible: bool
    cluster_claim: list[str]
    domain_count: int
    strong_signal_classes: list[str]
    weak_supporting_classes: list[str]
    cluster_valid_multi_class: bool
    eligible_klaster_items: list[str]
    signals_by_class: dict[str, list[str]]
    projected_score: int
    rank: int = 0
    weight_multiplier: float = 1.0
    slot_tier: str = "TOP_4_FULL_WEIGHT"
    effective_weighted_score: float = 0.0
    live_200_count: int = 0
    raw_html_verified_count: int = 0
    klaster_10_eligible: bool = False
    seed_selection: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _merge_member_records(records: list[dict[str, Any] | RootProbeResult]) -> dict[str, dict[str, Any]]:
    """Collapse subdomains/URLs into canonical eTLD+1 root profiles, excluding safe/shared/gov roots."""
    roots: dict[str, dict[str, Any]] = {}

    for raw_rec in records:
        rec = raw_rec.to_dict() if isinstance(raw_rec, RootProbeResult) else dict(raw_rec)
        raw_target = str(
            rec.get("root_domain") or rec.get("host") or rec.get("canonical_key") or rec.get("raw_url") or ""
        )
        root = normalize_root_domain(raw_target)
        if not root:
            continue
        if root in SAFE_ROOT_DOMAINS or root in EXCLUDED_SHARED_ROOTS or is_gov_edu_host(root):
            continue

        entry = roots.setdefault(
            root,
            {
                "root_domain": root,
                "status": rec.get("status"),
                "verify_grade": rec.get("verify_grade"),
                "live_status": rec.get("live_status") if rec.get("live_status") is not None else rec.get("http_status"),
                "is_live_200": bool(rec.get("is_live_200") or rec.get("live_status") == 200 or rec.get("http_status") == 200),
                "raw_html_judol_verified": bool(rec.get("raw_html_judol_verified")),
                "is_parked": bool(rec.get("is_parked")),
                "title": str(rec.get("title") or ""),
                "heuristic_score": int(rec.get("heuristic_score") or 0),
                "favicon_hashes": set(),
                "tracker_ids": set(),
                "tls_sans": set(),
                "cert_fingerprints": set(),
                "apk_packages": set(),
                "apk_certs": set(),
                "mirror_links": set(),
                "redirect_targets": set(),
                "canonical_link_root": None,
                "final_canonical_root": None,
                "outbound_hubs": set(),
                "origin_ips": set(),
                "nameservers": set(),
                "asns": set(),
                "has_deposit_page": bool(rec.get("has_deposit_page")),
                "has_link_alternatif": bool(rec.get("has_link_alternatif")),
                "has_rtp_page": bool(rec.get("has_rtp_page")),
            },
        )

        # Preserve strongest status/grade if any row on this root is VERIFIED + BOUNTY_LOCKED_3X.
        st = str(rec.get("status") or "").upper()
        gr = str(rec.get("verify_grade") or "").upper()
        if st == "VERIFIED" and gr == "BOUNTY_LOCKED_3X":
            entry["status"] = "VERIFIED"
            entry["verify_grade"] = "BOUNTY_LOCKED_3X"
        elif st == "VERIFIED" and not entry.get("status"):
            entry["status"] = st
            entry["verify_grade"] = gr

        if rec.get("is_live_200") or rec.get("live_status") == 200 or rec.get("http_status") == 200:
            entry["is_live_200"] = True
            entry["live_status"] = 200
        if rec.get("raw_html_judol_verified"):
            entry["raw_html_judol_verified"] = True
        if not entry["title"] and rec.get("title"):
            entry["title"] = str(rec["title"])
        entry["heuristic_score"] = max(entry["heuristic_score"], int(rec.get("heuristic_score") or 0))
        entry["has_deposit_page"] = bool(entry["has_deposit_page"] or rec.get("has_deposit_page"))
        entry["has_link_alternatif"] = bool(entry["has_link_alternatif"] or rec.get("has_link_alternatif"))
        entry["has_rtp_page"] = bool(entry["has_rtp_page"] or rec.get("has_rtp_page"))

        # 1. content_tracker
        fhash = str(rec.get("favicon_mmh3") or rec.get("favicon_hash") or "").strip()
        if fhash and fhash not in GENERIC_FAVICON_HASHES:
            entry["favicon_hashes"].add(fhash)
        for tid in [*_parse_list_field(rec.get("tracker_ids")), *_parse_list_field(rec.get("livechat_ids"))]:
            entry["tracker_ids"].add(tid.upper() if tid.upper().startswith(("G-", "UA-", "GTM-")) else tid.lower())

        # 2. certificate (crt.sh / TLS SANs) - exclude shared Cloudflare Universal SSL / multi-tenant CDN certs
        sans_list = _parse_list_field(rec.get("tls_sans") or rec.get("tls_sans_json"))
        is_shared_cert = bool(rec.get("cert_is_shared_cdn")) or len(sans_list) > MAX_SHARED_CERT_SANS
        if not is_shared_cert:
            for san in sans_list:
                if _is_shared_cdn_san(san):
                    continue
                san_root = normalize_root_domain(san.lstrip("*."))
                if san_root and san_root not in EXCLUDED_SHARED_ROOTS and san_root not in SAFE_ROOT_DOMAINS:
                    entry["tls_sans"].add(san_root)
            cert_fp = str(rec.get("cert_fingerprint") or rec.get("cert_sha256") or "").strip().lower()
            if cert_fp:
                entry["cert_fingerprints"].add(cert_fp)

        # 3. apk
        for pkg in _parse_list_field(rec.get("apk_packages") or rec.get("apk_package")):
            if "." in pkg:
                entry["apk_packages"].add(pkg.lower())
        for apk_fp in _parse_list_field(rec.get("apk_cert_sha256")):
            entry["apk_certs"].add(apk_fp.lower())

        # 4. mirror_graph
        for m in _parse_list_field(rec.get("link_alternatif_targets") or rec.get("mirror_links")):
            mr = normalize_root_domain(m)
            if mr and mr != root and mr not in EXCLUDED_SHARED_ROOTS and mr not in SAFE_ROOT_DOMAINS:
                entry["mirror_links"].add(mr)
        fin_root = normalize_root_domain(str(rec.get("final_canonical_root") or rec.get("final_url") or ""))
        if fin_root and fin_root != root and fin_root not in EXCLUDED_SHARED_ROOTS and fin_root not in SAFE_ROOT_DOMAINS:
            entry["redirect_targets"].add(fin_root)
            entry["final_canonical_root"] = fin_root
        canon_root = normalize_root_domain(str(rec.get("canonical_link_root") or ""))
        if canon_root and canon_root != root and canon_root not in EXCLUDED_SHARED_ROOTS and canon_root not in SAFE_ROOT_DOMAINS:
            entry["redirect_targets"].add(canon_root)
            entry["canonical_link_root"] = canon_root
        hub = str(rec.get("outbound_from") or "").strip().lower()
        if hub:
            entry["outbound_hubs"].add(hub)
        snip = str(rec.get("evidence_snippet") or "")
        if snip:
            m_out = _OUTBOUND_FROM_RE.search(snip)
            if m_out:
                entry["outbound_hubs"].add(m_out.group(1).strip().lower())

        # 5. infrastructure (WEAK supporting signals only)
        for ip in _parse_list_field(rec.get("resolved_ips") or rec.get("origin_ip")):
            if not is_cdn_or_shared_ip(ip):
                entry["origin_ips"].add(ip)
        for ns in _parse_list_field(rec.get("nameservers")):
            entry["nameservers"].add(ns.lower().rstrip("."))
        asn = str(rec.get("asn") or "").strip().upper()
        if asn:
            entry["asns"].add(asn)

    return roots


def correlate_clusters(
    records: list[dict[str, Any] | RootProbeResult],
    *,
    require_bounty_locked: bool = True,
) -> dict[str, Any]:
    """Correlate domains into operator clusters using strict multi-class signal independence.

    Connected clusters are formed ONLY when linked by >= 1 strong signal class
    (`content_tracker`, `certificate`, `apk`, `mirror_graph`). Weak `infrastructure`
    signals (IP, NS pair, ASN) are NEVER used as sole clustering basis and NEVER
    grant `KLASTER_SIG2`.
    """
    roots = _merge_member_records(records)
    root_names = sorted(roots.keys())

    parent: dict[str, str] = {r: r for r in root_names}

    def _find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    # Collect strong signal buckets -> edges with class attribution.
    strong_edges: list[tuple[str, str, str, str]] = []  # (u, v, signal_class, label)

    def _link_bucket(bucket: dict[str, set[str]], sig_class: str, prefix: str, *, max_spread: int = 9999) -> None:
        for key, members in bucket.items():
            if len(members) < 2 or len(members) > max_spread:
                continue
            ordered = sorted(members)
            anchor = ordered[0]
            for other in ordered[1:]:
                _union(anchor, other)
                strong_edges.append((anchor, other, sig_class, f"{prefix}:{key}"))

    fav_buckets: dict[str, set[str]] = {}
    tracker_buckets: dict[str, set[str]] = {}
    cert_san_buckets: dict[str, set[str]] = {}
    cert_fp_buckets: dict[str, set[str]] = {}
    apk_pkg_buckets: dict[str, set[str]] = {}
    apk_cert_buckets: dict[str, set[str]] = {}
    hub_buckets: dict[str, set[str]] = {}

    for root, info in roots.items():
        for fh in info["favicon_hashes"]:
            fav_buckets.setdefault(fh, set()).add(root)
        for tid in info["tracker_ids"]:
            tracker_buckets.setdefault(tid, set()).add(root)
        for san_root in info["tls_sans"]:
            # If san_root is itself in our dataset, link directly as certificate sibling.
            if san_root in roots and san_root != root:
                _union(root, san_root)
                strong_edges.append((root, san_root, "certificate", f"tls_san:{san_root}"))
            cert_san_buckets.setdefault(san_root, set()).add(root)
        for cfp in info["cert_fingerprints"]:
            cert_fp_buckets.setdefault(cfp, set()).add(root)
        for pkg in info["apk_packages"]:
            apk_pkg_buckets.setdefault(pkg, set()).add(root)
        for afp in info["apk_certs"]:
            apk_cert_buckets.setdefault(afp, set()).add(root)
        for hub in info["outbound_hubs"]:
            hub_buckets.setdefault(hub, set()).add(root)

        # Direct mirror_graph edges (link-alternatif & canonical redirects) between dataset roots.
        for tgt in info["mirror_links"]:
            if tgt in roots and tgt != root:
                _union(root, tgt)
                strong_edges.append((root, tgt, "mirror_graph", f"link_alt:{root}->{tgt}"))
        for tgt in info["redirect_targets"]:
            if tgt in roots and tgt != root:
                _union(root, tgt)
                strong_edges.append((root, tgt, "mirror_graph", f"redirect:{root}->{tgt}"))

    _link_bucket(fav_buckets, "content_tracker", "favicon_mmh3", max_spread=MAX_SHARED_FAVICON_SPREAD)
    _link_bucket(tracker_buckets, "content_tracker", "tracker_id")
    _link_bucket(cert_san_buckets, "certificate", "tls_san_group", max_spread=MAX_SHARED_CERT_SANS)
    _link_bucket(cert_fp_buckets, "certificate", "cert_sha256", max_spread=MAX_SHARED_CERT_SANS)
    _link_bucket(apk_pkg_buckets, "apk", "apk_pkg")
    _link_bucket(apk_cert_buckets, "apk", "apk_cert")
    _link_bucket(hub_buckets, "mirror_graph", "outbound_hub")

    # Group into connected components.
    components: dict[str, list[str]] = {}
    for root in root_names:
        components.setdefault(_find(root), []).append(root)

    # Track weak-only infrastructure groupings (for visibility/audit rejection logging).
    infra_ip_groups: dict[str, set[str]] = {}
    infra_ns_groups: dict[str, set[str]] = {}
    for root, info in roots.items():
        for ip in info["origin_ips"]:
            infra_ip_groups.setdefault(ip, set()).add(root)
        ns_list = sorted(info["nameservers"])
        if not _is_generic_ns_pair(ns_list):
            infra_ns_groups.setdefault("|".join(ns_list), set()).add(root)

    weak_only_groups_rejected: list[dict[str, Any]] = []
    for label, members in [
        *[(f"origin_ip:{k}", v) for k, v in infra_ip_groups.items()],
        *[(f"ns_pair:{k}", v) for k, v in infra_ns_groups.items()],
    ]:
        if len(members) < 2:
            continue
        comp_roots = {_find(m) for m in members}
        # Only report if they did NOT merge into a strong-signal cluster.
        if len(comp_roots) == len(members):
            weak_only_groups_rejected.append({
                "weak_signal": label,
                "domains": sorted(members),
                "cluster_valid_multi_class": False,
                "eligible_klaster_items": [],
                "reason": "WEAK_INFRASTRUCTURE_ONLY_REJECTED",
            })

    clusters: list[CorrelatedCluster] = []
    singletons: list[str] = []

    for comp_id, members in sorted(components.items()):
        if len(members) < 2:
            singletons.extend(members)
            continue

        member_set = set(members)
        sig_by_class: dict[str, set[str]] = {}
        for u, v, sclass, slabel in strong_edges:
            if u in member_set and v in member_set:
                sig_by_class.setdefault(sclass, set()).add(slabel)

        # Attach weak infrastructure signals ONLY as supporting context.
        weak_classes: list[str] = []
        comp_ips: dict[str, int] = {}
        comp_ns: dict[str, int] = {}
        comp_asns: dict[str, int] = {}
        for m in members:
            info = roots[m]
            for ip in info["origin_ips"]:
                comp_ips[ip] = comp_ips.get(ip, 0) + 1
            ns_list = sorted(info["nameservers"])
            if not _is_generic_ns_pair(ns_list):
                nsp = "|".join(ns_list)
                comp_ns[nsp] = comp_ns.get(nsp, 0) + 1
            for asn in info["asns"]:
                comp_asns[asn] = comp_asns.get(asn, 0) + 1

        for ip, cnt in comp_ips.items():
            if cnt >= 2:
                sig_by_class.setdefault("infrastructure", set()).add(f"origin_ip:{ip}")
        for nsp, cnt in comp_ns.items():
            if cnt >= 2:
                sig_by_class.setdefault("infrastructure", set()).add(f"ns_pair:{nsp}")
        for asn, cnt in comp_asns.items():
            if cnt >= 2:
                sig_by_class.setdefault("infrastructure", set()).add(f"asn:{asn}")

        if "infrastructure" in sig_by_class:
            weak_classes.append("infrastructure")

        strong_classes = sorted(c for c in sig_by_class if c in STRONG_SIGNAL_CLASSES)
        multi_class_valid = len(strong_classes) >= 2
        domain_count = len(members)

        eligible_items: list[str] = []
        if len(strong_classes) >= 1 and domain_count >= 2:
            eligible_items.append("KLASTER_SIG1")
        if multi_class_valid and domain_count >= 2:
            eligible_items.append("KLASTER_SIG2")
        if multi_class_valid and domain_count >= 3:
            eligible_items.append("KLASTER_3")
        if multi_class_valid and domain_count >= 10:
            eligible_items.append("KLASTER_10")

        # Select primary seed domain for this cluster.
        member_payloads = [
            {
                "root_domain": m,
                "status": roots[m]["status"],
                "verify_grade": roots[m]["verify_grade"],
                "live_status": roots[m]["live_status"],
                "is_live_200": roots[m]["is_live_200"],
                "is_parked": roots[m]["is_parked"],
                "title": roots[m]["title"],
                "heuristic_score": roots[m]["heuristic_score"],
                "favicon_mmh3": next(iter(roots[m]["favicon_hashes"]), None),
                "tracker_ids": sorted(roots[m]["tracker_ids"]),
                "link_alternatif_targets": sorted(roots[m]["mirror_links"]),
                "final_canonical_root": roots[m]["final_canonical_root"],
                "canonical_link_root": roots[m]["canonical_link_root"],
                "has_deposit_page": roots[m]["has_deposit_page"],
                "has_link_alternatif": roots[m]["has_link_alternatif"],
                "has_rtp_page": roots[m]["has_rtp_page"],
            }
            for m in members
        ]
        seed_sel = select_primary_roots(member_payloads, require_bounty_locked=require_bounty_locked)
        sub_eligible = seed_sel.seed_domain is not None

        # Projected Hackathon 303 score (capped at 20 pts/cluster per Handbook 6.1).
        proj = sum(ITEM_POINTS.get(code, 0) for code in eligible_items)
        if any(roots[m]["is_live_200"] for m in members):
            proj += ITEM_POINTS["EVID_BASIC"] + ITEM_POINTS["EVID_ACTIVE"] + ITEM_POINTS["EVID_KEYWORD"]
        if any(roots[m]["favicon_hashes"] or roots[m]["tracker_ids"] for m in members):
            proj += ITEM_POINTS["EVID_FINGERPRINT"]
        if any(roots[m]["has_link_alternatif"] or roots[m]["mirror_links"] for m in members):
            proj += ITEM_POINTS["LINK_ALT"]
        if any(roots[m]["tracker_ids"] for m in members):
            proj += ITEM_POINTS["ADS_AUDIT"]
        if any(roots[m]["apk_packages"] or roots[m]["apk_certs"] for m in members):
            proj += ITEM_POINTS["ADS_STORE"]
        if any(roots[m]["has_deposit_page"] for m in members):
            proj += ITEM_POINTS["PAY_MAP"]
        projected_score = min(MAX_CLUSTER_SCORE, proj)

        live_200_cnt = sum(1 for m in members if roots[m]["is_live_200"])
        raw_html_cnt = sum(1 for m in members if roots[m].get("raw_html_judol_verified"))
        klaster_10_ok = bool(multi_class_valid and domain_count >= 10)

        clusters.append(
            CorrelatedCluster(
                cluster_id=f"CL-{comp_id}",
                seed_domain=seed_sel.seed_domain,
                submission_eligible=sub_eligible,
                cluster_claim=sorted(members),
                domain_count=domain_count,
                strong_signal_classes=strong_classes,
                weak_supporting_classes=weak_classes,
                cluster_valid_multi_class=multi_class_valid,
                eligible_klaster_items=eligible_items,
                signals_by_class={k: sorted(v) for k, v in sorted(sig_by_class.items())},
                projected_score=projected_score,
                live_200_count=live_200_cnt,
                raw_html_verified_count=raw_html_cnt,
                klaster_10_eligible=klaster_10_ok,
                seed_selection=seed_sel.to_dict(),
            )
        )

    # Rank clusters cleanly: eligible & multi-class & highest score first.
    clusters.sort(
        key=lambda c: (
            -int(c.submission_eligible),
            -int(c.cluster_valid_multi_class),
            -c.projected_score,
            -c.domain_count,
            c.seed_domain or "",
            c.cluster_id,
        )
    )

    for idx, cl in enumerate(clusters, start=1):
        cl.rank = idx
        if idx <= TOP_FULL_WEIGHT_SLOTS:
            cl.weight_multiplier = 1.0
            cl.slot_tier = "TOP_4_FULL_WEIGHT"
        elif idx <= HALF_WEIGHT_MAX_SLOT:
            cl.weight_multiplier = 0.5
            cl.slot_tier = "SLOT_5_TO_60_HALF_WEIGHT"
        else:
            cl.weight_multiplier = 0.5
            cl.slot_tier = "OVERFLOW_60_PLUS"
        cl.effective_weighted_score = round(cl.projected_score * cl.weight_multiplier, 2)

    return {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "summary": {
            "total_unique_roots": len(roots),
            "total_clusters": len(clusters),
            "multi_class_valid_clusters": sum(1 for c in clusters if c.cluster_valid_multi_class),
            "klaster_10_clusters": sum(1 for c in clusters if c.klaster_10_eligible),
            "submission_eligible_clusters": sum(1 for c in clusters if c.submission_eligible),
            "top_4_cluster_ids": [c.cluster_id for c in clusters[:TOP_FULL_WEIGHT_SLOTS]],
            "slot_5_to_60_count": sum(1 for c in clusters if TOP_FULL_WEIGHT_SLOTS < c.rank <= HALF_WEIGHT_MAX_SLOT),
            "weak_only_groups_rejected": len(weak_only_groups_rejected),
            "singleton_roots_count": len(singletons),
        },
        "clusters": [c.to_dict() for c in clusters],
        "weak_only_groups_rejected": weak_only_groups_rejected,
        "singletons": sorted(singletons),
    }


def export_cluster_manifest(
    manifest: dict[str, Any],
    output_path: Path | str,
) -> Path:
    """Write the cluster summary manifest JSON to disk for downstream Dossier Builder."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out
