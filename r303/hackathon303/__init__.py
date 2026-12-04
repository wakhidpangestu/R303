"""Hackathon 303 unified passive OSINT, root-domain, 2-pass dossier, and legal abuse modules."""

from __future__ import annotations

from r303.hackathon303 import (
    abuse_kit,
    cluster_correlator,
    dossier_builder,
    evidence_collector,
    netra_client,
    root_verifier,
)
from r303.hackathon303.abuse_kit import (
    AbuseContact,
    AbuseKitBundle,
    AbuseTracker,
    EffectCheckResult,
    check_takedown_effect,
    generate_abuse_kit,
    lookup_abuse_contacts,
)
from r303.hackathon303.cluster_correlator import (
    CorrelatedCluster,
    correlate_clusters,
    export_cluster_manifest,
)
from r303.hackathon303.dossier_builder import (
    DossierBuildResult,
    ValidationReport,
    build_dossier,
    calculate_submission_score,
    capture_evidence_screenshot,
    validate_submission,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    collect_passive_evidence,
    normalize_seed_domain,
)
from r303.hackathon303.netra_client import (
    NETRA_ENDPOINT,
    NETRA_MODEL,
    NetraClient,
    TokenBucketRateLimiter,
    VerifiedExtractionResult,
    is_allowed_netra_url,
    sanitize_untrusted_html,
    verify_quotes_in_raw,
    wrap_with_nonce_tag,
)
from r303.hackathon303.root_verifier import (
    PrimaryRootSelection,
    RootEligibility,
    RootProbeResult,
    audit_vault_roots,
    classify_root_eligibility,
    load_candidates_from_file,
    normalize_root_domain,
    select_primary_roots,
    verify_root_candidates,
)

__all__ = [
    "AbuseContact",
    "AbuseKitBundle",
    "AbuseTracker",
    "BaselineSnapshot",
    "CorrelatedCluster",
    "DossierBuildResult",
    "EffectCheckResult",
    "EvidenceBundle",
    "NETRA_ENDPOINT",
    "NETRA_MODEL",
    "NetraClient",
    "PrimaryRootSelection",
    "RootEligibility",
    "RootProbeResult",
    "TokenBucketRateLimiter",
    "ValidationReport",
    "VerifiedExtractionResult",
    "abuse_kit",
    "audit_vault_roots",
    "build_dossier",
    "calculate_submission_score",
    "capture_evidence_screenshot",
    "check_takedown_effect",
    "classify_root_eligibility",
    "cluster_correlator",
    "collect_passive_evidence",
    "correlate_clusters",
    "dossier_builder",
    "evidence_collector",
    "export_cluster_manifest",
    "generate_abuse_kit",
    "is_allowed_netra_url",
    "load_candidates_from_file",
    "lookup_abuse_contacts",
    "netra_client",
    "normalize_root_domain",
    "normalize_seed_domain",
    "root_verifier",
    "sanitize_untrusted_html",
    "select_primary_roots",
    "validate_submission",
    "verify_quotes_in_raw",
    "verify_root_candidates",
    "wrap_with_nonce_tag",
]
