"""Hackathon 303 modules: Netra AI client, Vault root verifier, and multi-class cluster correlator."""

from __future__ import annotations

from r303.hackathon303.cluster_correlator import (
    CorrelatedCluster,
    correlate_clusters,
    export_cluster_manifest,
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
    "CorrelatedCluster",
    "NETRA_ENDPOINT",
    "NETRA_MODEL",
    "NetraClient",
    "PrimaryRootSelection",
    "RootEligibility",
    "RootProbeResult",
    "TokenBucketRateLimiter",
    "VerifiedExtractionResult",
    "audit_vault_roots",
    "classify_root_eligibility",
    "correlate_clusters",
    "export_cluster_manifest",
    "is_allowed_netra_url",
    "load_candidates_from_file",
    "normalize_root_domain",
    "sanitize_untrusted_html",
    "select_primary_roots",
    "verify_quotes_in_raw",
    "verify_root_candidates",
    "wrap_with_nonce_tag",
]
