from tscan_core.knowledge_base.cwe_reference import CweEntry, load_cwe_reference
from tscan_core.knowledge_base.epss_client import (
    EpssClientError,
    EpssRecord,
    compute_risk_score,
    fetch_epss_scores,
)
from tscan_core.knowledge_base.finding_whitelist import (
    Whitelist,
    WhitelistError,
    WhitelistRule,
    apply_whitelist,
    finding_matches_whitelist,
    load_whitelist,
)
from tscan_core.knowledge_base.fp_signatures import (
    FpSignatureCategory,
    FpSignaturesError,
    get_category,
    load_fp_signatures,
)
from tscan_core.knowledge_base.kev_client import KevClientError, KevRecord, fetch_kev_catalog
from tscan_core.knowledge_base.nvd_client import CveRecord, NvdClientError, search_cve_by_keyword
from tscan_core.knowledge_base.update_manager import (
    UpdateManagerError,
    check_kev,
    collect_known_cve_ids,
    get_epss_cached,
    lookup_component,
    update_epss_for_cves,
    update_kev_catalog,
)

__all__ = [
    "CveRecord",
    "CweEntry",
    "EpssClientError",
    "EpssRecord",
    "FpSignatureCategory",
    "FpSignaturesError",
    "KevClientError",
    "KevRecord",
    "NvdClientError",
    "UpdateManagerError",
    "Whitelist",
    "WhitelistError",
    "WhitelistRule",
    "apply_whitelist",
    "check_kev",
    "collect_known_cve_ids",
    "compute_risk_score",
    "fetch_epss_scores",
    "fetch_kev_catalog",
    "finding_matches_whitelist",
    "get_category",
    "get_epss_cached",
    "load_cwe_reference",
    "load_fp_signatures",
    "load_whitelist",
    "lookup_component",
    "search_cve_by_keyword",
    "update_epss_for_cves",
    "update_kev_catalog",
]
