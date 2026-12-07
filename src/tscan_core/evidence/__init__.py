"""Gestion des preuves enrichies : export HAR 1.2, captures optionnelles et purge (LOT-06)."""

from tscan_core.evidence.har import (
    REDACTED,
    SENSITIVE_HEADERS,
    SENSITIVE_PARAMS,
    HarEntryInput,
    build_har,
    finding_to_har_inputs,
    records_to_har_inputs,
    sanitize_headers,
    sanitize_url,
)
from tscan_core.evidence.service import (
    CAPTURE_POLICY_NOTICE,
    DEFAULT_RETENTION_DAYS,
    CaptureResult,
    EvidenceExportResult,
    PruneResult,
    capture_screenshot,
    default_evidence_root,
    export_finding_evidence,
    prune_evidence,
)

__all__ = [
    "CAPTURE_POLICY_NOTICE",
    "DEFAULT_RETENTION_DAYS",
    "REDACTED",
    "SENSITIVE_HEADERS",
    "SENSITIVE_PARAMS",
    "CaptureResult",
    "EvidenceExportResult",
    "HarEntryInput",
    "PruneResult",
    "build_har",
    "capture_screenshot",
    "default_evidence_root",
    "export_finding_evidence",
    "finding_to_har_inputs",
    "prune_evidence",
    "records_to_har_inputs",
    "sanitize_headers",
    "sanitize_url",
]
