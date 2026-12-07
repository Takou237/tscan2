"""Historique, comparaison de scans et statistiques analytiques (LOT-03, LOT-05)."""

from tscan_core.history.diff import (
    FINGERPRINT_VERSION,
    DiffEntry,
    FindingSnapshot,
    ScanDiff,
    compute_diff,
    compute_finding_fingerprint,
    compute_target_diff,
    reindex_fingerprints,
    render_diff_json,
    render_diff_markdown,
    render_diff_table,
)
from tscan_core.history.stats import (
    SUPPORTED_GROUP_BY,
    StatsReport,
    StatsRow,
    compute_fp_stats,
    render_stats_json,
    render_stats_markdown,
    render_stats_table,
    wilson_interval,
)

__all__ = [
    "FINGERPRINT_VERSION",
    "SUPPORTED_GROUP_BY",
    "DiffEntry",
    "FindingSnapshot",
    "ScanDiff",
    "StatsReport",
    "StatsRow",
    "compute_diff",
    "compute_finding_fingerprint",
    "compute_fp_stats",
    "compute_target_diff",
    "reindex_fingerprints",
    "render_diff_json",
    "render_diff_markdown",
    "render_diff_table",
    "render_stats_json",
    "render_stats_markdown",
    "render_stats_table",
    "wilson_interval",
]
