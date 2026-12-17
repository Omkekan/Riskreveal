"""Shared vocabulary: finding severity/confidence/status/source and scan status.

Values follow ``02_RiskReveal_Master_Plan.md`` §4.2 and Appendix A. Stdlib
only, so the scan normalizer and its tests don't need SQLAlchemy. These are
closed sets used by several contexts (scanning, findings, intelligence), which
is why they live in the shared kernel rather than in one of them.
"""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    """How sure we are. inferred -> detected -> confirmed (Appendix A)."""

    INFERRED = "inferred"
    DETECTED = "detected"
    CONFIRMED = "confirmed"


class FindingStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    REOPENED = "reopened"


class FindingSource(StrEnum):
    NMAP = "nmap"
    # A detected product+version found in a CVE's vulnerable range. Always
    # ``confidence="inferred"``: an advertised version is not proof.
    VERSION_MATCH = "version_match"
    # Later: NMAP_NSE, NUCLEI, AUTHENTICATED_PKG, AGENT_FOLLOWUP.


class ScanStatus(StrEnum):
    """Scan lifecycle states."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
