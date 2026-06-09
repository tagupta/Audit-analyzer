"""Heuristic verdict assignment for findings."""

import re

from .models import Finding

SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "info": 1}


def _has_valid_poc(f: Finding) -> bool:
    if not f.poc_summary:
        return False
    lower = f.poc_summary.lower()
    return not any(neg in lower for neg in ("no poc", "skipped", "could not", "n/a", "none"))


def assign_verdicts(findings: list[Finding]) -> None:
    """Assign a heuristic verdict to each finding based on available signals."""
    for f in findings:
        has_poc = _has_valid_poc(f)
        has_code = bool(f.code_snippet) and f.code_snippet.startswith(" ")

        if f.source == "raw":
            _verdict_raw(f, has_poc, has_code)
        elif f.source == "unverified":
            _verdict_unverified(f, has_poc, has_code)
        elif f.source == "tp":
            _verdict_tp(f, has_poc, has_code)
        else:
            _verdict_fp(f, has_poc, has_code)


def _verdict_raw(f: Finding, has_poc: bool, has_code: bool) -> None:
    """Verdicts for raw/unclassified findings (no TP/FP label)."""
    if has_poc and "true positive" in f.poc_summary.lower():
        f.verdict = "Likely Valid (PoC confirms)"
        f.agreed_severity = f.severity
    elif has_code and has_poc:
        f.verdict = "Plausible (code + PoC present)"
        f.agreed_severity = f.severity
    elif has_code:
        f.verdict = "Plausible (code reference found)"
        f.agreed_severity = f.severity
    elif _is_design_concern(f):
        f.verdict = "Design/Centralization Concern"
        f.agreed_severity = f.severity
    else:
        f.verdict = "Needs Review"
        f.agreed_severity = f.severity


def _verdict_unverified(f: Finding, has_poc: bool, has_code: bool) -> None:
    if has_poc and "true positive" in f.poc_summary.lower():
        f.verdict = "Likely TP (PoC confirms)"
    elif has_code:
        f.verdict = "Plausible (code found, needs review)"
    elif _is_design_concern(f):
        f.verdict = "Centralization/Design concern"
    else:
        f.verdict = "Needs classification"
    f.agreed_severity = f.severity


def _verdict_tp(f: Finding, has_poc: bool, has_code: bool) -> None:
    if has_poc and "true positive" in f.poc_summary.lower():
        f.verdict = "Confirmed (PoC validates)"
    elif has_poc:
        f.verdict = "Likely Valid (PoC present)"
    elif has_code:
        f.verdict = "Valid (code reference found)"
    else:
        f.verdict = "Plausible (needs manual verification)"
    f.agreed_severity = f.severity


def _verdict_fp(f: Finding, has_poc: bool, has_code: bool) -> None:
    comment_match = re.search(r"<!--\s*@audit-q\s+(.*?)-->", f.raw_text)
    if comment_match:
        annotation = comment_match.group(1).strip().lower()
        if "valid" in annotation and "invalid" not in annotation:
            for sev in ("high", "medium", "low", "info"):
                if sev in annotation:
                    label = sev.capitalize() if sev != "info" else "Informational"
                    f.verdict = f"Actually Valid (TP) — upgrade to {label}"
                    f.agreed_severity = label
                    return
            f.verdict = "Actually Valid (TP)"
            f.agreed_severity = f.severity
        elif "invalid" in annotation:
            f.verdict = "Confirmed False Positive"
            f.agreed_severity = "—"
        elif "design" in annotation:
            f.verdict = "Design Choice (not a bug)"
            f.agreed_severity = "—"
        else:
            f.verdict = "Needs Review"
            f.agreed_severity = f.severity
    elif has_poc and "true positive" in f.poc_summary.lower():
        f.verdict = "Misclassified — actually TP"
        f.agreed_severity = f.severity
    elif _is_design_concern(f):
        f.verdict = "Likely False Positive (design/trust assumption)"
        f.agreed_severity = "—"
    else:
        f.verdict = "Needs Manual Review"
        f.agreed_severity = f.severity


def _is_design_concern(f: Finding) -> bool:
    lower = f.description.lower()
    return any(kw in lower for kw in (
        "design", "trusted", "centralization", "centralized",
        "admin", "owner", "governance",
    ))
