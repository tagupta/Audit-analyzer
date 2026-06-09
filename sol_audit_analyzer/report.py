"""Report generators for classified (TP/FP) and findings-only modes."""

import json
from collections import Counter, defaultdict
from datetime import datetime

from .models import Finding, ProtocolInfo
from .dedup import detect_duplicates


def generate_classified_report(
    proto: ProtocolInfo,
    tp_findings: list[Finding],
    fp_findings: list[Finding],
    unverified_findings: list[Finding] | None = None,
) -> str:
    """Generate analysis.md for a protocol with TP/FP classifications."""
    if unverified_findings is None:
        unverified_findings = []
    all_findings = tp_findings + fp_findings + unverified_findings
    detect_duplicates(tp_findings)
    detect_duplicates(fp_findings)
    if unverified_findings:
        detect_duplicates(unverified_findings)

    now = datetime.now().strftime("%B %d, %Y")
    sol_names = ", ".join(f"`{p.name}`" for p in proto.sol_files[:15])
    if len(proto.sol_files) > 15:
        sol_names += f" ... and {len(proto.sol_files) - 15} more"

    fp_promoted = [f for f in fp_findings if "valid" in f.verdict.lower() and "false" not in f.verdict.lower()]
    fp_confirmed = [f for f in fp_findings if "false positive" in f.verdict.lower() or "design" in f.verdict.lower() or f.agreed_severity == "—"]
    fp_needs_review = [f for f in fp_findings if f not in fp_promoted and f not in fp_confirmed]

    unique_tp = [f for f in tp_findings if f.is_duplicate_of is None]
    dup_tp = [f for f in tp_findings if f.is_duplicate_of is not None]

    L = []
    w = L.append

    w(f"# Security Audit Analysis: {proto.name}\n")
    w(f"**Auditor:** Automated Analysis + Manual Review Validation  ")
    w(f"**Date:** {now}  ")
    w(f"**Files Reviewed:** {sol_names}\n")
    w("---\n")

    # --- Executive Summary ---
    w("## Executive Summary\n")
    w(f"- **True Positive findings reported:** {len(tp_findings)}")
    w(f"- **Unique TP findings (after de-dup):** {len(unique_tp)}")
    w(f"- **Duplicate TP findings:** {len(dup_tp)}")
    w(f"- **False Positive findings reported:** {len(fp_findings)}")
    w(f"- **FP promoted to valid (misclassified):** {len(fp_promoted)}")
    w(f"- **FP confirmed as false positive:** {len(fp_confirmed)}")
    w(f"- **FP needing further review:** {len(fp_needs_review)}")
    if unverified_findings:
        unique_unv = [f for f in unverified_findings if f.is_duplicate_of is None]
        w(f"- **Unverified findings reported:** {len(unverified_findings)}")
        w(f"- **Unverified unique (after de-dup):** {len(unique_unv)}")
    w("")

    # --- Severity Breakdown ---
    w("### Severity Breakdown (True Positives — Unique)\n")
    w("| Severity | Count |")
    w("|----------|-------|")
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        count = sum(1 for f in unique_tp if f.severity == sev)
        if count:
            w(f"| {sev} | {count} |")
    w(f"| **Total** | **{len(unique_tp)}** |")
    w("")

    if fp_promoted:
        w("### Promoted from FP to Valid\n")
        w("| # | Finding | Agreed Severity |")
        w("|---|---------|-----------------|")
        for f in fp_promoted:
            w(f"| FP-{f.index} | {f.tag.replace('_', ' ').title()} | {f.agreed_severity} |")
        w("")

    w("---\n")

    # --- TP Summary Table ---
    w("## True Positives — Summary Table\n")
    w("| # | Finding | Valid? | Unique? | Agreed Severity |")
    w("|---|---------|--------|---------|-----------------|")
    for f in tp_findings:
        valid_str = "Yes" if any(kw in f.verdict.lower() for kw in ("confirmed", "valid", "likely")) else "Plausible"
        dup_str = f"Duplicate of #{f.is_duplicate_of}" if f.is_duplicate_of else "Yes"
        sev_str = f.agreed_severity if f.is_duplicate_of is None else "—"
        w(f"| {f.index} | `{f.tag}` | {valid_str} | {dup_str} | {sev_str} |")
    w("")

    # --- TP Details ---
    w("---\n")
    w("## True Positives — Detailed Analysis\n")
    for f in tp_findings:
        if f.is_duplicate_of is not None:
            continue
        _write_finding_detail(w, f"TP-{f.index}", f, tp_findings)

    # --- FP Summary ---
    w("## False Positives — Summary Table\n")
    w("| # | Finding | Actually Valid? | Agreed Severity |")
    w("|---|---------|-----------------|-----------------|")
    for f in fp_findings:
        w(f"| FP-{f.index} | `{f.tag}` | {f.verdict} | {f.agreed_severity} |")
    w("")

    if fp_promoted:
        w("---\n")
        w("## Misclassified FP — Detailed Analysis\n")
        w("These findings were reported as False Positives but are actually valid bugs:\n")
        for f in fp_promoted:
            w(f"### FP-{f.index}: {f.tag.replace('_', ' ').title()}\n")
            w(f"**Reported Severity:** {f.severity}  ")
            w(f"**Agreed Severity:** {f.agreed_severity}  ")
            w(f"**Unit:** `{f.unit_name}`  ")
            w(f"**Location:** {f.location}  ")
            w(f"**Verdict:** {f.verdict}\n")
            w(f"{f.description}\n")
            if f.code_snippet and f.code_snippet.startswith(" "):
                w("```solidity")
                w(f.code_snippet)
                w("```\n")
            w("---\n")

    # --- De-duplication ---
    if dup_tp:
        w("## De-duplication Analysis\n")
        groups = defaultdict(list)
        for f in dup_tp:
            groups[f.is_duplicate_of].append(f)
        for root_idx, dups in groups.items():
            root_f = next(f for f in tp_findings if f.index == root_idx)
            w(f"- **{root_f.tag}** (#{root_idx}): {len(dups)} duplicate(s) — "
              f"{', '.join(f'#{d.index} ({d.tag})' for d in dups)}")
        w(f"\n**De-duplicated unique findings: {len(unique_tp)}** (from reported {len(tp_findings)})\n")

    # --- Unverified ---
    if unverified_findings:
        _write_unverified_section(w, unverified_findings)

    # --- Stats ---
    _write_stats(w, proto, all_findings, tp_findings, unverified_findings)

    return "\n".join(L)


def generate_findings_report(
    proto: ProtocolInfo,
    findings: list[Finding],
) -> str:
    """Generate analysis.md for a protocol with only raw findings (no TP/FP split)."""
    detect_duplicates(findings)

    now = datetime.now().strftime("%B %d, %Y")
    sol_names = ", ".join(f"`{p.name}`" for p in proto.sol_files[:15])
    if len(proto.sol_files) > 15:
        sol_names += f" ... and {len(proto.sol_files) - 15} more"

    unique = [f for f in findings if f.is_duplicate_of is None]
    dups = [f for f in findings if f.is_duplicate_of is not None]
    sev_counter = Counter(f.severity for f in unique)

    L = []
    w = L.append

    w(f"# Security Findings Report: {proto.name}\n")
    w(f"**Analyzer:** Sol Audit Analyzer (automated)  ")
    w(f"**Date:** {now}  ")
    w(f"**Files Reviewed:** {sol_names}\n")
    w("---\n")

    # --- Executive Summary ---
    w("## Executive Summary\n")
    w(f"- **Total findings parsed:** {len(findings)}")
    w(f"- **Unique findings (after de-dup):** {len(unique)}")
    w(f"- **Duplicate findings detected:** {len(dups)}")
    w("")

    by_verdict = Counter(f.verdict for f in unique)
    w("### Verdict Breakdown\n")
    w("| Verdict | Count |")
    w("|---------|-------|")
    for verdict, count in by_verdict.most_common():
        w(f"| {verdict} | {count} |")
    w("")

    # --- Severity Breakdown ---
    w("### Severity Breakdown (Unique Findings)\n")
    w("| Severity | Count |")
    w("|----------|-------|")
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        if sev_counter.get(sev, 0):
            w(f"| {sev} | {sev_counter[sev]} |")
    w(f"| **Total** | **{len(unique)}** |")
    w("")
    w("---\n")

    # --- Summary Table ---
    w("## Findings — Summary Table\n")
    w("| # | Finding | Severity | Unique? | Verdict |")
    w("|---|---------|----------|---------|---------|")
    for f in findings:
        dup_str = f"Dup of #{f.is_duplicate_of}" if f.is_duplicate_of else "Yes"
        w(f"| {f.index} | `{f.tag}` | {f.severity} | {dup_str} | {f.verdict} |")
    w("")
    w("---\n")

    # --- Detailed Findings ---
    w("## Findings — Detailed Analysis\n")
    for f in findings:
        if f.is_duplicate_of is not None:
            continue
        w(f"### #{f.index}: {f.tag.replace('_', ' ').title()}\n")
        w(f"**Severity:** {f.severity}  ")
        if f.unit_name:
            w(f"**Unit:** `{f.unit_name}`  ")
        if f.location:
            w(f"**Location:** {f.location}  ")
        w(f"**Verdict:** {f.verdict}\n")
        if f.description:
            w(f"**Description:**  ")
            w(f"{f.description}\n")
        if f.poc_summary:
            w(f"**PoC Summary:**  ")
            w(f"{f.poc_summary}\n")
        if f.code_snippet and f.code_snippet.startswith(" "):
            w("**Relevant Code:**\n")
            w("```solidity")
            w(f.code_snippet)
            w("```\n")
        elif f.code_snippet:
            w(f"**Code Reference:** {f.code_snippet}\n")

        sub_dups = [d for d in findings if d.is_duplicate_of == f.index]
        if sub_dups:
            w(f"**Duplicates:** {', '.join(f'#{d.index} ({d.tag})' for d in sub_dups)}\n")

        w("---\n")

    # --- De-duplication ---
    if dups:
        w("## De-duplication Analysis\n")
        groups = defaultdict(list)
        for f in dups:
            groups[f.is_duplicate_of].append(f)
        for root_idx, group in groups.items():
            root_f = next(f for f in findings if f.index == root_idx)
            w(f"- **{root_f.tag}** (#{root_idx}): {len(group)} duplicate(s) — "
              f"{', '.join(f'#{d.index} ({d.tag})' for d in group)}")
        w(f"\n**Unique findings: {len(unique)}** (from {len(findings)} total)\n")

    # --- Stats ---
    w("---\n")
    w("## Statistics\n")
    w(f"- Source files in scope: {len(proto.sol_files)}")
    w(f"- Total findings parsed: {len(findings)}")
    w(f"- Unique findings: {len(unique)}")
    poc_count = sum(1 for f in findings if f.poc_summary and "no poc" not in f.poc_summary.lower() and "skipped" not in f.poc_summary.lower())
    w(f"- Findings with PoC: {poc_count}")
    w(f"- Findings without PoC: {len(findings) - poc_count}")
    code_count = sum(1 for f in findings if f.code_snippet and f.code_snippet.startswith(" "))
    w(f"- Findings with code reference: {code_count}")
    w("")

    return "\n".join(L)


def generate_json_report(
    proto: ProtocolInfo,
    tp_findings: list[Finding] | None = None,
    fp_findings: list[Finding] | None = None,
    unverified_findings: list[Finding] | None = None,
    raw_findings: list[Finding] | None = None,
) -> str:
    """Generate a JSON report for programmatic consumption."""
    def _serialize(f: Finding) -> dict:
        return {
            "index": f.index,
            "severity": f.severity,
            "tag": f.tag,
            "unit_name": f.unit_name,
            "location": f.location,
            "description": f.description,
            "poc_summary": f.poc_summary,
            "source": f.source,
            "source_file": f.source_file,
            "verdict": f.verdict,
            "agreed_severity": f.agreed_severity,
            "is_duplicate_of": f.is_duplicate_of,
            "has_code_evidence": bool(f.code_snippet and f.code_snippet.startswith(" ")),
        }

    data = {
        "protocol": proto.name,
        "root": str(proto.root),
        "generated_at": datetime.now().isoformat(),
        "sol_files_count": len(proto.sol_files),
        "mode": proto.mode if (tp_findings or fp_findings) else "findings",
    }

    if tp_findings is not None:
        data["true_positives"] = [_serialize(f) for f in tp_findings]
    if fp_findings is not None:
        data["false_positives"] = [_serialize(f) for f in fp_findings]
    if unverified_findings:
        data["unverified"] = [_serialize(f) for f in unverified_findings]
    if raw_findings:
        data["findings"] = [_serialize(f) for f in raw_findings]

    all_f = (tp_findings or []) + (fp_findings or []) + (unverified_findings or []) + (raw_findings or [])
    unique = [f for f in all_f if f.is_duplicate_of is None]
    data["summary"] = {
        "total": len(all_f),
        "unique": len(unique),
        "duplicates": len(all_f) - len(unique),
        "severity_breakdown": dict(Counter(f.severity for f in unique)),
        "verdict_breakdown": dict(Counter(f.verdict for f in unique)),
    }

    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _write_finding_detail(w, label: str, f: Finding, all_findings: list[Finding]) -> None:
    w(f"### {label}: {f.tag.replace('_', ' ').title()}\n")
    w(f"**Severity:** {f.severity}  ")
    w(f"**Unit:** `{f.unit_name}`  ")
    w(f"**Location:** {f.location}  ")
    w(f"**Verdict:** {f.verdict}\n")
    w(f"**Description:**  ")
    w(f"{f.description}\n")
    if f.poc_summary:
        w(f"**PoC Summary:**  ")
        w(f"{f.poc_summary}\n")
    if f.code_snippet and f.code_snippet.startswith(" "):
        w("**Relevant Code:**\n")
        w("```solidity")
        w(f.code_snippet)
        w("```\n")
    elif f.code_snippet:
        w(f"**Code Reference:** {f.code_snippet}\n")
    sub_dups = [d for d in all_findings if d.is_duplicate_of == f.index]
    if sub_dups:
        w(f"**Duplicates:** {', '.join(f'#{d.index} ({d.tag})' for d in sub_dups)}\n")
    w("---\n")


def _write_unverified_section(w, unverified_findings: list[Finding]) -> None:
    w("---\n")
    w("## Unverified Findings — Summary Table\n")
    w("These findings could not be automatically classified as TP or FP by the scanner.\n")
    w("| # | Finding | Severity | Unique? | Notes |")
    w("|---|---------|----------|---------|-------|")
    for f in unverified_findings:
        dup_str = f"Duplicate of #{f.is_duplicate_of}" if f.is_duplicate_of else "Yes"
        w(f"| UV-{f.index} | `{f.tag}` | {f.severity} | {dup_str} | {f.verdict} |")
    w("")
    unique_unv = [f for f in unverified_findings if f.is_duplicate_of is None]
    if unique_unv:
        w("### Unverified — Detailed (Unique Only)\n")
        for f in unique_unv:
            w(f"#### UV-{f.index}: {f.tag.replace('_', ' ').title()}\n")
            w(f"**Severity:** {f.severity}  ")
            w(f"**Unit:** `{f.unit_name}`  ")
            w(f"**Location:** {f.location}\n")
            w(f"{f.description}\n")
            if f.code_snippet and f.code_snippet.startswith(" "):
                w("```solidity")
                w(f.code_snippet)
                w("```\n")
        w("---\n")


def _write_stats(w, proto, all_findings, tp_findings, unverified_findings) -> None:
    w("---\n")
    w("## Statistics\n")
    w(f"- Total source files in scope: {len(proto.sol_files)}")
    w(f"- Total TP findings parsed: {len(tp_findings)}")
    fp_count = len([f for f in all_findings if f.source == "fp"])
    w(f"- Total FP findings parsed: {fp_count}")
    if unverified_findings:
        w(f"- Total unverified findings parsed: {len(unverified_findings)}")
    poc_count = sum(1 for f in all_findings if f.poc_summary and "no poc" not in f.poc_summary.lower() and "skipped" not in f.poc_summary.lower() and "could not" not in f.poc_summary.lower())
    w(f"- Findings with PoC: {poc_count}")
    w(f"- Findings without PoC: {len(all_findings) - poc_count}")
    tp_poc = sum(1 for f in tp_findings if f.poc_summary and "true positive" in f.poc_summary.lower())
    poc_rate = tp_poc / max(len(tp_findings), 1) * 100
    w(f"- PoC confirmation rate (TPs): {poc_rate:.0f}%")
    w("")
