"""Core analysis pipeline — orchestrates discovery, parsing, linking, and reporting."""

from pathlib import Path

from .discovery import discover_protocol
from .parser import parse_findings_file
from .code_linker import load_source_map, find_code_evidence
from .verdicts import assign_verdicts
from .dedup import detect_duplicates
from .report import generate_classified_report, generate_findings_report, generate_json_report
from .models import ProtocolInfo


def analyze_protocol(
    root: Path,
    *,
    force: bool = False,
    output_format: str = "markdown",
) -> Path | None:
    """Run the full analysis pipeline on a single protocol folder.

    Returns the path to the written report, or None if skipped.
    """
    proto = discover_protocol(root)

    if not proto.has_any_findings:
        print(f"  [SKIP] No findings files found in {root}")
        return None

    print(f"  Protocol: {proto.name}")
    print(f"    Mode:           {'TP/FP Classified' if proto.has_classified_findings else 'Findings Only'}")
    print(f"    TP files:       {[f.name for f in proto.tp_files]}")
    print(f"    FP files:       {[f.name for f in proto.fp_files]}")
    print(f"    Unverified:     {[f.name for f in proto.unverified_files]}")
    print(f"    Findings files: {[f.name for f in proto.findings_files]}")
    print(f"    Sol files:      {len(proto.sol_files)} contracts")

    source_map = load_source_map(proto.sol_files)

    if proto.has_classified_findings:
        report, ext = _run_classified(proto, source_map, output_format)
    else:
        report, ext = _run_findings_only(proto, source_map, output_format)

    out_path = root / f"analysis.{ext}"
    if out_path.exists() and not force:
        out_path = root / f"analysis_auto.{ext}"

    out_path.write_text(report, encoding="utf-8")
    print(f"    Report written to: {out_path}")
    return out_path


def _run_classified(proto: ProtocolInfo, source_map: dict, fmt: str) -> tuple[str, str]:
    """Pipeline for protocols with TP/FP classifications."""
    tp_findings = []
    for tp_file in proto.tp_files:
        tp_findings.extend(parse_findings_file(tp_file, "tp"))
    fp_findings = []
    for fp_file in proto.fp_files:
        fp_findings.extend(parse_findings_file(fp_file, "fp"))
    unverified_findings = []
    for uv_file in proto.unverified_files:
        unverified_findings.extend(parse_findings_file(uv_file, "unverified"))

    all_f = tp_findings + fp_findings + unverified_findings
    print(f"    Parsed: {len(tp_findings)} TP, {len(fp_findings)} FP, {len(unverified_findings)} unverified")

    for f in all_f:
        f.code_snippet = find_code_evidence(f, source_map)

    assign_verdicts(tp_findings)
    assign_verdicts(fp_findings)
    assign_verdicts(unverified_findings)

    if fmt == "json":
        detect_duplicates(tp_findings)
        detect_duplicates(fp_findings)
        if unverified_findings:
            detect_duplicates(unverified_findings)
        return generate_json_report(proto, tp_findings, fp_findings, unverified_findings), "json"
    return generate_classified_report(proto, tp_findings, fp_findings, unverified_findings), "md"


def _run_findings_only(proto: ProtocolInfo, source_map: dict, fmt: str) -> tuple[str, str]:
    """Pipeline for protocols with only raw/combined findings."""
    findings = []
    for ff in proto.findings_files:
        findings.extend(parse_findings_file(ff, "raw"))
    for uv in proto.unverified_files:
        findings.extend(parse_findings_file(uv, "raw"))

    print(f"    Parsed: {len(findings)} findings (raw/unclassified)")

    for f in findings:
        f.code_snippet = find_code_evidence(f, source_map)

    assign_verdicts(findings)

    if fmt == "json":
        detect_duplicates(findings)
        return generate_json_report(proto, raw_findings=findings), "json"
    return generate_findings_report(proto, findings), "md"
