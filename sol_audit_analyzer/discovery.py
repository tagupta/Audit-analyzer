"""Discover protocol folders, findings files, and Solidity sources."""

import fnmatch
import os
from pathlib import Path

from .models import ProtocolInfo

TP_PATTERNS = [
    "*_tp_findings.md",
    "true_positives*.md",
]
FP_PATTERNS = [
    "*_fp_findings.md",
    "false_positives*.md",
]
UNVERIFIED_PATTERNS = [
    "unverified*.md",
    "unverified_*.md",
]
COMBINED_FINDINGS = ["Findings.md", "findings.md"]

SKIP_DIRS = {
    "node_modules",
    ".git",
    "cache",
    "artifacts",
    "out",
    "lib",
    "forge-std",
    "openzeppelin-contracts",
    "openzeppelin-contracts-upgradeable",
    "audit-analyzer",
}


def _glob_match(filename: str, pattern: str) -> bool:
    return fnmatch.fnmatch(filename.lower(), pattern.lower())


def discover_protocol(root: Path) -> ProtocolInfo:
    """Discover findings files and Solidity sources in *root*."""
    tp, fp, unverified, combined = [], [], [], []

    for f in sorted(root.iterdir()):
        if f.is_dir():
            continue
        fn = f.name
        matched = False

        for pat in TP_PATTERNS:
            if _glob_match(fn, pat):
                tp.append(f)
                matched = True
                break
        if not matched:
            for pat in FP_PATTERNS:
                if _glob_match(fn, pat):
                    fp.append(f)
                    matched = True
                    break
        if not matched:
            for pat in UNVERIFIED_PATTERNS:
                if _glob_match(fn, pat):
                    unverified.append(f)
                    matched = True
                    break
        if fn.lower() in [c.lower() for c in COMBINED_FINDINGS]:
            combined.append(f)

    return ProtocolInfo(
        name=root.name,
        root=root,
        tp_files=tp,
        fp_files=fp,
        unverified_files=unverified,
        findings_files=combined,
        sol_files=_find_sol_files(root),
    )


def _find_sol_files(root: Path) -> list:
    results = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn.endswith(".sol"):
                full = Path(dirpath) / fn
                rel = full.relative_to(root)
                parts = str(rel).split(os.sep)
                if any(p in ("test", "script", "mocks") for p in parts):
                    continue
                results.append(full)
    return sorted(results)


def find_all_protocols(workspace: Path) -> list[Path]:
    """Return every directory that contains any findings files."""
    candidates = set()
    all_patterns = TP_PATTERNS + FP_PATTERNS + UNVERIFIED_PATTERNS + COMBINED_FINDINGS
    for pattern in all_patterns:
        for match in workspace.rglob(pattern):
            if any(skip in match.parts for skip in SKIP_DIRS):
                continue
            candidates.add(match.parent)
    return sorted(candidates)
