"""Cross-reference findings against Solidity source files."""

import os
import re
from pathlib import Path
from typing import Optional

from .models import Finding


def load_source_map(sol_files: list[Path]) -> dict[str, str]:
    """Return {filename_lower: file_content} for quick lookup."""
    m = {}
    for p in sol_files:
        content = p.read_text(encoding="utf-8", errors="replace")
        m[p.name.lower()] = content
        m[str(p).lower()] = content
    return m


def extract_file_reference(location: str) -> Optional[str]:
    match = re.search(r"[\w/\\.-]*\w+\.sol", location)
    return match.group(0) if match else None


def extract_function_reference(location: str) -> Optional[str]:
    match = re.search(r"function\s+(\w+)", location)
    if match:
        return match.group(1)
    match = re.search(r"::\s*(\w+)", location)
    if match:
        return match.group(1)
    return None


def find_code_evidence(finding: Finding, source_map: dict) -> str:
    """Try to locate the relevant code snippet for a finding."""
    file_ref = extract_file_reference(finding.location)
    if not file_ref:
        return ""

    basename = os.path.basename(file_ref).lower()
    content = None
    for key, val in source_map.items():
        if key.endswith(basename):
            content = val
            break

    if not content:
        return ""

    func_name = extract_function_reference(finding.location)
    if not func_name:
        func_name = finding.unit_name

    if not func_name:
        return f"[File found: {file_ref}]"

    lines = content.splitlines()

    func_pattern = re.compile(rf"\bfunction\s+{re.escape(func_name)}\b")
    for idx, line in enumerate(lines):
        if func_pattern.search(line):
            start = max(0, idx)
            end = min(len(lines), idx + 20)
            snippet_lines = lines[start:end]
            return "\n".join(f"  {start + 1 + j:4d} | {l}" for j, l in enumerate(snippet_lines))

    contract_pattern = re.compile(rf"\bcontract\s+{re.escape(func_name)}\b")
    for idx, line in enumerate(lines):
        if contract_pattern.search(line):
            start = max(0, idx)
            end = min(len(lines), idx + 15)
            snippet_lines = lines[start:end]
            return "\n".join(f"  {start + 1 + j:4d} | {l}" for j, l in enumerate(snippet_lines))

    return f"[File found: {file_ref}, function '{func_name}' not directly matched]"
