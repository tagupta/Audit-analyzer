"""Parse findings from markdown files in various formats."""

import re
from pathlib import Path

from .models import Finding

# ### [Severity] tag_name
FINDING_HEADER_RE = re.compile(
    r"^###\s+\[(?P<severity>\w+)\]\s+(?P<tag>\S+)",
    re.MULTILINE,
)

# **Key:** value  or  **Key** value — colon may be inside or outside bold
FIELD_RE = re.compile(
    r"^\*\*(?P<key>[^*:]+):?\*\*:?\s*(?P<value>.*)",
    re.MULTILINE,
)

# Alternate header: ## 1. Title  or  ## Finding-1: Title
ALT_HEADER_RE = re.compile(
    r"^##\s+(?:Finding[-\s]?\d+[:\s]*|(\d+)\.\s+)(?P<title>.+)",
    re.MULTILINE,
)

# Inline severity tags like (High), (Medium), [High], [Medium]
INLINE_SEVERITY_RE = re.compile(r"[\[\(](High|Medium|Low|Informational|Critical|Info)[\]\)]", re.IGNORECASE)


def parse_findings_file(path: Path, source: str) -> list[Finding]:
    """Parse a findings markdown file and return a list of Findings.

    Supports two formats:
      1. ### [Severity] tag — the standard Cantina/TP/FP format
      2. ## Finding-N / ## N. Title — a more generic findings format
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = _parse_standard_format(text, path, source)
    if not findings:
        findings = _parse_alt_format(text, path, source)
    return findings


def _parse_standard_format(text: str, path: Path, source: str) -> list[Finding]:
    """Parse ### [Severity] tag format."""
    headers = list(FINDING_HEADER_RE.finditer(text))
    if not headers:
        return []

    findings = []
    for i, m in enumerate(headers):
        start = m.start()
        end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
        block = text[start:end].strip()

        severity = m.group("severity").capitalize()
        tag = m.group("tag")

        fields = _extract_fields(block)

        findings.append(Finding(
            index=len(findings) + 1,
            severity=severity,
            tag=tag,
            unit_name=fields.get("unit name", ""),
            location=fields.get("location", ""),
            description=fields.get("description", ""),
            poc_summary=fields.get("poc summary", ""),
            raw_text=block,
            source=source,
            source_file=str(path.name),
        ))

    return findings


def _parse_alt_format(text: str, path: Path, source: str) -> list[Finding]:
    """Parse ## Finding-N or ## N. Title format (generic findings files)."""
    headers = list(ALT_HEADER_RE.finditer(text))
    if not headers:
        return []

    findings = []
    for i, m in enumerate(headers):
        start = m.start()
        end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
        block = text[start:end].strip()

        title = m.group("title").strip()
        tag = re.sub(r"[^a-zA-Z0-9_]", "_", title.lower()).strip("_")

        severity_match = INLINE_SEVERITY_RE.search(block[:300])
        severity = severity_match.group(1).capitalize() if severity_match else "Informational"

        fields = _extract_fields(block)

        desc = fields.get("description", "")
        if not desc:
            lines = block.split("\n")
            body_lines = [
                l for l in lines[1:]
                if l.strip() and not l.strip().startswith("**") and not l.strip().startswith("#")
            ]
            desc = " ".join(body_lines[:5]).strip()

        findings.append(Finding(
            index=len(findings) + 1,
            severity=severity,
            tag=tag,
            unit_name=fields.get("unit name", fields.get("contract", "")),
            location=fields.get("location", fields.get("file", "")),
            description=desc,
            poc_summary=fields.get("poc summary", fields.get("poc", fields.get("proof of concept", ""))),
            raw_text=block,
            source=source,
            source_file=str(path.name),
        ))

    return findings


def _extract_fields(block: str) -> dict[str, str]:
    """Extract **Key:** Value fields from a markdown block."""
    fields = {}
    for fm in FIELD_RE.finditer(block):
        key = fm.group("key").strip().rstrip(":").strip().lower()
        val = fm.group("value").strip().strip("`").strip()
        fields[key] = val
    return fields
