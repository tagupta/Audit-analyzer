"""Data models for findings and protocol metadata."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Finding:
    """A single security finding parsed from a markdown report."""

    index: int
    severity: str
    tag: str
    unit_name: str
    location: str
    description: str
    poc_summary: str
    raw_text: str
    source: str  # "tp", "fp", "unverified", "raw"
    source_file: str
    code_snippet: str = ""
    verdict: str = ""
    is_duplicate_of: Optional[int] = None
    agreed_severity: str = ""
    notes: str = ""


@dataclass
class ProtocolInfo:
    """Metadata about a discovered protocol folder."""

    name: str
    root: Path
    tp_files: list = field(default_factory=list)
    fp_files: list = field(default_factory=list)
    unverified_files: list = field(default_factory=list)
    findings_files: list = field(default_factory=list)
    sol_files: list = field(default_factory=list)

    @property
    def has_classified_findings(self) -> bool:
        return bool(self.tp_files or self.fp_files)

    @property
    def has_any_findings(self) -> bool:
        return bool(
            self.tp_files
            or self.fp_files
            or self.unverified_files
            or self.findings_files
        )

    @property
    def mode(self) -> str:
        """Return 'classified' if TP/FP files exist, else 'findings'."""
        if self.has_classified_findings:
            return "classified"
        return "findings"
