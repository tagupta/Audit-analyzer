# Sol Audit Analyzer

**Automated Solidity security audit report generator.** Parses protocol audit findings, cross-references them against source contracts, detects duplicates, and generates structured analysis reports — all with zero external dependencies.

---

## Why This Exists

Security audits for Solidity protocols produce findings scattered across multiple markdown files — true positives, false positives, unverified issues, and raw finding dumps. Reviewing these manually is tedious, error-prone, and makes it hard to see the full picture.

**Sol Audit Analyzer** automates the boring parts:
- Discovers all finding files regardless of naming convention
- Parses every finding's severity, location, description, and PoC
- Cross-references each finding against the actual `.sol` source code
- Detects duplicate findings using text similarity + root-cause keyword analysis
- Classifies findings using PoC evidence, `@audit-q` annotations, and heuristics
- Generates structured reports with executive summaries, severity breakdowns, and detailed analysis

## Features

| Feature | Description |
|---------|-------------|
| **Auto-discovery** | Scans protocol folders for TP/FP/unverified/raw findings files — supports multiple naming conventions |
| **Dual mode** | **Classified mode** (TP/FP split) and **Findings-only mode** (raw findings without classification) |
| **Code cross-referencing** | Matches findings to actual Solidity functions/contracts and embeds code snippets |
| **Duplicate detection** | Multi-signal dedup using Jaccard similarity, root-cause keywords, file/function overlap |
| **Verdict assignment** | Heuristic classification using PoC text, `@audit-q` annotations, code evidence |
| **FP reclassification** | Detects misclassified false positives that are actually valid bugs |
| **Multiple output formats** | Markdown reports and JSON for programmatic use |
| **Zero dependencies** | Pure Python standard library — runs anywhere with Python 3.10+ |

## Installation

```bash
# Clone the repo
git clone https://github.com/tanugupta/sol-audit-analyzer.git
cd sol-audit-analyzer

# Install as a package (optional)
pip install -e .

# Or just run directly
python -m sol_audit_analyzer --help
```

## Quick Start

```bash
# Analyze a single protocol folder
python -m sol_audit_analyzer path/to/protocol

# Discover and analyze ALL protocol folders in your workspace
python -m sol_audit_analyzer --all

# Overwrite existing reports
python -m sol_audit_analyzer --all --force

# Output as JSON for programmatic consumption
python -m sol_audit_analyzer path/to/protocol --format json

# Specify workspace root for --all discovery
python -m sol_audit_analyzer --all --workspace /path/to/workspace
```

## Supported Finding File Formats

The analyzer auto-discovers findings files using these naming patterns:

| Category | File Patterns |
|----------|---------------|
| **True Positives** | `*_tp_findings.md`, `true_positives*.md` |
| **False Positives** | `*_fp_findings.md`, `false_positives*.md` |
| **Unverified** | `unverified*.md` |
| **Combined/Raw** | `Findings.md` |

### Expected Markdown Format

Findings should follow this structure:

```markdown
### [High] finding_tag_name

**Unit Name:** `ContractName`
**Location:** `src/Contract.sol`, function `functionName`
**Description:** Description of the vulnerability...
**PoC Summary:** Summary of proof of concept...
```

The parser also supports an alternate format:

```markdown
## Finding-1: Title of Finding

**Severity:** High
**Location:** src/Contract.sol
Description text...
```

## How It Works

### 1. Discovery
The analyzer walks the target directory and categorizes every markdown file it finds based on naming patterns. It also discovers all `.sol` source files (excluding test/mock/script directories and common dependency folders).

### 2. Parsing
Each findings file is parsed to extract individual findings with their severity, tag, unit name, location, description, and PoC summary. The parser handles multiple markdown formats transparently.

### 3. Code Cross-Referencing
For each finding, the analyzer:
- Extracts the `.sol` file reference from the location field
- Loads the source file and searches for the referenced function/contract
- Embeds a 15-20 line code snippet in the report

### 4. Verdict Assignment
Findings are classified using multiple signals:

| Source | Verdict Logic |
|--------|---------------|
| **TP findings** | PoC confirmation text -> code evidence -> plausible |
| **FP findings** | `@audit-q` annotations -> PoC contradiction -> design/trust heuristics |
| **Unverified** | PoC presence -> code evidence -> design keywords |
| **Raw findings** | PoC + code evidence combination -> design concern detection |

### 5. Duplicate Detection
The dedup engine uses a multi-signal approach:
- **Jaccard text similarity** on descriptions (threshold: 0.50 for strong match)
- **Location overlap** combined with moderate text similarity
- **Tag similarity** combined with same-file reference
- **Root-cause keyword matching** (30+ security-specific keywords like "reentrancy", "access control", "oracle", "slippage")
- **Function/contract name matching** with description overlap

### 6. Report Generation

**Classified Mode** (TP/FP present) produces:
- Executive summary with counts and severity breakdown
- TP summary table with validity and uniqueness status
- Detailed TP analysis with code snippets
- FP summary with reclassification verdicts
- Misclassified FP section (false positives that are actually valid)
- De-duplication analysis
- Unverified findings section
- Statistics dashboard

**Findings-Only Mode** (no TP/FP split) produces:
- Executive summary with total/unique counts
- Verdict and severity breakdowns
- Full findings table with dedup status
- Detailed analysis per unique finding
- De-duplication analysis
- Statistics

## Output Examples

### Classified Mode (Executive Summary)

```
## Executive Summary

- True Positive findings reported: 17
- Unique TP findings (after de-dup): 10
- Duplicate TP findings: 7
- False Positive findings reported: 28
- FP promoted to valid (misclassified): 11
- FP confirmed as false positive: 10
- Unverified findings reported: 45
```

### JSON Output

```json
{
  "protocol": "summer-contracts-v2",
  "summary": {
    "total": 62,
    "unique": 39,
    "duplicates": 23,
    "severity_breakdown": {"Medium": 7, "Low": 32},
    "verdict_breakdown": {
      "Valid (code reference found)": 7,
      "Plausible (code found, needs review)": 26
    }
  }
}
```

## Project Structure

```
audit-analyzer/
├── pyproject.toml                    # Package configuration
├── requirements.txt                  # Dependencies (none!)
├── README.md                         # This file
└── sol_audit_analyzer/
    ├── __init__.py                   # Package metadata
    ├── __main__.py                   # python -m entry point
    ├── cli.py                        # CLI argument parsing
    ├── models.py                     # Finding and ProtocolInfo data classes
    ├── discovery.py                  # File/folder discovery logic
    ├── parser.py                     # Markdown findings parser
    ├── code_linker.py                # Solidity source cross-referencing
    ├── dedup.py                      # Duplicate detection engine
    ├── verdicts.py                   # Heuristic verdict assignment
    ├── report.py                     # Report generators (markdown + JSON)
    └── pipeline.py                   # Orchestration pipeline
```

## Extending the Analyzer

### Adding a New Finding File Pattern
Edit `discovery.py` and add your pattern to `TP_PATTERNS`, `FP_PATTERNS`, `UNVERIFIED_PATTERNS`, or `COMBINED_FINDINGS`.

### Adding Root-Cause Keywords
Edit `dedup.py` and add keywords to `ROOT_CAUSE_KEYWORDS` to improve duplicate detection for specific vulnerability classes.

### Adding a New Output Format
1. Add a generator function in `report.py`
2. Wire it into `pipeline.py`'s `_run_classified` and `_run_findings_only`
3. Add the format option to `cli.py`

## Requirements

- **Python 3.10+**
- No external dependencies

## License

MIT
