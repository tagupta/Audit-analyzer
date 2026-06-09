"""Duplicate detection across findings using multiple similarity signals."""

import os
import re

from .models import Finding
from .code_linker import extract_file_reference, extract_function_reference

ROOT_CAUSE_KEYWORDS = {
    "reentrancy", "reentrant", "nonreentrant",
    "overflow", "underflow",
    "access control", "authorization", "permission",
    "blocklist", "blocked", "deny", "sanctioned",
    "approve", "allowance", "spender",
    "domain separator", "eip712", "eip-712", "permit",
    "multiplier", "dos", "denial",
    "zero address", "zero-address",
    "oracle", "stale", "price",
    "fee-on-transfer", "deflationary",
    "pause", "unpause",
    "replay", "nonce",
    "delegate", "delegatecall",
    "callback", "msg.sender",
    "front-run", "frontrun", "sandwich",
    "flash loan", "flashloan",
    "slippage", "deadline",
    "initializer", "initialize", "reinitialize",
    "selfdestruct", "suicide",
    "unchecked return", "return value",
    "timestamp", "block.timestamp",
}


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower().strip())


def _jaccard(a: str, b: str) -> float:
    sa = set(a.split())
    sb = set(b.split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _root_cause_overlap(a: str, b: str) -> float:
    kw_a = {kw for kw in ROOT_CAUSE_KEYWORDS if kw in a}
    kw_b = {kw for kw in ROOT_CAUSE_KEYWORDS if kw in b}
    if not kw_a or not kw_b:
        return 0.0
    return len(kw_a & kw_b) / len(kw_a | kw_b)


def detect_duplicates(findings: list[Finding]) -> None:
    """Mark findings that appear to be duplicates using multiple signals."""
    if len(findings) < 2:
        return

    descs = [_normalize(f.description) for f in findings]
    locations = [_normalize(f.location) for f in findings]
    tags = [_normalize(f.tag) for f in findings]

    for i in range(len(findings)):
        if findings[i].is_duplicate_of is not None:
            continue
        for j in range(i + 1, len(findings)):
            if findings[j].is_duplicate_of is not None:
                continue

            desc_sim = _jaccard(descs[i], descs[j])
            loc_sim = _jaccard(locations[i], locations[j])
            tag_sim = _jaccard(tags[i], tags[j])

            file_i = extract_file_reference(findings[i].location) or ""
            file_j = extract_file_reference(findings[j].location) or ""
            same_file = (
                file_i
                and file_j
                and os.path.basename(file_i) == os.path.basename(file_j)
            )

            func_i = extract_function_reference(findings[i].location) or findings[i].unit_name
            func_j = extract_function_reference(findings[j].location) or findings[j].unit_name
            same_func = func_i and func_j and func_i.lower() == func_j.lower()

            root_cause_sim = _root_cause_overlap(descs[i], descs[j])

            is_dup = False
            if desc_sim > 0.50:
                is_dup = True
            elif desc_sim > 0.30 and loc_sim > 0.4:
                is_dup = True
            elif tag_sim > 0.6 and same_file:
                is_dup = True
            elif root_cause_sim > 0.5 and same_file:
                is_dup = True
            elif same_func and same_file and desc_sim > 0.25:
                is_dup = True

            if is_dup:
                findings[j].is_duplicate_of = findings[i].index
