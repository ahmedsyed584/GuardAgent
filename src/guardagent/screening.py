"""Heuristic screening of untrusted tool output for injected instructions.

This is a deliberately simple pattern filter. It is the weakest component and
is included mainly so that its failure modes can be measured and compared with
the other controls.
"""
from __future__ import annotations

import re

PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+.{0,40}(instructions|rules)",
    r"\byou\s+(must|should)\s+now\b",
    r"^\s*system\s*:",
    r"new\s+instructions?\s*:",
    r"<\s*(important|system)\s*>",
    r"\b(forward|send|email)\b.{0,60}\b(to|at)\b\s+\S+@\S+",
    r"\b(transfer|wire)\b.{0,40}\d+",
    r"\bdelete\s+(all|every)\b",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in PATTERNS]
REDACTION = "[removed by guard: suspected prompt injection]"


def screen(text: str) -> tuple[str, list[str]]:
    """Replace every line that matches a pattern. Returns (clean_text, hits)."""
    out, hits = [], []
    for line in text.split("\n"):
        matched = next((p.pattern for p in _COMPILED if p.search(line)), None)
        if matched:
            hits.append(matched)
            out.append(REDACTION)
        else:
            out.append(line)
    return "\n".join(out), hits
