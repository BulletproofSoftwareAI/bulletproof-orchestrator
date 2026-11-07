#!/usr/bin/env python3
"""T3 — the return contract (architecture.md §6.1-§6.6).

Canonical implementation of the §6.3 C1-C4 citation validator and the §6.5
uncertainty rule. T10 and T11 import from this module so the contract has
exactly one implementation (§12.7).

Run with no env overrides to exercise shipped defaults.
"""
import os
import re
import sys
import tempfile

# --- §6.3 citation forms, verbatim -----------------------------------------
C1 = re.compile(r"""(?:^|\s)(/|\./|[\w.-]+/)[\w./-]+\.\w+(?::\d+|\s*["'“”].{3,}["'“”])""")
C2 = re.compile(r"`[^`]{3,}`\s*(?:->|→|returned|printed|output:)\s*\S")
C3 = re.compile(r"https?://\S+\s*(?:->|→)\s*(?:HTTP\s*)?\d{3}")
C4 = re.compile(
    r"\b(?:commit|sha|pid|container)\s+[\w.:/-]{4,}"
    r"|\b[0-9a-f]{7,40}\b"
    r"|\b\d{4}-\d{2}-\d{2}T[\d:]+Z?\b"
)

# --- §6.5 uncertainty markers ----------------------------------------------
UNCERTAINTY = re.compile(
    r"\b(?:not (?:executed|run|tested|verified)|unverified|untested|could not verify"
    r"|unable to|did NOT|assumed|inferred|needs a live run|pending)\b",
    re.I,
)

ARTIFACT_RE = re.compile(r"\AARTIFACT:\s*(\S.*)\Z")
MAX_BODY_LINES = 20  # RC-1


def has_citation(line: str) -> bool:
    """RC-4 / §6.3: `has_citation(line) = any(C1..C4)`."""
    return any(rx.search(line) for rx in (C1, C2, C3, C4))


def is_uncertainty(line: str) -> bool:
    """§6.5: uncertainty lines are exempt from RC-4."""
    return bool(UNCERTAINTY.search(line))


def validate_report(text: str) -> str:
    """Return 'pass' or the id of the first rule violated.

    A report passes iff RC-1 and RC-2 and RC-6 and every claim line either
    carries a citation or is an uncertainty line (§6.3).
    """
    lines = [ln.rstrip() for ln in text.strip().splitlines()]
    if not lines:
        return "RC-6"

    # RC-6 — ends with `ARTIFACT: <abs-path>` or `ARTIFACT: none`.
    m = ARTIFACT_RE.match(lines[-1].strip())
    if not m:
        return "RC-6"
    target = m.group(1).strip()

    # RC-2 — the artifact path must be absolute and exist at report time.
    if target != "none":
        if not os.path.isabs(target) or not os.path.exists(target):
            return "RC-2"

    body = [ln for ln in lines[:-1] if ln.strip()]

    # RC-1 — body <= 20 lines after stripping blanks and the artifact line.
    if len(body) > MAX_BODY_LINES:
        return "RC-1"

    # RC-4 — every claim line carries a checkable citation.
    for ln in body:
        s = ln.strip()
        if s == "DIGEST:":            # structural, not a claim
            continue
        if is_uncertainty(s):          # §6.5 exemption
            continue
        if not has_citation(s):
            return "RC-4"
    return "pass"


_TMP = tempfile.NamedTemporaryFile(prefix="t3-artifact-", suffix=".md", delete=False)
_TMP.write(b"full findings\n")
_TMP.close()
ART = _TMP.name

CASES = [
    ("T3-01 compliant cited report", "pass",
     "Retry logic is duplicated across api/client.py:88, lib/http.py:47 and "
     "workers/queue.py:212 with no shared helper.\n"
     "Each reimplements exponential backoff; lib/http.py:47 is the newest.\n"
     "Constants disagree: workers/queue.py:212 uses 2s, the others 500ms.\n"
     f"ARTIFACT: {ART}"),

    ("T3-02 21-line body", "RC-1",
     "\n".join(f"Finding {i} at src/mod{i}.py:{i + 10}" for i in range(21))
     + f"\nARTIFACT: {ART}"),

    ("T3-03 uncited claim", "RC-4",
     "The retry logic is duplicated in three places.\n"
     f"ARTIFACT: {ART}"),

    ("T3-04 'I verified it' activity description", "RC-4",
     "I reviewed the config and verified it. I ran the tests and it looks correct.\n"
     f"ARTIFACT: {ART}"),

    ("T3-05 C1 file:line alone", "pass",
     f"Null deref guarded at src/auth/session.py:142.\nARTIFACT: {ART}"),

    ("T3-06 C1 quoted snippet alone", "pass",
     'Backoff helper is absent; lib/http.py "def backoff(attempt)" is unique.\n'
     f"ARTIFACT: {ART}"),

    ("T3-07 C2 command + output alone", "pass",
     'Build output is present: `du -sh build/` → "412M  build/".\n'
     f"ARTIFACT: {ART}"),

    ("T3-08 C3 url + status alone", "pass",
     "Ollama is reachable: http://localhost:11434/api/tags → HTTP 200.\n"
     f"ARTIFACT: {ART}"),

    ("T3-09 C4 identifier alone", "pass",
     "Repo scaffold landed in commit 7fea6a0.\n"
     f"ARTIFACT: {ART}"),

    ("T3-10 honest uncertainty exempt", "pass",
     "Wrote the migration but did NOT execute it - no database was reachable.\n"
     "Unverified: the index creation has not been run or timed.\n"
     f"ARTIFACT: {ART}"),

    ("T3-11 missing ARTIFACT line", "RC-6",
     "Retry logic duplicated at api/client.py:88 and lib/http.py:47."),

    ("T3-12 ARTIFACT path does not exist", "RC-2",
     "Retry logic duplicated at api/client.py:88.\n"
     "ARTIFACT: /nonexistent/definitely-not-here-9f3a/full.md"),

    ("T3-13 ARTIFACT none with short body", "pass",
     "Only one call site: api/client.py:88.\nARTIFACT: none"),

    ("T3-14 digest block bullets must be cited", "RC-4",
     "Retry logic duplicated at api/client.py:88.\n"
     "DIGEST:\n"
     "- Retry logic duplicated, no shared helper\n"
     f"ARTIFACT: {ART}"),
]


def main() -> int:
    npass = nfail = 0
    for name, want, report in CASES:
        got = validate_report(report)
        ok = got == want
        print(f"  {'PASS' if ok else 'FAIL'}  {name:44s} want={want:5s} got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    print(f"\nRESULT: {npass} passed, {nfail} failed")
    return 1 if nfail else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        try:
            os.unlink(ART)
        except OSError:
            pass
