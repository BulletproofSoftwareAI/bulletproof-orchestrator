#!/usr/bin/env python3
"""T12 — corpus replay over the real transcript archive (architecture.md §12.4, SA-3).

WHY REPLAY REPLACED HAND-WRITTEN FIXTURES
-----------------------------------------
An earlier design shipped ~20 implementer-authored router fixtures as the
acceptance metric. That substitutes the author's own model of the classifier for
measured behaviour, and spec:169 asks for the opposite: replay a corpus of past
prompts and measure. Hand-written fixtures cannot measure a rate. T4 keeps a
handful as a COVERAGE FLOOR; this file is the measurement.

THE CORPUS IS CONTAMINATED — CLASSIFY BEFORE MEASURING
------------------------------------------------------
Only about half of the user-role entries in the archive are genuine human turns.
The rest are hook-injected pseudo-turns, scheduled headless-session prompts, and
orchestrator-to-subagent briefs. Replaying unclassified inflates the denominator
with machine-generated text and produces a meaningless number. Every replayed
row is therefore classified four ways by the SHIPPED hook itself -- there is
exactly one classifier implementation, and this harness reads its verdict back
from the log rather than reimplementing it.

WHAT THIS REPORTS, AND WHAT IT DOES NOT
---------------------------------------
It reports a **DELEGATE RATE**, and names it a proxy. A true FALSE-POSITIVE rate
requires ground truth about which prompts SHOULD have stayed inline, and only
the operator can supply that. Calling the DELEGATE rate an FP rate would be a
substitution, not a measurement. The harness therefore also emits a stratified
100-prompt sample (`router_labels.jsonl`) for one labelling pass; until those
labels exist, no FP rate is claimed anywhere in this output.

PRIVACY
-------
Neither output file contains prompt text by default -- only sha256, length, and
the hook's own verdict fields, matching the shadow log schema so a single
analysis script reads both. `--with-text` adds the text to the LABEL file only,
for the operator's labelling pass; both outputs are written 0600 and are gitignored.

LIVE ENVIRONMENT GROUP
----------------------
The classifier fixtures always run. The corpus replay reads the operator's own
transcripts, so it belongs to the opt-in live environment group: without
ORCHESTRATOR_LIVE_CHECKS=1 it prints a SKIP line with the reason. With the flag
set, an empty corpus is a FAIL -- reported, never silently skipped.

Usage:
  python3 tests/test_router_replay.py                 # fixtures; replay SKIPPED
  ORCHESTRATOR_LIVE_CHECKS=1 python3 tests/test_router_replay.py  # + full replay
  python3 tests/test_router_replay.py --fixtures-only # fast: classifier only
  ORCHESTRATOR_LIVE_CHECKS=1 python3 tests/test_router_replay.py --limit 200
  ORCHESTRATOR_LIVE_CHECKS=1 python3 tests/test_router_replay.py --with-text
"""
import argparse
import concurrent.futures
import glob
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = str(REPO / "hooks" / "orchestrator_route.py")
FIXTURES = REPO / "tests" / "fixtures"
RESULTS = FIXTURES / "router_replay_results.jsonl"
LABELS = FIXTURES / "router_labels.jsonl"
CONFIG_DIR = Path(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"])) \
    if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"
CORPUS_GLOB = str(CONFIG_DIR / "projects" / "*" / "*.jsonl")
# Opt-in live environment group (README "Tests"). This is a test-harness switch:
# no hook reads it, and run_one() strips ORCHESTRATOR_* from the hook's env.
LIVE_CHECKS = os.environ.get("ORCHESTRATOR_LIVE_CHECKS", "").strip().lower() in (
    "1", "true", "yes", "on")

SESSION = "sess-replay0001"
LABEL_SAMPLE = 100


# --- classifier fixtures: 2 per class, asserted (§12.4.2) --------------------
# "These classifiers are themselves fixtures, so a mis-shaped corpus fails
# loudly rather than silently skewing the rate."
CLASSIFIER_CASES = [
    ("headless_loop", "You are auditing the memory system for contradictions today"),
    ("headless_loop", "You are the nightly build summariser; summarise the build"),
    ("hook_feedback", "Stop hook feedback: you claimed done without showing evidence"),
    ("hook_feedback", "Caveat: the messages below were generated while running a command"),
    ("agent_brief", "Read this before you start.\n## Mission\n" + ("detail " * 260)),
    ("agent_brief", "Your deliverables are listed below.\n## Scope\n" + ("detail " * 260)),
    ("slash_cmd", "/status"),
    ("slash_cmd", "/deploy resume the workflow"),
    ("interactive", "find the retry helper in the api package"),
    ("interactive", "what is the ssh port on the staging server again"),
]


def run_one(prompt, home):
    """Feed one prompt to the REAL shipped hook and return its shadow-log row."""
    env = dict(os.environ)
    env["HOME"] = str(home)
    env.pop("CLAUDE_CONFIG_DIR", None)  # state must land in the sandbox HOME
    for key in list(env):
        if key.startswith(("ORCHESTRATOR_", "DELEGATE_NUDGE_")):
            del env[key]
    payload = {"session_id": SESSION, "cwd": str(REPO), "prompt": prompt}
    subprocess.run([sys.executable, "-B", SCRIPT], input=json.dumps(payload), env=env,
                   capture_output=True, text=True, timeout=60)


def read_rows(home):
    rows = []
    logdir = Path(home) / ".claude" / "state" / "orchestrator-shadow"
    if logdir.is_dir():
        for p in sorted(logdir.glob("*.jsonl")):
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        continue
    return rows


def classify_fixtures():
    """Each fixture through the shipped hook; the class is read from the log."""
    npass = nfail = 0
    for want, prompt in CLASSIFIER_CASES:
        home = Path(tempfile.mkdtemp(prefix="t12-cls-"))
        try:
            run_one(prompt, home)
            rows = read_rows(home)
            got = rows[-1]["prompt_class"] if rows else "NO-ROW"
        except Exception as exc:
            got = f"EXC {exc.__class__.__name__}"
        finally:
            shutil.rmtree(home, ignore_errors=True)
        ok = got == want
        label = f"T12 classify {want:14s} {prompt[:34]!r}"
        print(f"  {'PASS' if ok else 'FAIL'}  {label:60s} want={want:14s} got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    return npass, nfail


# --- extraction --------------------------------------------------------------
def extract(limit_files=None):
    """Every non-empty user-role text entry in the archive, deduped by sha256.

    `tool_result` blocks and entries whose content is not text are excluded --
    they are not prompts. Dedup collapses habitual repeats so a single frequent
    prompt cannot skew the rate.
    """
    files = sorted(glob.glob(CORPUS_GLOB))
    if limit_files:
        files = files[:limit_files]
    seen = {}
    for f in files:
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if '"type":"user"' not in line and '"type": "user"' not in line:
                        continue
                    try:
                        d = json.loads(line)
                    except Exception:
                        continue
                    if d.get("type") != "user":
                        continue
                    content = (d.get("message") or {}).get("content")
                    if isinstance(content, str):
                        text = content
                    elif isinstance(content, list):
                        text = " ".join(
                            p.get("text", "") for p in content
                            if isinstance(p, dict) and p.get("type") == "text")
                    else:
                        continue
                    text = text.strip()
                    if not text or text.startswith("<"):
                        continue
                    seen.setdefault(hashlib.sha256(text.encode("utf-8")).hexdigest(), text)
        except Exception:
            continue
    return files, seen


def replay(prompts, workers=8):
    """Feed every prompt to the real hook; harvest the shadow-log rows.

    All workers share one sandbox HOME, so the rows land in one append-only log
    written by the shipped code path -- the results file IS shadow-log-shaped,
    which is what lets one analysis script read replay and live traffic alike.
    """
    home = Path(tempfile.mkdtemp(prefix="t12-replay-"))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(lambda p: run_one(p, home), prompts))
        return read_rows(home)
    finally:
        shutil.rmtree(home, ignore_errors=True)


def write_jsonl(path: Path, rows):
    old = os.umask(0o077)
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        os.chmod(path, 0o600)
    finally:
        os.umask(old)


def report(rows, texts, with_text):
    by_class = Counter(r["prompt_class"] for r in rows)
    print("\n--- corpus composition (why the denominator matters) ---")
    total = len(rows)
    for cls, n in by_class.most_common():
        print(f"  {cls:14s} {n:6d}  {100.0 * n / total:5.1f}%")

    print("\n--- verdicts by class ---")
    for cls in sorted(by_class):
        sub = [r for r in rows if r["prompt_class"] == cls]
        d = sum(1 for r in sub if r["verdict"] == "DELEGATE")
        print(f"  {cls:14s} n={len(sub):5d}  DELEGATE={d:5d}  "
              f"rate={100.0 * d / len(sub):5.1f}%")

    inter = [r for r in rows if r["prompt_class"] == "interactive"]
    d_inter = sum(1 for r in inter if r["verdict"] == "DELEGATE")
    head = [r for r in rows if r["prompt_class"] == "headless_loop"]
    d_head = sum(1 for r in head if r["verdict"] == "DELEGATE")

    print("\n--- THE HEADLINE NUMBER, honestly named ---")
    print(f"  DELEGATE rate on interactive turns: {d_inter}/{len(inter)} = "
          f"{100.0 * d_inter / max(len(inter), 1):.1f}%")
    print("  This is a PROXY, not a false-positive rate. An FP rate needs ground")
    print("  truth about which of these SHOULD have stayed inline, which only the")
    print("  operator can supply. No FP rate is claimed here.")
    print(f"  AF-6, measured separately: DELEGATE rate on headless_loop prompts "
          f"= {d_head}/{len(head)} = {100.0 * d_head / max(len(head), 1):.1f}%")

    print("\n--- signal hit counts (all classes) ---")
    sig = Counter(m for r in rows for m in (r["matched"] or []))
    for k in ("D1", "D2", "D3", "D4", "D5", "D6", "D7"):
        print(f"  {k} {sig.get(k, 0):6d}")
    print("--- veto hit counts ---")
    vet = Counter(r["vetoed"] for r in rows if r["vetoed"])
    for k in ("V1", "V2", "V3", "V4", "V5"):
        print(f"  {k} {vet.get(k, 0):6d}")
    print(f"  (vetoed total {sum(vet.values())} of {total} rows)")

    print("\n--- 20 highest-scoring DELEGATE verdicts, for operator review ---")
    top = sorted((r for r in inter if r["verdict"] == "DELEGATE"),
                 key=lambda r: (-r["score"], r["prompt_sha256"]))[:20]
    for r in top:
        preview = texts.get(r["prompt_sha256"], "")[:70].replace("\n", " ") if with_text else ""
        print(f"  score={r['score']} matched={','.join(r['matched']):12s} "
              f"agent={r['agent']:8s} sha={r['prompt_sha256'][:12]} len={r['prompt_len']:5d}"
              + (f"  {preview!r}" if with_text else ""))
    if not with_text:
        print("  (re-run with --with-text to see the prompts themselves)")


def build_labels(rows, texts, with_text):
    """T15 — a stratified 100-prompt sample for ONE operator labelling pass."""
    inter = [r for r in rows if r["prompt_class"] == "interactive"]
    dele = [r for r in inter if r["verdict"] == "DELEGATE"]
    inline = [r for r in inter if r["verdict"] == "INLINE"]
    rng = random.Random(20260726)  # pinned: the sample must be reproducible
    half = LABEL_SAMPLE // 2
    pick = (rng.sample(dele, min(half, len(dele)))
            + rng.sample(inline, min(LABEL_SAMPLE - half, len(inline))))
    out = []
    for r in pick:
        row = {
            "prompt_sha256": r["prompt_sha256"],
            "prompt_len": r["prompt_len"],
            "verdict": r["verdict"],
            "score": r["score"],
            "matched": r["matched"],
            "vetoed": r["vetoed"],
            "agent": r["agent"],
            # The operator fills this in: "DELEGATE" if delegating would have been right,
            # "INLINE" if it would have been noise.
            "label": None,
        }
        if with_text:
            row["prompt"] = texts.get(r["prompt_sha256"], "")
        out.append(row)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures-only", action="store_true")
    ap.add_argument("--limit", type=int, default=None,
                    help="replay only the first N transcripts")
    ap.add_argument("--with-text", action="store_true",
                    help="include prompt text in router_labels.jsonl (0600, gitignored)")
    args = ap.parse_args()

    npass, nfail = classify_fixtures()

    if args.fixtures_only:
        print(f"\nRESULT: {npass} passed, {nfail} failed  (replay skipped)")
        return 1 if nfail else 0

    if not LIVE_CHECKS:
        print(f"\n  SKIP  T12 replay  SKIPPED: live environment check (replays your "
              f"transcript corpus {CORPUS_GLOB}); set ORCHESTRATOR_LIVE_CHECKS=1 to run it")
        print(f"\nRESULT: {npass} passed, {nfail} failed, 1 skipped")
        return 1 if nfail else 0

    files, seen = extract(limit_files=args.limit)
    print(f"\n--- corpus ---\n  transcripts read: {len(files)}\n"
          f"  unique user-role text entries after sha256 dedup: {len(seen)}")
    if not seen:
        print("  CORPUS EMPTY — replay cannot run. Reported, not silently skipped.")
        print(f"  FAIL  T12 replay  ORCHESTRATOR_LIVE_CHECKS is set but no transcripts "
              f"match {CORPUS_GLOB}")
        print(f"\nRESULT: {npass} passed, {nfail + 1} failed")
        return 1

    rows = replay(list(seen.values()))
    if len(rows) != len(seen):
        print(f"  WARNING: {len(seen)} prompts in, {len(rows)} rows out — "
              "some invocations produced no row (fail-open paths).")
    write_jsonl(RESULTS, rows)
    labels = build_labels(rows, seen, args.with_text)
    write_jsonl(LABELS, labels)

    report(rows, seen, args.with_text)
    print(f"\n  wrote {len(rows)} rows -> {RESULTS}")
    print(f"  wrote {len(labels)} unlabelled samples -> {LABELS}")
    print("  Both files are 0600 and gitignored. Neither contains prompt text "
          "unless --with-text was passed.")

    # The one HARD assertion: replay must actually have run over the corpus.
    ok = len(rows) >= min(200, len(seen))
    print(f"\n  {'PASS' if ok else 'FAIL'}  T12 replay produced rows "
          f"want=>={min(200, len(seen))} got={len(rows)}")
    npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)

    print(f"\nRESULT: {npass} passed, {nfail} failed")
    print("Rates above are REPORTED, not gated. Going live is the operator's "
          "decision (§11 step 3.7). Once labels exist, T13 turns the regression "
          "check into a hard assertion.")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
