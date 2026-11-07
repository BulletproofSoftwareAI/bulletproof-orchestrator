#!/usr/bin/env python3
"""T13 — the SINGLE analysis path over replay results AND the shadow log (§12.4.4).

Replay (T12) and the shadow log (§9.6.3) are the same measurement taken from
historical and live traffic respectively, in the same schema, joined on
`prompt_sha256`. Replay answers "would this have been noisy?" before the hook
ships; shadow answers "is it noisy?" once it does. They must not grow two
different rate calculations, so the rate is computed here and nowhere else.

WHAT IS AND IS NOT CLAIMED
--------------------------
Without operator labels this prints a DELEGATE RATE and calls it a proxy. A
false-positive rate requires ground truth about which prompts SHOULD have stayed
inline; that is the operator's to supply in `tests/fixtures/router_labels.jsonl`. Naming
the DELEGATE rate an FP rate would be a substitution, and it is not made here.

Once labels exist, the FP rate is computed AND ratcheted: a later change that
raises it above the recorded baseline exits non-zero. That is the one hard
assertion in the measurement path (§12.4.3).

  python3 tests/analyze_router_signal.py
  python3 tests/analyze_router_signal.py --update-baseline   # after a review
"""
import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures"
RESULTS = FIXTURES / "router_replay_results.jsonl"
LABELS = FIXTURES / "router_labels.jsonl"
BASELINE = FIXTURES / "router_fp_baseline.json"
CONFIG_DIR = Path(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"])) \
    if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"
SHADOW_DIR = CONFIG_DIR / "state" / "orchestrator-shadow"


def load_jsonl(path: Path):
    rows = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def load_all():
    """Replay rows + live shadow rows, tagged by origin. One schema, one reader."""
    rows = []
    for r in load_jsonl(RESULTS):
        r["_origin"] = "replay"
        rows.append(r)
    if SHADOW_DIR.is_dir():
        for p in sorted(SHADOW_DIR.glob("*.jsonl")):
            for r in load_jsonl(p):
                r["_origin"] = "shadow"
                rows.append(r)
    return rows


def section(title):
    print(f"\n--- {title} ---")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--update-baseline", action="store_true")
    args = ap.parse_args()

    rows = load_all()
    if not rows:
        print("No data. Run tests/test_router_replay.py first, or accumulate "
              "shadow rows by using the hooks. Reported, not silently passed.")
        return 1

    by_origin = Counter(r["_origin"] for r in rows)
    by_hook = Counter(r.get("hook") for r in rows)
    section("inputs")
    print(f"  replay rows : {by_origin.get('replay', 0)}  ({RESULTS})")
    print(f"  shadow rows : {by_origin.get('shadow', 0)}  ({SHADOW_DIR})")
    print(f"  by hook     : {dict(by_hook)}")

    route = [r for r in rows if r.get("hook") == "route"]
    if route:
        section("route: composition and verdicts by class")
        classes = Counter(r.get("prompt_class") for r in route)
        for cls, n in classes.most_common():
            sub = [r for r in route if r.get("prompt_class") == cls]
            d = sum(1 for r in sub if r.get("verdict") == "DELEGATE")
            print(f"  {str(cls):14s} n={n:6d}  DELEGATE={d:6d}  rate={100.0 * d / n:5.1f}%")

        inter = [r for r in route if r.get("prompt_class") == "interactive"]
        d_inter = sum(1 for r in inter if r.get("verdict") == "DELEGATE")
        section("headline")
        print(f"  DELEGATE rate on interactive turns: {d_inter}/{len(inter)} = "
              f"{100.0 * d_inter / max(len(inter), 1):.1f}%  [PROXY, not an FP rate]")

        section("route: signals and vetoes")
        sig = Counter(m for r in route for m in (r.get("matched") or []))
        vet = Counter(r.get("vetoed") for r in route if r.get("vetoed"))
        print("  " + "  ".join(f"{k}={sig.get(k, 0)}" for k in
                               ("D1", "D2", "D3", "D4", "D5", "D6", "D7")))
        print("  " + "  ".join(f"{k}={vet.get(k, 0)}" for k in
                               ("V1", "V2", "V3", "V4", "V5")))

    nudge = [r for r in rows if r.get("hook") == "nudge"]
    if nudge:
        section("nudge: trigger distribution")
        trig = Counter(r.get("verdict") or "none" for r in nudge)
        supp = sum(1 for r in nudge if r.get("vetoed") == "N5")
        print(f"  {dict(trig)}   N5-suppressed={supp}")

    ctx = [r for r in rows if r.get("hook") == "session_context"]
    if ctx:
        section("session_context: OBSERVED source values (build step 3.2a)")
        src = Counter(r.get("source") for r in ctx)
        for k, n in src.most_common():
            print(f"  {str(k):12s} {n}")
        if "compact" not in src:
            print("  FINDING: `compact` has NOT been observed. Documentation says "
                  "SessionStart fires on compaction; until that is observed here, "
                  "IE-Q3's guard surviving compaction is unverified on this build.")

    # --- FP rate: only with operator labels ---------------------------------
    section("false-positive rate")
    labels = [r for r in load_jsonl(LABELS) if r.get("label")]
    if not labels:
        total = len(load_jsonl(LABELS))
        print(f"  NOT COMPUTED. {total} sampled prompts await labels in {LABELS}.")
        print("  Set each row's \"label\" to \"DELEGATE\" or \"INLINE\" — what the")
        print("  right answer WOULD have been — then re-run. Until then the only")
        print("  number available is the DELEGATE rate above, which is a proxy.")
        return 0

    fp = sum(1 for r in labels if r["verdict"] == "DELEGATE" and r["label"] == "INLINE")
    fn = sum(1 for r in labels if r["verdict"] == "INLINE" and r["label"] == "DELEGATE")
    rate = fp / len(labels)
    print(f"  labelled={len(labels)}  false positives={fp}  false negatives={fn}")
    print(f"  FP rate = {100.0 * rate:.1f}%")

    prior = json.loads(BASELINE.read_text()) if BASELINE.is_file() else None
    if args.update_baseline:
        BASELINE.write_text(json.dumps(
            {"fp_rate": rate, "labelled": len(labels), "fp": fp, "fn": fn}, indent=2) + "\n")
        print(f"  baseline updated -> {BASELINE}")
        return 0
    if prior is None:
        print("  No baseline recorded. Run with --update-baseline to ratchet.")
        return 0
    if rate > prior["fp_rate"] + 1e-9:
        print(f"  REGRESSION: FP rate rose from {100.0 * prior['fp_rate']:.1f}% "
              f"to {100.0 * rate:.1f}%.")
        return 1
    print(f"  OK: FP rate {100.0 * rate:.1f}% <= baseline "
          f"{100.0 * prior['fp_rate']:.1f}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
