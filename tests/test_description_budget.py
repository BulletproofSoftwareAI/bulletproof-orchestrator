#!/usr/bin/env python3
"""T2 — agent-description budget (architecture.md §12.2, budget rule §1.4).

The project assumes a 15,000-token budget for all agent descriptions together
(a planning figure, not a documented Claude Code limit). Each new description
must be <= 400 chars and the three together <= 1,200.

The live re-measurement: resolve every plugin with `enabledPlugins == true` to
its install path via `<config-dir>/plugins/installed_plugins.json`, sum the
whitespace-collapsed `description:` frontmatter of every agent in each
`agents/` dir plus the user's own `<config-dir>/agents/`, at 4 chars/token.

This measurement is environment-dependent by nature. If it cannot resolve every
enabled plugin it reports SKIP rather than a number it cannot stand behind.

Run with no env overrides.
"""
import json
import os
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AGENT_DIR = REPO / "agents"
# $CLAUDE_CONFIG_DIR when set, else ~/.claude -- the same rule Claude Code uses.
CONFIG = Path(os.path.expanduser(os.environ["CLAUDE_CONFIG_DIR"])) \
    if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude"

MAX_DESC_CHARS = 400
MAX_TOTAL_CHARS = 1200
CHARS_PER_TOKEN = 4
PROJECTED_TOKEN_CEILING = 14000  # 1,000 tokens of margin under the 15,000 cap

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.S)
TOP_KEY_RE = re.compile(r"(?m)^([A-Za-z_][A-Za-z0-9_-]*):")


def description_of(path: Path):
    """Whitespace-collapsed `description:` value, or None."""
    try:
        m = FRONTMATTER_RE.match(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    if not m:
        return None
    fm = m.group(1)
    d = re.search(r"(?m)^description:[ \t]*", fm)
    if not d:
        return None
    rest = fm[d.end():]
    nxt = TOP_KEY_RE.search(rest)
    return re.sub(r"\s+", " ", (rest[:nxt.start()] if nxt else rest)).strip()


def live_budget():
    """Return (agents, chars, unresolved_plugin_keys) using the §1.4 method."""
    settings = json.loads((CONFIG / "settings.json").read_text(encoding="utf-8"))
    enabled = [k for k, v in settings.get("enabledPlugins", {}).items() if v]
    installed = json.loads(
        (CONFIG / "plugins" / "installed_plugins.json").read_text(encoding="utf-8")
    ).get("plugins", {})

    files, unresolved = [], []
    for key in enabled:
        name = key.partition("@")[0]
        entry = installed.get(key)
        root = None
        if entry and entry[0].get("installPath"):
            cand = Path(entry[0]["installPath"])
            root = cand if cand.is_dir() else None
        if root is None:
            cand = CONFIG / "plugins" / "local" / name
            root = cand if cand.is_dir() else None
        if root is None:
            unresolved.append(key)
            continue
        if (root / "agents").is_dir():
            files += sorted((root / "agents").glob("*.md"))
    files += sorted((CONFIG / "agents").glob("*.md"))

    agents = chars = 0
    for f in files:
        d = description_of(f)
        if d is None:
            continue
        agents += 1
        chars += len(d)
    return agents, chars, unresolved


NEW_DESCRIPTIONS = {p.stem: (description_of(p) or "") for p in sorted(AGENT_DIR.glob("*.md"))}


def c_each_under_400() -> str:
    bad = [f"{n}={len(d)}" for n, d in sorted(NEW_DESCRIPTIONS.items()) if len(d) > MAX_DESC_CHARS]
    return "ok" if not bad else ";".join(bad)


def c_total_under_1200() -> str:
    total = sum(len(d) for d in NEW_DESCRIPTIONS.values())
    return "ok" if total <= MAX_TOTAL_CHARS else f"{total}>{MAX_TOTAL_CHARS}"


def c_all_three_present_and_nonempty() -> str:
    if set(NEW_DESCRIPTIONS) != {"scout", "verifier", "worker"}:
        return f"agents={sorted(NEW_DESCRIPTIONS)}"
    empty = [n for n, d in NEW_DESCRIPTIONS.items() if not d]
    return "ok" if not empty else f"empty={empty}"


def c_single_line_no_example_blocks() -> str:
    """§1.4: no `<example>` blocks — they blow the budget outright."""
    bad = [n for n, d in NEW_DESCRIPTIONS.items() if "<example>" in d]
    return "ok" if not bad else f"example-blocks={bad}"


def c_projected_total_under_ceiling() -> str:
    try:
        agents, chars, unresolved = live_budget()
    except OSError as exc:
        return f"SKIP unresolvable-environment ({exc.__class__.__name__})"
    if unresolved:
        return f"SKIP {len(unresolved)} enabled plugins unresolved"
    new_chars = sum(len(d) for d in NEW_DESCRIPTIONS.values())
    projected = (chars + new_chars) // CHARS_PER_TOKEN
    if projected > PROJECTED_TOKEN_CEILING:
        return f"{projected}>{PROJECTED_TOKEN_CEILING} (baseline {agents} agents, {chars} chars)"
    return "ok"


CASES = [
    ("T2-01 all three descriptions present", "ok", c_all_three_present_and_nonempty),
    ("T2-02 each description <= 400 chars", "ok", c_each_under_400),
    ("T2-03 three descriptions total <= 1200", "ok", c_total_under_1200),
    ("T2-04 no <example> blocks", "ok", c_single_line_no_example_blocks),
    ("T2-05 projected total <= 14,000 tokens", "ok", c_projected_total_under_ceiling),
]


def main() -> int:
    for name, desc in sorted(NEW_DESCRIPTIONS.items()):
        print(f"  measured  {name:9s} {len(desc):4d} chars")
    try:
        agents, chars, unresolved = live_budget()
        print(f"  measured  live budget: {agents} agents, {chars} chars, "
              f"~{chars // CHARS_PER_TOKEN} tokens, {len(unresolved)} unresolved")
    except OSError as exc:
        print(f"  measured  live budget: unavailable ({exc.__class__.__name__})")
    print()

    npass = nfail = nskip = 0
    for name, want, fn in CASES:
        try:
            got = fn()
        except Exception as exc:
            got = f"EXC {exc.__class__.__name__}: {exc}"
        if got.startswith("SKIP"):
            nskip += 1
            print(f"  SKIP  {name:44s} {got}")
            continue
        ok = got == want
        print(f"  {'PASS' if ok else 'FAIL'}  {name:44s} want={want:3s} got={got}")
        npass, nfail = (npass + 1, nfail) if ok else (npass, nfail + 1)
    print(f"\nRESULT: {npass} passed, {nfail} failed, {nskip} skipped")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
