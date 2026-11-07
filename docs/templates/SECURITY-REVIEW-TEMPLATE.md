# Security Review — `<component>`

> **TEMPLATE.** Nothing here is a real finding. Replace every `<placeholder>`.
>
> This is the review structure used to gate this plugin before implementation.
> It is reproduced as a reusable artifact, not as a record of any deployment.
> **Do not publish a completed copy of this document** — a finished security
> review is an inventory of exactly where a specific system is weakest.

| Field | Value |
|---|---|
| Component under review | `<component>` |
| Revision reviewed | `<commit or line count>` |
| Reviewer | `<agent, model, or person>` |
| Date | `<YYYY-MM-DD>` |
| Verdict | `APPROVE` / `APPROVE WITH CONDITIONS` / `BLOCK` |

## 1. Scope

What was read, and what was **not**. State the second explicitly — an unreviewed
region that nobody names becomes an assumed-clean region.

- Reviewed: `<paths, line ranges>`
- **Not reviewed:** `<paths>` — `<why, and which later gate must cover it>`

## 2. Threat surface

For a system that routes untrusted content, enumerate the hops. Untrusted means
anything an attacker could influence: fetched pages, file contents, tool output,
transcripts, another agent's report.

| Hop | From | To | Trust boundary present? |
|---|---|---|---|
| A | `<source>` | `<sink>` | `<yes / no / partial>` |
| B | `<source>` | `<sink>` | `<yes / no / partial>` |

## 3. Findings

Rank by severity. For each, state the **control**, not just the problem — a
finding without a proposed control is an observation.

### `<ID>` — `<SEVERITY>` — `<one-line title>`

- **Finding:** `<what is wrong, with file:line>`
- **Why it matters:** `<the concrete failure, not the abstract category>`
- **Control:** `<the specific change that closes it>`
- **Verified:** `<how the reviewer confirmed this, or "reported, not independently checked">`

Repeat per finding. Suggested severity ladder: `CRITICAL` / `HIGH` / `MEDIUM` /
`LOW` / `PROCESS`.

## 4. Must-fix before implementation

List only findings that change the design, the file inventory, or a test set.
Everything else is post-approval — say so, so the build is not blocked on
cosmetics.

## 5. Accepted residual risk

Risks the owner accepted after being told. Record **who** accepted and **what
they were told**, because an accepted risk that nobody remembers accepting
becomes a defect at the next review.

| ID | Risk | Accepted by | Bound on other controls |
|---|---|---|---|
| `<ID>` | `<risk>` | `<owner>` | `<what else this weakens>` |

## 6. Could not verify

State plainly. An unverified item recorded as verified is worse than an open gap.

## 7. Re-validation

Append — never rewrite §3 — when the component changes after review. A review
frozen at its pre-fix state while the code moves on is a broken audit trail.

| Finding | Verdict | Evidence in current revision |
|---|---|---|
| `<ID>` | `CLOSED` / `PARTIALLY CLOSED` / `NOT CLOSED` | `<file:line>` |

## Review principles worth keeping

- **A control applied "by the agent" is documentation, not a control.** If it
  must hold, put it in a script.
- **Reject invalid input; never silently coerce it** to a default.
- **Name the fail direction** for every gate: open or closed, and why that is
  right for that specific failure.
- **Distinguish latent from live.** A trap for a future file is not an active defect.
