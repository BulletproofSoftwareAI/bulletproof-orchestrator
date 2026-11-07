# Architecture — `<component>`

> **TEMPLATE.** Every `<placeholder>` needs replacing. Nothing here describes any
> real deployment.
>
> This is the document shape that gated this plugin through spec-alignment, a
> security review, and independent validation before any code was written. It is
> reproduced so the process is reusable, not as a record of one environment.

## 1. Problem

What is wrong today, in one paragraph. Resist describing the solution here.

## 2. Verified constraints

> The most valuable section. These are facts checked against documentation or a
> running system — **not** recollection. Cite the source and the date. Everything
> downstream rests on them, so a wrong entry here is expensive.

| Constraint | Verified how | Date |
|---|---|---|
| `<constraint>` | `<doc URL / command + output>` | `<YYYY-MM-DD>` |

State the hard limits separately — the ones whose violation is a build failure
rather than a preference. Include any that fail **silently**, since those are the
ones that ship broken:

- `<limit that is silently ignored rather than erroring>`
- `<budget or cap that is already near its ceiling>`

## 3. Design

### 3.1 Layout

Where each artifact lives and **why there** rather than somewhere adjacent.

### 3.2 Components

| Component | Purpose | Capabilities | Notes |
|---|---|---|---|
| `<name>` | `<what it does>` | `<tools / permissions>` | `<constraint it must respect>` |

### 3.3 Contracts

The rules that must hold between components. Write them so they are **testable**
— a contract that cannot fail a test is a preference.

### 3.4 Enforcement

For each rule, name the mechanism, and be honest about its strength:

| Rule | Mechanism | Strength |
|---|---|---|
| `<rule>` | `<script / hook / prompt / documentation>` | `mechanical` / `disciplinary` |

> A rule enforced by "the agent will remember to" is **disciplinary**. That is
> sometimes the right trade, but label it so nobody later mistakes it for a
> guarantee.

### 3.5 Intent

Confirm with the owner before treating as settled:

- **Primary intent:** `<what success means>`
- **Success signal:** `<how it would be measured>`
- **Failure signal to watch:** `<the way this could look successful and not be>`
- **Non-goal:** `<what this deliberately does not do>`

## 4. Risks

| ID | Risk | Disposition |
|---|---|---|
| `<ID>` | `<risk>` | `accepted` / `mitigated` / `open` |

Record accepted risks with **who accepted them and what they were told**. Note
where one accepted risk *bounds* the value of other controls.

## 5. Build sequence

Dependency-ordered. Put any step that could **invalidate the design** first — if
an assumption is wrong, it should fail before the work built on it exists.

1. `<smoke test that gates everything after it>`
2. `<...>`

## 6. Test strategy

Per artifact. Prefer replaying **real inputs** over hand-written fixtures — but
classify the corpus first, because a contaminated corpus produces a confident
meaningless number.

If a true metric needs ground truth you do not have, report the proxy and **name
it as a proxy**. Mislabelling it is the substitution.

## 7. What is NOT verified

> Keep this section to the end and never let it empty out silently.

Specification text is not running code. List what is designed but never executed,
and what was confirmed from documentation but not observed on a real system.
