# Rust context exemptions + pre-draft gate (round 237, 2026-12-15)

Development round closing two gaps measured in the 14–15 Dec
audits. Local only: no live target, no email, no X. Kill switch
`active: false`.

## A. Rust detectors: attribute/test context + fail-closed unwrap

The r234 sweep of `exponent_core` (76 files, 12,966 lines, 5
Rust detectors, 380 invocations) produced 142 findings, all
false positives: 135 unwrap/expect, 3 unsafe (bump allocator),
4 bracket-arithmetic hits on `#[cfg(...)]` attribute lines.

Changes:

- `src/detection/rust-context.js` (new): column-aware attribute
  spans (`#[...]`, multi-line) and test-code spans
  (`#[cfg(test)]` / `cfg(all(..., test, ...))` items, `#[test]`
  functions, `tests/` files). Fail-closed: `cfg(not(test))` and
  `cfg(any(test, ...))` are production code, never test spans.
- All five rust-* detectors skip a match starting inside an
  attribute span. `rust-unchecked-arithmetic` and
  `rust-unwrap-expect` also skip test code.
- `rust-unwrap-expect` exempts only provably fail-closed shapes:
  checked arithmetic (`checked_add/sub/mul/...`, optionally via
  `.ok_or(...)` or `.and_then(|x| ...checked_...)`) — the unwrap
  is the overflow guard; sysvar `Clock::get()` and kin; literal
  receivers (`Some(1)`, `Type::new(0)`); same-line
  `if x.is_some()` guard. The checked-arithmetic exemption is
  **withheld when the enclosing function already executed a CPI
  / token transfer** (`invoke`, `CpiContext::new`, `::cpi::`,
  `cpi_*(`): a panic after external calls in a funds handler
  stays a finding for manual verdict. No blanket Anchor-context
  exemption: `try_into()`, `get_return_data()` after CPI,
  `.expect()` on CPI results, `as_ref()` on Option state, and
  numeric conversions still fire.

Measured on the identical r234 sweep definition (same 76 files,
same 5 detectors, same invocation shape): **142 → 74 findings**
(unwrap/expect 135 → 71; bracket-arithmetic 4 → 0; unsafe 3 → 3,
the bump allocator stays flagged for manual verdict; 0 findings
added). Removed 68: 53 checked-arithmetic, 10 sysvar-get, 4
attribute, 1 literal. Three checked-arithmetic sites remain
flagged because a CPI precedes them in the same function
(exemption withheld by design).
Residual 74 are manual-verdict leads, not claimed false
positives by the detector.

Recall unchanged: corpus 50 labels, **40/40 caught**, Rust
family 6/6 (`rust-unwrap-expect` 2/2, `rust-unchecked-arithmetic`
2/2), measured before and after with
`scripts/measure-recall.cjs`.

## B. Pre-draft gate: reachable + duplicate + verdict

`src/analysis/pre-draft-gate.js` (new): `validatePreDraftGate`
reads a draft finding's markdown and fails it unless all of:

1. **Reachable sequence** — a named section with at least two
   ordered steps, every step pinned `file:line`, and a stated
   precondition / initial state. A prose "Sequence:" paragraph
   in the PoC does not count; that was the r234 shape, and
   tracing it at r235 showed the precondition could not exist.
2. **Duplicate check** — named sources searched (audit/report
   + date or PDF), quoted search terms, ISO date, stated
   result; any admission that a listed source was not read /
   not checked fails outright (the r234 draft's own sentence,
   and Certora L-02 covered the exact lines).
3. **Verdict** — an explicit `Verdict:` line; only `confirmed`
   is submit-ready, other verdicts are recorded terminal
   states.

`validateFindingWithPreDraft` composes it with the
seven-question `validateFindingGate`
(`src/web2/hunting-kit.js`): both must pass. Track C standard
pre-submit checklist gains item 14 (gate passed on the draft
text). The gate is mechanical — evidence present and pinned,
never correctness; human review still decides.

Tests: `tests/rust-context.test.js` (7) and
`tests/pre-draft-gate.test.js` (7), including the r234 draft
as a fixture (`tests/fixtures/pre-draft-gate/r234-draft.md`,
r235 status header stripped) which **fails** on all three
checks, and a complete synthetic draft which passes.

## Not checked / remaining

Residual unwrap shapes (conversions, CPI-result expects) still
need manual verdict per finding; a parser layer could narrow
them further. The gate does not verify that pinned steps are
true, only that they are pinned. Suite numbers are in the
round capability report.
