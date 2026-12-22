# Brave small-repo audit, sixth set — r391 (2026-12-22)

Operator word 13:00 WIB: "Audit Brave repo lain lagi". Same
HackerOne scope as r385–r390 (non-fork, non-deprecated/archived
repos under github.com/brave and brave-intl; Chromium upstream
out; PoC required). Clone + sweep of public source under
standing authorization; code stayed in the local lab; no live
hunting, account, email, or submit. The fifteen r385–r390
repos were not repeated.

## Repos chosen

- `brave/ads-ui` @ `810f24e` (2026-12-17) — self-service ads
  advertiser UI (TypeScript/React, 251 files / 18,131 lines
  swept). Auth, registration, campaign/creative management.
- `brave/star-randsrv` @ `e70425e` (2026-12-04) — STAR
  randomness (PPOPRF) server (Rust/axum, 5 files / 1,338
  lines).
- `brave/brave-variations` @ `16779d9` (2026-12-19) —
  variations seed compile/publish/inspect tooling
  (TypeScript, 57 files / 7,507 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r390; vendor, node_modules, testdata excluded):
**8,451 invocations, 89 findings, all false positives** on
triage — ads-ui 11 (prototype-pollution keyword matches on
plain object spreads in hooks, http:// strings in SVG asset
components and a validation test, one CSV-export fetch
flagged as SSRF), star-randsrv 32 (28 unwrap/expect idiom
hits in startup/state code, dangerous-call keyword matches),
brave-variations 46 (path-traversal/dangerous-call hits in
local CLI seed tooling operating on operator-supplied paths,
npm-pattern keyword matches, MD5 used only for a seed serial
number in `create.ts:81`, not for integrity).

Manual review of the valuable paths, tested-negative:

- ads-ui registration persistence stores form values in
  localStorage (`src/form/PersistRegistrationValues.tsx`),
  but `RegistrationForm` has no password or token field —
  email, name, and advertiser metadata only; cleared on
  register. No `dangerouslySetInnerHTML` in swept source;
  active-advertiser id in localStorage is an identifier, not
  a credential.
- star-randsrv randomness handler enforces current-epoch-only
  evaluation and a max-points cap before PPOPRF evaluation
  (`src/handler.rs:145-163`); invalid points/base64 return
  400, unknown instance 404, lock failure 500 — no panic path
  from request input in the reviewed handler.
- brave-variations seed tooling is local operator CLI; the
  flagged file paths come from the operator's own arguments,
  and the MD5 serial number is an identifier, not a
  signature or integrity check.

Below-gate observations: none new this round. Public
duplicate check: disclosed Brave reports are browser/CVE
issues, none matching these repos' current source; private
duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (ads-ui auth/registration
source; star-randsrv handler source; brave-variations seed
tooling source; detector sweep across all three repos;
public duplicate check), 3 unreachable (live ads/STAR/
variations services — no live hunting this round;
brave-core/browser surface — out of this round's small-repo
scope; private duplicate status). 0 candidates above the
gate, 0 below-gate observations. Honestly empty for the
three repos audited at source level (18 Brave small repos
audited across r385–r391); the Brave program as a whole is
not honestly empty, so no checkmark. No draft, email, or
submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
