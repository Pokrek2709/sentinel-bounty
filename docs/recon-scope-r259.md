# Recon template for vague-scope programs (round 259, 16 Dec 2026)

Sixth round of the user-authorised r254–r260 sequence (16 Dec 2026
15:29 WIB). Local lab only: no live target, email, submit, X post,
or transaction; no new recon ran — the known cases were already
pinned in the r248/r252 docs.

## Why

Some programs publish no official contract/program list. PROM
(r252) publishes generic scope wording — smart contracts, bridge,
consensus, state management, transaction processing, proof
generation/verification — with no contract addresses, repo, safe
harbor, automated/AI rules, or page date; every audited address
was reconstructed from Promscan and public RPC reads. Ticko
(r248) publishes no contract source and no API docs at all; the
assessed surface is black-box testnet logic behind a Discord
access code. For such programs the audit surface itself is a
reconstruction, and an unpinned reconstruction is how a round
audits the wrong contract, claims scope the wording does not
grant, or starts before a prerequisite exists. This round makes
the reconstruction a written, validated record before any audit
round is authorised on its strength.

## What shipped

- `src/verification/recon-scope.js` — offline validator
  (`validateReconScope`, `RECON_TEMPLATE`,
  `validateReconWithGovernance`). No network, subprocess, or fs.
- `scripts/recon-scope.cjs` — CLI in the r255/r256 pattern:
  `--template` prints the checklist; `--input [--case]` judges a
  record; exit 0 record ok, 1 not ok, 2 usage/IO.
- `tests/fixtures/recon-cases-r259.json` + `tests/recon-scope.test.js`
  — recorded PROM/Ticko fixtures, 16 tests with dangerous twins.

## Checklist (every item mandatory, fail-closed)

1. **Scope wording verbatim + source + date** read/published, and
   whether official addresses are published. If not, a pinned
   absence search (sources + date) — the r255 rule that an
   absence is a claim and needs pins too.
2. **Access surfaces** — explorer, RPC, docs — each pinned with a
   value or explicitly unpublished/unknown with a reason; at
   least one usable surface must exist.
3. **Pinned contracts/programs/surfaces**, each with name,
   chain/environment, address/identifier, **pin origin**
   (official/explorer/rpc-read/registry/docs/derived), and the
   evidence for the pin (slot read, getter call, registry entry).
4. **Bridge, governance, admin** — each addressed as pinned,
   unverified, or not-applicable, always with detail; a bare
   not-applicable without a reason fails.
5. **Value locked / at risk** — amount + unit + where it sits +
   source + observed-at — or an explicit none/unknown with a
   reason. Unknown caps the verdict (below).
6. **Source-verified status per pin** (verified / unverified /
   unpublished / not-applicable) plus the declared audit method
   (source-audit / config-recon / black-box / mixed).
7. **What is not verified**, each item classified blocking or
   not. An empty list needs a pinned none-search; omitting the
   list fails.
8. **Stop conditions**, non-empty.
9. **Prerequisite gates** (access code, test identities, user
   steps): met / pending / blocked.
10. **Asserted verdict**, checked against the derived one.

## Verdict derivation

- `siap-audit` — complete record, no pending/blocked gate, no
  blocking unverified item, value addressed, method matches the
  verified-source reality, and (when official addresses exist)
  at least one pin actually taken from the official list.
- `recon-lanjut` — complete record, but a gate is pending, a
  blocking item is unverified, the value at risk is unknown, the
  method is source-audit with no verified source, or official
  addresses exist but no pin uses them. Recon continues; this
  record does not authorise an audit round yet.
- `parkir` — a gate is blocked, **or the record itself is
  structurally incomplete or internally inconsistent**
  (fail-closed: an unpinned recon authorises nothing). An
  asserted verdict disagreeing with the derived one also parks
  and fails `ok`.

`ok` means completely pinned and asserted equals derived.
ok + parkir is an honest terminal record. ok + siap-audit
authorises one bounded audit round, never a submit: the r237
pre-draft gate, r255 claim gate, and r256 duplicate ledger still
apply at draft time.

## Composition with r254–r256

`validateReconWithGovernance(reconInput, governanceInput)` runs
the r254 governance enumeration over the same program: an
`unverified` governance verdict (a claim exists but its
configuration is unpinned) caps siap-audit to recon-lanjut;
flagged/informational/clean do not cap, because a flagged
configuration is an audit candidate, not a recon gap. The r255
claim gate and r256 duplicate ledger are draft-time gates and
are deliberately not duplicated here.

## Recorded fixtures

- **PROM r252 → siap-audit.** Generic scope wording pinned with
  source + date; no official list, proven by the recorded search
  of the GitBook page; 8 pins with origins (bridge proxy/impl/
  ProxyAdmin explorer + RPC slot reads, RollupManager/GER/rollup
  contract derived from getter calls, PROM token from registry),
  3 with verified source; bridge pinned, governance unverified
  (1-hour timelocks read, role holders not yet enumerated),
  admin pinned (trusted sequencer + rollup admin); value locked
  263,310.48 PROM in the L1 bridge escrow, read 2026-12-16;
  5 unverified items, none blocking (L1 source verification,
  GER L2 impl, canonical synthetics, governance beyond the
  timelocks, sequencer-claim check — all closable inside the one
  bounded config-recon round r252 recommended and r253 ran);
  stop conditions read-only + park after one bounded round.
  Composed with the r254 PROM enumeration (informational),
  siap-audit stands.
- **Ticko r248 → recon-lanjut.** Scope wording pinned from the
  official page re-read 2026-12-16 (testnet-only, production
  disqualified); no official addresses/source/API docs, proven
  by the recorded search of both docs pages; surfaces: explorer
  and RPC unpublished with reasons, docs pinned; pins are the
  testnet surface, the program page, and the session-key surface,
  source unpublished; bridge/governance not-applicable with
  reasons, admin (session-key permission boundary) unverified;
  value locked none (mock USDT, testnet-only); blocking
  unverified item (access-code gate enforcement) plus three
  pending gates (Discord access code, two test identities,
  KYC/confidentiality acceptance) cap the verdict — exactly the
  r248 state, where preparation was complete and hunting waited
  on the user.

Dangerous twins pinned: scope wording removed, no-official-list
without search record, pin without origin/evidence/source
status, unverified list omitted or emptied without a
none-search, empty stop conditions, missing or detail-free
bridge/governance/admin section, all surfaces unpublished — all
fail closed to parkir with `ok: false`. Value-unknown and
source-audit-without-verified-source twins cap to recon-lanjut,
and asserting siap-audit over a cap fails. A blocked gate parks
a complete record honestly (`ok: true`). The r254 composition
twin (claimed 86,400 s delay, delay reading unpinned →
governance unverified) caps PROM to recon-lanjut and fails the
siap-audit assertion.

## Limits

The validator judges the record, not the recon: a verbatim
quote can still be transcribed wrong, a pin origin can be
mislabelled, and blocking classification is the author's
judgement, enforced only for consistency. It does not re-read
the official page, the explorer, or the chain — freshness of
the scope wording and pins is the round author's duty, with the
pinned dates making staleness visible. Scope-argument quality
(whether the generic wording really covers a pinned contract)
remains a human call recorded in the round doc, as in r252.

## Metrics

Detectors untouched. Recall 43/43, FP 12 (re-measured). Crossref
8/8. Suite 3,604 (3,599 pass / 0 fail / 5 skipped, +16 new).
