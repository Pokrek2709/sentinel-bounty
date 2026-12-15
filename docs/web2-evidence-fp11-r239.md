# Web2 evidence/pre-flight helpers + FP 11 verdict (round 239, 2026-12-15)

Last round of the 15 Dec development coordination. Local only: no
live target, no hunting, no email, no X. Kill switch `active:
false`. Hookdeck execution still waits for its blackout end
(15 Dec 22:00 WIB), the user's own accounts/enrollment, and the
user's word — part A builds the mechanical gates that session will
run, part B closes the FP-11 question honestly.

## A. Web2 helpers from lab lessons

Three validators added to `src/web2/hunting-kit.js` (pure, zero
network), each encoding a round-225 lab lesson that previously
lived only as prose in `docs/web2-hunting-checklist-v1.md` §6:

- **`validateEvidencePair(pair, {secrets})`** — proof is a
  differential, not a response. Requires proof AND control manual
  request/response captures, each with a labeled own-account role,
  `METHOD /path` request line, numeric status consistent with the
  response status line, ISO timestamp, and transcripts that are
  already fully redacted (`redactEvidence(text) === text`; a
  surviving secret shape fails) and free of every known secret
  value from the run. The stated differential must be shown by the
  captures: statuses differ, or a body marker present in proof and
  absent in control. For `idor-access-control` the pair must name
  `objectOwnerRole` and the proof role must differ from it (A
  reading B's object is the claim; the control is A-own or B-own).
- **`validateSiblingLedger(seedId, entries, expectedIds)`** — the
  §5 sibling/variant pass as a ledger: every planned sibling ends
  in a terminal verdict (`confirmed`/`killed` with an
  `evidenceRef`, `not-assessed`/`out-of-scope` with a reason),
  relation named (`sibling-endpoint`/`variant-class`/
  `same-root-cause`), seed never its own sibling, expected-set
  discipline (omission and padding both fail, round-225 coverage
  lesson).
- **`validatePreflightGate(record, nowIso)`** — §1 pre-flight +
  stop conditions as a fail-closed go/no-go: scope assets listed
  and verified live within 24h, out-of-scope checked, safe-harbor
  and automated-tools wording recorded, at least two distinct own
  accounts enrolled, blackout windows checked within 24h and none
  covering `now` (windows are `[start, end)`), kill switch checked
  inactive, written rate budget or explicit manual pace, the three
  stop triggers acknowledged (`third-party-data`, `instability`,
  `scope-ambiguity`), and the user's word for the round. Any gap
  is `no-go`; the gate authorizes nothing by itself.

Tested on the round-225 lab (`tests/web2-evidence-preflight.test.js`,
5 tests): a real lab IDOR proof/control pair (A reads B's invoice
2002, canary marker differential, session secret scanned) validates;
missing control, equal-status "differential", marker in both
responses, unredacted transcript, leaked secret value, owner-role
proof, and status-line lies all fail; the sibling ledger blocks
omission/pending/evidence-free verdicts; the pre-flight gate is
`no-go` inside a blackout window shaped like Hookdeck's
(8 Dec 15:00 UTC – 15 Dec 15:00 UTC), `go` at the exact end
instant with all prerequisites present, and `no-go` for each
single missing prerequisite.

**Honest limit:** these are checklist mechanics validated on a
synthetic lab whose flaw shapes are our own corpus shapes. They
make a manual session disciplined and its evidence checkable; they
are not field skill, and no live Web2 finding exists yet to prove
otherwise.

## B. FP 11: stays 11, per site, with counterexample twins

Sweep definition unchanged (round 201): `scripts/measure-fp.cjs`,
118-file r153 clean-code set, record bundle = swept set plus
`interfaces/*.sol` context files (not swept themselves);
`--no-interface-context` reproduces the legacy definition. Re-run
this round: exactly the same 11 findings. Each was re-read at its
site and tested against the r201/r202 fail-closed pattern (excuse
only on proof from code in the bundle). None qualifies; the
dangerous twin of each shape is pinned in
`tests/fp11-counterexamples.test.js` (3 tests, all must stay
flagged), so a future narrowing cannot silently excuse them.

| # | Site | Why it is an FP | Why no fail-closed excuse |
| --- | --- | --- | --- |
| 1–3 | `solidity-access-control` Merkl `DistributionCreator.sol:582` (`createCampaign`, `signAndCreateCampaign`, `createCampaigns`, all `hasSigned`) | Campaign creation is permissionless by design; `hasSigned` (155–163) is terms acceptance, and `_pullTokens` pulls the creator's own tokens / operator-allowanced balance | Recognising the `hasSigned` shape as access control would excuse the twin: same modifier on a `sweep(to, amount)` moving contract tokens to an arbitrary recipient (pinned test). Safety rests on intent + fund source, neither visible in the guard shape (already recorded r175) |
| 4–5 | `solidity-tx-origin` Merkl `DistributionCreator.sol:158,160` (`hasSigned` whitelist/signature halves) | OR-widening: passes if msg.sender OR tx.origin signed; worst case is attribution spoofing funded by the attacker's own tokens (r129 §2) | Same OR shape paying `msg.sender` is the classic phishing drain (pinned twin). The local shape does not carry where funds can go |
| 6 | `solidity-tx-origin` Merkl `Distributor.sol:448` (`_claim`) | `tx.origin == user` alternative, but a non-user caller cannot set the recipient: funds go to the user's own `claimRecipient` (464–472) | Recipient-binding is inter-procedural value flow across the claim loop, not a local guard fact; the pinned twin has the identical guard and drains |
| 7 | `solidity-unchecked-erc20-transfer` Ethena `USDeSilo.sol:29` | `USDE` is the genuine USDe, `onlyStakingVault`, `using SafeERC20` present | Receiver is `IERC20`-typed immutable set from a constructor argument; the bundle cannot bind it to the `USDe` implementation, and SafeERC20 does not override `.transfer` (r202). Name similarity is not proof |
| 8–9 | `solidity-unchecked-erc20-transfer` Usual `UsualM.sol:250,266` (`_wrap`/`_unwrap`) | `IWrappedMLike` is the known WrappedM; comment states return can be ignored | Interface receiver, implementation absent from bundle; a comment is a claim, not proof (hostile-repo rule). Pinned twin: same shape + comment, credits balance on a possibly-failed transfer |
| 10–11 | `solidity-unchecked-erc20-transfer` Usual `UsualMV2.sol:320,353` (`_wrap`/`_unwrap`) | Same as 8–9 (`IMTokenLike`) | Same as 8–9 |

Lowering 11 → anything today would require excusing a shape, a
name, or a comment — exactly what r201/r202 refused. The honest
number stays **FP 11**, recall **40/40** unchanged (50 labels,
detectors untouched this round).

### Next detector candidates from the 10 no-detector labels

Ranked by shape detectability with fail-closed precision, corpus
evidence in `corpus/labels.json`:

1. **`solidity-noop-verifier`** — `across-d-01-noop-sp1-verifier`:
   a `verify*` function with an empty body (or unconditional
   `return true`) in a contract implementing a verifier interface.
   Shape is local and precise; false-positive control: skip
   interfaces/abstract, mocks/tests by path, and bodies containing
   any revert/require/call. One label, but the shape generalises
   (stub verifiers, placeholder checkers) and precision is
   provable on the FP sweep set before shipping.
2. **`solidity-arbitrary-delegatecall`** — two labels share the
   shape: `ethernaut-delegation` (fallback delegatecalls
   `msg.data` to a stored delegate) and
   `sparklend-b-f1-almproxy-delegatecall-persistence`
   (`doDelegateCall(target, data)` behind a role). Caller-chosen
   target and/or calldata reaching `delegatecall`/
   `functionDelegateCall`. Harder precision: legitimate proxy/
   adapter delegatecalls are common in the clean set (HubPool
   adapters), so the rule needs target-provenance narrowing
   (parameter vs immutable/allowlisted) measured on the sweep
   before it can ship without FP growth.
3. **`solidity-parallel-array-length`** —
   `across-b-f4-leaf-array-length-mismatch`: parallel calldata
   arrays indexed by one loop with no cross-field length equality
   check. Detectable shape, but length checks hide in helpers and
   Merkle-hash preconditions; needs the same sweep-measured
   narrowing discipline.

The other six (`dvd-naive-receiver`, `dvd-selfie-pool`,
`dvd-climber-vault`, `ethernaut-force`,
`across-b-f1-unbounded-bundle-lp-fees`,
`sparklend-c7-stale-sdai-oracle`) need semantic/economic reasoning
(flash-loan governance, forced balance, unbounded fee vs reserves,
stale oracle refresh) that a local-shape detector would fake, not
prove; they stay no-detector honestly.

## Not checked / remaining

No live Web2 session has run; the pre-flight gate's first real use
is the Hookdeck session after blackout end + enrollment + user
word. FP narrowing beyond 11 needs either bundle-resolvable
implementations for the five ERC20 sites (deployment-address-bound
source, a scope decision) or inter-procedural recipient-binding
proof for the Merkl tx.origin sites — both larger than a
coordination round. Suite/recall/FP figures are in the capability
report r239.
