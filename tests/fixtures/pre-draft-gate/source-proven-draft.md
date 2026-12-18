<!-- Fixture: a source-proven, runtime-unconfirmed draft that MUST
     pass the entry checks of the pre-draft gate (round 322) while
     never reading as confirmed or submit-ready. Synthetic example
     shaped like the Keeper TON Connect case (r319), not a real
     finding. -->

# Approval response routed to the second requester in `onApprove()`

Verdict: source-proven, runtime-unconfirmed

Severity: Medium. Program severity definition, quoted verbatim:
"Medium: a flaw that can cause a user to approve a transaction
for a different origin than the one displayed, without loss of
the signed payload itself." Each element maps to the pinned
sequence below; the runtime condition in the falsifier section
is untested, so this severity is an assessment against the
program definition, not a measured runtime result.

Runtime is not confirmed: no device test has been run. What is
proven is the source-level sequence and the lab model below.

## Reachable sequence

Precondition / initial state: two connected origins can each
raise a signing request; one shared response slot; the first
request's prompt is displayed.

1. The second request rejects the first promise and overwrites
   the single response slot at `src/TonConnectSubscription.tsx:38`.
2. The display handler throws before replacing the prompt, so
   the first request stays on screen at
   `src/TonConnectSubscription.tsx:91`.
3. Approval resolves whichever promise currently sits in the
   slot, with no request-id check, at
   `src/TonConnectSubscription.tsx:150`.
4. The bridge delivers the response to the second origin,
   resolving by query id only, at `src/native-bridge.ts:21`.

## Lab PoC model

Lab model PoC (state-machine model of the pinned sequence, not
a device test): single-request and serial controls resolve to
the correct origin; the concurrent case is observed to misroute
the first approval to the second requester.

## References

Public duplicate check, 2026-12-18: Example audit report 2026
(example-wallet-2026.pdf) and the program's disclosed reports
searched in public sources; search terms: "response routing",
"concurrent request", "queryId". Result: no prior public report
of this flaw. Private duplicate status is unknown; a private
report, if one exists, is not visible to this check.

## Runtime falsifier

Runtime falsifier (untested): if the native layer suspends
background-tab JavaScript so a second request cannot land while
the first prompt is displayed, then the concurrent sequence
cannot occur on a device and the claim dies. This condition has
not been tested on a device.

## Not checked

Device runtime behaviour; deployed build against this source.
