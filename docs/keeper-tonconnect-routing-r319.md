# r319 — Keeper TON Connect response-routing deepening (18 Dec 2026)

User "Lanjut ton" 09:55 WIB. Local lab + public source text only; no
device, account, transaction, live hunting, scanner, submit, or X.

## Reachable sequence (pinned, tonkeeper-web clone 18 Dec 2026)
- `apps/mobile/src/app/components/TonConnectSubscription.tsx:38-56`:
  single response slot; a new injected request rejects the previous
  promise ('Request Cancelled') and overwrites the slot synchronously,
  before `setRequest` (= `onTransaction`) runs.
- `:91-102`: `onTransaction` throws 'Request already in progress' when
  a prompt is displayed; the call is unawaited, so the displayed
  request stays the first one.
- `:150-161`: approval resolves whatever promise is in the slot now,
  with a response whose id is the displayed request's id
  (`TonConnectRequestNotification.tsx:45-50`).
- Delivery `dapp-browser-plugin.ts:92-107` sends the result to the
  webView/queryId of the second request; injected bridge
  `native-bridge.ts:21-30` resolves by queryId only, no id check.
- No queue/serialization in the JS layer: the connector
  (`capacitor-injected-connector.ts:80-103,188-231`) and plugin
  listener dispatch each message concurrently. Native-side behavior
  is absent from this repo — unverified, but even serialized native
  delivery does not help: the second request only needs to arrive
  while the first prompt is open, before user approval.
- Who can trigger: a second connected injected origin with a live
  dApp-browser tab, or one dApp firing two requests without awaiting.
  Background-tab JS suspension on device is unverified.
- Cross-type: HTTP displayed + injected arriving leaves the injected
  promise hanging (slot overwritten, prompt stays HTTP, close routes
  by connection). Injected displayed + HTTP arriving: HTTP request
  throws in `onTransaction`, no response sent. Misroute is
  injected-to-injected.
- Payload signed is exactly the displayed payload. Impact: first
  dApp told cancelled for a broadcast transaction (retry =
  double payment), second origin receives BOC / signData signature.

## Lab PoC
`~/workspace/sentinel-bounty/r319-work/poc_routing.py`
(sha256 118a59cd...c7d401) extracts the state machine verbatim.
Controls pass (single, serial route correctly); concurrent case:
A rejected 'Request Cancelled', B resolved with A's id+BOC.
Model only — not a device PoC.

## Duplicate check (18 Dec 2026)
Program page keeperwallet.com/bug-bounty re-read verbatim; public
changelog coverage (4.7.0 signData spoofing = different issue);
web search for 'Request already in progress' / 'Request Cancelled'
+ concurrent routing; public audit/research search. No public
duplicate found. Private report status unknown — stated honestly.

## Gates
- r237 pre-draft: reachable sequence pinned PASS; duplicate public
  PASS / private UNKNOWN; verdict recorded.
- r299 evidence receipt: source pins + PoC hash + control outputs.
- r300 falsifier: prompt-replacement killed by :91-102 throw;
  SDK id-check killed at bridge layer (queryId-only resolve; a
  hostile page reads the raw response); native serialization does
  not close the window (see above). Background-tab suspension
  remains the open falsifier — device-only.
- r310 POE: verbatim device steps + retest criterion in draft;
  not executed (no device authorized).

## Severity (program verbatim)
Medium $0-3.000: "Limited access to funds or confidential data,
not reliable or requiring substantial user interaction." Not Top:
no unauthorized signing. Low floor if triage weighs retry
dependence. Beta +25% only if unique to pre-production builds —
not claimed.

## Verdict
All gates pass except device confirmation and private-duplicate
unknown. Draft Track C v2 prepared at
`~/workspace/bugbounty-defi/keeper/draft-tonconnect-response-routing.md`
— NOT sent. Submit decision + device test remain the user's.
Metrics unchanged: recall 43/43, FP 12, suite 3.844.
