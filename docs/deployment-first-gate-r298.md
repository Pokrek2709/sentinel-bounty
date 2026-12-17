# Deployment-first gate Web2 lab (round 298, 17 Dec 2026)

Round 1 of the r298–r301 Plumb-idea adoption sequence approved by
the user 17 Dec 2026 ("Adopsi sekarang"). Local lab only: no
target contacted, no login/submit/scanner/X.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch: prove the
deployment is alive and record a baseline before dynamic
testing, so a dead service is never mistaken for a control
holding and later responses diff against a recorded baseline,
not memory. Rejected and NOT implemented: installing/running
Plumb itself, its 51 autonomous agents, probing or exploit
chaining against public/live targets, SSH lab access, the
closed-source RCE focus, and closed-source target acquisition.

## The gate

`src/analysis/deployment-first-gate.js` + CLI
`scripts/deployment-first-gate.cjs` (exit 0 go, 1 no-go, 2
usage/IO). `evaluateDeploymentFirstGate(record, nowIso)` is
fail-closed on all of:

- **environment** must be `lab`; anything else is rejected
  outright — this gate only ever blesses a local lab service.
- **service** named, kind `in-process` (the r225 lab shape) or
  `loopback` with a loopback host only (127.0.0.1/localhost/::1)
  and a port; a non-loopback host is rejected whatever the kind
  claims.
- **liveness** probe record fresh (≤30 min, not future),
  response status equal to the expected status, expected marker
  present in the recorded response when stated. No answer, a
  503, or a missing marker is a dead service: no-go.
- **baseline** recorded after the probe (deployment first,
  baseline second, audit third), ≥1 complete request entry
  (method/path/numeric status), ≥1 2xx entry; a planned audit
  start may not precede the baseline.

`probeLabService(handle, probe, nowIso)` is the mechanical half:
it runs the probe plus baseline requests through an in-process
lab handle and returns the record fragment with SHA-256 body
hashes, so the record is host-produced, not operator-typed. A
throwing or status-less handle yields a dead-service fragment
the gate rejects.

## Integration, no duplication

The gate sits in front of the existing dynamic lab work — the
in-process Web2 lab (r225), deep lab (r260), funds lab (r271) —
which previously started hunting on the assumption the lab was
up. It does not duplicate the r288 live-hunting pre-flight:
r288 judges whether written rules permit a live session, this
gate judges whether a local service is proven alive.
`validateDynamicWeb2Start` composes both and keeps the verdicts
separate: a lab go never authorizes live hunting, an r288 go
never substitutes for a proven-alive lab service (tested with
the r288 hookdeck-like fixture moving independently).

## Validation

9 new tests: go shape with baseline summary; dead service (no
answer, 503); missing marker / stale probe / missing baseline /
missing probe; baseline order, error-only and incomplete
baseline; non-lab environment and non-loopback host rejected,
loopback accepted; mechanical probe of the real r225 lab
(`GET /lab/session` 200, SHA-256 recorded) passes the gate;
throwing handle fails closed; lab/live verdict separation; CLI
exit codes 0/1/2.

## Honest limits

Lab/synthetic validation only — no field data, nothing proven
against a real target. The gate judges the probe/baseline
record; a hand-written record can still lie, which is why
`probeLabService` exists, but only for in-process handles (a
loopback service's record is operator-supplied). Freshness is a
30-minute window, not continuous liveness: a service can die
mid-audit, and the baseline diff is what would catch it.
