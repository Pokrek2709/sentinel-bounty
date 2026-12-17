# Credential env isolation + exception + emergency stop (round 313, 17 Dec 2026)

Round 6 and last of the r308–r313 ARTEX / Decepticon /
ARTEX-Ultra idea-adoption sequence approved by the user
17 Dec 2026 ("Adopsi ke skill sentinel bounty"). Local lab
only: no credential value is read, printed or stored; no
target contacted, no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): child-process environments built from an
allowlist with secrets present only as references, exceptions
that expire, and an emergency stop that freezes tool calls
and revokes operator sessions instead of being a static flag.
Rejected and NOT implemented: installing
ARTEX/Decepticon/ARTEX-Ultra/Phantom32; copying AGPL code;
offensive C2 / lateral-movement / privilege-escalation chains;
Kali scanners; MITM browser-session capture; wireless/hardware
attacks; paid LLM APIs.

## Why

The kill switch refuses new work, but three gaps remained:
(1) a child process inheriting the whole parent environment
inherits every secret in it; (2) an exception ("just this
once, wider scope") with no expiry becomes the permanent
rule; (3) triggering the kill switch did not by itself revoke
live operator sessions or freeze tool calls already planned.

## The pieces

`src/policy/credential-isolation.js` + CLI
`scripts/credential-isolation.cjs` (prints names and drop
reasons only, never values; exit 0 constructed, 1 refused,
2 usage/IO).

- `buildIsolatedEnv` — only allowlisted variables pass
  (default PATH/HOME/LANG/LC_ALL/TZ/TERM/NODE_ENV); a
  secret-shaped name (KEY/TOKEN/SECRET/PASSWORD/AUTH/…) is
  dropped even if allowlisted, and a secret-shaped value
  (private-key block, bearer token, AWS/GitHub token shapes,
  64-hex key) is dropped even under an innocent name. Secrets
  a child genuinely needs pass as references
  (`vault:<path>`), never values; a ref that looks like a
  value is refused. `scanForSecretShapes` reports shape and
  position only; `redactSecretShapes` strips values from text.
- `grantException` / `isExceptionActive` — time-boxed
  exception: narrow named scope (`*`/`all` refused), granted
  by someone other than the requester, hard cap 60 minutes
  (longer is a policy change, not an exception), expiry
  computed and enforced; an expired or wrong-scope exception
  is inactive and grants nothing.
- `createEmergencyStop` — `freeze({actor, reason, sessionIds})`
  freezes tool calls (`assertToolCallAllowed` throws while
  frozen; a live exception never overrides a freeze) and
  records sessions to revoke; `applyRevocations(storePath)`
  applies them to the real operator-session store
  (`revokeOperatorSession`), reporting per-session results so
  the stop completes even if an id is unknown. Revoked
  sessions stay revoked after `unfreeze`, which requires a
  different actor than the freezer plus a stated reason. The
  freeze/unfreeze audit log is append-only and hash-chained.

## Validation and limits

8 new tests: allowlist/name/value dropping, refs vs values,
shape scan + redaction, exception grant/expiry/scope/cap,
freeze blocking tool calls with exception non-override,
unfreeze separation of duties, revoked-stays-revoked, expired
exception, revocation against a real temporary session store
(session token then fails validation), CLI never echoing
values. Limits: shape scanning catches known secret formats,
not arbitrary high-entropy strings under innocent names — the
allowlist is the primary control, shapes are defense in
depth. `assertToolCallAllowed` only freezes callers that
check it; wiring it into every tool-call path is future work.
Lab/synthetic fixtures only.
