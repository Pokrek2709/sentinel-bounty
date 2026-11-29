# Egress-CGNAT fetch block v1 (round 126, 2026-11-29)

The first real fetch — the F4 / 1.0 gate — is environmentally
blocked. This document records exactly what was tried, what the
evidence proves, and what decision is needed before any real fetch
can run from this VM. Nothing in this document changes the adapter,
the gate, or any policy. The block is recorded, not worked around.

## What was tried (round 126, Track C, Merkl)

Target authorized by the user 29 Nov ~19:02 WIB ("Lanjut ke jalur
C"): Merkl, first real target. Scope re-verified live before any
fetch (bounty page `https://docs.merkl.xyz/bug-bounty` and
`https://app.merkl.xyz/.well-known/security.txt`, both crawled
2026-11-29 12:03 UTC): in scope are Merkl App, Studio, API, the
audited deployed `DistributionCreator` + `Distributor` contracts,
token wrappers (`contracts/partners/tokenWrappers/`, deprecated
excluded), and reward-computation errors; rewards up to $100,000;
submit by email to `security@merkl.xyz`, findings in the body;
security.txt Expires 2027-08-07.

Two targets registered through the approved path (`sentinel target
add`, exact host, path-prefix scope, auth-ref = bounty page +
security.txt):

- `raw.githubusercontent.com`, scope `/AngleProtocol/merkl-contracts/`,
  purpose: fetch public source of the in-scope contracts
  (`DistributionCreator.sol` 41,635 bytes, `Distributor.sol`
  28,671 bytes, repo `AngleProtocol/merkl-contracts`, branch `main`).
- `docs.merkl.xyz`, scope `/bug-bounty`, purpose: fetch the bounty
  page itself (scope verification + environmental proof).

Three one-time approval tokens minted (`fetch --mint-approval`,
5-minute TTL, single-use, hash-only store) and spent
(`fetch --approve-token`). All three spends reached the adapter.
Zero bytes were fetched.

## What the evidence proves

### 1. The approval mechanism works

The audit trail (`state/audit.jsonl`, chain verified,
`brokenAt: null`) shows the full gate sequence, all times UTC
2026-11-29:

| time | event | detail |
|---|---|---|
| 12:03:54 | `PUBLIC_TARGET_ADDED` | raw.githubusercontent.com |
| 12:03:59 | `PUBLIC_FETCH_APPROVAL_MINTED` | raw.githubusercontent.com, DistributionCreator.sol URL |
| 12:03:59 | `PUBLIC_FETCH_TOKEN_INVALID` | reason `PUBLIC_FETCH_TOKEN_NOT_FOUND` — see operator note below |
| 12:04:13 | `PUBLIC_FETCH_APPROVAL_MINTED` | raw.githubusercontent.com, same URL |
| 12:04:14 | `PUBLIC_HTTP_BLOCKED` | reason `RESOLVED_NON_PUBLIC_HOST` |
| 12:04:41 | `PUBLIC_TARGET_ADDED` | docs.merkl.xyz |
| 12:04:41 | `PUBLIC_FETCH_APPROVAL_MINTED` | docs.merkl.xyz, bounty-page URL |
| 12:04:42 | `PUBLIC_HTTP_BLOCKED` | reason `RESOLVED_NON_PUBLIC_HOST` |

Operator note on the first spend: the mint prints a JSON envelope
on stdout (`{ minted, token, expiresAt, targetId, url,
auditLogged }`), not the bare token — the doc's "prints it ONCE"
means the token is inside that envelope. The first spend passed
the whole envelope as `--approve-token` and was refused
`PUBLIC_FETCH_TOKEN_NOT_FOUND`, exactly as designed (the store
holds only the SHA-256 of the 48-hex token). The second mint's
token was extracted from the envelope (48 hex chars) and consumed
normally. No token value is recorded anywhere (audit events are
metadata-only; the token lived only in a shell variable).

Registration, scope check, kill-switch check, preview, mint, and
single-use consume all behave as documented. The refusal happens
AFTER approval is consumed, inside the adapter.

### 2. The VM's DNS maps every hostname to CGNAT

`/etc/resolv.conf` (managed by spawnd, static across boots):
nameserver `198.19.0.1`. Every hostname the round resolved maps
to a sequential address in `198.18.108.0/24`:

| host | resolved to |
|---|---|
| raw.githubusercontent.com | 198.18.108.107 |
| docs.merkl.xyz | 198.18.108.108 |
| app.merkl.xyz | 198.18.108.109 |
| github.com | 198.18.108.110 |
| api.github.com | 198.18.108.111 |
| example.com | 198.18.108.112 |
| studio.merkl.xyz | 198.18.108.113 |
| api.merkl.xyz | 198.18.108.114 |

These are not the hosts' real public addresses — they are
synthetic egress-proxy mappings (sequential assignment). The
VM's egress is the HTTP proxy `hatch-egress-proxy:3128`
(`HTTP_PROXY` / `HTTPS_PROXY` env). `198.18.0.0/15` is CGNAT
shared address space (RFC 6598), not globally routable public
unicast.

### 3. The adapter refuses CGNAT by design

`src/http/public-http-adapter.js`:

- `isPublicIpv4` (line 77) refuses loopback, RFC 1918 private,
  link-local (incl. 169.254.169.254), **CGNAT**
  (`if (a === 198 && (b === 18 || b === 19)) return false;`),
  documentation / benchmarking / TEST-NET ranges, multicast, and
  reserved space. The comment states the judgment call: a DNS
  name that resolves to a private address is an SSRF attempt, not
  a public target.
- The adapter resolves with `dns.promises.lookup(hostname,
  { all: true })` (line 157) — direct DNS, no proxy support
  anywhere in the adapter (no `proxy` handling in code).
- Line 216: if ANY resolved address is not public, the request
  is refused with `RESOLVED_NON_PUBLIC_HOST` — and the approval
  is already consumed (DNS happens after approval, round-90
  judgment call).

So: every hostname this VM resolves lands in CGNAT, and the
adapter refuses CGNAT. **No host can pass the adapter's DNS gate
from this VM.** The block is host-independent (proven on two
unrelated hosts) and target-independent (proven on `example.com`
at the DNS level). It is not an approval failure, not a scope
failure, and not a Merkl-specific failure.

## What is NOT done in this round

- The contract source was **not** fetched through any other
  channel. Reading the `.sol` files via `curl`, the browser, or
  any other route and auditing them anyway would bypass the
  invocation path the user approved — so the audit portion of
  this round is honestly empty: nothing fetched, nothing audited,
  no findings, no submission. Scanner output without a validated,
  exploitable finding is not eligible under Merkl's rules anyway.
- The adapter was **not** patched (no CGNAT exemption, no proxy
  support added). Either change alters the SSRF trust model and
  needs an explicit user decision.

## Decision needed (user)

Before the first real fetch can run from this VM, one of these
must be decided by the user:

1. **Proxy-aware fetch mode** — teach the adapter to fetch
   through the hatch egress proxy (`hatch-egress-proxy:3128`)
   instead of direct DNS + direct connect, with the DNS-gate
   re-expressed for that path (the proxy resolves the real
   public address; the adapter would validate the target
   hostname, not the proxy's synthetic address). This is the
   structural fix, but it changes what the adapter trusts: the
   egress proxy becomes part of the fetch path.
2. **A documented CGNAT exemption** — allow `198.18.0.0/15`
   resolved addresses when (and only when) they come from the
   VM's own egress DNS. Narrower, but it weakens the SSRF
   judgment call the adapter documents, and a CGNAT address is
   indistinguishable from a real SSRF target at the adapter
   layer.
3. **Fetch from elsewhere** — run the fetch from a machine whose
   DNS returns real public addresses (outside this VM). No
   adapter change, but the round's work moves off this VM.
4. **Park Track C** — accept that real fetches cannot run from
   this VM and return to Track A (detector breadth) until the
   environment changes.

Until one of these is decided, F4 stays ~90% (first-real-fetch
gate), the 1.0 gate stays closed, and every further Track C
round will hit the same `RESOLVED_NON_PUBLIC_HOST` at the same
step. The registrations made this round
(`raw.githubusercontent.com`, `docs.merkl.xyz`) persist in
`state/public-targets.json` and remain valid for whichever path
is chosen — re-registration is not needed.

## Second-pass check (Security Architect role)

- The refusal is the gate working, not failing: a resolver that
  answers every name with a synthetic CGNAT address is exactly
  the shape the SSRF check is built to distrust, and the adapter
  refused before sending anything — no request left the VM
  through the adapter on either attempt.
- The minted tokens were single-use and consumed; the failed
  spends burned them as designed. No token, credential, or
  authorization reference appears in any log, report, or audit
  event (verified: audit events carry target, URL, and reason
  only).
- The two registrations are narrow (one host, one path prefix
  each) and the kill switch was inactive throughout; no scope
  was widened to work around the block.
