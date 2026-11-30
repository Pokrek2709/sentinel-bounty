# Proxy-aware fetch v1 (round 127, 2026-11-30)

User decision 30 Nov ~15:36 WIB ("Nomer 1 dulu"): implement option 1
from `docs/egress-cgnat-fetch-block-v1.md` — a proxy-aware fetch
mode. This document is the design record: the evidence the mode
rests on, the trust model, what changes, and what does not.

## The problem, restated

Round 126 proved the first real fetch is environmentally blocked:
the VM's DNS maps every hostname to a synthetic CGNAT address
(`198.18.0.0/15`), and the adapter refuses CGNAT by design.
No host can pass the direct DNS gate from this VM. The direct
gate is not wrong — the environment makes it unusable.

## Evidence gathered this round (all observed, 30 Nov 2026)

All probes ran from this VM. No audit-target source was fetched
outside the approved invocation path: the probes below used
`example.com` (neutral host) and HEAD requests only for the
target host, and no response body from any Merkl host was read
outside `sentinel fetch`.

1. **Egress goes through an HTTP proxy.** `HTTP_PROXY` /
   `HTTPS_PROXY` are set to `http://hatch-egress-proxy:3128`
   (with platform credentials — the credential value is never
   recorded anywhere in this repo, never logged, and never
   needed: see point 3). `hatch-egress-proxy` resolves to the
   cell gateway (`fd8b:4f84:7d32:99::1`, `198.19.0.1`).
2. **The proxy reaches public hosts.** `curl https://example.com`
   via the proxy: HTTP 200. `curl -I https://raw.githubusercontent.com/`
   via the proxy: HTTP 301 (the host's own redirect). The proxy
   resolves the real public address itself — the VM's synthetic
   CGNAT mapping is never involved.
3. **The proxy needs no authentication from this VM.**
   `curl --proxy http://hatch-egress-proxy:3128 https://example.com`
   (no credentials) returns HTTP 200. The adapter therefore
   sends **no proxy credentials at all** — there is no credential
   to store, pass, or leak. The `--proxy` flag carries only the
   pinned endpoint `hatch-egress-proxy:3128` (any other value is
   refused; a value containing userinfo (`@`) is refused).
4. **The proxy refuses non-public destinations.** `curl` via the
   proxy to `http://169.254.169.254/` and to `http://10.0.0.1/`
   produced no HTTP response (curl code 000) — the requests were
   not delivered to those destinations. This is observed behavior
   of the platform proxy, not a guarantee in its contract; the
   design treats it as defense in depth, not as the control.
5. **The proxy terminates TLS.** The certificate presented for
   `https://example.com` through the proxy is `CN=example.com`
   issued by `CN=Hatch Sandbox Egress CA; O=Hatch`
   (validity 1975–4096). curl verifies it only because
   `CURL_CA_BUNDLE=/run/hatch/egress-tls/ca-bundle.pem`.
   Node trusts the same CA because
   `NODE_EXTRA_CA_CERTS=/run/hatch/egress-tls/ca-bundle.pem`
   is set in the runtime environment. Consequences, stated
   plainly:
   - TLS through the proxy is **not end-to-end**. The proxy
     terminates the target's TLS and re-encrypts with a
     platform-issued certificate.
   - The adapter still verifies the presented certificate with
     Node's default trust store (`rejectUnauthorized: true`,
     `servername` = target hostname). That verification passes
     only because the runtime trusts the Hatch Egress CA. The
     adapter adds no CA of its own and never disables
     verification: if the runtime ever stops trusting the
     Hatch CA, proxied HTTPS fetches fail closed with a
     certificate error.
   - The fetched bytes are therefore attested by the platform
     proxy, not by the target's own certificate. For public
     source fetched for audit, the round cross-checks the
     result against independent evidence (the byte sizes
     recorded in round 126: `DistributionCreator.sol` 41,635
     bytes, `Distributor.sol` 28,671 bytes) and the content
     itself (Solidity source, contract names, SPDX headers).
     A mismatch fails the fetch as untrusted, not as a finding.

## Trust model (proxy mode)

The proxy becomes part of the fetch path, and the DNS gate is
re-expressed for that path. What the adapter trusts, in order:

1. **The operator's registration.** Unchanged: exact host,
   path-prefix scope, authorization reference, purpose — all
   verified before any network activity. An unregistered host
   is refused before any approval is spent.
2. **The operator-configured proxy endpoint.** The flag
   opts into proxy mode; the endpoint itself is pinned to
   exactly `hatch-egress-proxy:3128` — the platform's one
   egress proxy — by an exact allowlist in
   `parseProxyEndpoint` (round 127, B2). Any other value
   is refused before approval. The endpoint is never chosen
   by the URL, never by environment.
3. **The proxy's resolution and filtering.** The adapter no
   longer resolves the target hostname itself (the VM's mapping
   is synthetic and meaningless). The proxy resolves the real
   public address and — as probed — refuses link-local and
   RFC 1918 destinations. This is a delegation, not a proof:
   the proxy's filtering is not under Sentinel's control and
   is not guaranteed by contract.
4. **TLS verification against the runtime trust store.**
   For HTTPS, the adapter validates the certificate the proxy
   presents for the target hostname (`servername`, default CA
   store). A mismatch or an untrusted issuer fails the fetch.
   The adapter never skips this check and never adds a CA.

## What changes

- `PublicHttpAdapter` gains an optional `proxy: { host, port }`
  constructor option and an optional `proxyConnect` injectable
  (default: real CONNECT + TLS wrap). In proxy mode:
  - Direct DNS resolution of the target hostname is skipped
    entirely. The resolver is never called for the target.
  - HTTP targets are fetched with an absolute-form GET sent to
    the proxy (`GET <absolute-URI>`, `Host: <target>`).
  - HTTPS targets are fetched with a `CONNECT <host>:443` to
    the proxy, then a TLS handshake over the tunnel with
    `servername` = target hostname and default verification,
    then the GET inside the tunnel. The CONNECT runs inside
    the run promise, under the same timeout and kill-switch
    poller as the GET (round 127, B4): one shared deadline
    covers CONNECT + TLS + GET, and a kill-switch trigger
    destroys the in-flight CONNECT request and the tunnel
    socket. Non-default target ports are refused before the
    approval (round 127, B3), so the CONNECT port is always
    443 for https.
  - A CONNECT non-200 is `PROXY_CONNECT_FAILED`; a TLS
    failure is `PROXY_TLS_FAILED`. Both burn the approval
    (same fail-closed cost as a DNS failure) and release the
    governor reservation.
  - An invalid proxy value (anything other than
    `hatch-egress-proxy:3128`) is `PROXY_CONFIG_INVALID`,
    refused **before** the approval is consumed, so a
    misconfiguration never burns a token.
- `sentinel fetch` gains `--proxy` (explicit opt-in per
  fetch, endpoint pinned to `hatch-egress-proxy:3128`).
  The preview names the proxy. An approval token is bound
  to URL/target/fingerprint **and transport** (round 127,
  B6): a token minted for one transport cannot be spent
  on the other.
- Audit events carry `proxyMode: true` and the proxy host on
  `PUBLIC_HTTP_REQUEST_ALLOWED` / `PUBLIC_HTTP_RESPONSE`, so
  a proxied fetch is distinguishable in the trail.

## What does NOT change

- **Direct mode is untouched and remains the default.**
  Without `--proxy`, the adapter behaves byte-identically to
  round 126: direct DNS, `isPublicIpv4`/`isPublicIpv6`
  including the CGNAT refusal, `RESOLVED_NON_PUBLIC_HOST`.
  There is **no CGNAT exemption** anywhere — the direct
  gate still refuses `198.18.0.0/15`.
- The gate order and all pre-transport rules are unchanged:
  kill switch, URL parse, `localhost` refusal, IP-literal
  hosts refused by the scope rule (`URL_VALID`), authorization
  reference match, scope prefix, method, fingerprint,
  governor, single-use approval. Proxy mode adds no new way
  to reach a host: the target must still be registered with
  a verified authorization reference.
- GET-only, no headers/body/credentials on the request, no
  redirect following (a 3xx returns as-is with
  `redirected: true`), timeout and body cap, kill-switch
  polling, response body to stdout only (never the audit
  log), audit events metadata-only.
- The proxy never receives a credential from the adapter
  (none is needed — evidence point 3) and never receives
  the authorization reference.

## Residual risks (stated, not hidden)

1. **Resolution is delegated.** If the egress proxy ever
   resolved a registered hostname to an internal address, the
   adapter could not detect it — it no longer sees the
   address. Mitigations that remain: the target hostname is
   operator-registered with a verified authorization
   reference (not attacker-chosen); the proxy empirically
   refuses non-public destinations (evidence point 4); HTTPS
   responses are certificate-checked for the target hostname.
   The residual risk is accepted by the user decision that
   authorized this mode, and is bounded to hosts the operator
   registered.
2. **TLS is terminated by the proxy.** The adapter cannot
   prove the bytes came from the target's own TLS endpoint.
   Mitigation: byte-size cross-check against the round-126
   record, content plausibility, and the fact that the
   fetched material is public source (not a secret, not an
   executable). A mismatch fails the fetch, not the audit.
3. **The proxy is a single new trust anchor.** A compromised
   or reconfigured egress proxy could serve wrong bytes for
   a registered host. The same cross-checks in (2) bound
   this for source fetches. Proxy mode is opt-in per fetch,
   so a suspicious proxy can be avoided by simply not
   passing `--proxy` (direct mode then refuses, as before).

## Second-pass check (Security Architect role)

- The narrowest reading of "proxy-aware" would have been a
  CGNAT exemption on the direct path. This design rejects
  that: the direct gate is unchanged, and proxy mode is a
  separate, explicitly opted-in path whose trust assumptions
  are named above.
- The `PROXY_CONFIG_INVALID`-before-approval rule matters:
  a typo in the flag must not burn a single-use token the
  way a DNS failure does.
- The CONNECT step runs after the approval (like DNS did),
  so a proxy outage burns the token — the same fail-closed
  cost as before, documented in the invocation doc.
- The adapter must never read proxy credentials from the
  environment: the env proxy URL carries a platform
  credential, and passing it would put a secret on the wire
  to a host the operator named. The probes prove no auth is
  needed; the code sends none.

## Second-pass review — findings and fixes (round 127)

An independent Security Architect review of this design
against the round-126 code returned verdict **HOLD** with
six blockers (B1–B6) and four must-fix notes (M1–M4). All
were fixed before the first live fetch; the fixes are
recorded here so the review stays auditable.

- **B1 — IPv6-literal targets bypassed the gate.**
  `normalizeUrl` used `net.isIP(parsed.hostname)`, which
  returns 0 for a bracketed literal (`[::1]`) — so the
  literal registered, and with proxy mode skipping direct
  DNS the only control catching it was gone. Fixed in
  three layers: `normalizeUrl` and `normalizeDomain` strip
  brackets before the `isIP` check (verified: `[::1]` and
  `[::ffff:7f00:1]` now refuse at both URL and registration);
  the adapter refuses bracketed literals and `*.localhost`
  in proxy mode before any approval is spent
  (`isProxyTargetHostname`).
- **B2 — `--proxy` was not pinned.** Any host:port was
  accepted, making the flag a direct-dial primitive
  (`localhost:3128`, `169.254.169.254:80`, a typo'd proxy).
  Fixed: `parseProxyEndpoint` accepts exactly
  `hatch-egress-proxy:3128` — the platform's one egress
  proxy. A different proxy needs a code change and a
  review, not a flag typo. (A naive "proxy host must be
  public" check would have rejected the real proxy, whose
  addresses are CGNAT/ULA — so the allowlist is exact, not
  a public-address test.)
- **B3 — target port was not validated.** Scope ignores
  the port, so `https://host:6379/` would CONNECT to an
  arbitrary port (a TCP port-scan oracle). Fixed: any
  non-default port is refused before approval, in
  `resolveFetchContext` and in the adapter
  (`NON_DEFAULT_PORT`). WHATWG parsing already strips the
  scheme's default port, so a non-empty port is always
  non-default; the CONNECT target port is therefore always
  443 for https.
- **B4 — timeout and kill-switch did not cover CONNECT.**
  The CONNECT ran before the run promise, outside the
  shared timer and poller. Fixed: the CONNECT (and the
  `REQUEST_ALLOWED` audit) now run inside the run promise,
  after the worker is registered and the timer/poller are
  armed — one shared deadline covers CONNECT + TLS + GET,
  and `cancel()` destroys the in-flight CONNECT request
  and the tunnel socket. A CONNECT/TLS failure still burns
  the approval and releases the governor reservation via
  `finishRun` → `cleanup`.
- **B5 — `PROXY_CONFIG_INVALID` before approval.** The
  review tested the round-126 code, where validation lived
  only in the adapter constructor (after token
  consumption). The round-127 implementation already
  validates at the top of `runPublicFetch` /
  `previewPublicFetch` / `mintPublicFetchApprovalFor`,
  before any token is consumed; a test now pins that a
  token survives a `PROXY_CONFIG_INVALID` refusal.
- **B6 — approval not bound to transport.** A token
  minted without `--proxy` could be spent with it (a
  different trust path than the preview showed). Fixed:
  the token store binds the transport (`proxy: null` for
  direct, `{ host, port }` for proxy); mint and spend
  must match or the token reports
  `PUBLIC_FETCH_TOKEN_BINDING_MISMATCH`. Pre-round-127
  entries carry no proxy field and read as direct.
- **M1 — proxy-refusal evidence did not cover CONNECT.**
  Probed 2026-11-30: `curl` through the proxy to
  `https://169.254.169.254/`, `https://10.0.0.1/`,
  `https://192.168.1.1/`, `https://metadata.google.internal/`,
  `https://127.0.0.1/` (forced proxy) and `https://[::1]/`
  (forced proxy) all return **000** — no HTTP response.
  The proxy refuses CONNECT to internal destinations, not
  just HTTP absolute-form requests. Closed with evidence.
- **M2 — `tls.connect` call shape.** Pinned in code
  (`tls.connect({ socket, servername: targetHost,
  rejectUnauthorized: true })`) and in a test that spies
  on `tls.connect` and asserts `servername` equals the
  target hostname and `rejectUnauthorized` is true.
  Residual, stated honestly: verification only proves
  "a Hatch-CA certificate for the target name", not the
  target's own certificate. The first live fetch is
  therefore integrity-checked by SHA-256 against the blob
  SHA from the GitHub contents API (an independent
  channel), not only by byte size.
- **M3 — env credentials.** No `HTTP_PROXY` /
  `HTTPS_PROXY` / `Proxy-Authorization` string exists in
  `src/http/` or `bin/`; a grep-guard test pins that. A
  `407` from the proxy fails `PROXY_CONNECT_FAILED`
  without ever answering with credentials, and the raw
  `--proxy` value is never written to the audit log (only
  the validated `proxyHost`).
- **M4 — proxy audit events.** Specified: a CONNECT
  failure logs the proxy status code only (no headers,
  no body — the proxy response is discarded unread);
  a TLS failure logs the error code only (no message);
  `Via` / `X-Forwarded-*` response headers are stripped
  from the fetch result in proxy mode (they describe the
  proxy, not the target).

Notes from the review, accepted as stated:
- **N1 (proxy as oracle):** distinct `PROXY_CONNECT_FAILED`
  vs `PROXY_TLS_FAILED` codes distinguish "TCP open" from
  "speaks TLS" on a registered host's default port. Kept:
  with B3 the oracle is limited to port 443/80 of a host
  the operator already registered, and the distinction
  helps the operator diagnose a proxy outage vs a TLS
  failure.
- **N2 (redirects):** verified safe — the adapter never
  follows a redirect; a 3xx is only reported.
- **N3 (Host-header injection):** safe as built — requests
  are built via `http.request` options, never by decoding
  the path or by string-building a raw request; the proxy
  host is the exact allowlist value.
- **N4 (userinfo / non-standard IP forms):** verified safe
  — `normalizeUrl` refuses userinfo and all canonicalized
  IPv4 forms; fullwidth Unicode folds to the same host.
- **N5 (`//` in path):** scope checks the collapsed path
  while the request carries the raw path string. Low risk
  for this target (plain paths, no `//`); recorded as a
  known limitation, not changed in this round — changing
  URL normalization touches every fetch path and needs
  its own round.
- **N6 (trailing dot burns a token):** fixed — a trailing
  dot in the hostname is now refused by `normalizeUrl`,
  so the mint is refused before any approval exists.
- **N7 (governor attribution):** a 429/503 produced by
  the proxy is recorded as pressure from the target.
  Accepted as a note; the governor is fresh per process,
  so the misattribution has no cross-fetch effect.
- **N8 (query string ignored by scope):** pre-existing,
  not proxy-specific; no secret can ride in a URL because
  credentials are refused. Noted only.
