# Tainted Python SSRF Detector v1 (Round 137)

The thirty-seventh real detector and the FOURTH Python detector:
`tainted-py-ssrf` runs a separate taint analysis
over the Python subset AST (`src/detection/py-parser.js`,
`docs/python-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-918 (Server-Side Request Forgery).

## Sinks

| Sink | Judged argument |
| --- | --- |
| `requests.get` / `post` / `put` / `delete` | argument 0 (the URL), or keyword `url` |
| `requests.request` | argument 1 (the URL — argument 0 is the HTTP method), or keyword `url` |
| `urllib.request.urlopen` | argument 0 (the URL), or keyword `url` |
| `http.client.HTTPConnection` / `HTTPSConnection` (constructor) | argument 0 (the host), or keyword `host` |

Only the judged argument is flagged: a tainted HTTP method
alone in `requests.request(method, clean_url)` is NOT
flagged (the method is not a URL), and tainted request-body
data alone in `urlopen(clean_url, data=tainted)` is NOT
flagged. The `http.client` constructors are sinks because
the host selects the destination; the `.request()` method
on a connection object is NOT a sink in this round (see
below).

## Sources

- Every function parameter (the round-95 fallback: a helper never
  called, or called only with clean arguments, is still analyzed
  with its parameters as sources, so a sink reachable from a
  parameter is flagged with confidence `potential` and no claim
  of reachability).
- `input()` calls.
- `sys.argv` — any member / subscript of it (`sys.argv[1]`), and
  a bare `argv` bound by `from sys import argv`.
- Flask `request.args` / `form` / `data` / `json` / `values` /
  `files` / `cookies` / `get_json()` / `get_data()` — also via
  `flask.request.*` and via a `from flask import request as
  <alias>` binding.
- `os.environ` is NOT a source (the same rule as pickle,
  command execution, and eval/exec: the environment is
  operator-controlled, not attacker-controlled, in this
  threat model).

## Taint flow

Taint flows through assignments, returns, calls to known
functions (inter-procedural, memoized per tainted-parameter
mask, recursion cut, call-graph depth capped at 8 — the
JavaScript engine's rules), f-strings, string concatenation,
and conditional expressions. A helper never called is still
analyzed with its parameters as sources. Methods are not
resolved through the call graph; object-attribute taint is not
modeled.

## Import resolution

Module aliases (`import requests as rq`), from-import bindings
(`from requests import get`, `from urllib.request import
urlopen`, `from http.client import HTTPConnection`), and
assignment aliases (`g = requests.get`, `r = requests`) all
resolve, flow-insensitively at module level, last binding
wins. A sink reached through a name binding reports kind
`aliased-call` with ANY argument — even a clean one, because
the binding proves the call IS the sink. A member call
(`requests.get(...)`, `request.urlopen(...)`,
`hc.HTTPConnection(...)`) reports kind `tainted-arg` only
when its judged argument is tainted. A bare `get(...)` /
`urlopen(...)` with NO import binding is NOT a sink — the
names are too generic to attribute without a binding (the
same rule the command-execution detector applies to a bare
`system`).

## Plain dotted imports resolve (round-137 analyzer fix)

The plain dotted forms `import urllib.request` followed by
`urllib.request.urlopen(...)` and `import http.client`
followed by `http.client.HTTPConnection(...)` /
`http.client.HTTPSConnection(...)` RESOLVE and are flagged
in this round. The builder first pinned them as a
documented miss: the shared analyzer bound the first
segment to the full module (`urllib` -> `urllib.request`)
and `resolveChain` then double-prefixed the chain
(`urllib.request.request.urlopen`), which matched no sink.
The coordinator fixed the binding in-round
(`src/detection/py-taint.js`, both the module-level
`collectDefinitions` and the per-function
`collectFunctionImports`): a plain `import a.b` now binds
the TOP-LEVEL name (`a` -> `a`, matching Python
semantics), while an `as` alias still binds the full
dotted module (`import a.b as ab` -> `ab` is `a.b`). The
two tests that pinned the miss now pin the fix, and the
full Python suite (189 tests) stays green — no other
detector uses a dotted import, so no behavior changed
for them. The from-import forms (`from urllib.request
import urlopen`, `from urllib import request`, `from
http.client import HTTPConnection`) and the aliased
imports (`import urllib.request as req`, `import
http.client as hc`) resolve as before.

## No options gate

Unlike `yaml.load` (SafeLoader) or `subprocess`
(shell=False), there is no proven-safe option for fetching a
URL, so this detector has no `optionsGate`. URL validation /
allow-listing does NOT cleanse: it is not modeled by the
shared analyzer (see Sanitizers).

## Sanitizers

Only scalar producers cleanse, because only a value that
cannot be a URL is safe to fetch:

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` (scalars) | `str`, `repr` — return the same attacker string |
| | `json.loads` / `json.load` — can return an attacker string |
| | `.decode()` / `.hex()` — return the attacker bytes as a string |
| | `urllib.parse.urlparse` — parses the attacker string but returns it unchanged via `.geturl()` |
| | `shlex.quote` / `shlex.join` — shell quoting, meaningless for a URL |

## What is NOT modeled (pinned by tests)

- The `http.client` `.request()` method on a connection
  object (`conn.request("GET", path)`) — a method on a
  locally created object has no resolvable import-bound
  member chain, so a tainted path there is a documented
  miss. The constructor with a tainted host IS flagged.
- `requests.Session().get(...)` — a method on a locally
  created session object, same cause as above.
- `requests.head` / `patch` / `options` — same family,
  not in this round's sink list.
- `urllib.request.Request(...)` on its own — it only builds
  a request object; the fetch happens at `urlopen`.
- A tainted HTTP method alone in `requests.request`
  (argument 0), and tainted request-body data alone in
  `urlopen` (argument 1) — only the URL argument is judged.
- Dynamic dispatch (`getattr(requests, "get")(url)` — the
  analyzer cannot resolve the callee).
- A clean literal or a sanitized argument to a direct sink
  call, a class definition in the record (record skipped),
  a method call as the inter-procedural hop.

## Known false-positive classes

- **URL validation / allow-listing is not modeled.**
  `urlparse` does not cleanse (it returns the attacker
  string unchanged), and a `startswith` check against a
  trusted prefix leaves the value tainted, so a
  validated-but-still-tainted URL is still flagged. A
  real allow-list that rejects anything outside it is
  safe in practice; the detector cannot prove the check
  holds, so it reports and the reviewer must confirm the
  validation out of band.
- **From-import aliases report with any argument.** A
  `from requests import get` binding proves the call IS
  the sink, so `get("https://example.com")` is flagged
  with kind `aliased-call` even though the URL is clean
  — the same project-wide alias rule the eval-exec and
  command-execution detectors apply. A direct member
  call with a clean literal is NOT flagged.
- **A user-defined function named `get` / `urlopen` /
  `request` shadowing the imported sink** — the analyzer
  does not distinguish shadowing, so a call to a local
  function of the same name is still judged as the sink
  (the same documented limitation as the eval-exec
  detector's shadowing of `eval` / `exec`, rare in real
  code).

## Evidence

- `tests/tainted-py-ssrf.test.js`: 32 tests, all
  passing — positives for every sink form (`requests`
  get/post/put/delete/request, `urlopen` via plain
  dotted, from-import, and aliased imports,
  `http.client` constructors via plain dotted,
  from-import and aliased imports, keyword arguments,
  Flask sources, f-strings, concatenation,
  inter-procedural flow, aliases), negatives for clean
  literals, bare unbound names, scalar cleansing,
  `os.environ`, a tainted method / tainted body data
  alone, determinism, and one finding per site; pinned
  out-of-scope cases for the `http.client` `.request()`
  method, `Session().get`, `head` / `patch`, `Request()`
  alone, and dynamic dispatch.
- `tests/tainted-py-eval-exec.test.js` (22 tests) +
  `tests/tainted-py-command-execution.test.js` (22 tests)
  + `tests/tainted-pickle.test.js` (36 tests) +
  `tests/py-parser.test.js`: untouched in this round and
  green — the shared-analyzer import-binding fix changed
  no behavior for them (no other Python detector uses a
  dotted import), verified by the full Python run (189
  tests, 0 fail).

## Next step

Python now has 4 detectors (pickle, command execution,
eval/exec, SSRF) against 13 JavaScript, 10 Solidity, and
6 PHP. The next Python breadth step (r139 in the
r138–r142 plan) is a tainted XPath / LDAP detector on
the same shared analyzer — its sinks also live in nested
modules, so it benefits directly from the round-137
import-binding fix.
