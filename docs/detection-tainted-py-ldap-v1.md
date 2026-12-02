# Tainted Python LDAP Detector v1 (Round 144)

The forty-sixth real detector and the SIXTH Python detector:
`tainted-py-ldap` runs a separate taint analysis
over the Python subset AST (`src/detection/py-parser.js`,
`docs/python-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-90 (LDAP Injection).

## Why LDAP now (method resolution arrives)

The round-139 doc (`docs/detection-tainted-py-xpath-v1.md`)
recorded LDAP as unbuildable: all of its canonical APIs
(`ldap3.Connection.search`, python-ldap `search_s` /
`search_st`) are methods on a locally created connection
object, which the shared analyzer could not resolve
because a method on a locally created object has no
import-bound member chain (the same limit that keeps
`.xpath()` and `.request()` out of scope). This round
builds the missing capability — minimal method
resolution in the shared analyzer
(`src/detection/py-taint.js`, `connectionConstructors`
config) — and the LDAP detector on top of it. The
capability is opt-in per detector (only this detector's
config carries a `connectionConstructors` table), and
it changes no behavior for the other five Python
detectors (their configs have no such table; the full
suite is green — see Evidence).

## Sinks

| Sink | Judged argument |
| --- | --- |
| `ldap3.Connection.search` | argument 1 (`search_filter` — argument 0 is the search base DN), or keyword `search_filter` / `filterstr` / `filter` |
| python-ldap `LDAPObject.search` | argument 2 (`filterstr` — argument 0 is the base DN, argument 1 the search scope), or keyword `filterstr` / `search_filter` / `filter` |
| python-ldap `LDAPObject.search_s` | argument 2 (`filterstr`), or keyword `filterstr` / `search_filter` / `filter` |
| python-ldap `LDAPObject.search_st` | argument 2 (`filterstr`), or keyword `filterstr` / `search_filter` / `filter` |
| python-ldap `LDAPObject.search_ext` | argument 2 (`filterstr`), or keyword `filterstr` / `search_filter` / `filter` |
| python-ldap `LDAPObject.search_ext_s` | argument 2 (`filterstr`), or keyword `filterstr` / `search_filter` / `filter` |

Only the judged argument is flagged: a tainted search
base alone in `conn.search(tainted_base, clean_filter)`
is NOT flagged (the base is a DN, not the filter —
DN injection is a different shape from the classic
filter injection this detector covers, the same
distinction the JavaScript `tainted-ldap` detector
draws), and a tainted scope alone in
`search_s(base, tainted_scope, clean_filter)` is NOT
flagged either. All three keyword spellings are
accepted for every method, because the judged argument
is the filter under any of those names.

## Method resolution (round 144)

The analyzer tracks, per analysis state, which local
names are bound to a known connection constructor:

- `ldap3.Connection(...)` — via `import ldap3`,
  `from ldap3 import Connection` + `Connection(...)`,
  and `import ldap3 as l3` + `l3.Connection(...)`;
- `ldap.initialize(...)` — via `import ldap` and
  `from ldap import initialize` + `initialize(...)`.

A call `obj.method(...)` is a sink only when `obj` is
a BARE NAME bound to one of those constructors and
`method` is in that constructor's table. The binding
is tracked through assignments in the walked state
(`conn = ldap3.Connection(...)`), through aliases
(`c = conn` copies the binding), through `with`
targets (`with ldap3.Connection(...) as conn:`), and
through module-level assignments (collected before
analysis and merged after the module walk, so a
connection created at module level is visible inside
functions). A reassignment to anything else CLEARS the
binding, so a name reused for a non-LDAP object does
not resolve. Branch joins keep a binding only when
both branches agree (the same agreement rule as the
import-alias bindings). Method sinks report kind
`tainted-arg`: the binding proves the receiver IS a
connection, but the judged argument must still be
tainted — a direct member call with a clean filter is
NOT flagged.

### Design doubt (stated explicitly, not hidden)

The binding proves the receiver is a connection
object, so by the project-wide alias rule (a binding
proves the call IS the sink) one could argue a
`conn.search(base, clean_filter)` call should be
flagged as `aliased-call` with any argument — the
same rule that flags `XPath("//a/b")` through a
from-import binding. This detector does NOT do that:
the binding proves the OBJECT, not the call — the
method is one of several on the object, and only the
filter argument carries the injection. Judging the
filter (and only the filter) keeps the detector
precise where the alias rule would flag every search
on a tracked connection, including searches over
fixed filters. If a reviewer judges the alias rule
should apply uniformly, the narrowing is a one-line
change in the analyzer (treat a method-sink hit as
`aliased-call`), but it would trade precision for
uniformity, so the judged-argument rule stands.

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
  command execution, eval/exec, SSRF, and XPath: the environment is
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

Module aliases (`import ldap3 as l3`, `import ldap as l`),
from-import bindings (`from ldap3 import Connection`,
`from ldap import initialize`), and assignment aliases
(`C = ldap3.Connection`, then `C(...)` as a constructor)
all resolve, flow-insensitively at module level, last
binding wins — for the CONSTRUCTOR call, which is what
binds the connection name. The search call itself is
never reached through an import alias: there is no
bare-name sink in this detector, so there is no
`aliased-call` kind at all — every finding is
`tainted-arg` on a method call whose receiver is a
tracked connection name.

## Plain dotted imports resolve (round-137 analyzer fix)

The plain dotted forms `import ldap3` followed by
`ldap3.Connection(...)` and `import ldap` followed by
`ldap.initialize(...)` RESOLVE and are flagged in
this round, via the round-137 fix to the shared
analyzer's import binding (a plain `import a.b`
binds the TOP-LEVEL name `a` -> `a`, matching Python
semantics; an `as` alias binds the full dotted
module). The from-import forms (`from ldap3 import
Connection`, `from ldap import initialize`) and the
aliased imports (`import ldap3 as l3`) resolve as
before. No change to the shared analyzer's import
handling was needed in this round.

## No options gate

Unlike `yaml.load` (SafeLoader) or `subprocess`
(shell=False), there is no proven-safe option for
running an LDAP search, so this detector has no
`optionsGate`. Filter validation / allow-listing does NOT
cleanse: it is not modeled by the shared analyzer (see
Sanitizers).

## Sanitizers

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` (scalars) | `str`, `repr` — return the same attacker string |
| `ldap3.utils.conv.escape_filter_chars` / `ldap.filter.escape_filter_chars` — RFC 4515 escaping of `*`, `(`, `)`, `\`, NUL, so an escaped value cannot break out of its filter term | `json.loads` / `json.load` — can return an attacker string |
| | `.decode()` / `.hex()` — return the attacker bytes as a string |

The filter escapers ARE modeled as sanitizers, and the
modeling needed no new mechanism: the shared analyzer's
`sanitizerCalls` set already resolves through the
import bindings, so the from-import form
(`from ldap3.utils.conv import escape_filter_chars`)
and the member form
(`ldap3.utils.conv.escape_filter_chars(...)`) both
cleanse. This is the correct call: escaping is the
documented fix for filter injection (the JavaScript
`tainted-ldap` detector's remediation says the same),
and the escaper neutralizes exactly the characters
that break out of a filter term. One boundary stays:
the escaper cleanses the VALUE it escapes — a filter
built by concatenating an escaped value into a
larger attacker-controlled template is still
tainted, because the template itself is tainted;
only the escaped value is clean.

## What is NOT modeled (pinned by tests)

- **A connection passed as a function parameter
  (`def handle(conn, filt): conn.search(...)`)** — no
  constructor call is in scope, so the analyzer cannot
  know the parameter is an LDAP connection. This is
  the most likely real-world shape (a helper that
  receives an already-open connection), so it is a
  significant miss, stated plainly here and pinned by
  tests. Closing it needs either a type-aware analysis
  or a parameter-annotation convention, not a
  detector-level change.
- **A bare `search(...)` with no connection binding**
  — the name is too generic to attribute without a
  binding (the same rule the SSRF detector applies to
  a bare `get` / `urlopen`).
- **A search method on an attribute receiver
  (`self.conn.search(...)`)** — only a bare name is
  tracked as a connection binding.
- **A chained constructor call
  (`ldap3.Connection(...).search(...)`)** — the
  receiver is a call, not a bare name bound to a
  constructor.
- **A method alias (`s = conn.search`, then `s(...)`)**
  — the alias binds the method, not the connection,
  and the method checker only matches attribute
  calls on a bound name.
- **`search_s` / `search_st` / `search_ext` /
  `search_ext_s` on an ldap3 connection** — ldap3
  defines only `search` on its connection; those
  methods do not exist on it, so calling them would
  raise at runtime.
- **Non-search LDAP operations (`bind` / `add` /
  `modify` / `delete`)** — they are not search
  queries.
- **A tainted search base or scope alone** — only the
  filter argument is judged.
- **Dynamic dispatch (`getattr(conn, "search")(...)`)**
  — the analyzer cannot resolve the callee.
- **A clean literal or a sanitized argument to a direct
  sink call**, a class definition in the record
  (record skipped), a method call as the
  inter-procedural hop.

## Known false-positive classes

- **Filter validation / allow-listing is not modeled.**
  A `startswith` check against a trusted prefix, or a
  parse-then-inspect step, leaves the value tainted, so
  a validated-but-still-tainted filter is still
  flagged. A real allow-list that rejects anything
  outside it is safe in practice; the detector cannot
  prove the check holds, so it reports and the reviewer
  must confirm the validation out of band.
- **A user-defined function named `search` shadowing
  nothing** — there is no bare-name sink in this
  detector, so a local `search` function is never
  judged as a sink; the shadowing false positive the
  eval-exec detector carries does not apply here.
  The remaining shadowing risk is a local variable
  named `ldap3` / `ldap` shadowing the module in a
  constructor call (`ldap3 = something;
  ldap3.Connection(...)` still resolves as a
  constructor, because the analyzer does not
  distinguish shadowing) — rare in real code, and
  the same documented limitation as the other Python
  detectors.
- **The connection-binding approximation.** A name
  bound to a constructor inside a branch keeps the
  binding only when both branches agree (the join
  rule drops disagreements), so a connection created
  in one branch and used after the branch is a
  documented miss; conversely, a module-level
  binding collected before analysis is visible to a
  function even when the assignment sits after the
  function definition in source order (the
  flow-insensitive may-alias rule) — a reviewer must
  confirm the connection really exists at the call
  site.

## Evidence

- `tests/tainted-py-ldap.test.js`: 33 tests, all
  passing — positives for both constructor families
  (`ldap3.Connection` via plain, from-import, and
  aliased imports; `ldap.initialize` via plain and
  from-import forms), every method variant
  (`search`, `search_s`, `search_st`, `search_ext`,
  `search_ext_s`), keyword arguments
  (`search_filter` / `filterstr` / `filter`),
  module-level connections, aliases (`c = conn`),
  `with`-statement connections, Flask sources,
  f-strings, concatenation, inter-procedural flow,
  determinism, and one finding per site; negatives
  for clean literals, bare unbound names, scalar
  cleansing, LDAP filter escapers (both libraries,
  both import forms), `os.environ`, a tainted base
  or scope alone, non-LDAP receivers, reassignment
  to a non-LDAP object, non-search operations, and
  non-Python language, empty content, and unparsable
  content; pinned out-of-scope cases for a parameter
  connection, a chained constructor call, an
  attribute receiver (`self.conn`), and the
  python-ldap methods on an ldap3 connection.
- `tests/tainted-py-xpath.test.js` (32 tests) +
  `tests/tainted-py-ssrf.test.js` (32 tests) +
  `tests/tainted-py-eval-exec.test.js` +
  `tests/tainted-py-command-execution.test.js` +
  `tests/tainted-pickle.test.js` +
  `tests/py-parser.test.js` +
  `tests/import-resolution.test.js` +
  `tests/inter-procedural-taint.test.js`: untouched in
  this round — the shared-analyzer change (method
  resolution + multi-keyword judged arguments) is
  gated behind the `connectionConstructors` config,
  which only this detector carries, and all 476
  tests in those files still pass (full suite green —
  see below).
- Full suite: `npm test` green (see the round report
  for the exact count).

## Next step

Python now has 6 detectors (pickle, command execution,
eval/exec, SSRF, XPath, LDAP) against 13 JavaScript, 10
Solidity, 6 PHP, and 5 Rust. The method-resolution
capability this round adds is deliberately minimal
(connection-constructor bindings only); the open
follow-ups it enables, in order of value, are (a) a
connection passed as a function parameter — the
biggest remaining miss for this detector, needing a
type or annotation convention; (b) the `.xpath()`
method on a tree / element object, which needs the
same capability generalized from constructor
bindings to arbitrary receiver bindings; and (c)
`requests.Session().get(...)` and the `http.client`
`.request()` method, the SSRF detector's documented
misses in the same class.
