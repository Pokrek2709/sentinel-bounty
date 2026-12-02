# Tainted Python XPath Detector v1 (Round 139)

The fortieth real detector and the FIFTH Python detector:
`tainted-py-xpath` runs a separate taint analysis
over the Python subset AST (`src/detection/py-parser.js`,
`docs/python-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-643 (XPath Injection).

## Why XPath, not LDAP (coordinator decision)

The round-139 plan offered two candidates for Python
detector #5: XPath and LDAP. The coordinator chose
**XPath**, and the choice is recorded here rather than
re-litigated: LDAP has no sink that can be resolved —
all of its canonical APIs (`ldap3.Connection.search`,
python-ldap `search_s` / `search_st`) are methods on a
locally created connection object, which the shared
analyzer cannot resolve because a method on a locally
created object has no import-bound member chain (the
same limit that keeps `.xpath()` and `.request()` out
of scope — see below). XPath has two families of sinks
that DO resolve through import bindings
(`lxml.etree.XPath`, `elementpath.select`), so it is
the detector that can actually be built on this
analyzer. A Python LDAP detector would need a
method-resolution capability the analyzer does not
have; it stays future work, not this round.

> Update (round 144): superseded — `tainted-py-ldap` has
> since shipped. Method resolution arrived in round 144
> (minimal `connectionConstructors` tracking in the shared
> analyzer), so the LDAP sinks above now resolve. See
> `docs/detection-tainted-py-ldap-v1.md`. The reasoning in
> this section stands as the round-139 record of why XPath
> was chosen first; only the "future work" status is
> superseded.

## Sinks

| Sink | Judged argument |
| --- | --- |
| `lxml.etree.XPath` (constructor) | argument 0 (the XPath expression), or keyword `path` |
| `elementpath.select` | argument 1 (the XPath expression — argument 0 is the root / tree), or keyword `path` |

Only the judged argument is flagged: a tainted root
alone in `elementpath.select(tainted_root, clean_path)`
is NOT flagged (the root is data the query runs
against, not the query itself), and a tainted document
alone in `lxml.etree.XPathEvaluator(tainted_doc)` is
NOT flagged (see below).

## Why the `lxml.etree.XPath()` constructor counts as a sink

The JavaScript XPath detector (round 107) deliberately
does NOT treat `xpath.parse` as a sink: `xpath.parse`
returns an inert AST that does nothing until it is
evaluated against a document, so flagging the parse
alone would flag code that never executes the query.
`lxml.etree.XPath(expr)` is different: it compiles the
expression into a callable evaluator whose query is
already fixed at compile time — calling the returned
evaluator runs the attacker-chosen query against a
document, with no further chance to sanitize or
validate the expression. The injection happens at the
constructor call, not at a later evaluation step, so
the constructor is the sink.

### Design doubt (stated explicitly, not hidden)

The distinction above is real but thin, and the
builder records the doubt rather than burying it: an
`XPath` object is still only *compiled*, not
*executed*, at the constructor call — if the returned
evaluator is never called, no injection ever happens,
exactly as with an un-evaluated `xpath.parse` result.
The counter-argument is that in lxml practice the
evaluator is almost always called immediately or
stored for repeated calls, and the expression cannot
be changed after compilation, so the constructor is
where attacker control is fixed. If a reviewer judges
that too weak, the honest narrowing is to treat only
the evaluator *call* (`q(doc)`) as the sink — but the
analyzer cannot resolve a call on a locally created
evaluator object (the same method-resolution limit
that keeps `.xpath()` out of scope), so that narrowing
would leave the detector with no resolvable sink at
all. The constructor-as-sink choice is therefore the
only buildable form of this detector on the current
analyzer; the finding is confidence `potential` for
exactly this reason, and the reviewer must confirm
out of band that the evaluator is actually invoked.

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
  command execution, eval/exec, and SSRF: the environment is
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

Module aliases (`import lxml.etree as et`), from-import bindings
(`from lxml.etree import XPath`, `from elementpath import
select`, `from lxml import etree`), and assignment aliases
(`X = lxml.etree.XPath`, `et = lxml.etree`, `s =
elementpath.select`) all resolve, flow-insensitively at
module level, last binding wins. A sink reached through a
name binding reports kind `aliased-call` with ANY argument —
even a clean one, because the binding proves the call IS the
sink. A member call (`lxml.etree.XPath(...)`,
`etree.XPath(...)`, `elementpath.select(...)`) reports kind
`tainted-arg` only when its judged argument is tainted. A
bare `XPath(...)` / `select(...)` with NO import binding is
NOT a sink — the names are too generic to attribute without
a binding (the same rule the SSRF detector applies to a bare
`get` / `urlopen`).

## Plain dotted imports resolve (round-137 analyzer fix)

The plain dotted forms `import lxml.etree` followed by
`lxml.etree.XPath(...)` and `import elementpath` followed
by `elementpath.select(...)` RESOLVE and are flagged in
this round, via the round-137 fix to the shared analyzer's
import binding (a plain `import a.b` binds the TOP-LEVEL
name `a` -> `a`, matching Python semantics; an `as` alias
binds the full dotted module). Before that fix,
`resolveChain` double-prefixed plain dotted chains and no
sink under a dotted module ever resolved from a plain
import. The from-import forms (`from lxml import etree`,
`from lxml.etree import XPath`, `from elementpath import
select`) and the aliased import (`import lxml.etree as et`)
resolve as before. No change to the shared analyzer was
needed in this round.

## No options gate

Unlike `yaml.load` (SafeLoader) or `subprocess`
(shell=False), there is no proven-safe option for
compiling an XPath expression, so this detector has no
`optionsGate`. XPath validation / allow-listing does NOT
cleanse: it is not modeled by the shared analyzer (see
Sanitizers).

## Sanitizers

Only scalar producers cleanse, because only a value that
cannot be an XPath expression is safe to compile:

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` (scalars) | `str`, `repr` — return the same attacker string |
| | `json.loads` / `json.load` — can return an attacker string |
| | `.decode()` / `.hex()` — return the attacker bytes as a string |

## What is NOT modeled (pinned by tests)

- **The `.xpath()` method on a tree / element object
  (`tree.xpath(expr)`, `element.xpath(expr)`) — a method
  on a locally created object has no resolvable
  import-bound member chain, so a tainted expression
  there is a documented miss. This is the MOST COMMON
  XPath shape in real lxml code, so it is a significant
  miss, stated plainly here and pinned by tests — the
  same class of limit as the `.request()` method in the
  SSRF detector (round 137) and `requests.Session().get`.
  Closing it needs method resolution in the shared
  analyzer, not a detector-level change.**
  (Note, round 144: method resolution has since arrived
  for LDAP only — `tainted-py-ldap`, opt-in per detector
  via `connectionConstructors`. `.xpath()` is still
  unresolved; see `docs/detection-tainted-py-ldap-v1.md`.)
- `lxml.etree.XPathEvaluator` — its constructor takes a
  document, not an expression; the expression is
  supplied later to the returned evaluator, which the
  analyzer cannot see as a sink call. Even a tainted
  document argument is not flagged.
- `xml.etree.ElementTree` — it has no XPath evaluation
  at all (`fromstring` / `parse` / `find` are not
  expression compilers).
- A tainted root alone in `elementpath.select`
  (argument 0), and a tainted document alone in
  `XPathEvaluator` — only the expression argument is judged.
- Dynamic dispatch (`getattr(lxml.etree, "XPath")(expr)` —
  the analyzer cannot resolve the callee).
- A clean literal or a sanitized argument to a direct sink
  call, a class definition in the record (record skipped),
  a method call as the inter-procedural hop.

## Known false-positive classes

- **From-import aliases report with any argument.** A
  `from lxml.etree import XPath` binding proves the call
  IS the sink, so `XPath("//a/b")` is flagged with kind
  `aliased-call` even though the expression is clean —
  the same project-wide alias rule the eval-exec, SSRF,
  and command-execution detectors apply. A direct member
  call with a clean literal is NOT flagged. The same
  applies to `from elementpath import select`: a
  tainted-root-only call through the bare `select` name
  IS flagged as `aliased-call`, even though the member
  form `elementpath.select(tainted_root, clean_path)` is
  correctly clean — the alias rule cannot see which
  argument is judged. Reviewers must check the judged
  argument out of band for bare-name hits.
- **XPath validation / allow-listing is not modeled.**
  A `startswith` check against a trusted prefix, or a
  parse-then-inspect step, leaves the value tainted, so
  a validated-but-still-tainted expression is still
  flagged. A real allow-list that rejects anything
  outside it is safe in practice; the detector cannot
  prove the check holds, so it reports and the reviewer
  must confirm the validation out of band.
- **A user-defined function named `XPath` / `select`
  shadowing the imported sink** — the analyzer does not
  distinguish shadowing, so a call to a local function
  of the same name is still judged as the sink (the same
  documented limitation as the eval-exec detector's
  shadowing of `eval` / `exec`, rare in real code).
- **The constructor-as-sink doubt** (see above): an
  `XPath` object that is compiled but never called
  cannot inject anything, yet is still flagged. The
  finding is confidence `potential` for exactly this
  reason.

## Evidence

- `tests/tainted-py-xpath.test.js`: 32 tests, all
  passing — positives for both sinks (`lxml.etree.XPath`
  via plain dotted, `from lxml import etree`,
  from-import, and aliased imports; `elementpath.select`
  via plain, from-import, and keyword `path=` forms),
  keyword arguments, Flask sources, f-strings,
  concatenation, inter-procedural flow, assignment
  aliases, determinism, and one finding per site;
  negatives for clean literals, bare unbound names,
  scalar cleansing, `os.environ`, a tainted root alone,
  non-Python language, empty content, and unparsable
  content; pinned out-of-scope cases for the `.xpath()`
  method, `XPathEvaluator`, `xml.etree.ElementTree`,
  and dynamic dispatch.
- `tests/tainted-py-ssrf.test.js` (32 tests) +
  `tests/tainted-py-eval-exec.test.js` +
  `tests/tainted-py-command-execution.test.js` +
  `tests/tainted-pickle.test.js` +
  `tests/py-parser.test.js`: untouched in this round —
  no shared file was changed, so no behavior changed
  for them.

## Next step

Python now has 5 detectors (pickle, command execution,
eval/exec, SSRF, XPath) against 13 JavaScript, 10
Solidity, and 6 PHP. The next Python breadth step
(r140 in the r138–r142 plan) is Track C Usual/Lombard
test-only — no new Python detector is queued there.
The open analyzer gap this round exposes is method
resolution: `.xpath()`, `ldap3.Connection.search`,
and `python-ldap` search methods are all unreachable
until the shared analyzer can resolve methods on
locally created objects.

Update (round 144): method resolution has since arrived
for LDAP — `tainted-py-ldap` shipped in round 144, so
`ldap3.Connection.search` and the python-ldap search
methods now resolve (see
`docs/detection-tainted-py-ldap-v1.md`). `.xpath()` is
still unreachable.
