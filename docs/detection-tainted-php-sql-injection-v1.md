# Tainted PHP SQL Injection Detector v1 (Round 135)

The thirty-sixth real detector and the FIFTH PHP detector:
`tainted-php-sql-injection` runs a separate taint analysis
over the PHP subset AST (`src/detection/php-parser.js`,
`docs/php-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-89 (Improper Neutralization of Special
Elements used in an SQL Command).

## Sinks

Method sinks — a call on a listed receiver, judged
argument 0 (the query string):

| Receiver | Methods | Sink name in finding |
| --- | --- | --- |
| `$mysqli`, `$db`, `$pdo`, `$conn`, `$connection`, `$link`, `$dbh`, `$database` | `query`, `exec`, `multi_query`, `real_query`, `prepare` | `<receiver>.<method>` (e.g. `pdo.query`, `mysqli.prepare`) |

The receiver is the Variable name (lowercased, without
`$`), or the attr of an Attribute receiver — so
`$this->db->query(...)` resolves through the `->db`
attribute and reports as `db.query`. A static call
(`DB::query(...)`) is NOT a sink. `execute` is NOT a
method sink: on a statement object it takes bound
parameters, not SQL text. The kind is always
`tainted-arg`: a method cannot be reached through a
`use function` alias.

Procedural sinks — judged argument in parentheses:

| Sink | Judged argument |
| --- | --- |
| `mysqli_query` | argument 1 (argument 0 is the connection), or keyword `query:` |
| `mysqli_multi_query` | argument 1, or keyword `query:` |
| `mysqli_prepare` | argument 1, or keyword `query:` |
| `mysqli_real_query` | argument 1, or keyword `query:` |
| `mysql_query` | argument 0, or keyword `query:` |
| `mysql_unbuffered_query` | argument 0, or keyword `query:` |
| `mysql_db_query` | argument 1 (argument 0 is the database name), or keyword `query:` |

A bare sink name always resolves to the global sink (the
PHP fallback for unqualified function names);
`\mysqli_query` is a sink; a qualified
`Foo\mysqli_query` is NOT a sink; a call reached through
a `use function` alias reports kind `aliased-call` with
ANY argument. Function names resolve case-insensitively
(`MYSQLI_QUERY($c, $x)` is the same sink), and `use
function` bindings resolve case-insensitively too (an
alias declared `as mq` and called `MQ($c, $x)` is the
same binding — the shared analyzer lowercases binding
keys at registration and lowercases the lookup).

Only the judged argument is judged: a parameterized
query — a constant SQL string with placeholders plus a
parameter array (`$db->query('SELECT ... WHERE id = ?',
[$id])`) — is clean, because only argument 0 is judged
and the SQL string itself is constant there. A tainted
second argument (the parameter vector) is NOT flagged.

## `prepare` IS a sink here

This differs from the JavaScript detector `tainted-sql`
(round 103), which left `prepare` out as future work: a
prepared statement is created, not executed, in the JS
driver shape, so judging it was deferred. In PHP the
same reasoning does not hold — a tainted query string
handed to `prepare` is SQL injection already at
prepare time. Placeholders only protect the parameters
bound afterwards, not the query string itself: the
attacker-controlled text is part of the SQL that gets
parsed, so `prepare("SELECT * FROM {$_GET['t']}")` is
flagged, while `prepare("SELECT ... WHERE id = ?")`
with a constant string is clean. Pinned by tests both
ways.

## Sources

- Every function parameter (the round-95 fallback: a helper never
  called, or called only with clean arguments, is still analyzed
  with its parameters as sources, so a sink reachable from a
  parameter is flagged with confidence `potential` and no claim
  of reachability).
- The superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` /
  `$_FILES` — bare AND subscripted.
- `file_get_contents('php://input')` with the literal argument.
- `$_SERVER`, `$_SESSION`, `$GLOBALS` and `$_ENV` are NOT sources
  (operator-controlled configuration / session state, not
  attacker input) — pinned by tests.

## Taint flow

Taint flows through assignments (including `list()` unpacking),
augmented assignment, foreach targets, attribute / subscript
access, binary / boolean / comparison / conditional / coalesce
expressions, casts that do not cleanse, containers,
interpolated-string parts, and unknown function calls. Branches
join by union; a helper never called is still analyzed with its
parameters as sources. Inter-procedural flow is memoized per
tainted-parameter mask, recursion cut, call-graph depth capped
at 8. Methods are not resolved through the call graph;
object-attribute taint is not modeled.

## Allow-list guards

Guards DO apply to this detector (the shared analyzer's guard
model, as in the include detector): `in_array($x, $allowed,
true)` — strict `true` REQUIRED — `array_key_exists($x,
$allowed)` and `isset($allowed[$x])` in an `if` test guard the
variable in the consequent branch. That covers the legitimate
dynamic-identifier shape: a table or column name checked
against an allow-list and then interpolated into a query
string. A non-strict `in_array` (missing third argument, or
explicit `false`) does NOT guard — pinned by tests.

One implementation note: an aliased procedural sink reports
with ANY argument, but the shared analyzer counts a
statically constant judged value as guarded, which would
suppress that report. The detector's sink predicate
therefore passes no judged node for an aliased call whose
judged value is statically constant (a literal, a
concatenation of literals, or an interpolated string with
no interpolated parts) — the finding's basis is the alias
binding, not the value's taint. A tainted or guarded
judged value is passed through unchanged, so its chain
(and a real allow-list guard on it) still behave as for a
direct call. This is contained in this detector's own
predicate; `src/detection/php-taint.js` is untouched.

## Sanitizers

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `intval` / `floatval` / `boolval` (scalars) | `mysqli_real_escape_string` — escaping is context- and charset-dependent; the safe pattern is a parameterized query, not an escaped string |
| `(int)` / `(float)` / `(bool)` casts (scalars) | `PDO::quote` — escapes, it does not parameterize |
| | `addslashes` — escapes quotes, not SQL structure |
| | `(string)` cast — returns the same attacker string |

Escaping functions are a documented false-positive class,
not a silent miss: a value that only passed through
`mysqli_real_escape_string` / `PDO::quote` / `addslashes`
is still reported, because escaping does not make an
interpolated string safe in general.

## What is NOT modeled (pinned by tests)

- `$stmt->execute()` (bound parameters, not SQL text) and
  `$db->execute()` (not in the method sink set).
- Static `DB::query()` calls.
- Receivers outside the set (`$cache->query`,
  `$search->query`, `$stmt->query`) — the name is too
  generic to claim SQL.
- Variable function calls (`$f($x)`), `call_user_func` /
  `Closure::fromCallable`.
- ORM / query-builder calls other than the listed receiver
  names.
- `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` as sources,
  a constant argument to a direct sink call, a sanitized
  argument, a method call as the inter-procedural hop, a
  recursive call propagating taint, an object-attribute
  write followed by a read.

## Evidence

- `tests/tainted-php-sql-injection.test.js`: 39 tests,
  all passing — positives for every receiver × method
  combination (including `$this->db->query`,
  `$this->pdo->prepare`, procedural sinks at the correct
  argument index, the named `query:` keyword, `use
  function` aliases, fully-qualified names, uppercase sink
  names, inter-procedural flow), negatives for clean
  literals, a tainted second argument (parameterized
  query), `prepare` with a constant query and
  placeholders, `$stmt->execute`, static calls, receivers
  outside the set, scalar cleansing, escaping NOT
  cleansing, strict vs non-strict allow-list guards,
  determinism, and one finding per site, plus the
  braceless guard boundary (a sink inside a braceless
  guarding `if` is guarded, a sink after it is not —
  the round-135 parser fix).
- No other file was touched except the round-135 parser
  fix (`src/detection/php-parser.js`, braceless suites)
  and its test: `src/detection/php-taint.js` and every
  other detector and test are unchanged.

## Next step

The PHP set is now 5 detectors (include, unserialize,
command execution, file upload, SQL injection) against 13
JavaScript, 10 Solidity, and 3 Python. The detector is
not yet registered in `src/detection/detector.js` — that
is the coordinator's step, as is commit/push.
