# Tainted PHP Command Execution Detector v1 (Round 133)

The thirty-fourth real detector and the THIRD PHP detector:
`tainted-php-command-execution` runs a separate taint analysis
over the PHP subset AST (`src/detection/php-parser.js`,
`docs/php-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-78 (Improper Neutralization of Special
Elements used in an OS Command).

This round also fixed two things in the shared PHP stack that
the detector needed: case-insensitive function-name
resolution in `src/detection/php-taint.js` (`resolveChain`
lowercases the resolved chain, and the `unset` / `isset` /
`empty` checks lowercase the callee name — PHP function
names are case-insensitive), and the backtick operator as a
sink shape (the parser wraps a backtick string in a
`Backtick` node, and the analyzer judges it like an Include
node). Both are behavior-neutral for the include and
unserialize detectors except that uppercase sink and
sanitizer calls now resolve correctly — with tests pinning
the corrected behavior in their suites.

## Sinks

| Sink | Judged argument |
| --- | --- |
| `shell_exec` | argument 0 (the command string), or keyword `command:` |
| `exec` | argument 0, or keyword `command:` |
| `system` | argument 0, or keyword `command:` |
| `passthru` | argument 0, or keyword `command:` |
| `popen` | argument 0, or keyword `command:` |
| `proc_open` | argument 0, or keyword `command:` — a string command only (see the array gate) |
| backtick operator (`` `$cmd` ``) | the interpolated string, reported under sink `shell_exec` with `form: 'backtick'` |

Only argument 0 is judged: a tainted second argument
(`exec($cmd, $output)` — the output array) is data, not a
command, and is NOT flagged. A bare sink name always
resolves to the global sink (the PHP fallback for
unqualified function names); `\shell_exec` is a sink; a
qualified `Foo\shell_exec` is NOT a sink; a call reached
through a `use function` alias reports kind `aliased-call`
with ANY argument. Function names resolve
case-insensitively (`SHELL_EXEC($x)` is the same sink),
and `use function` bindings resolve case-insensitively
too (an alias declared `as se` and called `SE($x)` is
the same binding — the shared analyzer lowercases
binding keys at registration and lowercases the lookup).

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
interpolated-string parts (including backtick-string parts),
and unknown function calls. Branches join by union; a helper
never called is still analyzed with its parameters as sources.
Inter-procedural flow is memoized per tainted-parameter mask,
recursion cut, call-graph depth capped at 8. Methods are not
resolved through the call graph; object-attribute taint is not
modeled.

## The proc_open array gate

`proc_open` with an ARRAY command (`proc_open(['ls', $x],
...)`) does NOT use a shell: the array elements are passed
literally as argv, so a tainted element is an argument, not a
command line — and the call is clean. This mirrors the Python
detector's `subprocess` shell=False rule (round 130): only a
proven shell-less form cleans. A string command to `proc_open`
always uses a shell and is judged. Only `proc_open` takes an
array command; the gate returns false for every other sink.
The gate reads the same judged argument as the sink predicate
(positional 0, or the named keyword `command:`).

## Sanitizers

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `escapeshellarg` / `escapeshellcmd` (the canonical PHP shell quoters — the exact counterparts of Python's `shlex.quote` / `shlex.join` in round 130) | `(string)` cast, `strval` — return the same attacker string |
| `intval` / `floatval` / `boolval` (scalars) | `addslashes` — escapes quotes, not shell metacharacters (`;` / `\|` / `$(...)` pass through) |
| `(int)` / `(float)` / `(bool)` casts (scalars) | `htmlspecialchars` — the wrong context |
| | `json_encode` / `json_decode` — the output is still a string, and a double-quoted shell word still expands `$(...)` and backticks |

One documented limit of `escapeshellarg`: it quotes its value
as a SINGLE argument, so `shell_exec(escapeshellarg($x))` with
a single-word `$x` still runs that word as a command name.
The sanitizer prevents metacharacter / argument injection, not
an attacker-chosen single-word command name; that narrower
class is out of scope.

Allow-list guards do NOT apply to this detector: the analyzer
cannot verify that the allow-list itself is a trusted
constant, so a guard would be unsound in the general case —
the include detector's guard model is deliberately not reused
here (a documented false-positive class, not a silent miss).

## What is NOT modeled (pinned by tests)

- `pcntl_exec` (no shell — a program-path-only call, a
  different class).
- Variable function calls (`$f($x)`), `call_user_func` /
  `Closure::fromCallable`.
- `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` as sources,
  a constant argument to a direct sink call, a sanitized
  argument, a class definition in the record (record
  skipped), a method call as the inter-procedural hop, a
  recursive call propagating taint, an object-attribute
  write followed by a read.
- An allow-list check does not cleanse (guards do not apply
  — see above).

## Evidence

- `tests/tainted-php-command-execution.test.js`: 34 tests,
  all passing — positives for all six sinks (including the
  backtick operator, the named `command:` keyword, `use
  function` aliases, fully-qualified names, uppercase sink
  names, inter-procedural flow), negatives for clean
  literals, a tainted second argument, `proc_open` array
  form (positional and named), `escapeshellarg` /
  `escapeshellcmd` / scalar cleansing, `(string)` /
  `strval` / `addslashes` / `htmlspecialchars` /
  `json_encode` NOT cleansing, `pcntl_exec`, variable
  function calls, determinism, and one finding per site.
- `tests/tainted-include.test.js` + `tests/tainted-unserialize.test.js`:
  one case-insensitivity test each, all passing after the
  shared-analyzer fix — the fix corrects uppercase sink
  and sanitizer resolution for both existing PHP detectors.
- `tests/php-parser.test.js`: the backtick-string test now
  pins the `Backtick` node (interpolated and plain), and a
  double-quoted string still parses as a plain `JoinedStr`.

## Next step

The PHP set is now 3 detectors (include, unserialize,
command execution) against 13 JavaScript, 10 Solidity, and
3 Python. Natural breadth steps left in PHP: a file-upload
/ `move_uploaded_file` taint detector, or an SQL-injection
PHP detector on the `mysqli` / `PDO` query sinks. The next
round on the alternating map is Track C (round 134) — it
needs a new public-code target; Merkl and Aave are done.
