# Tainted PHP Path Traversal Detector v1 (Round 137)

The thirty-eighth real detector and the SIXTH PHP detector:
`tainted-php-path-traversal` runs a separate taint analysis
over the PHP subset AST (`src/detection/php-parser.js`,
`docs/php-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-22 (Improper Limitation of a Pathname to
a Restricted Directory, 'Path Traversal').

This round changed nothing in the shared PHP stack: the
detector is a new configuration of the shared analyzer
(`src/detection/php-taint.js`) — five sinks, scalar
sanitizers only, guards on, no options gate — plus one
sink-predicate exclusion for the dual-role
`file_get_contents` call (see below).

## Sink

| Sink | Judged argument |
| --- | --- |
| `fopen` | positional argument 0 (the path), or keyword `filename:` when no positional argument 0 is given |
| `readfile` | positional argument 0, or keyword `filename:` |
| `file_get_contents` | positional argument 0, or keyword `filename:` |
| `file_put_contents` | positional argument 0, or keyword `filename:` |
| `unlink` | positional argument 0, or keyword `filename:` |

Every one of the five names its first parameter `filename`
in PHP, so the named-keyword fallback is `filename:` for
all of them. Only argument 0 is judged: a tainted second
argument is NOT flagged — `file_put_contents('data.txt',
$_GET['d'])` writes attacker data to a fixed path (a
different class) and `fopen('data.txt', $_GET['m'])` only
chooses the mode. A bare sink name always resolves to the
global sink (the PHP fallback for unqualified function
names); `\fopen` is a sink; a qualified `Foo\fopen` is NOT
a sink; a call reached through a `use function` alias
reports kind `aliased-call` with ANY argument. Function
names resolve case-insensitively (`FOPEN($x, 'r')` is the
same sink), and `use function` bindings resolve
case-insensitively too (an alias declared `as fo` and
called `FO($x, 'r')` is the same binding — the shared
analyzer lowercases binding keys at registration and
lowercases the lookup).

## The dual-role `file_get_contents` call

`file_get_contents` is both a sink in this detector and a
SOURCE in the shared model: `file_get_contents('php://input')`
with the literal argument is attacker-controlled input
(the analyzer's step 3 returns taint for it). The sink
predicate therefore returns null when the judged argument
is the literal `'php://input'` — in positional or
named-keyword (`filename: 'php://input'`) form — so the
call is analyzed as a source instead of a sink.

A direct call needs no special case (a literal judged
value is clean, so the analyzer would not report it
anyway), but an ALIASED call would be reported with ANY
argument under the round-135 rule, so without the
exclusion an aliased `fgc('php://input')` would be a
false positive on a source call. The exclusion is what
makes the dual-role call unambiguous, and it is pinned
by tests for both the direct and the aliased form, in
both positional and named-keyword spelling. A tainted
variable that merely happens to hold `'php://input'` at
runtime is still flagged — the detector cannot prove the
value — which is the conservative choice.

## Sources

- Every function parameter (the round-95 fallback: a helper never
  called, or called only with clean arguments, is still analyzed
  with its parameters as sources, so a sink reachable from a
  parameter is flagged with confidence `potential` and no claim
  of reachability).
- The superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` /
  `$_FILES` — bare AND subscripted.
- `file_get_contents('php://input')` with the literal argument
  (see above — it is a source, never a sink in this detector).
- `$_SERVER`, `$_SESSION`, `$GLOBALS` and `$_ENV` are NOT sources
  (operator-controlled configuration / session state, not
  attacker input) — pinned by tests.

## Taint flow

Taint flows through assignments (including `list()` unpacking),
augmented assignment, foreach targets, attribute / subscript
access, binary / boolean / comparison / conditional / coalesce
expressions, casts that do not cleanse, containers,
interpolated-string parts, and unknown function calls.
Branches join by union; a helper never called is still
analyzed with its parameters as sources. Inter-procedural
flow is memoized per tainted-parameter mask, recursion cut,
call-graph depth capped at 8. Methods are not resolved
through the call graph; object-attribute taint is not
modeled.

## Guards

Allow-list guards DO apply to this detector (the shared
analyzer's guard model, also used by the include and
file-upload detectors): `in_array($x, $allowed, true)` —
strict `true` REQUIRED — `array_key_exists($x, $allowed)`
and `isset($allowed[$x])` in an `if` test guard the variable
in the consequent branch. A non-strict `in_array` does NOT
guard (it proves nothing about the type). A judged
expression is guarded iff all its variable leaves are
guarded (a Variable, a `.` concatenation of guarded
parts, an interpolated string of guarded parts; a
Constant counts as guarded).

## Sanitizers

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `intval` / `floatval` / `boolval` (scalars) | `basename()` — strips directory components, but the filename itself stays attacker-chosen |
| `(int)` / `(float)` / `(bool)` casts (scalars) | `realpath()` — canonicalizes the path but returns the attacker-influenced path |
| | `(string)` cast — returns the same attacker string |

`basename()` deserves a note, because it looks like a fix:
it strips `../`, so the result cannot escape the joined
directory. The detector still flags it, as a deliberate
conservative over-report: the filename itself stays fully
attacker-chosen, so the sink still opens whatever file the
attacker names inside the joined directory, and the
detector cannot prove that directory holds nothing
sensitive (`readfile('uploads/' . basename($_GET['f']))`
with `f=config.php` reads `uploads/config.php`). Treat a
finding of this shape as a manual-review item: verify out
of band whether the joined directory is safe to enumerate
before reporting.

`realpath()` is the same shape in the other direction: it
canonicalizes the path (resolving `..` and symlinks) but
returns the attacker-influenced path, so
`readfile(realpath($_GET['f']))` is still flagged. Only a
prefix check on the canonicalized path makes the pattern
safe, and that check is not modeled (see the
false-positive classes below).

## Known false-positive classes (documented, not silent misses)

1. An allow-list check in early-return form is STILL
   reported:

   ```php
   $p = $_GET['f'];
   if (!in_array($p, ['a.txt'], true)) { exit; }
   readfile($p);
   ```

   The guard model only guards the consequent branch of
   an `if`; the early-return shape is NOT modeled by the
   analyzer, so the check never reaches the sink. A check
   in consequent-branch form (`if (in_array($p, [...],
   true)) { readfile($p); }`) DOES clean, as the guard
   tests pin. Treat a finding of this shape as a
   manual-review item: verify out of band whether the
   early-return check really constrains the path before
   reporting.

2. A `realpath` + prefix check is STILL reported:

   ```php
   $p = realpath($_GET['f']);
   if (strpos($p, '/var/www/') === 0) { readfile($p); }
   ```

   This is the canonical secure pattern — canonicalize,
   then verify the result stays under the base directory
   — but the analyzer models no guard from a `strpos`
   prefix test (the guard model only recognizes
   `in_array` / `array_key_exists` / `isset` tests), so
   the check never reaches the sink. Same disposition as
   class 1: manual review, verify the prefix check
   really constrains the path before reporting.

One related interaction, also pinned by a test: the
guard model counts a Constant as guarded (it carries no
attacker input), which would suppress an `aliased-call`
whose path is a literal constant. The sink predicate
therefore does not pass a statically constant judged
value for an aliased call (the finding's basis is the
alias binding, not the value's taint), so
`ul("uploads/x.jpg")` IS reported — the same rule the
file-upload and SQL-injection detectors apply to their
aliased sinks in round 135, keeping the three detectors
consistent. (The `file_get_contents('php://input')`
exclusion runs BEFORE this rule, so an aliased source
call is still never reported — see above.)

## What is NOT modeled (pinned by tests)

- `copy()` / `rename()` (a different sink shape — the
  file-upload detector documents the same split for the
  upload check), `file()` (reads a file into an array —
  a path sink of a different shape), directory-listing
  calls (`scandir` / `opendir` / `glob`), handle reads
  (`fread` / `fgets` — they take a handle, not a path),
  metadata calls (`filemtime` / `filesize` /
  `file_exists`).
- Variable function calls (`$f($x)`), `call_user_func` /
  `Closure::fromCallable`.
- `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` as sources,
  a constant argument to a direct sink call, a sanitized
  argument, a class definition in the record (record
  skipped), a method call as the inter-procedural hop, a
  recursive call propagating taint, an object-attribute
  write followed by a read.
- The early-return guard shape and the `realpath` +
  `strpos` prefix check (see the false-positive classes
  above).

## Evidence

- `tests/tainted-php-path-traversal.test.js`: 42 tests,
  all passing — positives for all five sinks (all five
  superglobals, `php://input` as a source flowing into
  `readfile`, the named `filename:` keyword on every
  sink, concatenation and interpolation, `use function`
  aliases including case-insensitive ones,
  fully-qualified names, uppercase sink names,
  inter-procedural flow, the never-called-helper
  fallback), negatives for clean literals, a tainted
  non-path argument (`file_put_contents` data,
  `fopen` mode), a named keyword other than `filename:`
  alone, a qualified namespaced sink, scalar cleansing,
  strict / `array_key_exists` / `isset` guards,
  `copy` / `rename` / `file` / `scandir` / `opendir`,
  variable function calls, determinism, and one finding
  per site; and pins for the non-cleansers (`basename`,
  `realpath`, `(string)`), the non-strict `in_array`
  guard, the dual-role exclusion (direct and aliased
  `file_get_contents('php://input')`, positional and
  named-keyword), the two false-positive shapes
  (early-return guard, `realpath` + `strpos` prefix
  check), plus the braceless guard boundary (a sink
  inside a braceless guarding `if` is guarded, a sink
  after it is not — the round-135 parser fix).

## Next step

The PHP set is now 6 detectors (include, unserialize,
command execution, file upload, SQL injection, path
traversal) against 13 JavaScript, 10 Solidity, and 3
Python. Natural breadth steps left in PHP: an XSS /
output-encoding PHP detector on the `echo` / `print`
sinks, or a `copy` / `rename` upload-bypass detector
(the documented out-of-scope of both this detector and
the file-upload detector). The next round on the
alternating map is Track C (round 138) — it needs a new
public-code target; Merkl, Aave, Symbiotic, and Ethena
are done or in progress.
