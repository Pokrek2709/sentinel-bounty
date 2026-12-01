# Tainted PHP File Upload Detector v1 (Round 135)

The thirty-fifth real detector and the FOURTH PHP detector:
`tainted-php-file-upload` runs a separate taint analysis
over the PHP subset AST (`src/detection/php-parser.js`,
`docs/php-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-434 (Unrestricted Upload of File with
Dangerous Type).

This round changed nothing in the shared PHP stack: the
detector is a new configuration of the shared analyzer
(`src/detection/php-taint.js`) — one sink, scalar
sanitizers only, guards on, no options gate.

## Sink

| Sink | Judged argument |
| --- | --- |
| `move_uploaded_file` | positional argument 1 (the destination path), or keyword `to:` when no positional argument 1 is given |

Only argument 1 is judged: positional argument 0 (the
temporary filename, `$from`) is NEVER judged — it is the
server-assigned `$_FILES[...]['tmp_name']`, not a name the
attacker chooses, so a tainted argument 0 alone is NOT
flagged. A bare sink name always resolves to the global
sink (the PHP fallback for unqualified function names);
`\move_uploaded_file` is a sink; a qualified
`Foo\move_uploaded_file` is NOT a sink; a call reached
through a `use function` alias reports kind `aliased-call`
with ANY argument. Function names resolve
case-insensitively (`MOVE_UPLOADED_FILE($x, $y)` is the
same sink), and `use function` bindings resolve
case-insensitively too (an alias declared `as muf` and
called `MUF($x, $y)` is the same binding — the shared
analyzer lowercases binding keys at registration and
lowercases the lookup).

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
interpolated-string parts, and unknown function calls.
Branches join by union; a helper never called is still
analyzed with its parameters as sources. Inter-procedural
flow is memoized per tainted-parameter mask, recursion cut,
call-graph depth capped at 8. Methods are not resolved
through the call graph; object-attribute taint is not
modeled.

## Guards

Allow-list guards DO apply to this detector (the shared
analyzer's guard model, also used by the include
detector): `in_array($x, $allowed, true)` — strict `true`
REQUIRED — `array_key_exists($x, $allowed)` and
`isset($allowed[$x])` in an `if` test guard the variable
in the consequent branch. A non-strict `in_array` does NOT
guard (it proves nothing about the type). A judged
expression is guarded iff all its variable leaves are
guarded (a Variable, a `.` concatenation of guarded
parts, an interpolated string of guarded parts; a
Constant counts as guarded).

## Sanitizers

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `intval` / `floatval` / `boolval` (scalars) | `basename()` — strips directory components, but the attacker-chosen extension survives (`evil.php` stays `evil.php`) |
| `(int)` / `(float)` / `(bool)` casts (scalars) | `pathinfo(..., PATHINFO_EXTENSION)` — the extension itself is attacker input |
| | `(string)` cast — returns the same attacker string |

## Known false-positive class (documented, not a silent miss)

An extension check on a DERIVED variable in early-return
form is STILL reported:

```php
$ext = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION);
if (!in_array($ext, ['jpg', 'png'], true)) { exit; }
move_uploaded_file($tmp, 'uploads/' . uniqid() . '.' . $ext);
```

Two analyzer limits combine here, and both are
pre-existing shared-model limits, not this detector's:

1. The guard model only guards the variable whose NAME
   is checked — `$ext` is checked, so in the
   consequent-branch shape `$ext` would be guarded. But
2. the early-return shape (`if (!guard) { exit; }`) is
   NOT modeled by the analyzer: a guard applies only to
   the consequent branch of the `if`, never to the
   fall-through path after it, so the check on `$ext`
   never reaches the sink and the call is reported.

The same holds for an early-return check on the
destination variable itself (`if (!in_array($dest, [...],
true)) { exit; } move_uploaded_file($tmp, 'uploads/' .
$dest);`) — also still reported, also pinned by a test.
A check in consequent-branch form (`if (in_array($dest,
[...], true)) { move_uploaded_file(...); }`) DOES clean,
as the guard tests pin. Treat a finding of this shape as
a manual-review item: verify out of band whether the
early-return check really constrains the extension
before reporting.

One related interaction, also pinned by a test: the
guard model counts a Constant as guarded (it carries no
attacker input), which would suppress an `aliased-call`
whose destination is a literal constant. The sink
predicate therefore does not pass a statically constant
judged value for an aliased call (the finding's basis is
the alias binding, not the value's taint), so
`muf($tmp, "uploads/x.jpg")` IS reported — the same
rule the SQL-injection detector applies to its aliased
procedural sinks in this round, keeping the two
detectors consistent.

## What is NOT modeled (pinned by tests)

- `copy()` / `rename()` with a `$_FILES` tmp_name (a
  different sink shape — the same file could be moved
  without `move_uploaded_file`'s upload check, but that
  is a separate detector).
- Variable function calls (`$f($x)`), `call_user_func` /
  `Closure::fromCallable`.
- `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` as sources,
  a constant argument to a direct sink call, a sanitized
  argument, a class definition in the record (record
  skipped), a method call as the inter-procedural hop, a
  recursive call propagating taint, an object-attribute
  write followed by a read.
- The early-return guard shape (see the false-positive
  class above).

## Evidence

- `tests/tainted-php-file-upload.test.js`: 37 tests,
  all passing — positives for the sink (all five
  superglobals, `php://input`, the named `to:` keyword,
  concatenation and interpolation, `use function`
  aliases including case-insensitive ones,
  fully-qualified names, uppercase sink names,
  inter-procedural flow, the never-called-helper
  fallback), negatives for clean literals, a tainted
  argument 0, a named `from:` alone, a qualified
  namespaced sink, scalar cleansing, strict /
  `array_key_exists` / `isset` guards, `copy` /
  `rename`, variable function calls, determinism, and
  one finding per site; and pins for the non-cleansers
  (`basename`, `(string)`, `pathinfo` extension), the
  non-strict `in_array` guard, and the two
  early-return / derived-variable false-positive shapes,
  plus the braceless guard boundary (a sink inside a
  braceless guarding `if` is guarded, a sink after it
  is not — the round-135 parser fix).

## Next step

The PHP set is now 4 detectors (include, unserialize,
command execution, file upload) against 13 JavaScript, 10
Solidity, and 3 Python. Natural breadth steps left in PHP:
an SQL-injection PHP detector on the `mysqli` / `PDO`
query sinks. The next round on the alternating map is
Track C (round 136) — it needs a new public-code target;
Merkl, Aave, and Symbiotic are done.
