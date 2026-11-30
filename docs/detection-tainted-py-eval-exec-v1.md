# Tainted Python Eval/Exec Detector v1 (Round 132)

The thirty-third real detector and the THIRD Python detector:
`tainted-py-eval-exec` runs a separate taint analysis
over the Python subset AST (`src/detection/py-parser.js`,
`docs/python-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-94 (Improper Control of Generation of Code
— "Code Injection").

This round also fixed one rule in the shared Python analyzer,
`src/detection/py-taint.js` (extracted from `tainted-pickle`
in round 130): a bare-name hit is an alias ONLY when the name
is bound to the sink. An unbound bare name that IS itself a
sink (`eval(code)` with no binding — the builtin) is a direct
sink call that judges its argument, exactly like a member
call. This is the JavaScript engine's rule (`checkSinkCall`:
an alias is judged first, and an unaliased bare sink falls
through to the direct path). The fix matters only for this
detector: the pickle and command-execution sink tables hold
no bare names, so their bare-name hits always arrive through
a binding and their behavior is unchanged — their 71 + 22
tests pass without modification.

## Sinks

| Sink | Judged argument |
| --- | --- |
| `eval` | argument 0 (the code string), or keyword `expression` |
| `exec` | argument 0 (the code string), or keyword `object` |
| `builtins.eval` / `builtins.exec` | argument 0, or keyword `expression` / `object` |
| `__builtins__.eval` / `__builtins__.exec` | argument 0, or keyword `expression` / `object` |

Only argument 0 is judged: a tainted globals / locals dict
in argument 1 or 2 is data, not code, and is NOT flagged.
`compile(...)` is NOT a sink (it only produces a code
object), but taint flows through it — `eval(compile(code,
...))` is flagged because the compiled object carries the
taint into `eval`.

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
- `os.environ` is NOT a source (the same rule as pickle and
  command execution: the environment is operator-controlled,
  not attacker-controlled, in this threat model).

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

Module aliases (`import builtins as b`), from-import bindings
(`from builtins import eval`), and assignment aliases (`e =
eval`) all resolve, flow-insensitively at module level, last
binding wins. A sink reached through a name binding reports
kind `aliased-call` with ANY argument — even a clean one,
because the binding proves the call IS the sink. A bare
`eval(...)` / `exec(...)` with NO binding is the builtin
itself, so it is a direct sink call: it reports kind
`tainted-arg` only when its judged argument is tainted. A
member call (`builtins.eval(...)`) likewise reports kind
`tainted-arg` only when its judged argument is tainted.

## No options gate

Unlike `yaml.load` (SafeLoader) or `subprocess`
(shell=False), there is no proven-safe option for `eval` /
`exec`, so this detector has no `optionsGate`. A restricted
globals dict (`eval(code, {"__builtins__": {}})`, `eval(code,
{}, {})`) is still flagged: Python sandbox escapes via a
restricted `__builtins__` are well documented, and the
detector cannot prove the sandbox holds. Only a value that
cannot be code cleanses (see Sanitizers).

## Sanitizers

Only scalar producers cleanse, because only a value that
cannot be code is safe to evaluate:

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` (scalars) | `str`, `repr` — return the same attacker string |
| | `json.loads` / `json.load` — can return an attacker string |
| | `.decode()` / `.hex()` — return the attacker bytes as a string |
| | `ast.literal_eval` — can return an attacker string literal, which `eval` then executes |
| | `shlex.quote` — shell quoting, meaningless for code |

## What is NOT modeled (pinned by tests)

- `compile` on its own (no execution).
- Dynamic dispatch (`getattr(builtins, 'eval')(code)` — the
  analyzer cannot resolve the callee).
- `__builtins__['eval']` via subscript (the dict form of
  `__builtins__`) — the analyzer resolves attribute access
  only, not a subscripted name.
- A tainted globals / locals dict in argument 1 or 2 (data,
  not code).
- A user-defined function named `eval` / `exec` shadowing the
  builtin — the analyzer does not distinguish shadowing, so
  a call to a local `eval` is still judged as the builtin
  (a documented false positive, rare in real code).
- A clean literal or a sanitized argument to a direct sink
  call, a class definition in the record (record skipped),
  a method call as the inter-procedural hop.

## Evidence

- `tests/tainted-py-eval-exec.test.js`: 22 tests, all
  passing — positives for every sink form (bare, `builtins.*`,
  `__builtins__.*`, from-import and assignment aliases,
  keyword arguments, Flask sources, f-strings,
  inter-procedural flow, `compile` taint flow, restricted
  globals still flagged), negatives for clean literals,
  a tainted globals dict, scalar cleansing, `os.environ`,
  `compile` alone, dynamic dispatch, determinism, and one
  finding per site.
- `tests/tainted-py-command-execution.test.js` (22 tests) +
  `tests/tainted-pickle.test.js` (36 tests) + the full
  suite: all passing after the `py-taint.js` one-line
  alias-rule fix — the fix is behavior-neutral for both
  existing Python detectors.

## Next step

The next breadth step is the third PHP detector — command
execution on `shell_exec` / `exec` / `system` / `passthru` /
`popen` / `proc_open` (CWE-78), the PHP counterpart of the
round-130 Python detector. Python now has 3 detectors
(pickle, command execution, eval/exec) against 13
JavaScript, 10 Solidity, and 2 PHP; the Python set's
remaining classic classes are covered except `pty.spawn`
and the removed `commands` module, both out of scope.
