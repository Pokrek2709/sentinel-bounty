# Tainted Python Command Execution Detector v1 (Round 130)

The thirty-second real detector and the SECOND Python detector:
`tainted-py-command-execution` runs a separate taint analysis
over the Python subset AST (`src/detection/py-parser.js`,
`docs/python-parser-v1.md`), NOT the JavaScript taint engine —
which is JavaScript-specific. One finding per sink call site,
severity high, CWE-78 (Improper Neutralization of Special
Elements used in an OS Command).

This round also extracted the analyzer out of `tainted-pickle`
into a shared config-driven engine, `src/detection/py-taint.js`
(the PHP `php-taint.js` pattern from round 116): the pickle
detector is now a thin wrapper over the same analyzer, and this
detector is its second client. The extraction is behavior-neutral
for pickle — its 71 tests still pass unchanged — except that the
analyzer now returns raw hits and the envelope builds findings,
the same shape the PHP analyzers already used.

## Sinks

| Sink | Judged argument |
| --- | --- |
| `os.system` | argument 0 (the command string), or keyword `command` |
| `os.popen` | argument 0, or keyword `cmd` |
| `os.execv` / `execve` / `execl` / `execle` / `execlp` / `execvp` / `execvpe` / `execlpe` | argument 0 (the program path), or keyword `path` |
| `os.spawnl` / `spawnle` / `spawnlp` / `spawnlpe` / `spawnv` / `spawnve` / `spawnvp` / `spawnvpe` | argument 1 (the program path — argument 0 is the mode), or keyword `path` |
| `subprocess.call` / `check_call` / `check_output` / `run` / `Popen` | argument 0 (the command), or keyword `args` — ONLY with a truthy `shell` keyword (see the shell gate) |
| `subprocess.getoutput` / `getstatusoutput` | argument 0 (the command), or keyword `command` / `cmd` — always a shell, no gate |

The `exec*` / `spawn*` families judge the program path, not the
argument list: a tainted argv element with a clean path is data,
not a program to run, and is NOT flagged. The `subprocess`
family without a shell is the safe list form (`shell=False`),
so it is NOT a sink at all unless `shell=True` — this is the
one place where the detector reads an options argument, and it
does so because the same call is safe or dangerous depending on
that flag alone. `getoutput` / `getstatusoutput` always run
through a shell, so they have no gate.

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
  <alias>` binding. A bare `request` alone is NOT a source (the
  request object is not a command string; `os.system(request)`
  would fail before executing anything).
- `os.environ` is NOT a source (the same rule as pickle: the
  environment is operator-controlled, not attacker-controlled,
  in this threat model).

## Taint flow

Taint flows through assignments, returns, calls to known
functions (inter-procedural, memoized per tainted-parameter
mask, recursion cut, call-graph depth capped at 8 — the
JavaScript engine's rules), f-strings (`f"ls {name}"` carries
the taint of every interpolated value), string concatenation,
and conditional expressions. A helper never called is still
analyzed with its parameters as sources. Methods are not
resolved through the call graph; object-attribute taint is not
modeled.

## Import resolution

Module aliases (`import os as o`, `import subprocess as sp`),
from-import bindings (`from os import system`, `from subprocess
import run`), and assignment aliases all resolve, flow-
insensitively at module level, last binding wins. A sink
reached through a name binding reports kind `aliased-call`
with ANY argument — even a clean one, because the binding
proves the call IS the sink. A direct member call reports
kind `tainted-arg` only when its judged argument is tainted.
A bare `system(...)` / `run(...)` with no import binding is
not a sink (too generic to attribute — the same rule as a bare
`loads` in pickle).

## The subprocess shell gate

`shell` is the 9th positional parameter of the subprocess
constructors, so it CAN be passed positionally in principle
— but reaching it requires 8 preceding positional arguments,
which no real call does, so only the keyword form is checked
and a positional shell is a documented miss, not a hidden
false negative. The gate returns clean when there is
no `shell` keyword (the default is `shell=False`) or when the
keyword holds a falsy constant (`False`, `0`, `None`, `''`).
A truthy constant (`True`, `1`) is a shell and is flagged; a
variable is unknown and is flagged — only a proven-safe value
cleans, the same rule as the `yaml.load` Loader gate.

One parser quirk the gate has to respect: the subset parser
stores every constant value as a STRING (except `None`, which
is `null`) — `True` arrives as `{ kind: 'boolean', value:
'True' }`, so a plain JavaScript truthiness test would call
`"False"` truthy. The gate interprets by kind (`boolean`:
`"True"` only; `number`: `Number(value) !== 0`; `string`:
non-empty; `none`: falsy) and treats an unknown kind as
truthy. Pinned by tests (`shell=False` / `shell=0` /
`shell=None` clean, `shell=1` flagged).

## Sanitizers

Deliberately NARROWER than pickle's set, because the threat is
different: a deserializer sanitizer only has to change the
value's type, but a command sanitizer has to make a string
safe for a shell, and most type-changing calls return the
same attacker string.

| Cleans | Does NOT clean (pinned by tests) |
| --- | --- |
| `shlex.quote` / `shlex.join` (the canonical shell sanitizers) | `str`, `repr` — return the same attacker string |
| `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` (scalars) | `json.loads` / `json.load` — can return an attacker string |
| | `.decode()` / `.hex()` — return the attacker bytes as a string |

## What is NOT modeled (pinned by tests)

- Python `eval` / `exec` (CWE-94 code injection) — a
  separate class, a candidate for a future detector.
- `pty.spawn`, the removed `commands` module,
  `os.startfile`.
- A tainted argv element with a clean `exec*` / `spawn*`
  path (data, not a program).
- A `subprocess` call with a `shell` variable is flagged
  (unknown), not cleaned — only a proven-falsy constant
  cleans.
- `os.environ` as a source, a bare `system()` / `run()`
  with no import binding, a constant argument to a direct
  sink call, a sanitized argument, a class definition in
  the record (record skipped), a method call as the
  inter-procedural hop, a recursive call propagating taint,
  an object-attribute write followed by a read.
- The shell gate reads only the `shell` keyword. A `shell`
  passed positionally is the 9th positional parameter of the
  subprocess constructors, so it is possible in principle —
  but reaching it requires 8 preceding positional arguments,
  which no real call does, so it is a documented miss, not a
  hidden false negative.

## Evidence

- `tests/tainted-py-command-execution.test.js`: 22 tests,
  all passing — positives for every sink family (including
  `os.execv` / `os.spawnv` path judging, the shell gate's
  full truth table, from-import and module aliases, Flask
  sources, f-strings, inter-procedural flow), negatives
  for clean literals, `shell=False` / `0` / `None`, a
  clean `exec*` path with tainted argv, `shlex.quote` /
  `int()` cleansing, `str` / `json.loads` / `.decode()`
  NOT cleansing, `os.environ`, bare names, `eval` /
  `exec`, determinism, and one finding per site.
- `tests/tainted-pickle.test.js` + `tests/py-parser.test.js`:
  71 tests, all passing after the `py-taint.js`
  extraction — the extraction is behavior-neutral for
  pickle.

## Next step

The next Python class on the map was `eval` / `exec` taint
(CWE-94, code injection) — the deliberate out-of-scope item
above. It is now closed by round 132
(`tainted-py-eval-exec`, `docs/detection-tainted-py-eval-exec-v1.md`).
The PHP set (2 detectors) still trails Python (3) and
JavaScript (13); a third PHP detector (a command-execution
PHP detector on `shell_exec` / `exec` / `system` / `passthru` /
`popen` / `proc_open`) is the other natural breadth step.
