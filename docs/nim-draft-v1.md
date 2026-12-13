# nim_draft.py — variant authoring (round 196)

`scripts/nim_draft.py` asks the fast NVIDIA NIM model
(`minimaxai/minimax-m3.1-flash`, via the registered
`custom.nvidia-nim` helper) for alternative phrasings — title,
summary, impact — of ONE already-confirmed finding, so a human can
pick or merge the clearest wording before writing the real report.

## Contract (F6, ratified 2026-12-02)

- **Annotation-only.** Variants are advisory text for human review.
  They never change a finding, severity, verdict, or gate, and
  nothing is submitted anywhere automatically.
- **Default OFF.** Without `--nim-draft` the tool makes no network
  call: it prints the exact prompt it would send (dry-run JSON) and
  exits 0. The operator reviews the prompt first, then opts in.
- **Privacy.** Only the finding fields passed in are sent (free-tier
  inputs may be logged). Never pass secrets, claim codes,
  credentials, personal data, wallet or payout addresses. Auth stays
  in the helper's surrogate credential; this file never sees the
  raw key.
- **No fabrication.** A model failure (transport, 404, no text, bad
  JSON, empty variants) raises and exits 2 with a JSON error —
  never a made-up draft. Transport failures retry up to 3 attempts,
  15s apart, following `nim_judge.py` conventions.

## Usage

```sh
# dry-run (default): print the prompt, no call
python3 scripts/nim_draft.py draft --finding-file finding.json

# live: generate 3 variants (default) for human review
python3 scripts/nim_draft.py draft --finding-file finding.json --nim-draft

# offline tests (also run by `npm test` via
# tests/python-scripts.test.js since round 198)
python3 -m unittest tests.test_nim_draft -v
```

`finding.json`: `{"title", "severity", "description", "evidence"?}`.
Description/evidence are capped at 4,000 chars each; variants cap
at 5. `--mock-response FILE` replaces the helper call with a canned
reply for tests.

## Track C integration (round 197)

`scripts/track_c_draft_annotate.py` wires this tool into the
manual Track C draft flow (`docs/track-c-report-standard-v1.md`):
given `--draft <draft.md>` and `--finding-file <finding.json>`, the
default run is the same dry-run (prompt printed, nothing written,
draft untouched — sha256 verified before/after in every mode).
With `--nim-draft`, variants are written to a separate
`<draft>.variants.md` annotation file, scanned against the v2
banned-phrase list and no-AI-mention rule, with warnings inline.
The draft itself is never modified, variants never enter the
report automatically, and pre-submit checklist item 13 requires
the annotation to be reviewed and discarded by a human before
submit. Offline tests: `tests/test_track_c_draft_annotate.py`
(5 tests, mock-response; default-OFF byte-identical asserted).
Since round 198 both Python suites run under `npm test` through
the `tests/python-scripts.test.js` wrapper (one Node test per
Python module; a missing python3 is a hard failure, not a skip).

Live smoke (round 208, synthetic finding only): the annotate
helper end-to-end with `--nim-draft` wrote 3 clean variants to
`<draft>.variants.md` in ~41 s, draft sha256 unchanged, no v2
warnings, evidence pins and severity preserved, no invented
facts. The first attempt exposed a real default bug: at the old
`--max-tokens 1024` default, minimax-m3.1-flash spent 1,023
completion tokens on reasoning and returned `finish_reason
"length"` with no text (exit 2, nothing written, draft
untouched — the failure path behaved as designed). The default
is now 4,096 (`DEFAULT_MAX_TOKENS`), and the annotate helper
forwards an operator `--max-tokens` override.

## Relation to the AI verifier

`src/verification/ai-verifier.js` (round 117) annotates findings
with a model verdict; `nim_draft.py` is its authoring sibling — same
model, same annotation-only/default-OFF contract, different job:
phrasing, not judging. Neither feeds any submit gate.
