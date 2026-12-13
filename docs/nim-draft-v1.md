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

# offline tests
python3 -m unittest tests.test_nim_draft -v
```

`finding.json`: `{"title", "severity", "description", "evidence"?}`.
Description/evidence are capped at 4,000 chars each; variants cap
at 5. `--mock-response FILE` replaces the helper call with a canned
reply for tests.

## Relation to the AI verifier

`src/verification/ai-verifier.js` (round 117) annotates findings
with a model verdict; `nim_draft.py` is its authoring sibling — same
model, same annotation-only/default-OFF contract, different job:
phrasing, not judging. Neither feeds any submit gate.
