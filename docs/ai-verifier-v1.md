# AI verifier on the free NIM model v1 (round 117, Phase 6)

The adapter that pre-computes AI verdicts before the run
(`src/verification/ai-verifier.js`), invoked by
`sentinel detect --ai-verify`. Round 50 defined the
synchronous verifier contract (`src/analysis/ai-verdict.js`,
`docs/ai-verdict-v1.md`) and deliberately left the model
unplugged: a model called over HTTP cannot satisfy a
synchronous interface, so the doc pointed at "a future
round (an async validator) or an adapter that pre-computes
verdicts before the run". This round is that adapter. It
does NOT change the synchronous contract and does NOT plug
into `sentinel report --verifier` (which refuses Promises):
the async model call lives outside the deterministic
pipeline, in a separate opt-in step on `sentinel detect`.

## What it does

`sentinel detect --ai-verify` runs the deterministic
detector first, exactly as before, then asks the free
NVIDIA NIM model (default `minimaxai/minimax-m3.1-flash`)
to judge each finding — true-positive, false-positive, or
uncertain, with a confidence and one short reason — and
attaches the answer as `ai_verdict` + `ai_verdict_source`
(`nim:<model>`) on each finding. The finding set is
unchanged: no finding is added, dropped, or re-scored,
and no rule verdict changes. The annotation is advisory
only, under the same F6 decision as the stub verifier
(`AI_VERDICT_OVERRIDE = false`, `POLICY_VERSION` 1.0.0 —
unchanged by this round).

Without the flag, `sentinel detect` output is
byte-identical to the pre-round-117 output. With the
flag, a per-finding model failure degrades to a
`needs_evidence` annotation carrying the error — the
finding is never dropped and the run never crashes
because of the model.

## The model and the free tier

- Endpoint: `https://integrate.api.nvidia.com/v1/chat/completions`
  (OpenAI-compatible), `node:https`, stdlib only.
- Default model: `minimaxai/minimax-m3.1-flash` — the fast
  model on this tier. The bare name `minimax-m3.1-flash`
  is NOT a valid NIM model id; the full id (with the
  `minimaxai/` prefix) is required. `glm-5.3-flash`
  answers on the same tier but is slow (a 16-token call
  took ~90s in lab use) and is never the default.
  Override with the `NIM_MODEL` environment variable.
- Free-tier limit: roughly 40 requests per minute. The
  verifier spaces call starts at least 1500ms apart
  (`NIM_MIN_INTERVAL_MS`), so 10 findings take ~15s to
  annotate. A 429 from the API is retried (see below);
  the spacing is the client-side guard, not a guarantee.
- Timeout: 120s per call by default (`NIM_DEFAULT_TIMEOUT_MS`),
  enforced twice — once by the HTTPS request itself and
  once by a verifier-level race, so a hung client cannot
  hang the pipeline.
- Retries: at most 2, only for retryable failures
  (transport errors, timeouts, HTTP 429, HTTP 5xx),
  with backoff doubling from 1s — the same rule
  `nim_judge.py` uses. Never retried: HTTP 401/403 (bad
  key), HTTP 404 (model not enabled for this account),
  other 4xx, and an unparseable model reply (temperature
  is 0, so a retry would return the same text).

## Ratification (round 141, 2026-12-02)

The model choice above is ratified by user decision
(2026-12-02 ~10:50 WIB, "Boleh juga"): the adapter NIM
(`minimaxai/minimax-m3.1-flash`, free tier), built in
round 117, is the AI verifier — annotation-only,
default OFF. Nothing in the adapter changed to ratify
it: the default model id, the `--ai-verify` flag, the
fail-fast missing-key refusal, and the never-stored key
are all as built in round 117 and are now pinned by
tests in `tests/ai-verifier.test.js` (full model id,
annotation-only preservation, key never in an error,
prompt, or returned object). The five F6 decisions in
`docs/policies-f6-v1.md` are unchanged and
POLICY_VERSION stays 1.0.0. Muse (the main agent)
remains the second-pass reviewer in each round; it is
not a verifier the CLI can call (there is no API
endpoint for it).

Live verification in round 141: no live adapter call
was made. The adapter needs the real key in
`NIM_API_KEY`, and the registered NIM connector forbids
placing the key in an environment variable (the key is
held by the connection and swapped in only on approved
requests to registered hosts, via the `nvidia_nim.py`
helper). The adapter's own HTTPS path is therefore
verified with an injected stub client only, as in the
test suite. A helper chat call would prove the
model/endpoint only, not the adapter, and was not run
in this round.

## Live smoke test decision (round 148, 2026-12-02): Option C — skipped

The user decided on 2026-12-02 (~19:30 WIB): **Option C — skip the
live smoke test.** F6 stays annotation-only, default OFF, and is
never live-verified.

Reason: the live test needs the real NIM key in `NIM_API_KEY`, and
the registered NIM connector forbids placing the key in an
environment variable — the key is held by the connection and swapped
in only on approved requests to registered hosts, via the
`nvidia_nim.py` helper. Round 148 ran with no key handling at all:
no key was requested, no key was placed in an environment variable,
and the adapter was not run with a real key. Nothing in the adapter
or its defaults changed in this round.

What stays true: the adapter's HTTPS path is verified with an
injected stub client only, as in the test suite
(`tests/ai-verifier.test.js`). The manual procedure under "Live
smoke test (manual, not in CI)" below stays documented for a future
round, but it was not run, and this decision does not authorize
running it.

What would change it: a future explicit user decision naming an
approved key flow — for example a card-approved helper invocation
that supplies the key without it entering an environment variable,
or another key-handling route the connector supports. Enforcement
stays with the user: no round decides this on its own.
`POLICY_VERSION` stays 1.0.0.

## The key

The API key comes from the `NIM_API_KEY` environment
variable (or an injected client in code, for tests). It
is NEVER stored: no config file, no state file, no log
line, no returned object carries it. It travels only in
the `Authorization: Bearer` header of the NIM request,
and no error message ever contains it (error bodies are
never echoed either). A missing key fails fast with
`AI_VERIFY_NO_API_KEY` before any output is written, so
`--out` can never leave a half-annotated file behind.

## What is sent to the model

Only the finding itself: kind (`vulnerability_type`),
CWE, severity, title, description (capped at 2000
characters), and evidence (JSON, capped at 4000
characters). Nothing else from the operator's machine is
sent. Two privacy notes, both honest:

- Findings never carry literal secret values — the
  detectors mask them (`secret-scan` reports the format,
  never the value; `hardcoded-credential` reports
  `<name> "****"`) — so the prompt cannot leak a
  credential the detector found.
- The free tier may log inputs (NVIDIA's free-tier
  terms). Do not run `--ai-verify` over findings from
  code you must not disclose to a third party; the
  deterministic pipeline without the flag sends
  nothing anywhere.

## The prompt and the verdict mapping

The model is asked for exactly one JSON object and no
other text:

```json
{"verdict": "true-positive" | "false-positive" | "uncertain", "confidence": <number 0..1>, "reason": "<one short sentence>"}
```

The reply is parsed by pulling the first `{...}` object
out of the text (brace-matching is string-aware, the
same approach `nim_judge.py` uses), then mapped onto
the repo's `ai_verdict` vocabulary and normalized by
`validateAiVerdictResult`:

- `true-positive` → `valid`
- `false-positive` → `false_positive`
- `uncertain` → `needs_evidence`

The mapping is strict on the verdict (an unknown verdict
is a model failure, `AI_VERIFY_INVALID_MODEL_REPLY`) and
lenient on confidence (missing or non-numeric becomes
0.5; out-of-range is clamped to `[0, 1]`) and on the
reason (missing becomes an empty reasons list). The
model's `max_tokens` is 512 and temperature is 0.

## Module interface

`src/verification/ai-verifier.js` exports:

- `createAiVerifier(options)` — `{ name: 'nim', model,
  verifyFinding(finding), verifyFindings(findings) }`.
  Options: `apiKey` (default `process.env.NIM_API_KEY`),
  `model` (default `process.env.NIM_MODEL` or
  `NIM_DEFAULT_MODEL`), `timeoutMs`, `maxRetries`,
  `minIntervalMs`, `retryBaseDelayMs`, `client`
  (injected async client with `chatCompletion({ model,
  prompt }) -> { text }`; when given, no key is needed).
  Throws `AI_VERIFY_NO_API_KEY` when there is no key
  and no injected client. `verifyFinding` never throws
  for a single finding: a model failure becomes a
  `needs_evidence` annotation with `error` set, the
  same shape `runVerifier` produces. `verifyFindings`
  runs sequentially (the free-tier spacing is per call
  start) and preserves order; a non-array input throws
  `AI_VERIFY_INVALID_INPUT`.
- `annotateFindings(findings, annotations, source)` —
  returns new finding objects carrying `ai_verdict` +
  `ai_verdict_source`, never mutating the inputs; a
  count mismatch throws `AI_VERIFY_ANNOTATION_MISMATCH`.
- `buildAiVerifyPrompt(finding)`,
  `extractJsonObject(text)`, `parseModelVerdict(text)`,
  `createNimClient({ apiKey, timeoutMs })` — the
  built-in HTTPS client. Its errors carry `.code`
  (e.g. `AI_VERIFY_TRANSPORT`, `AI_VERIFY_RATE_LIMITED`,
  `AI_VERIFY_MODEL_NOT_ENABLED`) and `.retryable`.

## CLI

```
sentinel detect --detector <name> --input <record.json> [--ai-verify]
```

`--ai-verify` is a boolean flag (stripped before
`parseOptions`, the same pattern as `check-scope
--explain` and `report --allow-mixed-targets`). The
key is required up front; a missing key fails with a
named error on stderr and exit 1, before any output.
On success a one-line stderr note names the model and
the count (`AI verification: annotated N finding(s)
with <model> (advisory only; deterministic verdicts
unchanged).`); stdout stays the findings JSON. The
flag is NOT available on `sentinel report` — the
report generator is synchronous and deterministic, and
its `--verifier` interface stays synchronous; to get
NIM opinions into a report, run `detect --ai-verify`
first and feed the annotated findings to `report`
(the `ai_verdict` field is already in the finding
schema and renders in all six formats).

## Live smoke test (manual, not in CI)

Skipped by user decision in round 148 (Option C — see "Live smoke
test decision (round 148)" above). The procedure below is kept for
a future round only; it was not run and the decision does not
authorize running it.

No live call runs in the test suite. To smoke-test
against the real free tier (needs a key):

```
NIM_API_KEY=<key> node bin/sentinel.js detect --detector stub \
  --input tests/fixtures/stub-scanner-output.json --ai-verify
```

Expect one stderr line naming the model and a
`ai_verdict` on each finding. A 401 means the key is
wrong; a 404 means the model id is not enabled for
the account (check `nvidia_nim.py models` for the ids
visible to the key); a 429 means the free tier is
throttling — wait a minute and retry.

## Limitations

- The verifier sees one finding at a time and cannot
  compare findings; grouping and dedup stay rule-based
  (the same limit as the synchronous interface).
- The model judges from the finding's evidence only —
  it cannot see the full source file, so an `uncertain`
  answer on a thin-evidence finding is expected, not a
  bug.
- The free tier is a shared, rate-limited, logged
  service: latency varies, 429s happen under burst,
  and the model id list can change. The verifier treats
  all of that as degradation, never as a pipeline
  failure.
- `sentinel report --verifier` stays synchronous and
  cannot use this module directly; the `--ai-verify`
  path on `detect` is the async adapter the round-50
  doc foresaw.
- `POLICY_VERSION` is unchanged (1.0.0): no decision
  changed — the AI verdict was already advisory-only,
  and this round only plugs a real model into that
  existing advisory slot.
