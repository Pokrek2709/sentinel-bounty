# Brave small-repo audit — r397 (2026-12-23)

Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit.

## Repos chosen

- `brave/brave-release` @ `849cb15` (2026-05-01) — deb/rpm
  keyring packaging (shell; 0 detector-swept files, manual
  script review, 689 lines repo-wide).
- `brave/brave-webmcp` @ `83b0bcb` (2026-08-25) — WebMCP
  tool scripts injected into the page main world (JS, 13
  files / 2,655 lines).
- `brave/Androcles` @ `1326df6` (2026-11-01) — dataset/
  training code for the Leo routing classifier (Python, 16
  files / 5,835 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**783 invocations, 10 findings, all false positives** on
triage — all in Androcles (hardcoded-credential on the
`VLLM_API_KEY="EMPTY"` placeholder, insecure-crypto on
rate-limiter `random.random()` jitter, 8 dangerous-call on
list-form `subprocess.run` without shell and `model.eval()`).

Manual review of the valuable paths, tested-negative:

- brave-release fetches keyrings over HTTPS from S3
  (`deb/make-keyring.sh:10-19`, `rpm/make-keyring.sh:9-15`);
  postinst only manages the keyring symlink by signed-by
  pattern; brave-key-updater imports local keys from
  `/etc/pki/rpm-gpg/`.
- brave-webmcp `@match` patterns are origin-bound
  (avalanche.net.nz, mail.google.com, newworld.co.nz,
  example.com); the New World session token is used same-site
  as a Bearer token; create_checkout deliberately stops
  before order/payment.
- Androcles `from_pretrained` without `trust_remote_code`;
  no unsafe pickle/yaml.load.

Below-gate observations (2): (1) brave-release make-keyring
downloads signing keys from S3 over HTTPS with no fingerprint
pin in-repo — build-time trust in TLS+bucket, not an
attacker path provable from source. (2) Cart-mutating webmcp
tools (update_cart/cancel_cart/change_store) run in the main
world with the user session — consent lives in the brave-core
pipeline, unreachable this round. Public duplicate check:
disclosed advisories are browser CVEs and third-party
WordPress plugin CVEs, none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (brave-release packaging
scripts; brave-webmcp tool scripts; Androcles
dataset/training source; detector sweep across all three
repos; public duplicate check), 3 unreachable (live
deployments/pipelines incl. brave-core consent and the
release S3 buckets — no live hunting this round;
brave-core/browser surface — out of this round's small-repo
scope; private duplicate status). 0 candidates above the
gate, 2 below-gate observations. Honestly empty for the
three repos audited at source level; the Brave program as a
whole is not honestly empty, so no checkmark. No draft,
email, or submit.
