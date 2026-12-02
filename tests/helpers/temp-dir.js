'use strict';

// Shared temp-dir helper for tests (round 46, Phase 8).
//
// Problem: test files created temp dirs with `fs.mkdtemp` and removed
// them at the end of the test body. Any assertion that threw before the
// removal left the dir behind; files with no removal at all leaked on
// every run. Over rounds 34-45 that accumulated ~1,700 dirs in /tmp
// (512M tmpfs) and filled it twice (rounds 39 and 45).
//
// Fix: register the removal with `t.after()`, which node:test runs when
// the test ends — including when the test fails. Callers keep no
// cleanup code of their own; the helper owns it. Existing end-of-test
// `fs.rm` calls were left in place as early cleanup (they are
// force:true, so the later `t.after` removal is a no-op).
//
// Sync tests that already clean up in a `try...finally` (report
// generator/html/templates, pipeline-integration, evidence-checklists)
// were left untouched — they are already failure-safe.
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

// Teardown removes the dir with a bounded retry on transient
// "directory not empty" failures (round 148, defensive only).
//
// Known flaky (round 141, unresolved): the drill test
// `tests/public-fetch-activation-drill.test.js:409`
// ('drill kill-switch 4') failed once with ENOTEMPTY from this
// `t.after` removal, and never reproduced — 0x in r142, 0x in the
// v1.0.0 release run, and 0x in r148 after 50 iterations
// (20 sequential + 25 across 5 parallel processes + 5 with
// --test-concurrency=4). `force: true` ignores ENOENT but NOT
// ENOTEMPTY, and Node's recursive rm lists a directory before
// removing it: a file created in the dir between the listing and
// the rmdir fails the removal.
//
// Strongest candidate (unproven — no reproduction to confirm
// against): the adapter's 100 ms kill-switch poller
// (src/http/public-http-adapter.js). cleanup() clears the
// interval, but an async poll tick already in flight keeps
// running: its assertNotTriggered() takes the kill-switch lock,
// creating `kill-switch.json.lock` inside the state dir, which
// can land after rm's listing and before its rmdir. Other
// candidates: an audit-log temp file (`audit.jsonl.<pid>.<uuid>.tmp`)
// or a kill-switch lock file from a late writer — but every
// audit append and every snapshot()/reset() on the drill path is
// awaited inside the test body, so the in-flight poller tick is
// the only writer known to be able to outlive the test body.
//
// This retry is NOT a fix for a reproduced cause: it only absorbs
// the transient window (first failure with ENOTEMPTY/EBUSY/EPERM
// is retried a few times with a small backoff; a persistent
// failure still throws, so a real leak is never masked). If the
// flake recurs, the next step is evidence, not a bigger retry:
// instrument the teardown to log the dir listing on failure, and
// consider making cleanup() await any in-flight poller tick
// instead of only clearing the interval.
const RETRYABLE_RM_CODES = new Set(['ENOTEMPTY', 'EBUSY', 'EPERM']);
const RM_RETRY_DELAYS_MS = [10, 25, 50, 100];

async function removeTempDir(dir) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      await fs.rm(dir, { recursive: true, force: true });
      return;
    } catch (error) {
      if (!RETRYABLE_RM_CODES.has(error.code) || attempt >= RM_RETRY_DELAYS_MS.length) throw error;
      await new Promise((resolve) => setTimeout(resolve, RM_RETRY_DELAYS_MS[attempt]));
    }
  }
}

async function makeTempDir(t, prefix) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    await removeTempDir(dir);
  });
  return dir;
}

module.exports = { makeTempDir };
