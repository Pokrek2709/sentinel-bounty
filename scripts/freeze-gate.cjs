#!/usr/bin/env node
'use strict';
// Emergency-stop freeze gate for standalone scripts (round
// 324). Every scripts/*.cjs tool calls this first, before
// argument parsing or input reading: while the persistent
// freeze (<state-dir>/emergency-stop.json, see
// src/policy/emergency-freeze.js) is active, the script prints
// the recorded refusal as JSON and exits 1 without doing work.
// State dir: SENTINEL_STATE_DIR, else the canonical default —
// the same dir `sentinel emergency-stop freeze` writes to.
//
// Exempt by design (not gated): fake-win32.cjs (test preload,
// not a tool) and pre-push-check.cjs (the dev verification
// gate; blocking it during a freeze would also block verifying
// the fix that ends the incident). Both exemptions are named
// in docs/emergency-freeze-wiring-r324.md.
const {
  assertNotFrozenSync,
  resolveFreezeStateDir,
} = require('../src/policy/emergency-freeze.js');

function freezeGate(scriptName) {
  // Entry-point only: a test or caller require()-ing the script
  // as a library is the documented in-process boundary, and
  // process.exit there would kill the host. Direct execution
  // (node scripts/<name>) is the tool-call path being frozen.
  const main = require.main && require.main.filename;
  // r479: Windows require.main.filename uses backslashes, so a
  // '/'-only suffix never matched and the gate silently never
  // fired on Windows. Accept either separator.
  if (!main || !(main.endsWith(`/${scriptName}`) || main.endsWith(`\\${scriptName}`))) return;
  const stateDir = resolveFreezeStateDir(process.argv.slice(2));
  const gate = assertNotFrozenSync(stateDir, `script:${scriptName}`);
  if (!gate.allowed) {
    process.stdout.write(`${JSON.stringify({ refused: true, ...gate }, null, 2)}\n`);
    process.exit(1);
  }
}

module.exports = { freezeGate };
