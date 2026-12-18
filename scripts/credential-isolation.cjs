#!/usr/bin/env node
'use strict';
require('./freeze-gate.cjs').freezeGate('credential-isolation.cjs'); // r324 emergency-stop freeze
// Credential-isolation CLI (round 313). Offline: reads a JSON
// record { baseEnv, allowlist?, secretRefs?, exception?,
// now? } and prints the isolated env construction (names and
// drop reasons; secret values are never printed — dropped
// values are not echoed) plus exception activity. Exit 0 when
// construction succeeds, 1 when refused, 2 usage/IO.
const fs = require('node:fs');
const {
  buildIsolatedEnv,
  grantException,
  isExceptionActive,
} = require('../src/policy/credential-isolation.js');

function main(argv) {
  let input = null;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--input') input = argv[++i];
    else {
      console.error(`unknown argument: ${argv[i]}`);
      return 2;
    }
  }
  if (!input) {
    console.error('usage: credential-isolation.cjs --input <record.json>');
    return 2;
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(input, 'utf8'));
  } catch (err) {
    console.error(`cannot read record: ${err.message}`);
    return 2;
  }
  try {
    const isolated = buildIsolatedEnv(record.baseEnv || {}, {
      allowlist: record.allowlist,
      secretRefs: record.secretRefs,
    });
    const out = {
      included: isolated.included,
      dropped: isolated.dropped,
      refs: isolated.refs,
      envNames: Object.keys(isolated.env).sort(),
    };
    if (record.exception) {
      const exception = grantException(record.exception);
      out.exception = {
        ...exception,
        active: isExceptionActive(
          exception, record.now || new Date().toISOString()),
      };
    }
    console.log(JSON.stringify(out, null, 2));
    return 0;
  } catch (err) {
    console.error(err.message);
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}
module.exports = { main };
