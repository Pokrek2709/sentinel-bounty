'use strict';
// Deployed-vs-source verification helper (round 238).
//
// OFFLINE by construction: no network, no subprocess, no fs. Callers
// supply bytes / hashes / a saved registry response / source text
// (fixtures in tests; a documented read-only live fetch outside this
// module in real rounds — see docs/deployed-source-solana-harness-r238.md).
// Generalises the ad-hoc r235 Exponent check (deployed sha256
// 165608dd... vs README a76706a1..., registry is_verified:false) and
// complements scripts/verify-bytecode.cjs (EVM compiled-vs-deployed
// byte comparison, round 146), whose pure-JS keccak-256 is reused here.
//
// Verdicts (fail-closed: absence of proof is never a match):
//   match       registry/build evidence ties THIS deployed hash to the
//               claimed source build, and no evidence contradicts it
//   mismatch    positive evidence the claimed source/build is NOT the
//               deployed code (different hash, matches_deployed:false
//               for the claimed build, or deployed path strings the
//               source cannot explain)
//   unverified  no contradiction, but also no verified tie
const crypto = require('node:crypto');
const { keccak256Bytes } = require('../../scripts/verify-bytecode.cjs');

const CHAINS = {
  solana: { hash: 'sha256' }, // verified-build registries key on sha256 of trimmed programdata
  evm: { hash: 'keccak256' },
};

function trimTrailingZeros(buf) {
  let end = buf.length;
  while (end > 0 && buf[end - 1] === 0) end -= 1;
  return buf.subarray(0, end);
}

// hashBytecode(bytes, chain, {trim}) -> {algorithm, hash, byteLength, trimmedByteLength}
// Solana programdata is zero-padded to the account size; registries
// hash the trimmed executable, so trim defaults on for solana only.
function hashBytecode(bytes, chain, options = {}) {
  if (!CHAINS[chain]) throw new Error(`unknown chain: ${chain} (expected solana|evm)`);
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  const trim = options.trim !== undefined ? options.trim : chain === 'solana';
  const hashed = trim ? trimTrailingZeros(buf) : buf;
  const algorithm = CHAINS[chain].hash;
  const hash = algorithm === 'sha256'
    ? crypto.createHash('sha256').update(hashed).digest('hex')
    : keccak256Bytes(hashed).toString('hex');
  return { algorithm, hash, byteLength: buf.length, trimmedByteLength: hashed.length };
}

function normalizeHash(h) {
  if (typeof h !== 'string') return null;
  const s = h.trim().toLowerCase().replace(/^0x/, '');
  return /^[0-9a-f]{64}$/.test(s) ? s : null;
}

// Printable ASCII runs, like `strings`. minLength default 4.
function extractStrings(bytes, minLength = 4) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  const out = [];
  let cur = '';
  for (const b of buf) {
    if (b >= 0x20 && b <= 0x7e) { cur += String.fromCharCode(b); } else {
      if (cur.length >= minLength) out.push(cur);
      cur = '';
    }
  }
  if (cur.length >= minLength) out.push(cur);
  return out;
}

// Only path-like strings are evidence: compiler/runtime strings are
// legitimately absent from source, but a deployed `programs/.../x.rs`
// (or .sol) path the claimed source tree does not contain means the
// source does not explain the deployed code (the r235 strings check).
const PATH_LIKE = /(?:^|[\s"'(:])((?:[\w.-]+\/)+[\w.-]+\.(?:rs|sol|move|go|ts|js))\b/g;

function pathStringsFromBytecode(bytes) {
  const found = new Set();
  for (const s of extractStrings(bytes)) {
    for (const m of s.matchAll(PATH_LIKE)) found.add(m[1]);
  }
  return [...found].sort();
}

// stringsSubset(bytecodeBytes, sourcePaths) -> {checked, missing, subset}
// sourcePaths: iterable of paths present in the claimed source tree.
// A deployed path is explained if some source path equals it or ends
// with '/'+it (build-machine prefixes differ).
function stringsSubset(bytecodeBytes, sourcePaths) {
  const deployed = pathStringsFromBytecode(bytecodeBytes);
  const source = [...sourcePaths].map((p) => String(p).replace(/\\/g, '/'));
  const missing = deployed.filter(
    (d) => !source.some((s) => s === d || s.endsWith(`/${d}`) || d.endsWith(`/${s}`)),
  );
  return { checked: deployed.length, deployedPaths: deployed, missing, subset: missing.length === 0 };
}

// Normalise a saved verified-build registry response. Shapes seen:
//  Solana (OtterSec-style status): {is_verified, on_chain_hash,
//    executable_hash, commit, repo_url}
//  Solana resolve: {executable_hash, builds:[{commit, matches_deployed, trusted}]}
//  Generic: {verified, deployedHash, sourceHash|buildHash, commit}
function parseRegistryResponse(json) {
  if (!json || typeof json !== 'object') return null;
  const builds = Array.isArray(json.builds) ? json.builds.map((b) => ({
    commit: b.commit || null,
    executableHash: normalizeHash(b.executable_hash || b.executableHash),
    matchesDeployed: b.matches_deployed === true || b.matchesDeployed === true,
    trusted: b.trusted === true,
  })) : [];
  return {
    isVerified: json.is_verified === true || json.verified === true,
    onChainHash: normalizeHash(json.on_chain_hash || json.onChainHash || json.deployedHash),
    executableHash: normalizeHash(json.executable_hash || json.executableHash
      || json.sourceHash || json.buildHash),
    commit: json.commit || null,
    builds,
  };
}

// verifyDeployedVsSource({
//   chain, deployedBytecode?, deployedHash?, claimedHash?,
//   registry? (raw saved JSON), sourcePaths? (for strings subset)
// }) -> {verdict, verified, chain, deployed, claimedHash, registry,
//        strings, evidence: [{kind, detail}]}
// deployedHash wins over hashing bytecode only if both absent->error;
// if both given they must agree (else throw: caller mixed artifacts).
function verifyDeployedVsSource(input) {
  const { chain } = input;
  if (!CHAINS[chain]) throw new Error(`unknown chain: ${chain} (expected solana|evm)`);
  const evidence = [];
  let deployed = null;
  if (input.deployedBytecode) {
    deployed = hashBytecode(input.deployedBytecode, chain, input.hashOptions);
    evidence.push({ kind: 'deployed-hash', detail: `${deployed.algorithm}(${deployed.trimmedByteLength}B trimmed of ${deployed.byteLength}B) = ${deployed.hash}` });
  }
  const givenHash = normalizeHash(input.deployedHash);
  if (input.deployedHash && !givenHash) throw new Error('deployedHash is not a 64-hex hash');
  if (deployed && givenHash && deployed.hash !== givenHash) {
    throw new Error(`deployedBytecode hashes to ${deployed.hash}, not supplied deployedHash ${givenHash}`);
  }
  const deployedHash = deployed ? deployed.hash : givenHash;
  if (!deployedHash) throw new Error('supply deployedBytecode or deployedHash');

  const claimedHash = normalizeHash(input.claimedHash);
  if (input.claimedHash && !claimedHash) throw new Error('claimedHash is not a 64-hex hash');
  const registry = parseRegistryResponse(input.registry);

  let mismatch = false;
  let verifiedTie = false;

  if (claimedHash) {
    if (claimedHash === deployedHash) {
      evidence.push({ kind: 'claimed-hash', detail: 'claimed hash equals deployed hash' });
    } else {
      mismatch = true;
      evidence.push({ kind: 'claimed-hash', detail: `claimed hash ${claimedHash} != deployed hash ${deployedHash}` });
    }
  }
  if (registry) {
    if (registry.onChainHash && registry.onChainHash !== deployedHash) {
      mismatch = true;
      evidence.push({ kind: 'registry', detail: `registry on_chain_hash ${registry.onChainHash} != deployed hash ${deployedHash} (stale or wrong program)` });
    }
    if (registry.executableHash && registry.executableHash !== deployedHash) {
      mismatch = true;
      evidence.push({ kind: 'registry', detail: `registry executable_hash ${registry.executableHash} != deployed hash ${deployedHash}` });
    }
    for (const b of registry.builds) {
      if (b.matchesDeployed) {
        verifiedTie = true;
        evidence.push({ kind: 'registry-build', detail: `build commit ${b.commit} matches_deployed:true` });
      } else {
        evidence.push({ kind: 'registry-build', detail: `build commit ${b.commit} matches_deployed:false` });
        // A non-matching build only contradicts the claim if it IS the
        // claimed build (same hash); otherwise it is just history.
        if (claimedHash && registry.executableHash === claimedHash) mismatch = true;
      }
    }
    if (registry.isVerified
      && (!registry.onChainHash || registry.onChainHash === deployedHash)
      && (!registry.executableHash || registry.executableHash === deployedHash)) {
      verifiedTie = true;
      evidence.push({ kind: 'registry', detail: 'is_verified:true for the deployed hash' });
    } else if (!registry.isVerified) {
      evidence.push({ kind: 'registry', detail: 'is_verified:false — no verified build ties source to deployed code' });
    }
  }

  let strings = null;
  if (input.deployedBytecode && input.sourcePaths) {
    strings = stringsSubset(input.deployedBytecode, input.sourcePaths);
    if (strings.subset) {
      evidence.push({ kind: 'strings', detail: `${strings.checked} deployed path strings, all present in claimed source` });
    } else {
      mismatch = true;
      evidence.push({ kind: 'strings', detail: `${strings.missing.length}/${strings.checked} deployed path strings absent from claimed source: ${strings.missing.slice(0, 5).join(', ')}` });
    }
  }

  // A bare claimed-hash equality is a claim, not verification: match
  // requires a verified tie (registry/build). Equality alone, with no
  // contradiction, is unverified.
  const verdict = mismatch ? 'mismatch' : (verifiedTie ? 'match' : 'unverified');
  return {
    verdict,
    verified: verdict === 'match',
    chain,
    deployedHash,
    claimedHash,
    registry,
    strings,
    evidence,
  };
}

// Read-only live fetch PLAN (never executed here): the exact reads a
// real round would run outside this module, so the offline core stays
// testable and the live step stays explicit + approval-gated upstream.
function liveReadPlan(chain, id) {
  if (chain === 'solana') {
    return [
      `RPC getAccountInfo(programdata of ${id}, encoding=base64) -> trim trailing zeros -> sha256`,
      `GET verified-build registry status for program ${id} -> save JSON as fixture`,
      'feed both into verifyDeployedVsSource offline; no transaction is ever sent',
    ];
  }
  if (chain === 'evm') {
    return [
      `RPC eth_getCode(${id}, latest) -> keccak256 (scripts/verify-bytecode.cjs for compiled comparison)`,
      'GET explorer/Sourcify verified-source record -> save JSON as fixture',
      'feed both into verifyDeployedVsSource offline; no transaction is ever sent',
    ];
  }
  throw new Error(`unknown chain: ${chain} (expected solana|evm)`);
}

module.exports = {
  hashBytecode, extractStrings, pathStringsFromBytecode,
  stringsSubset, parseRegistryResponse, verifyDeployedVsSource, liveReadPlan,
};
