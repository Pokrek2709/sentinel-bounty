require('./freeze-gate.cjs').freezeGate('verify-bytecode.cjs'); // r324 emergency-stop freeze
// Bytecode-vs-source comparison helper (round 146, scope completeness).
//
// Offline-only: reads deployed and locally compiled runtime bytecode
// from files, strips the Solidity CBOR metadata trailer, optionally
// zeroes declared immutable ranges, and compares keccak-256 digests.
// It NEVER touches the network: no RPC, no fetch, no subprocess.
// The on-chain fetch step lives outside this helper (see
// docs/scope-completeness-v1.md for the exact `cast code` commands).
//
//   node scripts/verify-bytecode.cjs --deployed <file> --compiled <file>
//       [--immutable-ranges <json>] [--strip-only]
//
// Inputs are hex text files (optional `0x` prefix, whitespace tolerated).
// --immutable-ranges is a JSON array of {offset, length} byte ranges in
// the compiled output's immutableReferences; those bytes are zeroed in
// BOTH inputs before the masked comparison (immutables are deployment
// parameters, not code: the same source deployed with different
// constructor arguments differs exactly there).
//
// Verdicts:
//   byte-identical              full keccak matches (metadata retained,
//                               Cyfrin's comparison method)
//   match-after-metadata-strip  full keccak differs, stripped keccak
//                               matches (only the CBOR trailer differs)
//   match-after-immutable-mask  masked keccak matches (only declared
//                               immutable bytes differ)
//   mismatch                    code differs beyond metadata/immutables
// Exit code: 0 on any match verdict, 1 on mismatch, 2 on usage/IO error.
//
// keccak-256 is implemented here in pure JS (Keccak-f1600, rate 1088,
// suffix 0x01). Node's built-in crypto offers SHA3-256, which is NOT
// keccak-256 (different padding), so it cannot be used. The
// implementation is checked against `cast keccak` vectors in
// tests/verify-bytecode.test.js.
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');

// ---------------------------------------------------------------------------
// keccak-256 (pure JS, BigInt lanes)
// ---------------------------------------------------------------------------

const KECCAK_MASK = (1n << 64n) - 1n;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Rotation offsets R[x][y] (Keccak-f1600).
const KECCAK_R = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];
const KECCAK_RATE_BYTES = 136; // 1088-bit rate for keccak-256

function rotl64(x, n) {
  if (n === 0) return x;
  const b = BigInt(n);
  return ((x << b) | (x >> (64n - b))) & KECCAK_MASK;
}

function keccakF1600(state) {
  const a = state;
  const b = new Array(25).fill(0n);
  const c = new Array(5).fill(0n);
  const d = new Array(5).fill(0n);
  for (let round = 0; round < 24; round += 1) {
    // Theta.
    for (let x = 0; x < 5; x += 1) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (let x = 0; x < 5; x += 1) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) a[x + 5 * y] ^= d[x];
    }
    // Rho + Pi.
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(a[x + 5 * y], KECCAK_R[x][y]);
      }
    }
    // Chi.
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        a[x + 5 * y] = b[x + 5 * y]
          ^ (~b[((x + 1) % 5) + 5 * y] & b[((x + 2) % 5) + 5 * y]);
        a[x + 5 * y] &= KECCAK_MASK;
      }
    }
    // Iota.
    a[0] ^= KECCAK_RC[round];
  }
}

// keccak-256 of a Buffer. Returns a 32-byte Buffer.
function keccak256Bytes(input) {
  if (!Buffer.isBuffer(input)) throw new TypeError('keccak256Bytes expects a Buffer');
  const state = new Array(25).fill(0n);
  // Absorb full rate blocks.
  let offset = 0;
  while (offset + KECCAK_RATE_BYTES <= input.length) {
    for (let i = 0; i < KECCAK_RATE_BYTES / 8; i += 1) {
      let lane = 0n;
      for (let j = 0; j < 8; j += 1) {
        lane |= BigInt(input[offset + i * 8 + j]) << BigInt(8 * j);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
    offset += KECCAK_RATE_BYTES;
  }
  // Final block with pad10*1: 0x01, zeros, 0x80 on the last rate byte.
  const block = Buffer.alloc(KECCAK_RATE_BYTES, 0);
  const remaining = input.length - offset;
  input.copy(block, 0, offset, input.length);
  block[remaining] ^= 0x01;
  block[KECCAK_RATE_BYTES - 1] ^= 0x80;
  for (let i = 0; i < KECCAK_RATE_BYTES / 8; i += 1) {
    let lane = 0n;
    for (let j = 0; j < 8; j += 1) {
      lane |= BigInt(block[i * 8 + j]) << BigInt(8 * j);
    }
    state[i] ^= lane;
  }
  keccakF1600(state);
  // Squeeze 32 bytes (lanes 0-3, little-endian).
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i += 1) {
    let lane = state[i];
    for (let j = 0; j < 8; j += 1) {
      out[i * 8 + j] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

// keccak-256 of a hex string ('0x'-prefixed or bare). Returns '0x' hex.
function keccak256Hex(hex) {
  return `0x${keccak256Bytes(hexToBuffer(hex)).toString('hex')}`;
}

// ---------------------------------------------------------------------------
// Hex handling
// ---------------------------------------------------------------------------

function hexToBuffer(hex) {
  if (typeof hex !== 'string') throw new TypeError('hex input must be a string');
  const clean = hex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (clean.length === 0) return Buffer.alloc(0);
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error('invalid hex characters in bytecode input');
  if (clean.length % 2 !== 0) throw new Error('odd-length hex string in bytecode input');
  return Buffer.from(clean, 'hex');
}

function bufferToHex(buf) {
  return `0x${buf.toString('hex')}`;
}

// ---------------------------------------------------------------------------
// Solidity CBOR metadata trailer
// ---------------------------------------------------------------------------
//
// solc appends a CBOR map (typically `a2 64 "ipfs" 58 22 <34 bytes>
// 64 "solc" 43 <3 bytes>`, or the bzzr1 variant) followed by a 2-byte
// big-endian length of that map. With `bytecodeHash = none` there is no
// map at all. Stripping is metadata-tolerant by design: it only removes
// the trailer when the last two bytes name a length whose bytes start
// with a CBOR map marker (0xa0-0xbf). Anything else is left untouched
// and reported as not stripped, so a strip can never silently eat code.

function stripMetadata(hex) {
  const buf = hexToBuffer(hex);
  if (buf.length < 4) {
    return { code: bufferToHex(buf), metadata: null, stripped: false, reason: 'too-short' };
  }
  const metaLen = buf.readUInt16BE(buf.length - 2);
  if (metaLen === 0 || metaLen > buf.length - 2) {
    return { code: bufferToHex(buf), metadata: null, stripped: false, reason: 'no-valid-trailer-length' };
  }
  const metaStart = buf.length - 2 - metaLen;
  const first = buf[metaStart];
  if (first < 0xa0 || first > 0xbf) {
    return { code: bufferToHex(buf), metadata: null, stripped: false, reason: 'trailer-is-not-a-cbor-map' };
  }
  return {
    code: bufferToHex(buf.subarray(0, metaStart)),
    metadata: bufferToHex(buf.subarray(metaStart, buf.length - 2)),
    stripped: true,
    reason: 'cbor-trailer-removed',
  };
}

// Zero the given byte ranges (solc immutableReferences) in a copy.
// Ranges are {offset, length} in bytes; out-of-bounds ranges throw.
function maskRanges(hex, ranges) {
  const buf = Buffer.from(hexToBuffer(hex));
  for (const range of ranges) {
    if (!Number.isInteger(range.offset) || !Number.isInteger(range.length)
      || range.offset < 0 || range.length < 0 || range.offset + range.length > buf.length) {
      throw new Error(`immutable range out of bounds: ${JSON.stringify(range)} (code length ${buf.length})`);
    }
    buf.fill(0, range.offset, range.offset + range.length);
  }
  return bufferToHex(buf);
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

function compareBytecode(deployedHex, compiledHex, options = {}) {
  const deployed = hexToBuffer(deployedHex);
  const compiled = hexToBuffer(compiledHex);
  const deployedKeccak = keccak256Hex(deployedHex);
  const compiledKeccak = keccak256Hex(compiledHex);
  const fullMatch = deployedKeccak === compiledKeccak;

  const deployedStripped = stripMetadata(deployedHex);
  const compiledStripped = stripMetadata(compiledHex);
  const deployedStrippedKeccak = keccak256Hex(deployedStripped.code);
  const compiledStrippedKeccak = keccak256Hex(compiledStripped.code);
  const strippedMatch = deployedStrippedKeccak === compiledStrippedKeccak;

  let maskedMatch = null;
  let deployedMaskedKeccak = null;
  let compiledMaskedKeccak = null;
  const ranges = options.immutableRanges || null;
  if (ranges) {
    const deployedMasked = maskRanges(deployedStripped.code, ranges);
    const compiledMasked = maskRanges(compiledStripped.code, ranges);
    deployedMaskedKeccak = keccak256Hex(deployedMasked);
    compiledMaskedKeccak = keccak256Hex(compiledMasked);
    maskedMatch = deployedMaskedKeccak === compiledMaskedKeccak;
  }

  let verdict = 'mismatch';
  if (fullMatch) verdict = 'byte-identical';
  else if (strippedMatch) verdict = 'match-after-metadata-strip';
  else if (maskedMatch) verdict = 'match-after-immutable-mask';

  return {
    verdict,
    fullMatch,
    strippedMatch,
    maskedMatch,
    deployedBytes: deployed.length,
    compiledBytes: compiled.length,
    deployedKeccak,
    compiledKeccak,
    deployedStrippedKeccak,
    compiledStrippedKeccak,
    deployedMaskedKeccak,
    compiledMaskedKeccak,
    deployedMetadataStripped: deployedStripped.stripped,
    compiledMetadataStripped: compiledStripped.stripped,
    // sha256 is recorded only as a secondary fingerprint; keccak is the
    // comparison hash (it is what explorers and Cyfrin report).
    deployedSha256: `0x${crypto.createHash('sha256').update(deployed).digest('hex')}`,
    compiledSha256: `0x${crypto.createHash('sha256').update(compiled).digest('hex')}`,
  };
}

// ---------------------------------------------------------------------------
// CLI (offline; file paths only, no RPC, no network)
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--deployed') out.deployed = argv[i + 1];
    if (argv[i] === '--compiled') out.compiled = argv[i + 1];
    if (argv[i] === '--immutable-ranges') out.immutableRanges = argv[i + 1];
    if (argv[i] === '--strip-only') out.stripOnly = true;
  }
  return out;
}

function readHexFile(filePath) {
  return fs.readFileSync(filePath, 'utf8');
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.deployed || !args.compiled) {
    process.stderr.write(
      'usage: node scripts/verify-bytecode.cjs --deployed <file> --compiled <file> '
      + '[--immutable-ranges <json>] [--strip-only]\n',
    );
    process.exitCode = 2;
    return;
  }
  let deployedHex;
  let compiledHex;
  try {
    deployedHex = readHexFile(args.deployed);
    compiledHex = readHexFile(args.compiled);
  } catch (error) {
    process.stderr.write(`cannot read input file: ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  if (args.stripOnly) {
    const deployed = stripMetadata(deployedHex);
    const compiled = stripMetadata(compiledHex);
    process.stdout.write(`${JSON.stringify({ deployed, compiled }, null, 2)}\n`);
    return;
  }
  let ranges = null;
  if (args.immutableRanges) {
    try {
      ranges = JSON.parse(args.immutableRanges);
      if (!Array.isArray(ranges)) throw new Error('immutable ranges must be a JSON array');
    } catch (error) {
      process.stderr.write(`invalid --immutable-ranges: ${error.message}\n`);
      process.exitCode = 2;
      return;
    }
  }
  let result;
  try {
    result = compareBytecode(deployedHex, compiledHex, { immutableRanges: ranges });
  } catch (error) {
    process.stderr.write(`comparison failed: ${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.verdict === 'mismatch' ? 1 : 0;
}

if (require.main === module) main();

module.exports = {
  keccak256Bytes,
  keccak256Hex,
  hexToBuffer,
  bufferToHex,
  stripMetadata,
  maskRanges,
  compareBytecode,
};
