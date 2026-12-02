'use strict';

// Tests for scripts/verify-bytecode.cjs (round 146, scope completeness).
//
// Offline only: fixtures are synthetic bytecodes built in this file, plus
// keccak-256 vectors cross-checked against `cast keccak` (2026-12-02).
// No network, no RPC, no subprocess, no fixture files.

const assert = require('node:assert/strict');
const test = require('node:test');

const {
  keccak256Hex,
  hexToBuffer,
  stripMetadata,
  maskRanges,
  compareBytecode,
} = require('../scripts/verify-bytecode.cjs');

// Build a Solidity-style metadata trailer: CBOR map {"ipfs": <34 bytes>,
// "solc": <3 bytes>} followed by its 2-byte big-endian length.
function metadataTrailer(ipfsByte, solcBytes) {
  const meta = Buffer.concat([
    Buffer.from('a264697066735822', 'hex'),
    Buffer.alloc(34, ipfsByte),
    Buffer.from('64736f6c6343', 'hex'),
    Buffer.from(solcBytes),
  ]);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(meta.length, 0);
  return Buffer.concat([meta, len]).toString('hex');
}

const CODE = '0x60006000f3'; // tiny synthetic runtime code (no real contract)
const TRAILER_A = metadataTrailer(0x11, [0x08, 0x00, 0x24]);
const TRAILER_B = metadataTrailer(0x22, [0x08, 0x00, 0x24]);

test('keccak-256 vectors match cast keccak', () => {
  assert.equal(
    keccak256Hex('0x'),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  );
  assert.equal(
    keccak256Hex('0x616263'),
    '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  );
  assert.equal(
    keccak256Hex('0x68656c6c6f20776f726c64'),
    '0x47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad',
  );
  // Bare hex (no 0x prefix) and whitespace are tolerated.
  assert.equal(keccak256Hex('616263'), keccak256Hex('0x616263'));
  assert.equal(keccak256Hex('  0x616263\n'), keccak256Hex('0x616263'));
});

test('keccak-256 is not SHA3-256: empty input differs from the NIST hash', () => {
  const { createHash } = require('node:crypto');
  const sha3 = `0x${createHash('sha3-256').update(Buffer.alloc(0)).digest('hex')}`;
  assert.notEqual(keccak256Hex('0x'), sha3);
  assert.equal(sha3, '0xa7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
});

test('hexToBuffer validates input', () => {
  assert.deepEqual(hexToBuffer('0x00ff'), Buffer.from([0x00, 0xff]));
  assert.deepEqual(hexToBuffer(''), Buffer.alloc(0));
  assert.throws(() => hexToBuffer('0x0'), /odd-length/);
  assert.throws(() => hexToBuffer('0xzz'), /invalid hex/);
  assert.throws(() => hexToBuffer(123), /must be a string/);
});

test('stripMetadata removes a CBOR trailer and keeps the code', () => {
  const full = CODE + TRAILER_A;
  const out = stripMetadata(full);
  assert.equal(out.stripped, true);
  assert.equal(out.code, CODE);
  assert.equal(out.reason, 'cbor-trailer-removed');
  assert.equal(out.metadata.slice(0, 4), '0xa2');
  // The stripped code hashes exactly like the bare code.
  assert.equal(keccak256Hex(out.code), keccak256Hex(CODE));
  // Trailer length is 51 bytes (1 + 1 + 4 + 1 + 1 + 34 + 1 + 4 + 1 + 3).
  assert.equal(hexToBuffer(out.metadata).length, 51);
});

test('stripMetadata leaves code without a trailer untouched', () => {
  const out = stripMetadata(CODE);
  assert.equal(out.stripped, false);
  assert.equal(out.code, CODE);
  assert.equal(out.metadata, null);
});

test('stripMetadata does not eat code when the tail is not a CBOR map', () => {
  // Last two bytes name a length, but the bytes there start with 0x60
  // (PUSH1), not a CBOR map marker (0xa0-0xbf): not a trailer.
  const fake = `0x60006000${'60'.repeat(4)}0004`;
  const out = stripMetadata(fake);
  assert.equal(out.stripped, false);
  assert.equal(out.code, fake);
});

test('stripMetadata leaves too-short input untouched', () => {
  assert.equal(stripMetadata('0x00').stripped, false);
  assert.equal(stripMetadata('0x').stripped, false);
});

test('maskRanges zeroes declared immutable bytes and rejects bad ranges', () => {
  assert.equal(maskRanges('0x11223344', [{ offset: 1, length: 2 }]), '0x11000044');
  assert.throws(() => maskRanges('0x1122', [{ offset: 1, length: 2 }]), /out of bounds/);
  assert.throws(() => maskRanges('0x1122', [{ offset: -1, length: 1 }]), /out of bounds/);
  assert.throws(() => maskRanges('0x1122', [{ offset: 0, length: 3 }]), /out of bounds/);
});

test('compareBytecode: identical inputs are byte-identical', () => {
  const result = compareBytecode(CODE + TRAILER_A, CODE + TRAILER_A);
  assert.equal(result.verdict, 'byte-identical');
  assert.equal(result.fullMatch, true);
  assert.equal(result.deployedBytes, result.compiledBytes);
  assert.equal(result.deployedKeccak, result.compiledKeccak);
});

test('compareBytecode: same code with different metadata matches after strip', () => {
  const result = compareBytecode(CODE + TRAILER_A, CODE + TRAILER_B);
  assert.equal(result.verdict, 'match-after-metadata-strip');
  assert.equal(result.fullMatch, false);
  assert.equal(result.strippedMatch, true);
  assert.equal(result.deployedMetadataStripped, true);
  assert.equal(result.compiledMetadataStripped, true);
});

test('compareBytecode: code differing only in a masked immutable range matches', () => {
  // Same code, same metadata, one immutable word differs (bytes 2-5).
  const deployed = `0x6000${'aa'.repeat(4)}f3` + TRAILER_A;
  const compiled = `0x6000${'bb'.repeat(4)}f3` + TRAILER_A;
  const plain = compareBytecode(deployed, compiled);
  assert.equal(plain.verdict, 'mismatch');
  const masked = compareBytecode(deployed, compiled, {
    immutableRanges: [{ offset: 2, length: 4 }],
  });
  assert.equal(masked.verdict, 'match-after-immutable-mask');
  assert.equal(masked.maskedMatch, true);
});

test('compareBytecode: genuinely different code is a mismatch', () => {
  const result = compareBytecode('0x60006000f3', '0x60006001f3');
  assert.equal(result.verdict, 'mismatch');
  assert.equal(result.fullMatch, false);
  assert.equal(result.strippedMatch, false);
  assert.equal(result.maskedMatch, null);
  assert.equal(result.deployedBytes, 5);
  assert.equal(result.compiledBytes, 5);
});

test('compareBytecode: bytecodeHash=none builds (no metadata) compare directly', () => {
  const result = compareBytecode(CODE, CODE);
  assert.equal(result.verdict, 'byte-identical');
  assert.equal(result.deployedMetadataStripped, false);
  assert.equal(result.compiledMetadataStripped, false);
});
