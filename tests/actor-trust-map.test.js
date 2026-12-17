'use strict';
// Actor trust map discrimination (round 285): the Maxy retrospective
// (candidate 4 free-filler escrow freeze + 1-of-1 Safe / timelock 0
// governance) must flag, a documented bounded trust assumption must
// read by-design and NOT flag, and an unenumerated actor must read
// unknown — never clean.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const {
  buildActorTrustMap,
  enumerateActorsFromSource,
  renderTrustMapMarkdown,
} = require('../src/analysis/actor-trust-map');

const maxy = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'actor-trust-maxy-r285.json'), 'utf8',
));

function cell(result, actorId, capability) {
  const row = result.matrix.find((a) => a.id === actorId);
  assert.ok(row, `actor ${actorId} present`);
  const found = row.cells.find((c) => c.capability === capability);
  assert.ok(found, `cell ${actorId}/${capability} present`);
  return found;
}

test('Maxy candidate 4: free filler parameter freezing escrow for a solver is flagged', () => {
  const result = buildActorTrustMap(maxy);
  const c = cell(result, 'anyone', 'commitBuyEscrow(filler)');
  assert.equal(c.verdict, 'flagged');
  assert.match(c.reasons.join(' '), /consent=free-parameter/);
  assert.match(c.maliciousImpact, /10,000 USDC/);
  assert.equal(result.status, 'flagged');
});

test('Maxy governance: Safe 1-of-1 + timelock 0 vs documented multisig/48h is flagged', () => {
  const result = buildActorTrustMap(maxy);
  const c = cell(result, 'governance-safe', 'upgrade / parameter change via timelock');
  assert.equal(c.verdict, 'flagged');
  const reasons = c.reasons.join(' ');
  assert.match(reasons, /1-of-1/);
  assert.match(reasons, /timelock is 0/);
  assert.match(reasons, /below documented/);
});

test('Maxy: solver filling own escrow is clean; unenumerated keeper/relayer/oracle are unknown', () => {
  const result = buildActorTrustMap(maxy);
  assert.equal(cell(result, 'solver', 'fill own committed escrow').verdict, 'clean');
  assert.deepEqual(
    result.unknownActors.map((u) => u.kind).sort(),
    ['keeper', 'oracle', 'relayer'],
  );
  assert.equal(result.complete, false);
  // Owner allowlist with unchecked documentation/bounds cannot clear.
  assert.equal(cell(result, 'owner', 'allowlist management').verdict, 'needs-evidence');
});

// A clean-by-design system: every harmful power is documented,
// bounded, evidenced, and consent/governance-gated. Nothing flags.
const cleanSystem = {
  expectedKinds: ['owner', 'keeper', 'relayer', 'oracle', 'solver', 'user'],
  actors: [
    {
      id: 'owner-multisig', kind: 'owner',
      governance: { threshold: 3, owners: 5, timelockSeconds: 172800, documentedThreshold: 3, documentedTimelockSeconds: 172800 },
      capabilities: [{
        name: 'pause', effect: 'pause-system', actsFor: 'user', consent: 'none',
        documented: true, bounded: true, evidence: 'docs/trust.md:12; live Safe 3-of-5, timelock 48h',
      }],
    },
    {
      id: 'keeper', kind: 'keeper', roles: ['KEEPER_ROLE'],
      capabilities: [{
        name: 'harvest', effect: 'move-funds', actsFor: 'user', consent: 'none',
        documented: true, bounded: true, arbitraryDestination: false,
        evidence: 'Vault.sol:88 harvest sends only to vault, capped 1% per call',
      }],
    },
    {
      id: 'relayer', kind: 'relayer',
      capabilities: [{
        name: 'relay signed order', effect: 'own-funds', consent: 'signature',
        documented: true, bounded: true, evidence: 'Relay.sol:40 verifies user signature + nonce',
      }],
    },
    {
      id: 'oracle', kind: 'oracle',
      capabilities: [{
        name: 'push price', effect: 'set-price', actsFor: 'user', consent: 'none',
        documented: true, bounded: true,
        evidence: 'Oracle.sol:55 deviation bound 2% + staleness check',
      }],
    },
    {
      id: 'solver', kind: 'solver',
      capabilities: [{
        name: 'fill own escrow', effect: 'own-funds', consent: 'self',
        documented: true, bounded: true, evidence: 'Settler.sol:120 require(msg.sender == solver)',
      }],
    },
    {
      id: 'anyone', kind: 'user',
      capabilities: [{
        name: 'deposit', effect: 'own-funds', consent: 'self',
        documented: true, bounded: true, evidence: 'Vault.sol:30 deposit credits msg.sender',
      }],
    },
  ],
};

test('by-design system: documented bounded trust does not flag', () => {
  const result = buildActorTrustMap(cleanSystem);
  assert.equal(result.counts.flagged, 0);
  assert.equal(result.counts['by-design'], 3); // pause, harvest, push price
  assert.equal(result.counts.clean, 3);
  assert.equal(result.status, 'by-design');
  assert.equal(result.complete, true);
});

test('same pause power under a 1-of-1 key with timelock 0 flips to flagged', () => {
  const mutated = structuredClone(cleanSystem);
  mutated.actors[0].governance = {
    threshold: 1, owners: 1, timelockSeconds: 0,
    documentedThreshold: 3, documentedTimelockSeconds: 172800,
  };
  const result = buildActorTrustMap(mutated);
  assert.equal(cell(result, 'owner-multisig', 'pause').verdict, 'flagged');
  assert.equal(result.status, 'flagged');
});

test('consent binding is the discriminator for acting for a solver', () => {
  const base = {
    expectedKinds: ['user', 'solver'],
    actors: [
      { id: 'solver', kind: 'solver', capabilities: [] },
      {
        id: 'anyone', kind: 'user',
        capabilities: [{
          name: 'commit(filler)', effect: 'freeze-escrow', actsFor: 'solver',
          consent: 'free-parameter', documented: true, bounded: true,
          evidence: 'Settler.sol:70',
        }],
      },
    ],
  };
  assert.equal(cell(buildActorTrustMap(base), 'anyone', 'commit(filler)').verdict, 'flagged');
  const signed = structuredClone(base);
  signed.actors[1].capabilities[0].consent = 'signature';
  // Signature-bound + documented + bounded: a stated trust shape,
  // no longer a third-party freeze.
  assert.equal(cell(buildActorTrustMap(signed), 'anyone', 'commit(filler)').verdict, 'by-design');
});

test('unenumerated expected actor is unknown and blocks a clean verdict', () => {
  const partial = structuredClone(cleanSystem);
  partial.actors = partial.actors.filter((a) => a.kind !== 'oracle');
  const result = buildActorTrustMap(partial);
  assert.equal(result.status, 'unknown');
  assert.deepEqual(result.unknownActors.map((u) => u.kind), ['oracle']);
  assert.equal(result.complete, false);
});

test('enumerated actor with no capabilities recorded is needs-evidence, not clean', () => {
  const result = buildActorTrustMap({
    expectedKinds: ['keeper'],
    actors: [{ id: 'keeper', kind: 'keeper', capabilities: [] }],
  });
  assert.equal(result.matrix[0].verdict, 'needs-evidence');
  assert.equal(result.status, 'unknown');
});

test('unbounded privileged drain to arbitrary destination flags even when documented', () => {
  const result = buildActorTrustMap({
    expectedKinds: ['owner'],
    actors: [{
      id: 'owner', kind: 'owner',
      capabilities: [{
        name: 'sweep(to, amount)', effect: 'move-funds', actsFor: 'user',
        consent: 'none', documented: true, bounded: false,
        arbitraryDestination: true, evidence: 'Vault.sol:200 onlyOwner sweep',
      }],
    }],
  });
  assert.equal(cell(result, 'owner', 'sweep(to, amount)').verdict, 'flagged');
});

test('source enumeration finds owner/role/oracle/solver-alias/user shapes', () => {
  const source = [
    'contract Settler {',
    '  address public oracle;',
    '  function pause() external onlyOwner {}',
    '  function harvest() external onlyRole(KEEPER_ROLE) {}',
    '  function commitBuyEscrow(address filler, uint256 amount) external {}',
    '}',
  ].join('\n');
  const found = enumerateActorsFromSource(source);
  const kinds = found.map((f) => (f.kind === 'role' ? `role:${f.roles[0]}` : f.kind)).sort();
  assert.deepEqual(kinds, ['oracle', 'owner', 'role:KEEPER_ROLE', 'solver', 'user']);
  for (const f of found) assert.ok(f.evidence.length >= 1);
});

test('actor present in source but not enumerated in detail is unknown', () => {
  const result = buildActorTrustMap({
    expectedKinds: ['user'],
    actors: [{
      id: 'anyone', kind: 'user',
      capabilities: [{
        name: 'deposit', effect: 'own-funds', consent: 'self',
        documented: true, bounded: true, evidence: 'Vault.sol:30',
      }],
    }],
    source: 'contract V { address public relayer; function deposit() external {} }',
  });
  assert.equal(result.status, 'unknown');
  assert.ok(result.unknownActors.some((u) => u.kind === 'relayer'));
});

test('invalid input throws instead of guessing', () => {
  assert.throws(() => buildActorTrustMap(null), /must be an object/);
  assert.throws(() => buildActorTrustMap({ actors: [{ id: 'x', kind: 'whale' }] }), /kind/);
  assert.throws(() => buildActorTrustMap({
    actors: [
      { id: 'a', kind: 'user' }, { id: 'a', kind: 'solver' },
    ],
  }), /duplicate/);
  assert.throws(() => buildActorTrustMap({
    actors: [{
      id: 'a', kind: 'user',
      capabilities: [{ name: 'x', consent: 'maybe' }],
    }],
  }), /consent/);
  assert.throws(() => enumerateActorsFromSource(''), /non-empty/);
});

test('CLI: Maxy fixture exits 1 flagged; clean system exits 0', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'actor-trust-map.cjs');
  const fixture = path.join(__dirname, 'fixtures', 'actor-trust-maxy-r285.json');
  let out;
  try {
    execFileSync('node', [cli, '--input', fixture, '--format', 'markdown'], { encoding: 'utf8' });
    assert.fail('flagged map must exit 1');
  } catch (err) {
    assert.equal(err.status, 1);
    out = err.stdout;
  }
  assert.match(out, /Status: flagged/);
  assert.match(out, /commitBuyEscrow\(filler\)/);
  assert.match(out, /Unknown actors/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'actor-trust-'));
  const cleanPath = path.join(tmp, 'clean.json');
  fs.writeFileSync(cleanPath, JSON.stringify(cleanSystem));
  const cleanOut = execFileSync('node', [cli, '--input', cleanPath], { encoding: 'utf8' });
  assert.equal(JSON.parse(cleanOut).status, 'by-design');
});

test('markdown render carries matrix, impacts, and unknown section', () => {
  const md = renderTrustMapMarkdown(buildActorTrustMap(maxy));
  assert.match(md, /# Actor trust map/);
  assert.match(md, /malicious:/);
  assert.match(md, /careless:/);
  assert.match(md, /keeper: expected actor kind keeper was not enumerated/);
});
