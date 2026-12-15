'use strict';
// Worked example for src/analysis/solana-logic-harness.js: the
// r234/r235 Exponent vault-emission scenario. The r234 draft claimed
// a tracker seeded at ZERO (yield_token_position.rs:139) over-credits
// a pre-existing funded position when an emission already at index
// 0.50 is added. r235 killed it: such an emission must be added
// before the first strip (vault.rs:423-430 panics otherwise), so no
// funded position exists when initial_index is recorded, and a later
// deposit_yt earns at balance 0 before inc_yt_balance
// (deposit_yt.rs:188-194), seeding the tracker at the current index.
//
// Indexes are integers in hundredths (50 = 0.50); balance 1,000,000;
// staged credit = max(0, final - tracker) / 100 * balance, the exact
// r235 arithmetic shape. Run: node examples/solana-vault-emission-harness.cjs
const { defineHarness, runSequence, searchReachable } = require('../src/analysis/solana-logic-harness');

const BALANCE = 1000000;

// stripFundsPosition=true is the r234 draft's implicit assumption
// (a funded position exists before any earn); the real flow funds
// only via deposit_yt's earn-before-inc. The kill is the conjunction.
function vaultHarness({ withStripGuard = true, stripFundsPosition = false } = {}) {
  return defineHarness({
    name: 'exponent-vault-emission-r234',
    initialState: {
      vault: false, stripped: false, emissionAdded: false,
      initialIndex: null, finalIndex: null,
      ytBalance: 0, trackerIndex: null, staged: 0,
    },
    instructions: {
      initialize_vault: {
        pin: 'instructions/vault/admin/initialize_vault.rs:1',
        guard: (s) => (s.vault ? 'vault already exists' : true),
        apply: (s) => { s.vault = true; },
      },
      // First strip mints PT/YT, but the vault position's yt_balance
      // only grows via deposit_yt, which earns BEFORE inc_yt_balance
      // (deposit_yt.rs:188-194) — so strip alone funds nothing here.
      strip: {
        pin: 'instructions/vault/deposit_yt.rs:188-194',
        guard: (s) => (s.vault && !s.stripped ? true : 'needs vault, first strip only'),
        apply: (s) => { s.stripped = true; if (stripFundsPosition) s.ytBalance = BALANCE; },
      },
      add_emission: {
        pin: 'state/vault.rs:423-450',
        guard: (s, a) => {
          if (!s.vault || s.emissionAdded) return 'needs vault, once';
          // r235 kill: a pre-existing emission (index > 0) added after
          // the first strip panics in update_from_sy_state.
          if (withStripGuard && s.stripped && a.index > 0) {
            return 'vault.rs:423-430 panic: emission added after first strip';
          }
          return true;
        },
        apply: (s, a) => {
          s.emissionAdded = true;
          s.initialIndex = a.index; s.finalIndex = a.index;
        },
      },
      // deposit_yt: update + earn at CURRENT balance, then inc balance.
      // Earn seeds a missing tracker at ZERO (the flagged line), so a
      // balance-0 earn sets tracker = finalIndex and credits nothing.
      deposit_yt: {
        pin: 'instructions/vault/deposit_yt.rs:188-194',
        guard: (s) => (s.emissionAdded ? true : 'no emission yet'),
        apply: (s) => {
          if (s.trackerIndex === null) s.trackerIndex = 0; // :139 ZERO seed
          s.staged += Math.max(0, s.finalIndex - s.trackerIndex) / 100 * s.ytBalance;
          s.trackerIndex = s.finalIndex;
          if (s.ytBalance === 0) s.ytBalance = BALANCE;
        },
      },
      raise_index: {
        pin: 'state/vault.rs:402-434',
        guard: (s) => (s.emissionAdded ? true : 'no emission yet'),
        apply: (s, a) => { s.finalIndex = a.index; },
      },
      stage_yt_yield: {
        pin: 'instructions/vault/stage_yield.rs:116-118',
        guard: (s) => (s.emissionAdded ? true : 'no emission yet'),
        apply: (s) => {
          if (s.trackerIndex === null) s.trackerIndex = 0;
          s.staged += Math.max(0, s.finalIndex - s.trackerIndex) / 100 * s.ytBalance;
          s.trackerIndex = s.finalIndex;
        },
      },
    },
    invariants: [{
      name: 'staged never exceeds intended credit from initial_index',
      check: (s) => {
        if (!s.emissionAdded) return true;
        const intended = Math.max(0, s.finalIndex - s.initialIndex) / 100 * BALANCE;
        return s.staged <= intended
          || `staged ${s.staged} > intended ${intended} (over-credit ${s.staged - intended})`;
      },
    }],
  });
}

const CANDIDATES = [
  { ix: 'initialize_vault' },
  { ix: 'strip' },
  { ix: 'add_emission', args: { index: 50 } },
  { ix: 'deposit_yt' },
  { ix: 'raise_index', args: { index: 60 } },
  { ix: 'stage_yt_yield' },
];

if (require.main === module) {
  const draft = runSequence(vaultHarness(), [
    { ix: 'initialize_vault' }, { ix: 'strip' },
    { ix: 'add_emission', args: { index: 50 } },
    { ix: 'raise_index', args: { index: 60 } }, { ix: 'stage_yt_yield' },
  ]);
  console.log('r234 draft sequence:', draft.verdict,
    draft.steps.filter((s) => s.status === 'blocked'));
  const search = searchReachable(vaultHarness(), CANDIDATES, { maxDepth: 7 });
  console.log('bounded search (guard on):', JSON.stringify(search));
  const control = searchReachable(
    vaultHarness({ withStripGuard: false, stripFundsPosition: true }),
    CANDIDATES, { maxDepth: 7 });
  console.log('counterfactual (draft assumption, guard off): found =', control.found,
    'witness =', control.witness && control.witness.map((s) => s.ix).join(' -> '),
    'staged =', control.finalState && control.finalState.staged);
}

module.exports = { vaultHarness, CANDIDATES };
