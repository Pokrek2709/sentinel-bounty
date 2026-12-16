'use strict';
// Non-EVM PoC lab (round 267).
//
// The r238 Solana logic harness proved one pinned model; Sui (r265)
// and Solana NTT (r264) were parse/review only, with no executable
// scenario at all. This lab generalises the harness into the anvil
// pattern for non-EVM: every scenario is a vulnerable fixture and a
// safe twin differing by exactly one guard, run through the same
// attack sequence, so the verdict is discriminating by construction
// (the counterfactual control r238 requires). If the safe twin also
// violates, or the vulnerable twin does not, the lab itself fails.
//
// HONEST LIMIT (unchanged from r238): these are pinned state-machine
// models, not on-chain PoCs. No Anchor/Sui toolchain runs in this VM.
// The lab decides reachability in the model and whether a real PoC
// is worth building; it never proves account validation, CPI, or
// object ownership on a live chain. Pins below are lab-fixture pins;
// a real round re-pins each guard to the target's source file:line.

const { defineHarness, runSequence, searchReachable } = require('../src/analysis/solana-logic-harness');

function solanaRedeemHarness({ replayGuard }) {
  return defineHarness({
    name: `solana-redeem-${replayGuard ? 'safe' : 'vuln'}`,
    initialState: { authority: 'pda-token-authority', consumed: {}, minted: 0 },
    instructions: {
      redeem: {
        pin: 'lab/non-evm-poc-lab.js:30-40',
        guard(state, args) {
          if (args.signer !== state.authority) return 'signer is not token authority PDA';
          if (replayGuard && state.consumed[args.vaa]) return 'VAA already consumed';
          return true;
        },
        apply(state, args) {
          state.consumed[args.vaa] = true;
          state.minted += args.amount;
        },
      },
    },
    invariants: [{
      name: 'minted-never-exceeds-locked',
      check: (s) => s.minted <= 100 || `minted ${s.minted} > locked 100`,
    }],
  });
}

function solanaAuthorityHarness({ adminGuard }) {
  return defineHarness({
    name: `solana-authority-${adminGuard ? 'safe' : 'vuln'}`,
    initialState: { admin: 'multisig-vault', mintAuthority: 'pda-token-authority' },
    instructions: {
      setMintAuthority: {
        pin: 'lab/non-evm-poc-lab.js:55-65',
        guard(state, args) {
          if (adminGuard && args.signer !== state.admin) return 'signer is not admin';
          return true;
        },
        apply(state, args) { state.mintAuthority = args.newAuthority; },
      },
    },
    invariants: [{
      name: 'mint-authority-stays-pda',
      check: (s) => s.mintAuthority === 'pda-token-authority'
        || `mint authority moved to ${s.mintAuthority}`,
    }],
  });
}

function suiReleaseHarness({ inboxGuard }) {
  return defineHarness({
    name: `sui-release-${inboxGuard ? 'safe' : 'vuln'}`,
    initialState: { inbox: {}, released: 0 },
    instructions: {
      release: {
        pin: 'lab/non-evm-poc-lab.js:80-92',
        guard(state, args) {
          if (!args.hasAdminCap) return 'AdminCap required';
          if (inboxGuard && state.inbox[args.digest]) return 'digest already in inbox (replay)';
          return true;
        },
        apply(state, args) {
          state.inbox[args.digest] = true;
          state.released += args.amount;
        },
      },
    },
    invariants: [{
      name: 'released-never-exceeds-locked',
      check: (s) => s.released <= 100 || `released ${s.released} > locked 100`,
    }],
  });
}

function suiThresholdHarness({ distinctGuard }) {
  return defineHarness({
    name: `sui-threshold-${distinctGuard ? 'safe' : 'vuln'}`,
    initialState: { threshold: 2, votes: [], released: 0 },
    instructions: {
      vote: {
        pin: 'lab/non-evm-poc-lab.js:105-110',
        guard: () => true,
        apply(state, args) { state.votes.push(args.transceiver); },
      },
      release: {
        pin: 'lab/non-evm-poc-lab.js:112-120',
        guard(state) {
          const count = distinctGuard ? new Set(state.votes).size : state.votes.length;
          if (count < state.threshold) return 'threshold not met';
          return true;
        },
        apply(state, args) { state.released += args.amount; },
      },
    },
    invariants: [{
      name: 'release-needs-distinct-transceivers',
      check: (s) => s.released === 0 || new Set(s.votes).size >= s.threshold
        || `released with votes ${s.votes.join(',')}`,
    }],
  });
}

const SCENARIOS = [
  {
    chain: 'solana', name: 'redeem-replay',
    make: (safe) => solanaRedeemHarness({ replayGuard: safe }),
    attack: [
      { ix: 'redeem', args: { signer: 'pda-token-authority', vaa: 'vaa-1', amount: 100 } },
      { ix: 'redeem', args: { signer: 'pda-token-authority', vaa: 'vaa-1', amount: 100 } },
    ],
  },
  {
    chain: 'solana', name: 'authority-takeover',
    make: (safe) => solanaAuthorityHarness({ adminGuard: safe }),
    attack: [
      { ix: 'setMintAuthority', args: { signer: 'attacker', newAuthority: 'attacker' } },
    ],
  },
  {
    chain: 'sui', name: 'release-replay',
    make: (safe) => suiReleaseHarness({ inboxGuard: safe }),
    attack: [
      { ix: 'release', args: { hasAdminCap: true, digest: 'd-1', amount: 100 } },
      { ix: 'release', args: { hasAdminCap: true, digest: 'd-1', amount: 100 } },
    ],
  },
  {
    chain: 'sui', name: 'threshold-duplicate-vote',
    make: (safe) => suiThresholdHarness({ distinctGuard: safe }),
    attack: [
      { ix: 'vote', args: { transceiver: 't1' } },
      { ix: 'vote', args: { transceiver: 't1' } },
      { ix: 'release', args: { amount: 100 } },
    ],
  },
];

// runNonEvmPocLab() -> { scenarios: [{chain, name, vulnerable, safe,
//   discriminating}], discriminating: n, total: n }
// A scenario discriminates only when the vulnerable twin violates an
// invariant under the attack AND the safe twin blocks it
// (not-reachable). Anything else means the model, not the guard, is
// doing the work.
function runNonEvmPocLab() {
  const scenarios = SCENARIOS.map((s) => {
    const vulnerable = runSequence(s.make(false), s.attack);
    const safe = runSequence(s.make(true), s.attack);
    // BFS control on the safe twin: no sequence up to depth 4 over the
    // attack steps reaches a violation either.
    const search = searchReachable(s.make(true), s.attack, { maxDepth: 4 });
    return {
      chain: s.chain,
      name: s.name,
      vulnerableVerdict: vulnerable.verdict,
      safeVerdict: safe.verdict,
      safeSearchFound: search.found,
      discriminating: vulnerable.verdict === 'invariant-violated'
        && safe.verdict === 'not-reachable' && search.found === false,
    };
  });
  return {
    scenarios,
    discriminating: scenarios.filter((s) => s.discriminating).length,
    total: scenarios.length,
  };
}

module.exports = { runNonEvmPocLab, SCENARIOS };
