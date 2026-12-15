'use strict';
// Solana/Anchor logic harness (round 238) — the lightest PoC path that
// actually runs in this VM (no cargo/anchor/solana toolchain; measured
// in docs/deployed-source-solana-harness-r238.md).
//
// HONEST LIMIT: this is a pinned state-machine model of an instruction
// sequence, NOT an on-chain PoC. It proves reachability / invariant
// claims about the MODEL, whose guards and transitions must each be
// pinned to source file:line by the author. It cannot prove account
// validation, CPI behaviour, signer checks, or anything the model
// omits. A finding still needs a real Anchor/Foundry PoC before any
// submit that requires one; this harness decides whether building
// that PoC is worthwhile and kills unreachable scenarios early
// (the r234/r235 vault-emission case is the worked example).
//
// Model definition:
//   defineHarness({
//     name,
//     initialState: {...} | () => ({...}),   // JSON-serialisable
//     instructions: {
//       ixName: {
//         pin: 'path/file.rs:123-130',       // REQUIRED source pin
//         guard(state, args) -> true | 'reason it reverts/blocks',
//         apply(state, args) -> mutates the cloned state
//       }
//     },
//     invariants: [{ name, check(state) -> true | 'violation detail' }]
//   })

function clone(state) { return JSON.parse(JSON.stringify(state)); }

function defineHarness(def) {
  if (!def || typeof def !== 'object') throw new Error('harness definition required');
  if (!def.instructions || Object.keys(def.instructions).length === 0) {
    throw new Error('harness needs at least one instruction');
  }
  for (const [name, ix] of Object.entries(def.instructions)) {
    if (!ix.pin || !/:\d+/.test(ix.pin)) {
      throw new Error(`instruction ${name} has no source pin (file:line required)`);
    }
    if (typeof ix.apply !== 'function') throw new Error(`instruction ${name} has no apply()`);
  }
  return {
    name: def.name || 'unnamed',
    initialState: def.initialState,
    instructions: def.instructions,
    invariants: def.invariants || [],
  };
}

function initial(harness) {
  return clone(typeof harness.initialState === 'function'
    ? harness.initialState() : harness.initialState);
}

function checkInvariants(harness, state) {
  return harness.invariants.map((inv) => {
    const r = inv.check(clone(state));
    return { name: inv.name, ok: r === true, detail: r === true ? null : String(r) };
  });
}

// runSequence(harness, [{ix, args?, label?}]) ->
//   { verdict: 'reachable' | 'not-reachable' | 'invariant-violated',
//     steps: [{ix, pin, status: 'ok'|'blocked', reason}],
//     invariantResults (at final/blocked state), finalState }
// A blocked guard stops the sequence: on-chain that instruction
// reverts, so later steps in THIS sequence never execute.
function runSequence(harness, steps) {
  const state = initial(harness);
  const trace = [];
  for (const step of steps) {
    const ix = harness.instructions[step.ix];
    if (!ix) throw new Error(`unknown instruction: ${step.ix}`);
    const guard = ix.guard ? ix.guard(clone(state), step.args || {}) : true;
    if (guard !== true) {
      trace.push({ ix: step.ix, pin: ix.pin, status: 'blocked', reason: String(guard) });
      return {
        verdict: 'not-reachable', steps: trace,
        invariantResults: checkInvariants(harness, state), finalState: state,
      };
    }
    ix.apply(state, step.args || {});
    trace.push({ ix: step.ix, pin: ix.pin, status: 'ok', reason: null });
    const bad = checkInvariants(harness, state).filter((r) => !r.ok);
    if (bad.length > 0) {
      return {
        verdict: 'invariant-violated', steps: trace,
        invariantResults: checkInvariants(harness, state), finalState: state,
      };
    }
  }
  return {
    verdict: 'reachable', steps: trace,
    invariantResults: checkInvariants(harness, state), finalState: state,
  };
}

// searchReachable(harness, candidateSteps, {maxDepth, isBad}) — BFS
// over instruction sequences (state-deduped) looking for a state where
// isBad(state) or an invariant fails. Exhausting the bounded space
// with no hit is evidence the scenario is not reachable IN THE MODEL
// within maxDepth; finding one returns the shortest witness sequence.
// The counterfactual control matters: rerun with the guard under test
// removed — if the search still finds nothing, the model, not the
// guard, is doing the work and the negative result is worthless.
function searchReachable(harness, candidateSteps, options = {}) {
  const maxDepth = options.maxDepth || 6;
  const isBad = options.isBad || (() => false);
  const start = initial(harness);
  const seen = new Set([JSON.stringify(start)]);
  let frontier = [{ state: start, path: [] }];
  let explored = 0;
  for (let depth = 0; depth <= maxDepth; depth += 1) {
    const next = [];
    for (const node of frontier) {
      explored += 1;
      const badInv = checkInvariants(harness, node.state).filter((r) => !r.ok);
      if (isBad(clone(node.state)) || badInv.length > 0) {
        return {
          found: true, witness: node.path, finalState: node.state,
          invariantResults: checkInvariants(harness, node.state),
          explored, maxDepth,
        };
      }
      if (depth === maxDepth) continue;
      for (const step of candidateSteps) {
        const ix = harness.instructions[step.ix];
        if (!ix) throw new Error(`unknown instruction: ${step.ix}`);
        const guard = ix.guard ? ix.guard(clone(node.state), step.args || {}) : true;
        if (guard !== true) continue; // reverts on-chain: no successor
        const state = clone(node.state);
        ix.apply(state, step.args || {});
        const key = JSON.stringify(state);
        if (seen.has(key)) continue;
        seen.add(key);
        next.push({ state, path: [...node.path, step] });
      }
    }
    frontier = next;
    if (frontier.length === 0) break;
  }
  return { found: false, witness: null, explored, maxDepth };
}

module.exports = { defineHarness, runSequence, searchReachable, checkInvariants };
