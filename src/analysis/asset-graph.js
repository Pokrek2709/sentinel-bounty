'use strict';
// Passive asset graph + surface inventory (round 352): map WHAT a
// program consists of before hunting it — program, domains, repos,
// packages, APIs, mobile apps, extensions, contracts, docs, and
// deployments as nodes; owned / calls / imports / deploys /
// shared-auth / shared-data as edges — from passive sources only
// (the official scope page, official docs, public source, package
// and store registries, deployment registries). Second round of
// the r351-r359 hunter-methodology adoption; principles
// reimplemented, no third-party text, code, or toolchain copied.
//
// Pure functions, zero I/O, zero network, no scanner, no
// enumeration, no live target. The operator supplies nodes/edges
// read from passive/official sources; this module never fetches,
// probes, or grants authorization. An "active" source label
// (scanner, enumeration, live-probe, ...) is rejected loud — the
// graph must not launder active recon into an inventory.
//
// Fail-closed scope handling (the point of the design):
//   - out-of-scope node  -> context-only, touchAllowed false,
//     excluded from the honest denominator but listed, so a
//     shared-auth/shared-data edge into it reads as a boundary to
//     stop at, not a surface to test.
//   - unknown-scope node -> context-only until the official scope
//     page settles it; counted in the denominator as unreachable,
//     never assumed in-scope.
//   - in-scope reachability follows the r351 conditions: source
//     kinds (repo/package/extension/contract) need public/partial
//     source for the local lab; account kinds (domain/api/mobile)
//     need a legitimate account route; docs are passive-readable;
//     a deployment is passive-read-only (registry/state reads),
//     never "touched" from the lab.
//   - private duplicate/triage state is always in the denominator
//     and always unreachable (same honesty rule as r351).
// Invalid input (unknown field/kind/source, duplicate id, edge to
// a missing node, self-edge, no program node) throws — a typo
// must fail loud, not inventory as unknown.

const NODE_KIND = [
  'program', 'domain', 'repo', 'package', 'api', 'mobile',
  'extension', 'contract', 'docs', 'deployment',
];
const EDGE_KIND = [
  'owned', 'calls', 'imports', 'deploys', 'shared-auth', 'shared-data',
];
const SCOPE = ['in-scope', 'out-of-scope', 'unknown'];
const PASSIVE_SOURCE = [
  'official-scope', 'official-docs', 'public-source',
  'package-registry', 'store-listing', 'deployment-registry',
];
const ACTIVE_SOURCE = [
  'scanner', 'enumeration', 'live-probe', 'brute-force',
  'fuzzing', 'port-scan', 'active-recon',
];
const SOURCE_AVAILABILITY = ['public', 'partial', 'closed', 'unknown'];
const ACCOUNT_AVAILABILITY = [
  'free-self-serve', 'provided', 'paid-required', 'unavailable', 'unknown',
];
const SOURCE_KINDS = ['repo', 'package', 'extension', 'contract'];
const ACCOUNT_KINDS = ['domain', 'api', 'mobile'];

function fail(message) {
  throw new Error(`asset-graph: ${message}`);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkEnum(value, field, allowed) {
  if (!allowed.includes(value)) {
    fail(`${field} must be one of ${allowed.join('|')}`);
  }
  return value;
}

function checkNoUnknownFields(obj, field, allowed) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(`${field} has unknown field '${key}'`);
  }
}

function checkPassiveSource(value, field) {
  if (ACTIVE_SOURCE.includes(value)) {
    fail(`${field} '${value}' is an active source; the asset graph is passive-only`);
  }
  return checkEnum(value, field, PASSIVE_SOURCE);
}

function normalize(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input', ['name', 'conditions', 'nodes', 'edges']);
  if (typeof input.name !== 'string' || input.name.trim() === '') {
    fail('name must be a non-empty string');
  }

  const conditions = input.conditions === undefined ? {} : input.conditions;
  if (!isPlainObject(conditions)) fail('conditions must be an object');
  checkNoUnknownFields(conditions, 'conditions', [
    'sourceAvailability', 'accountAvailability', 'accountCount',
  ]);
  if (conditions.accountCount !== undefined
      && (!Number.isInteger(conditions.accountCount) || conditions.accountCount < 0)) {
    fail('conditions.accountCount must be a non-negative integer');
  }

  if (!Array.isArray(input.nodes) || input.nodes.length === 0) {
    fail('nodes must be a non-empty array');
  }
  const seen = new Set();
  const nodes = input.nodes.map((n, i) => {
    if (!isPlainObject(n)) fail(`nodes[${i}] must be an object`);
    checkNoUnknownFields(n, `nodes[${i}]`, ['id', 'kind', 'scope', 'passiveSource', 'label']);
    if (typeof n.id !== 'string' || n.id.trim() === '') {
      fail(`nodes[${i}].id must be a non-empty string`);
    }
    if (seen.has(n.id)) fail(`duplicate node id '${n.id}'`);
    seen.add(n.id);
    if (n.label !== undefined && typeof n.label !== 'string') {
      fail(`nodes[${i}].label must be a string`);
    }
    return {
      id: n.id,
      kind: checkEnum(n.kind, `nodes[${i}].kind`, NODE_KIND),
      scope: checkEnum(n.scope ?? 'unknown', `nodes[${i}].scope`, SCOPE),
      passiveSource: checkPassiveSource(n.passiveSource, `nodes[${i}].passiveSource`),
      ...(n.label !== undefined ? { label: n.label } : {}),
    };
  });
  const programs = nodes.filter((n) => n.kind === 'program');
  if (programs.length !== 1) {
    fail(`exactly one program node is required, got ${programs.length}`);
  }

  const rawEdges = input.edges === undefined ? [] : input.edges;
  if (!Array.isArray(rawEdges)) fail('edges must be an array');
  const edgeSeen = new Set();
  const edges = rawEdges.map((e, i) => {
    if (!isPlainObject(e)) fail(`edges[${i}] must be an object`);
    checkNoUnknownFields(e, `edges[${i}]`, ['from', 'to', 'kind', 'passiveSource']);
    for (const end of ['from', 'to']) {
      if (typeof e[end] !== 'string' || !seen.has(e[end])) {
        fail(`edges[${i}].${end} must name an existing node id`);
      }
    }
    if (e.from === e.to) fail(`edges[${i}] is a self-edge on '${e.from}'`);
    const kind = checkEnum(e.kind, `edges[${i}].kind`, EDGE_KIND);
    const key = `${e.from}->${e.to}:${kind}`;
    if (edgeSeen.has(key)) fail(`duplicate edge '${key}'`);
    edgeSeen.add(key);
    return {
      from: e.from,
      to: e.to,
      kind,
      passiveSource: checkPassiveSource(e.passiveSource, `edges[${i}].passiveSource`),
    };
  });

  return {
    name: input.name,
    sourceAvailability: checkEnum(
      conditions.sourceAvailability ?? 'unknown',
      'conditions.sourceAvailability', SOURCE_AVAILABILITY),
    accountAvailability: checkEnum(
      conditions.accountAvailability ?? 'unknown',
      'conditions.accountAvailability', ACCOUNT_AVAILABILITY),
    accountCount: conditions.accountCount ?? null,
    nodes,
    edges,
  };
}

function classify(node, c) {
  if (node.kind === 'program') {
    return {
      class: 'root', touchAllowed: false,
      reason: 'program root: scope/rules source, not a test surface',
    };
  }
  if (node.scope === 'out-of-scope') {
    return {
      class: 'context-only', touchAllowed: false,
      reason: 'out of scope: context only, never touched',
    };
  }
  if (node.scope === 'unknown') {
    return {
      class: 'unknown-scope', touchAllowed: false,
      reason: 'scope unknown: context only until the official scope page settles it',
    };
  }
  // in-scope from here
  if (SOURCE_KINDS.includes(node.kind)) {
    if (c.sourceAvailability === 'public') {
      return {
        class: 'reachable-local', touchAllowed: true,
        reason: 'in-scope public source: local lab clone+sweep and text review',
      };
    }
    if (c.sourceAvailability === 'partial') {
      return {
        class: 'reachable-local-partial', touchAllowed: true,
        reason: 'in-scope partial source: reachable part only, remainder unreachable',
      };
    }
    return {
      class: 'unreachable-source-closed', touchAllowed: false,
      reason: `in-scope but source ${c.sourceAvailability}: no local source surface`,
    };
  }
  if (ACCOUNT_KINDS.includes(node.kind)) {
    const hasAccount = ['free-self-serve', 'provided'].includes(c.accountAvailability)
      && (c.accountCount === null || c.accountCount >= 1);
    if (hasAccount) {
      return {
        class: 'reachable-manual', touchAllowed: true,
        reason: (c.accountCount !== null && c.accountCount >= 2)
          ? 'in-scope, two legitimate accounts: manual route incl. cross-account checks'
          : 'in-scope, legitimate account: manual own-account route (r351 hunting gates still apply)',
      };
    }
    return {
      class: 'unreachable-no-account', touchAllowed: false,
      reason: `in-scope but account route ${c.accountAvailability}: no legitimate account`,
    };
  }
  if (node.kind === 'docs') {
    return {
      class: 'reachable-passive', touchAllowed: false,
      reason: 'in-scope docs: passive reading only',
    };
  }
  // deployment
  return {
    class: 'reachable-passive', touchAllowed: false,
    reason: 'in-scope deployment: passive registry/state reads only, never touched from the lab',
  };
}

const REACHABLE = [
  'reachable-local', 'reachable-local-partial',
  'reachable-manual', 'reachable-passive',
];

function buildAssetGraph(input) {
  const c = normalize(input);
  const byId = new Map(c.nodes.map((n) => [n.id, n]));

  const nodes = c.nodes.map((n) => ({ ...n, ...classify(n, c) }));
  const classified = new Map(nodes.map((n) => [n.id, n]));

  const edges = c.edges.map((e) => {
    const from = classified.get(e.from);
    const to = classified.get(e.to);
    const boundary = from.scope !== to.scope
      && (from.scope === 'out-of-scope' || to.scope === 'out-of-scope');
    // A shared-auth/shared-data edge between two in-scope surfaces
    // is where trust crosses — a hypothesis seed for later rounds,
    // not a finding. The same edge into out-of-scope is a stop line.
    const trustBoundary = ['shared-auth', 'shared-data'].includes(e.kind)
      && from.scope === 'in-scope' && to.scope === 'in-scope';
    return { ...e, boundary, trustBoundary };
  });

  const warnings = [];
  const gaps = [];
  const connected = new Set();
  for (const e of edges) { connected.add(e.from); connected.add(e.to); }
  for (const n of nodes) {
    if (n.kind !== 'program' && !connected.has(n.id)) {
      warnings.push(`orphan node '${n.id}' (${n.kind}): no edge explains how it relates to the program`);
    }
    if (n.class === 'unknown-scope') {
      gaps.push(`verify scope of '${n.id}' (${n.kind}) on the official scope page before any contact`);
    }
    if (n.class === 'unreachable-source-closed') {
      gaps.push(`'${n.id}' (${n.kind}) in-scope but source ${c.sourceAvailability}: local audit impossible until source is public`);
    }
    if (n.class === 'unreachable-no-account') {
      gaps.push(`'${n.id}' (${n.kind}) in-scope but no legitimate account route (${c.accountAvailability})`);
    }
    if (n.kind === 'deployment' && n.scope === 'in-scope'
        && !edges.some((e) => e.kind === 'deploys' && e.to === n.id)) {
      gaps.push(`deployment '${n.id}' has no deploys edge: deployed-vs-source identity unmapped`);
    }
  }
  for (const e of edges) {
    if (e.boundary && ['shared-auth', 'shared-data', 'calls'].includes(e.kind)) {
      warnings.push(
        `boundary edge ${e.from} -${e.kind}-> ${e.to} crosses into out-of-scope: stop line, context only`);
    }
  }
  // In-scope node reachable in the graph only through an
  // out-of-scope node: its in-scope claim needs re-verification.
  for (const n of nodes) {
    if (n.scope !== 'in-scope') continue;
    const inbound = edges.filter((e) => e.to === n.id);
    if (inbound.length > 0
        && inbound.every((e) => byId.get(e.from).scope === 'out-of-scope')) {
      warnings.push(
        `in-scope node '${n.id}' is linked only from out-of-scope nodes: re-verify its scope claim`);
    }
  }

  const assets = nodes.filter((n) => n.kind !== 'program');
  const inScope = assets.filter((n) => n.scope === 'in-scope');
  const outScope = assets.filter((n) => n.scope === 'out-of-scope');
  const unknownScope = assets.filter((n) => n.scope === 'unknown');
  const reachable = assets.filter((n) => REACHABLE.includes(n.class));
  const unreachableInScope = inScope.filter((n) => !REACHABLE.includes(n.class));

  const byKind = {};
  const byClass = {};
  for (const n of assets) {
    byKind[n.kind] = (byKind[n.kind] || 0) + 1;
    byClass[n.class] = (byClass[n.class] || 0) + 1;
  }

  // Honest denominator: in-scope + unknown-scope assets plus the
  // always-unreachable private-duplicates group. Out-of-scope
  // context is listed but never inflates or deflates coverage.
  const denominator = {
    totalNodes: nodes.length,
    assets: assets.length,
    inScope: inScope.length,
    outOfScopeContextOnly: outScope.length,
    unknownScope: unknownScope.length,
    reachable: reachable.length,
    unreachableInScope: unreachableInScope.length,
    contextOnly: assets.filter((n) => n.class === 'context-only').length,
    privateDuplicates: {
      id: 'private-duplicates', status: 'unreachable',
      reason: 'private duplicate/triage status cannot be checked before submit',
    },
    honestTotal: inScope.length + unknownScope.length + 1,
    honestReachable: reachable.length,
    honestUnreachable: unreachableInScope.length + unknownScope.length + 1,
  };

  return {
    name: c.name,
    conditions: {
      sourceAvailability: c.sourceAvailability,
      accountAvailability: c.accountAvailability,
      accountCount: c.accountCount,
    },
    nodes,
    edges,
    inventory: {
      byKind,
      byClass,
      reachableIds: reachable.map((n) => n.id),
      unreachableIds: [...unreachableInScope, ...unknownScope].map((n) => n.id),
      contextOnlyIds: outScope.map((n) => n.id),
      trustBoundaryEdges: edges.filter((e) => e.trustBoundary)
        .map((e) => `${e.from} -${e.kind}-> ${e.to}`),
      boundaryEdges: edges.filter((e) => e.boundary)
        .map((e) => `${e.from} -${e.kind}-> ${e.to}`),
    },
    denominator,
    warnings,
    gaps,
  };
}

module.exports = { buildAssetGraph };
