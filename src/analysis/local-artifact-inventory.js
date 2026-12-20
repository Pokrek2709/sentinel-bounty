'use strict';
// Local directory artifact inventory (round 361): the r360
// Mattermost field test proved the r356 miner only mined artifacts
// the operator hand-supplied — 4 items from a sample, while the
// clone held 4,518 webapp TS/TSX files it never inventoried. This
// module walks a local directory the operator already holds (a
// pinned clone in the lab), turns every in-bounds source file into
// a pinned artifact (pin ref = <pinRef>:<relpath>, sha256 of the
// exact content), and feeds them to the r356 miner. It reads local
// files only: no network, no crawling, no scanner, no live target,
// and target code is read as text, never executed.
//
// Fail-closed bounds: file count and total bytes throw when
// exceeded (never silent truncation); a single oversized, binary,
// empty, or symlinked file is skipped, named, and counted
// unreachable in the denominator — skipped surface is unproven
// surface, not clean surface. Traversal order is sorted, so two
// runs over the same tree produce byte-identical output. Secret-
// like values inherit the miner's redaction (hash only).

const fs = require('node:fs');
const path = require('node:path');
const {
  buildBundleArtifactMining, sha256Hex,
} = require('./bundle-artifact-miner');

const EXTENSION_KINDS = Object.freeze({
  '.ts': 'source-file', '.tsx': 'source-file',
  '.js': 'source-file', '.jsx': 'source-file',
  '.mjs': 'source-file', '.cjs': 'source-file',
  '.html': 'html', '.htm': 'html',
  '.json': 'json-config',
  '.graphql': 'graphql-schema', '.gql': 'graphql-schema',
});
const DEFAULT_EXCLUDE_DIRS = Object.freeze([
  '.git', 'node_modules', 'dist', 'build', 'vendor', '.next',
  'coverage',
]);
const DEFAULTS = Object.freeze({
  maxFiles: 10000,
  maxFileBytes: 1000000,
  maxTotalBytes: 64 * 1024 * 1024,
  maxSkippedListed: 100,
});

function fail(message) {
  throw new Error(`local-artifact-inventory: ${message}`);
}
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function positiveInt(value, field, fallback) {
  const v = value === undefined ? fallback : value;
  if (!Number.isInteger(v) || v <= 0) {
    fail(`${field} must be a positive integer`);
  }
  return v;
}
function isTestFile(rel) {
  return /(?:^|\/)(?:__tests__|__mocks__)\//.test(rel)
    || /\.(?:test|spec)\.[tj]sx?$/.test(rel);
}

function inventoryLocalDirectory(options) {
  if (!isPlainObject(options)) fail('options must be an object');
  const allowed = [
    'root', 'pinRef', 'scope', 'target', 'extensions',
    'excludeDirs', 'excludeTests', 'maxFiles', 'maxFileBytes',
    'maxTotalBytes',
  ];
  for (const key of Object.keys(options)) {
    if (!allowed.includes(key)) {
      fail(`options has unknown field '${key}'`);
    }
  }
  if (typeof options.root !== 'string' || options.root.trim() === '') {
    fail('options.root must be a non-empty string');
  }
  if (typeof options.pinRef !== 'string'
      || options.pinRef.trim() === '') {
    fail('options.pinRef is required (commit/tag the tree is pinned '
      + 'at); unpinned directory surface is not evidence');
  }
  const scope = options.scope === undefined ? 'unknown' : options.scope;
  if (!['in', 'unknown', 'out'].includes(scope)) {
    fail('options.scope must be one of in|unknown|out');
  }
  const maxFiles = positiveInt(options.maxFiles, 'options.maxFiles',
    DEFAULTS.maxFiles);
  const maxFileBytes = positiveInt(options.maxFileBytes,
    'options.maxFileBytes', DEFAULTS.maxFileBytes);
  const maxTotalBytes = positiveInt(options.maxTotalBytes,
    'options.maxTotalBytes', DEFAULTS.maxTotalBytes);
  const excludeTests = options.excludeTests === true;
  const excludeDirs = new Set(options.excludeDirs === undefined
    ? DEFAULT_EXCLUDE_DIRS : options.excludeDirs);
  let extensions = EXTENSION_KINDS;
  if (options.extensions !== undefined) {
    if (!Array.isArray(options.extensions)
        || options.extensions.length === 0) {
      fail('options.extensions must be a non-empty array');
    }
    extensions = {};
    for (const ext of options.extensions) {
      const e = String(ext).toLowerCase();
      const withDot = e.startsWith('.') ? e : `.${e}`;
      if (!(withDot in EXTENSION_KINDS)) {
        fail(`options.extensions: unsupported extension '${ext}'`);
      }
      extensions[withDot] = EXTENSION_KINDS[withDot];
    }
  }

  const root = path.resolve(options.root);
  let rootStat;
  try {
    rootStat = fs.lstatSync(root);
  } catch {
    fail(`options.root does not exist: ${options.root}`);
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    fail('options.root must be a real directory, not a symlink/file');
  }

  const skipped = [];
  const files = []; // {rel, abs, kind}
  let filesSeen = 0;
  const walk = (dir, relPrefix) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        // Never follow: a link can point outside the pinned tree.
        filesSeen += 1;
        skipped.push({ path: rel, reason: 'symlink-not-followed' });
        continue;
      }
      if (entry.isDirectory()) {
        if (excludeDirs.has(entry.name)) {
          skipped.push({ path: `${rel}/`, reason: 'excluded-dir' });
          continue;
        }
        walk(abs, rel);
        continue;
      }
      if (!entry.isFile()) continue;
      filesSeen += 1;
      const kind = extensions[path.extname(entry.name).toLowerCase()];
      if (!kind) {
        skipped.push({ path: rel, reason: 'unsupported-extension' });
        continue;
      }
      if (excludeTests && isTestFile(rel)) {
        skipped.push({ path: rel, reason: 'test-file-excluded' });
        continue;
      }
      files.push({ rel, abs, kind });
    }
  };
  walk(root, '');
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  skipped.sort((a, b) => a.path.localeCompare(b.path)
    || a.reason.localeCompare(b.reason));

  if (files.length > maxFiles) {
    fail(`${files.length} in-bounds files exceed maxFiles `
      + `${maxFiles}; narrow the root or raise the bound explicitly `
      + '(no silent truncation)');
  }

  const artifacts = [];
  let totalBytes = 0;
  for (const file of files) {
    const stat = fs.lstatSync(file.abs);
    if (stat.size > maxFileBytes) {
      skipped.push({
        path: file.rel,
        reason: `oversized-${stat.size}-bytes-over-${maxFileBytes}`,
      });
      continue;
    }
    const buffer = fs.readFileSync(file.abs);
    if (buffer.includes(0)) {
      skipped.push({ path: file.rel, reason: 'binary-nul-bytes' });
      continue;
    }
    const content = buffer.toString('utf8');
    if (content.trim() === '') {
      skipped.push({ path: file.rel, reason: 'empty-file' });
      continue;
    }
    totalBytes += buffer.length;
    if (totalBytes > maxTotalBytes) {
      fail(`total mined bytes exceed maxTotalBytes ${maxTotalBytes} `
        + `at ${file.rel}; narrow the root or raise the bound `
        + 'explicitly (no silent truncation)');
    }
    artifacts.push({
      id: file.rel,
      kind: file.kind,
      pin: {
        ref: `${options.pinRef}:${file.rel}`,
        sha256: sha256Hex(content),
      },
      content,
      scope,
      source: 'operator-supplied-local',
    });
  }
  skipped.sort((a, b) => a.path.localeCompare(b.path)
    || a.reason.localeCompare(b.reason));
  if (artifacts.length === 0) {
    fail('no minable files under root within bounds; refusing to '
      + 'report an empty inventory as clean');
  }

  const expectedKinds = [...new Set(Object.values(extensions))].sort();
  const mining = buildBundleArtifactMining({
    target: options.target,
    artifacts,
    expectedArtifactKinds: expectedKinds,
  });

  // Skipped minable files are unproven surface: they widen the
  // honest denominator exactly like missing artifact kinds do.
  // Unsupported extensions and excluded dirs (node_modules, .git)
  // are listed for transparency but are not program surface this
  // inventory claimed to cover, so they stay out of the total.
  const denominatorSkipped = skipped.filter(
    (x) => x.reason !== 'unsupported-extension'
      && x.reason !== 'excluded-dir').length;
  const denominator = {
    ...mining.denominator,
    filesSeen,
    filesMined: artifacts.length,
    filesSkipped: skipped.length,
    filesSkippedInDenominator: denominatorSkipped,
    bytesMined: totalBytes,
    honestTotal: mining.denominator.honestTotal + denominatorSkipped,
  };
  denominator.honestUnprovenOrUnreachable =
    denominator.honestTotal - denominator.honestSettled;

  return {
    ...mining,
    inventory: {
      root: options.root,
      pinRef: options.pinRef,
      scope,
      excludeTests,
      bounds: { maxFiles, maxFileBytes, maxTotalBytes },
      filesSeen,
      filesMined: artifacts.length,
      filesSkipped: skipped.length,
      bytesMined: totalBytes,
      skippedListed: Math.min(skipped.length,
        DEFAULTS.maxSkippedListed),
      skipped: skipped.slice(0, DEFAULTS.maxSkippedListed),
    },
    denominator,
    summary: {
      ...mining.summary,
      filesSeen,
      filesMined: artifacts.length,
      filesSkipped: skipped.length,
    },
  };
}

module.exports = {
  inventoryLocalDirectory, EXTENSION_KINDS, DEFAULTS,
};
