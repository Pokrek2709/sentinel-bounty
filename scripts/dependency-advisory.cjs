'use strict';
require('./freeze-gate.cjs').freezeGate('dependency-advisory.cjs'); // r324 emergency-stop freeze

// Dependency-advisory reachability CLI (round 227).
// Method doc: docs/dependency-advisory-v1.md.
//
// Offline by default: dependencies from a held manifest or JSON list,
// advisory records from a held file, source from held paths. Output
// is candidates for manual review, never findings.
//
// --live is the single network step and is explicit opt-in per run:
// unauthenticated GET to the public GitHub Advisory Database
// (api.github.com/advisories), one request per dependency, sending
// only ecosystem + public package name + version. No credentials, no
// user code, no secrets. Sequential with a pause between requests,
// capped dependency count, and it stops immediately on 429 or a
// rate-limit 403 instead of retrying. A live run still needs the
// operator's authorization for the round; this flag is how that
// authorization is expressed at run time, there is no default-on.
//
// Usage:
//   node scripts/dependency-advisory.cjs --manifest <package.json|
//     requirements.txt|go.mod> [--advisories <file.json>] [--live]
//     [--only <name,name>] [--json] [source-path...]
//   node scripts/dependency-advisory.cjs --deps <deps.json> ...
// deps.json: [{name, version, ecosystem, direct?}] or
//            {dependencies: [...]}
// advisories file: OSV records, GitHub records, OSV {vulns:[...]},
//            or unified fixture records (see the library).

const fs = require('node:fs');
const path = require('node:path');

const {
  assessDependencies,
  buildGithubAdvisoryUrl,
  formatResults,
  normalizeAdvisories,
  parseGoMod,
  parsePackageJson,
  parseRequirementsTxt,
  validateDependency,
} = require('../src/analysis/dependency-advisory');

const EXTENSIONS = new Set([
  '.sol', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.php', '.py', '.go',
  '.rb', '.rs',
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 2000;
const MAX_LIVE_DEPS = 25;
const LIVE_PAUSE_MS = 350;
const LIVE_TIMEOUT_MS = 15000;

function usageError(message) {
  console.error(`dependency-advisory: ${message}`);
  console.error('usage: node scripts/dependency-advisory.cjs '
    + '(--manifest <file> | --deps <file.json>) '
    + '[--advisories <file.json>] [--live] [--only <a,b>] [--json] '
    + '[source-path...]');
  process.exit(2);
}

function parseArgs(argv) {
  const opts = { paths: [], json: false, live: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const take = () => {
      i += 1;
      if (i >= argv.length) usageError(`${arg} needs a value`);
      return argv[i];
    };
    if (arg === '--manifest') opts.manifest = take();
    else if (arg === '--deps') opts.deps = take();
    else if (arg === '--advisories') opts.advisories = take();
    else if (arg === '--only') opts.only = take().split(',').map((s) => s.trim());
    else if (arg === '--live') opts.live = true;
    else if (arg === '--json') opts.json = true;
    else if (arg.startsWith('--')) usageError(`unknown option ${arg}`);
    else opts.paths.push(arg);
  }
  return opts;
}

function refuseUrl(target, what) {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
    usageError(`refusing non-local ${what}: ${target}`);
  }
}

function loadDependencies(opts) {
  let deps;
  if (opts.deps) {
    refuseUrl(opts.deps, 'deps path');
    const parsed = JSON.parse(fs.readFileSync(opts.deps, 'utf8'));
    deps = Array.isArray(parsed) ? parsed : parsed.dependencies;
    if (!Array.isArray(deps)) usageError('deps file must be an array');
  } else if (opts.manifest) {
    refuseUrl(opts.manifest, 'manifest path');
    const text = fs.readFileSync(opts.manifest, 'utf8');
    const base = path.basename(opts.manifest);
    if (base === 'package.json') deps = parsePackageJson(text);
    else if (base === 'go.mod') deps = parseGoMod(text);
    else if (/requirements.*\.txt$/.test(base)) deps = parseRequirementsTxt(text);
    else usageError(`unsupported manifest: ${base} `
      + '(package.json, requirements*.txt, go.mod)');
  } else {
    usageError('one of --manifest or --deps is required');
  }
  const unpinned = deps.filter((dep) => dep.unpinned);
  for (const dep of unpinned) {
    console.error(`dependency-advisory: skipping unpinned ${dep.name} `
      + `(${dep.version}) — resolve the lockfile version first`);
  }
  deps = deps.filter((dep) => !dep.unpinned);
  if (opts.only) {
    deps = deps.filter((dep) => opts.only.includes(dep.name));
  }
  return deps.map((dep) => validateDependency(dep));
}

function collectSource(paths) {
  const files = [];
  const visit = (target) => {
    refuseUrl(target, 'source path');
    const stat = fs.statSync(target);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        visit(path.join(target, entry.name));
      }
    } else if (EXTENSIONS.has(path.extname(target).toLowerCase())
        && stat.size <= MAX_FILE_BYTES) {
      files.push(target);
    }
  };
  for (const target of paths) visit(target);
  if (files.length > MAX_FILES) {
    usageError(`too many source files (${files.length} > ${MAX_FILES})`);
  }
  return files.map((file) => ({ path: file, text: fs.readFileSync(file, 'utf8') }));
}

const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

// One unauthenticated GET per dependency. Stops the whole live pass
// on 429 / rate-limit 403 (hard stop, no retry, no lower-rate
// workaround); other HTTP errors are reported per dependency and
// that dependency is assessed with no live records, stated as such.
async function fetchLiveAdvisories(deps, fetchImpl = fetch) {
  if (deps.length > MAX_LIVE_DEPS) {
    usageError(`--live is capped at ${MAX_LIVE_DEPS} dependencies per run `
      + `(got ${deps.length}); narrow with --only`);
  }
  const records = [];
  const failures = [];
  for (const [index, dep] of deps.entries()) {
    if (index > 0) await sleep(LIVE_PAUSE_MS);
    const url = buildGithubAdvisoryUrl(dep);
    let response;
    try {
      response = await fetchImpl(url, {
        method: 'GET',
        headers: {
          accept: 'application/vnd.github+json',
          'user-agent': 'sentinel-bounty-dependency-advisory',
        },
        signal: AbortSignal.timeout(LIVE_TIMEOUT_MS),
      });
    } catch (error) {
      failures.push({ dep, error: String(error && error.message || error) });
      continue;
    }
    if (response.status === 429
        || (response.status === 403
          && response.headers.get('x-ratelimit-remaining') === '0')) {
      console.error('dependency-advisory: advisory database rate limit '
        + `hit (HTTP ${response.status}) — stopping the live pass, `
        + 'no retry');
      failures.push({ dep, error: `rate-limited HTTP ${response.status}` });
      break;
    }
    if (!response.ok) {
      failures.push({ dep, error: `HTTP ${response.status}` });
      continue;
    }
    const body = await response.json();
    if (Array.isArray(body)) records.push(...body);
  }
  return { records, failures };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const deps = loadDependencies(opts);
  if (deps.length === 0) usageError('no pinned dependencies to assess');
  let advisories = [];
  if (opts.advisories) {
    refuseUrl(opts.advisories, 'advisories path');
    advisories = normalizeAdvisories(
      JSON.parse(fs.readFileSync(opts.advisories, 'utf8')));
  }
  let liveFailures = [];
  if (opts.live) {
    const live = await fetchLiveAdvisories(deps);
    advisories = advisories.concat(normalizeAdvisories(live.records));
    liveFailures = live.failures;
    for (const failure of liveFailures) {
      console.error('dependency-advisory: live query failed for '
        + `${failure.dep.ecosystem}:${failure.dep.name}@`
        + `${failure.dep.version}: ${failure.error} `
        + '(assessed without live records for it)');
    }
  }
  const sourceFiles = collectSource(opts.paths);
  const results = assessDependencies(deps, advisories, sourceFiles);
  if (opts.json) {
    console.log(JSON.stringify({
      dependenciesChecked: deps.length,
      advisoryRecords: advisories.length,
      sourceFiles: sourceFiles.length,
      live: opts.live,
      liveFailures: liveFailures.map((f) => ({
        name: f.dep.name, version: f.dep.version, error: f.error,
      })),
      results,
    }, null, 2));
  } else {
    console.log(`dependencies: ${deps.length}, advisory records: `
      + `${advisories.length}, source files: ${sourceFiles.length}`
      + (opts.live ? ', live GET pass done' : ', offline'));
    console.log(formatResults(results));
  }
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`dependency-advisory: ${error.message}`);
    process.exit(1);
  });
}

module.exports = { fetchLiveAdvisories, parseArgs, MAX_LIVE_DEPS };
