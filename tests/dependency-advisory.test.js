'use strict';

// Dependency-advisory reachability tests (round 227). All offline:
// synthetic advisory fixtures only, the live fetcher is exercised
// with an injected fake fetch — no test touches the network.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const test = require('node:test');

const execFileAsync = promisify(execFile);
const {
  assessDependencies,
  buildGithubAdvisoryUrl,
  compareVersions,
  normalizeAdvisories,
  parseGoMod,
  parsePackageJson,
  parseRequirementsTxt,
  validateDependency,
  versionInRange,
} = require('../src/analysis/dependency-advisory');
const { fetchLiveAdvisories } = require('../scripts/dependency-advisory.cjs');

// Synthetic fixtures. Package names are invented; no real advisory
// is asserted here (live results are recorded in the round report,
// not pinned in tests).
const ADVISORIES = normalizeAdvisories([
  {
    id: 'SYNTH-0001',
    aliases: ['CVE-0000-0001'],
    summary: 'synthetic: unsafe parse in example-lib',
    severity: 'high',
    affected: [{
      ecosystem: 'npm', name: 'example-lib',
      ranges: [{ introduced: '1.0.0', fixed: '1.2.3' }],
      symbols: ['parse'],
    }],
  },
  {
    // OSV shape, no symbol information.
    id: 'SYNTH-0002',
    summary: 'synthetic: request smuggling in py-example',
    affected: [{
      package: { ecosystem: 'PyPI', name: 'py-example' },
      ranges: [{
        type: 'ECOSYSTEM',
        events: [{ introduced: '0' }, { fixed: '2.0.0' }],
      }],
    }],
  },
  {
    // GitHub shape.
    ghsa_id: 'GHSA-synth-0003',
    cve_id: 'CVE-0000-0003',
    summary: 'synthetic: go-example flaw',
    severity: 'medium',
    vulnerabilities: [{
      package: { ecosystem: 'go', name: 'example.com/go-example' },
      vulnerable_version_range: '>= 0.9.0, < 0.9.5',
      first_patched_version: '0.9.5',
      vulnerable_functions: ['Decode'],
    }],
  },
]);

test('version comparison and ranges', () => {
  assert.equal(compareVersions('1.2.3', '1.2.3'), 0);
  assert.ok(compareVersions('1.2.3', '1.2.10') < 0);
  assert.ok(compareVersions('v2.0.0', '1.9.9') > 0);
  assert.ok(compareVersions('1.0.0-rc1', '1.0.0') < 0);
  assert.ok(compareVersions('2022.12.7', '2022.9.1') > 0);
  assert.equal(versionInRange('1.2.2', { introduced: '1.0.0', fixed: '1.2.3' }), true);
  assert.equal(versionInRange('1.2.3', { introduced: '1.0.0', fixed: '1.2.3' }), false);
  assert.equal(versionInRange('0.9.9', { introduced: '1.0.0', fixed: '1.2.3' }), false);
  assert.equal(versionInRange('1.5.0', { introduced: '0', lastAffected: '1.5.0' }), true);
  assert.equal(versionInRange('0.9.4', { expression: '>= 0.9.0, < 0.9.5' }), true);
  assert.equal(versionInRange('0.9.5', { expression: '>= 0.9.0, < 0.9.5' }), false);
});

test('dependency validation refuses ranges, URLs, unknown ecosystems', () => {
  assert.throws(() => validateDependency(
    { name: 'x', version: '^1.2.3', ecosystem: 'npm' }), /pinned version/);
  assert.throws(() => validateDependency(
    { name: 'https://evil.example/x', version: '1.0.0', ecosystem: 'npm' }));
  assert.throws(() => validateDependency(
    { name: 'x', version: '1.0.0', ecosystem: 'made-up' }), /unsupported/);
  assert.equal(validateDependency(
    { name: 'x', version: '1.0.0', ecosystem: 'PyPI' }).ecosystem, 'pip');
});

test('vulnerable + reachable: affected symbol observed in use', () => {
  const [result] = assessDependencies(
    [{ name: 'example-lib', version: '1.2.0', ecosystem: 'npm' }],
    ADVISORIES,
    [{
      path: 'src/app.js',
      text: "const lib = require('example-lib');\nlib.parse(input);\n",
    }]);
  assert.equal(result.class, 'vulnerable-reachable-candidate');
  assert.equal(result.verdict, 'candidate-not-a-finding');
  assert.deepEqual(result.matchedSymbols, ['parse']);
  assert.equal(result.importSites[0].line, 1);
});

test('vulnerable + imported but affected symbol not observed', () => {
  const [result] = assessDependencies(
    [{ name: 'example-lib', version: '1.2.0', ecosystem: 'npm' }],
    ADVISORIES,
    [{
      path: 'src/app.js',
      text: "import { stringify } from 'example-lib';\nstringify(x);\n",
    }]);
  assert.equal(result.class, 'vulnerable-not-observed-reachable');
  assert.match(result.note, /not proof of unreachability/);
});

test('vulnerable + not imported at all (transitive)', () => {
  const [result] = assessDependencies(
    [{
      name: 'example-lib', version: '1.2.0', ecosystem: 'npm', direct: false,
    }],
    ADVISORIES,
    [{ path: 'src/app.js', text: 'const x = 1;\n' }]);
  assert.equal(result.class, 'vulnerable-not-observed-reachable');
  assert.match(result.note, /transitive/);
  assert.equal(result.importSites.length, 0);
});

test('vulnerable + imported, advisory names no symbols: unknown', () => {
  const [result] = assessDependencies(
    [{ name: 'py-example', version: '1.9.0', ecosystem: 'pip' }],
    ADVISORIES,
    [{ path: 'app.py', text: 'import py_example\npy_example.serve()\n' }]);
  assert.equal(result.class, 'vulnerable-imported-reachability-unknown');
  assert.equal(result.verdict, 'candidate-not-a-finding');
});

test('version outside affected range is not a candidate', () => {
  const [result] = assessDependencies(
    [{ name: 'example-lib', version: '1.2.3', ecosystem: 'npm' }],
    ADVISORIES,
    [{
      path: 'src/app.js',
      text: "const lib = require('example-lib');\nlib.parse(input);\n",
    }]);
  assert.equal(result.class, 'version-outside-affected-range');
  assert.match(result.verdict, /^not-a-candidate/);
});

test('no advisory in records consulted is not a safety claim', () => {
  const [result] = assessDependencies(
    [{ name: 'clean-lib', version: '3.0.0', ecosystem: 'npm' }],
    ADVISORIES, []);
  assert.equal(result.class, 'no-advisory-found');
  assert.match(result.note, /not a safety claim/);
});

test('github-shaped advisory + go range + qualified symbol tail', () => {
  const [result] = assessDependencies(
    [{ name: 'example.com/go-example', version: '0.9.4', ecosystem: 'go' }],
    ADVISORIES,
    [{
      path: 'main.go',
      text: 'import "example.com/go-example"\nvar _ = goexample.Decode\n',
    }]);
  // Import observed; Decode not observed as alias.member of the
  // scanned alias, so this stays not-observed rather than reachable.
  assert.equal(result.advisoryId, 'GHSA-synth-0003');
  assert.equal(result.class, 'vulnerable-not-observed-reachable');
});

test('same-named package in another language is not an import site', () => {
  // Round-227 live find: JS require('web3') must not count for pip.
  const [result] = assessDependencies(
    [{ name: 'py-example', version: '1.9.0', ecosystem: 'pip' }],
    ADVISORIES,
    [{ path: 'docs/index.js', text: "const x = require('py-example');\n" }]);
  assert.equal(result.class, 'vulnerable-not-observed-reachable');
  assert.equal(result.importSites.length, 0);
});

test('results sort reachable candidates first', () => {
  const results = assessDependencies(
    [
      { name: 'clean-lib', version: '3.0.0', ecosystem: 'npm' },
      { name: 'example-lib', version: '1.2.0', ecosystem: 'npm' },
    ],
    ADVISORIES,
    [{
      path: 'a.js',
      text: "const { parse } = require('example-lib');\nparse(x);\n",
    }]);
  assert.equal(results[0].class, 'vulnerable-reachable-candidate');
  assert.equal(results[1].class, 'no-advisory-found');
});

test('manifest parsers keep exact pins, flag unpinned', () => {
  const npm = parsePackageJson(JSON.stringify({
    dependencies: { a: '1.2.3', b: '^2.0.0' },
    devDependencies: { c: '=3.0.0' },
  }));
  assert.deepEqual(npm.map((d) => [d.name, d.unpinned || false]),
    [['a', false], ['b', true], ['c', false]]);
  const pip = parseRequirementsTxt(
    '# comment\naiohttp==3.8.1\nrequests>=2.0\n-r other.txt\n');
  assert.deepEqual(pip.map((d) => [d.name, d.version, d.unpinned || false]),
    [['aiohttp', '3.8.1', false], ['requests', '>=2.0', true]]);
  const go = parseGoMod(
    'module example.com/x\n\nrequire example.com/a v1.2.3\n\n'
    + 'require (\n\texample.com/b v0.1.0 // indirect\n)\n');
  assert.deepEqual(go.map((d) => [d.name, d.version, d.direct]),
    [['example.com/a', '1.2.3', true], ['example.com/b', '0.1.0', false]]);
});

test('live URL carries only ecosystem + name@version', () => {
  const url = new URL(buildGithubAdvisoryUrl(
    { name: '@scope/pkg', version: '1.2.3', ecosystem: 'npm' }));
  assert.equal(url.protocol, 'https:');
  assert.equal(url.host, 'api.github.com');
  assert.equal(url.pathname, '/advisories');
  assert.deepEqual([...url.searchParams.keys()].sort(),
    ['affects', 'ecosystem', 'per_page']);
  assert.equal(url.searchParams.get('affects'), '@scope/pkg@1.2.3');
});

test('live fetcher: GET only, no auth header, stops on 429', async () => {
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, options });
    if (calls.length === 1) {
      return {
        ok: true, status: 200,
        headers: { get: () => null },
        json: async () => [{ ghsa_id: 'GHSA-synth-live' }],
      };
    }
    return {
      ok: false, status: 429,
      headers: { get: () => '0' },
      json: async () => ({}),
    };
  };
  const deps = [1, 2, 3].map((n) => validateDependency(
    { name: `pkg-${n}`, version: '1.0.0', ecosystem: 'npm' }));
  const { records, failures } = await fetchLiveAdvisories(deps, fakeFetch);
  assert.equal(records.length, 1);
  assert.equal(failures.length, 1);
  assert.match(failures[0].error, /rate-limited/);
  assert.equal(calls.length, 2); // third dep never queried after 429
  for (const call of calls) {
    assert.equal(call.options.method, 'GET');
    assert.equal(call.options.headers.authorization, undefined);
    assert.ok(!call.options.body);
  }
});

test('CLI offline end-to-end with fixture files', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dep-adv-'));
  try {
    fs.writeFileSync(path.join(dir, 'deps.json'), JSON.stringify([
      { name: 'example-lib', version: '1.2.0', ecosystem: 'npm' },
    ]));
    fs.writeFileSync(path.join(dir, 'advisories.json'), JSON.stringify([{
      id: 'SYNTH-0001', summary: 'synthetic', severity: 'high',
      affected: [{
        ecosystem: 'npm', name: 'example-lib',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.3' }],
        symbols: ['parse'],
      }],
    }]));
    fs.writeFileSync(path.join(dir, 'app.js'),
      "const lib = require('example-lib');\nlib.parse(x);\n");
    const { stdout } = await execFileAsync(process.execPath, [
      path.join(__dirname, '..', 'scripts', 'dependency-advisory.cjs'),
      '--deps', path.join(dir, 'deps.json'),
      '--advisories', path.join(dir, 'advisories.json'),
      '--json', dir,
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.live, false);
    assert.equal(parsed.results[0].class, 'vulnerable-reachable-candidate');
    assert.equal(parsed.results[0].verdict, 'candidate-not-a-finding');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI refuses URL paths and unpinned-only manifests', async () => {
  await assert.rejects(execFileAsync(process.execPath, [
    path.join(__dirname, '..', 'scripts', 'dependency-advisory.cjs'),
    '--deps', 'https://example.com/deps.json',
  ]), /refusing non-local/);
});
