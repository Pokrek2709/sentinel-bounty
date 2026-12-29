// Windows CI log archiver tests (round 99).
//
// The archiver turns the round 91-92 hand procedure (download a run's
// logs zip, extract it as logs_<check_suite_id>-<shortsha>/) into a
// command. The pure pieces (URLs, folder name, rate-limit
// classification) are unit-tested, and the download+extract path is
// tested against a local stub GitHub API serving the committed
// fixture zip — no network, no token, no real run.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsPromises = require('node:fs/promises');
const http = require('node:http');
const path = require('node:path');
const test = require('node:test');

const { makeTempDir } = require('./helpers/temp-dir');
const {
  buildRunUrl, buildLogsUrl, archiveFolderName, classifyApiError, downloadAndExtract, parseArgs, main,
} = require('../scripts/fetch-windows-logs.cjs');

const REPO = 'Pokrek2709/sentinel-bounty';
const RUN_ID = '46052614644';
const META = {
  id: 46052614644,
  head_sha: 'fd4ed995b48ee409ad5d8064a71528b1e73bfae5',
  check_suite_id: 124588672723,
  status: 'completed',
  conclusion: 'success',
};

test('log archiver: URLs and folder name follow the archive convention', () => {
  assert.equal(buildRunUrl('https://api.github.com', REPO, RUN_ID), `https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID}`);
  assert.equal(buildLogsUrl('https://api.github.com', REPO, RUN_ID), `https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID}/logs`);
  assert.equal(archiveFolderName(124588672723, 'fd4ed995b48ee409ad5d8064a71528b1e73bfae5'), 'logs_124588672723-fd4ed99');
});

test('log archiver: rate-limit classification reads the quota headers', () => {
  const limited = classifyApiError(403, new Headers({ 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1790000000' }));
  assert.equal(limited.code, 'RATE_LIMITED');
  assert.match(limited.detail, /rate limit/i);
  assert.match(limited.detail, /GITHUB_TOKEN/);
  assert.equal(classifyApiError(403, new Headers({ 'x-ratelimit-remaining': '59' })).code, 'HTTP_403');
  assert.equal(classifyApiError(404, new Headers()).code, 'RUN_NOT_FOUND');
});

function stubApi(t, handler) {
  const server = http.createServer(handler);
  return new Promise((resolve, reject) => {
    server.listen(0, '127.0.0.1', () => {
      t.after(() => new Promise((done) => server.close(done)));
      resolve(`http://127.0.0.1:${server.address().port}`);
    });
    server.on('error', reject);
  });
}

test('log archiver: stub API run downloads and extracts into the archive folder', async (t) => {
  const fixture = await fsPromises.readFile(path.join(__dirname, 'fixtures', 'logs-sample.zip'));
  const apiBase = await stubApi(t, (req, res) => {
    if (req.url === `/repos/${REPO}/actions/runs/${RUN_ID}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(META));
    } else if (req.url === `/repos/${REPO}/actions/runs/${RUN_ID}/logs`) {
      res.writeHead(302, { Location: '/files/logs.zip' });
      res.end();
    } else if (req.url === '/files/logs.zip') {
      res.writeHead(200, { 'Content-Type': 'application/zip' });
      res.end(fixture);
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  const outDir = await makeTempDir(t, 'sentinel-logs-');
  const record = await downloadAndExtract({ runId: RUN_ID, outDir, apiBase, repo: REPO });
  assert.equal(record.folder, 'logs_124588672723-fd4ed99');
  assert.equal(record.conclusion, 'success');
  assert.equal(fs.readFileSync(path.join(record.dest, '0_test.txt'), 'utf8'), '2026-11-28T02:00:00.0000000Z sample log line\n');
  assert.equal(fs.readFileSync(path.join(record.dest, 'test', 'system.txt'), 'utf8'), 'sample system info\n');

  // A second archive of the same run is refused, not overwritten.
  await assert.rejects(
    downloadAndExtract({ runId: RUN_ID, outDir, apiBase, repo: REPO }),
    (error) => error.code === 'ARCHIVE_EXISTS',
  );
});

test('log archiver: a rate-limited run fails with RATE_LIMITED, an unknown run with RUN_NOT_FOUND', async (t) => {
  const apiBase = await stubApi(t, (req, res) => {
    if (req.url === `/repos/${REPO}/actions/runs/999`) {
      res.writeHead(403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1790000000', 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'API rate limit exceeded' }));
    } else if (req.url === `/repos/${REPO}/actions/runs/123`) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Not Found' }));
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  const outDir = await makeTempDir(t, 'sentinel-logs-');
  await assert.rejects(
    downloadAndExtract({ runId: '999', outDir, apiBase, repo: REPO }),
    (error) => error.code === 'RATE_LIMITED',
  );
  await assert.rejects(
    downloadAndExtract({ runId: '123', outDir, apiBase, repo: REPO }),
    (error) => error.code === 'RUN_NOT_FOUND',
  );
});

test('log archiver: main() pins the CLI surface exit codes (round 118, F8 tail)', async (t) => {
  // Round 118: main() itself had no test — only the download path
  // did. The argument-parsing branches are the cheapest part of the
  // gate to pin.
  const outDir = await makeTempDir(t, 'sentinel-logs-');
  assert.equal(await main(['--help']), 0);
  assert.equal(await main([]), 2);
  assert.equal(await main(['--run-id']), 2);
  assert.equal(await main(['--run-id', RUN_ID, '--bogus']), 2);
  assert.deepEqual(parseArgs(['--run-id', RUN_ID, '--out-dir', outDir, '--force']), {
    runId: RUN_ID, outDir, repo: REPO, apiBase: 'https://api.github.com', tokenEnv: 'GITHUB_TOKEN', force: true, help: false,
  });
});

test('log archiver: an unreachable API base fails with NETWORK_ERROR (round 118, F8 tail)', async (t) => {
  // Round 118: the fetch-failure branch of apiGetJson had no test —
  // a closed local port stands in for the egress proxy being down.
  const outDir = await makeTempDir(t, 'sentinel-logs-');
  const code = await main(['--run-id', RUN_ID, '--out-dir', outDir, '--api-base', 'http://127.0.0.1:1']);
  assert.equal(code, 1);
});

test('log archiver: a broken tar fails with UNZIP_FAILED, a missing one with UNZIP_MISSING (round 118, F8 tail; tar since r479)', async (t) => {
  // Round 118: the unzip-availability branches had no test — the
  // archiver must name the failure instead of crashing on a raw
  // exec error, and it must check before touching the API.
  // Round 123: write BOTH fakes, because the three environments
  // disagree about which name is executable. Real Windows
  // CreateProcess/PATHEXT never executes an extensionless file,
  // so the old extensionless `unzip` shell script was skipped and
  // the real Git-for-Windows unzip.exe passed the check instead
  // (the code then reached the unreachable API and failed with
  // NETWORK_ERROR, not UNZIP_FAILED) — real Windows needs
  // `unzip.cmd`. But the win32 simulation (scripts/fake-win32.cjs)
  // only fakes process.platform on a Linux kernel, so its spawn
  // still resolves the extensionless shell script and cannot see
  // a .cmd file — the simulation needs `unzip`. Writing both
  // covers Linux, the simulation, and real Windows; each
  // environment picks its own executable form and ignores the
  // other.
  const outDir = await makeTempDir(t, 'sentinel-logs-');
  const binDir = path.join(outDir, 'fake-bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(binDir, 'tar'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  fs.writeFileSync(path.join(binDir, 'unzip'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  fs.writeFileSync(path.join(binDir, 'unzip.cmd'), '@echo off\r\nexit /b 1\r\n', { mode: 0o755 });
  fs.writeFileSync(path.join(binDir, 'unzip.exe'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  fs.writeFileSync(path.join(binDir, 'tar.cmd'), '@echo off\r\nexit /b 1\r\n', { mode: 0o755 });
  // Round 125: ALSO write `unzip.exe` — deliberately non-PE text
  // (the same shell script). The r124 log (run 46248116260) proved
  // the real-Windows resolver resolves ONLY the `.exe` form: with
  // PATH = binDir alone it found NEITHER the bare script NOR the
  // `.cmd` and returned ENOENT (UNZIP_MISSING, not UNZIP_FAILED).
  // A `unzip.exe` file is the one form the resolver sees, and
  // CreateProcess rejects non-PE content with BAD_EXE_FORMAT —
  // which maps to UNZIP_FAILED, exactly the branch this half pins.
  // On Linux, execvp still matches the bare `unzip` first, so the
  // `.exe` fake is ignored there; the simulation likewise. Do NOT
  // delete any of the three fakes — each environment picks its own.
  fs.writeFileSync(path.join(binDir, 'tar.exe'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  const originalPath = process.env.PATH;
  try {
    // Round 124: PATH is binDir ALONE — do NOT append originalPath.
    // The r123 log (run 46246545036) proved the Windows resolver
    // prefers a real `unzip.exe` anywhere in PATH over the fake
    // `.cmd` in an earlier dir, so appending originalPath re-admits
    // Git-for-Windows usr/bin and the fake loses outright: the check
    // passes and the code reaches the unreachable API (NETWORK_ERROR
    // instead of UNZIP_FAILED). With binDir alone the resolver can
    // only find the fake.
    // Round 125: the r124 log (run 46248116260) refined that — with
    // binDir alone the resolver found NEITHER the bare script NOR
    // the `.cmd` (ENOENT → UNZIP_MISSING, not UNZIP_FAILED), so the
    // fake `unzip.exe` above is what the resolver actually sees;
    // CreateProcess rejects its non-PE content as BAD_EXE_FORMAT,
    // which maps to UNZIP_FAILED.
    // Narrowing PATH is safe: cmd.exe is found via COMSPEC/System32,
    // not PATH, and fetch needs no PATH. The UNZIP_MISSING half
    // below already uses an empty bin dir alone.
    process.env.PATH = binDir;
    await assert.rejects(
      downloadAndExtract({ runId: RUN_ID, outDir, apiBase: 'http://127.0.0.1:1', repo: REPO }),
      (error) => error.code === 'UNZIP_FAILED',
    );
    process.env.PATH = path.join(outDir, 'empty-bin');
    fs.mkdirSync(process.env.PATH, { recursive: true });
    await assert.rejects(
      downloadAndExtract({ runId: RUN_ID, outDir, apiBase: 'http://127.0.0.1:1', repo: REPO }),
      (error) => error.code === 'UNZIP_MISSING',
    );
  } finally {
    process.env.PATH = originalPath;
  }
});
