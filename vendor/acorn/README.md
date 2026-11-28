# Vendored Acorn (round 119)

The JavaScript parser (`src/detection/js-parser.js`) is Acorn, vendored
— not an npm dependency. The skill never runs `npm install`; this file
is committed to the repo and required like any other local module.

## What is vendored

- `acorn.js` — the CommonJS build (`dist/acorn.js`) of **Acorn 8.19.0**,
  246,643 bytes, sha256
  `b95392d79457d0357555c5ed3e56302d074b92dff119bcf3b44179500b10e9df`.
- `LICENSE` — the MIT license, copied verbatim from the package
  (Copyright (C) 2012-2022 by various contributors).

Only the CJS build is vendored. The ESM build (`dist/acorn.mjs`),
type definitions (`acorn.d.ts`, `acorn.d.mts`), the CLI (`bin/`),
and the changelog are not needed by the skill and were left out.

## Provenance

- Source tarball: `https://registry.npmjs.org/acorn/-/acorn-8.19.0.tgz`
  (134,282 bytes).
- Integrity (registry metadata, verified at download on 2026-11-29):
  `sha512-oJlA3XiRm7Cyk6qFD2Jn8ak9B7jSy0qy00ADO3+8dpT0LSjFihQYv4C02LFCSYJV3Q37xYwwRy5m+IpIiUzqWw==`
- Upstream: https://github.com/acornjs/acorn (MIT).
- Acorn has **zero dependencies** and its dist build is a single
  self-contained bundle (no `require()` of external modules), so
  vendoring one file is the whole dependency.

## Why vendored, why now

Round 95 evaluated Acorn and did not adopt it: no vendoring story
existed yet and one detector class did not need a full grammar. Round
119 measured the hand-written subset parser against Acorn on the
repo's own 200 JavaScript files and a 50-construct checklist: the
subset parser failed 16 files (8%) and 8 constructs — nested template
literals, object getters/setters, bare `get`/`set` identifiers,
dynamic `import()`, `import.meta`, static blocks, `debugger` — while
Acorn parsed 200/200 files and 50/50 constructs. Every parse failure
is a skipped record, i.e. a missed finding. See
`docs/acorn-vendoring-decision-v1.md` for the full evidence.

## Re-vendoring (upgrading Acorn)

1. Download the new tarball from the registry and verify its
   `dist.integrity` (sha512) from the registry metadata before
   extracting — never trust an unverified copy.
2. Replace `acorn.js` with the new `dist/acorn.js` and `LICENSE`
   with the new `LICENSE`; update the version, sizes, and hashes
   in this file and in `docs/acorn-vendoring-decision-v1.md`.
3. Run the full suite (`npm test`), `verify-install`, and the
   pre-push gate. The adapter tests in `tests/js-parser-acorn.test.js`
   pin the node shapes the taint engine consumes; a new Acorn
   version that changes those shapes must update the adapter
   (`src/detection/js-parser.js`), never the engine, and never
   silently.
4. Do not `npm install` Acorn: the vendored file is the dependency.
