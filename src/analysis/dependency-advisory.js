'use strict';

// Dependency-advisory reachability (round 227): the dependency pass
// deferred at round 224 (docs/external-skills-evaluation-r224.md,
// "Dependency-advisory reachability (Cloudflare deps pass) not
// adopted; would need a network step and its own approval") and
// authorized for this round by the user 2026-12-14. Method doc:
// docs/dependency-advisory-v1.md.
//
// Given a dependency list (name + version + ecosystem) taken from
// source we already hold or audit, plus advisory records (offline
// fixtures, or public advisory records fetched read-only by the CLI
// wrapper), decide for each dependency:
//   1. is the pinned version inside an advisory's affected range?
//   2. if yes, is the vulnerable code plausibly reachable from the
//      audited source we hold — package imported at all, and when the
//      advisory names affected functions/modules, are those symbols
//      the ones actually used?
// Output is CANDIDATES pinned to import sites for manual review,
// never an automated verdict: every vulnerable result carries
// verdict 'candidate-not-a-finding' and still has to pass the
// finding gate / Track C checklist before it is a finding.
//
// Hard limits, by design:
// - This module is pure: no network, no file system. The only
//   network step lives in scripts/dependency-advisory.cjs behind an
//   explicit --live flag, GET-only, no credentials, to a public
//   advisory database, sending only public package name + version.
//   User code/secrets are never uploaded anywhere.
// - Advisory databases are incomplete: "no advisory" means no
//   advisory was found in the records consulted, never "safe".
// - Reachability is static and conservative: import/symbol matching
//   is textual over held source. Dynamic import, reflection,
//   re-export through a wrapper, generated code, or a transitive
//   dependency calling the vulnerable function can all make a
//   "not-observed" result wrong, so that class is worded as
//   not-observed, never unreachable-proven. Conversely an imported
//   package whose advisory names no symbols is treated as
//   reachability-unknown, never assumed reachable or safe.
// - Version comparison is semver-shaped (numeric dotted segments,
//   prerelease suffix compared lexically after the numeric core).
//   Ecosystem-specific version schemes (epochs, post-releases,
//   distro suffixes) can misorder; a boundary result needs a human
//   check against the advisory text.

// Ecosystems this helper will query live (GitHub Advisory Database
// ecosystem names) and accept in dependency records. Anything else
// is refused rather than guessed.
const ECOSYSTEMS = new Set([
  'npm', 'pip', 'go', 'maven', 'nuget', 'rubygems', 'composer',
  'rust', 'erlang', 'pub', 'actions',
]);

// OSV ecosystem spellings -> the names above.
const OSV_ECOSYSTEM_ALIASES = {
  npm: 'npm', PyPI: 'pip', Go: 'go', Maven: 'maven', NuGet: 'nuget',
  RubyGems: 'rubygems', Packagist: 'composer', crates: 'rust',
  'crates.io': 'rust', Hex: 'erlang', Pub: 'pub',
  'GitHub Actions': 'actions',
};

// A public package name: letters/digits and the punctuation real
// registries use (scope slash, dot, dash, underscore, colon for
// Maven group:artifact). No whitespace, no URL, no credential shape.
const PACKAGE_NAME_RE = /^[@A-Za-z0-9][A-Za-z0-9._\-/:@]*$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+\-!]*$/;

function normalizeEcosystem(ecosystem) {
  if (typeof ecosystem !== 'string') return null;
  if (ECOSYSTEMS.has(ecosystem)) return ecosystem;
  return OSV_ECOSYSTEM_ALIASES[ecosystem] || null;
}

function validateDependency(dep) {
  if (!dep || typeof dep !== 'object') {
    throw new TypeError('dependency must be an object {name, version, ecosystem}');
  }
  const ecosystem = normalizeEcosystem(dep.ecosystem);
  if (!ecosystem) {
    throw new TypeError(`unsupported ecosystem: ${String(dep.ecosystem)}`);
  }
  if (typeof dep.name !== 'string' || !PACKAGE_NAME_RE.test(dep.name)
      || dep.name.includes('://') || dep.name.includes('..')) {
    throw new TypeError(`invalid package name: ${String(dep.name)}`);
  }
  if (typeof dep.version !== 'string' || !VERSION_RE.test(dep.version)) {
    throw new TypeError(
      `invalid version for ${dep.name}: ${String(dep.version)} `
      + '(a pinned version is required; ranges like ^1.2.3 are refused)');
  }
  return {
    name: dep.name,
    version: dep.version,
    ecosystem,
    direct: dep.direct !== false,
    ...(dep.path ? { path: String(dep.path) } : {}),
  };
}

// --- version comparison -------------------------------------------------

function parseVersion(version) {
  const cleaned = String(version).trim().replace(/^v/i, '');
  const [core, ...rest] = cleaned.split('-');
  const prerelease = rest.join('-');
  const segments = core.split('.').map((part) => {
    const numeric = /^(\d+)(.*)$/.exec(part);
    return numeric
      ? { num: Number(numeric[1]), suffix: numeric[2] }
      : { num: 0, suffix: part };
  });
  return { segments, prerelease };
}

function compareVersions(a, b) {
  const va = parseVersion(a);
  const vb = parseVersion(b);
  const length = Math.max(va.segments.length, vb.segments.length);
  for (let i = 0; i < length; i += 1) {
    const sa = va.segments[i] || { num: 0, suffix: '' };
    const sb = vb.segments[i] || { num: 0, suffix: '' };
    if (sa.num !== sb.num) return sa.num < sb.num ? -1 : 1;
    if (sa.suffix !== sb.suffix) return sa.suffix < sb.suffix ? -1 : 1;
  }
  // A release outranks its own prereleases (1.0.0 > 1.0.0-rc1);
  // two prereleases compare lexically (conservative, documented).
  if (va.prerelease === vb.prerelease) return 0;
  if (va.prerelease === '') return 1;
  if (vb.prerelease === '') return -1;
  return va.prerelease < vb.prerelease ? -1 : 1;
}

// One range, three spellings:
// - {introduced, fixed} / {introduced, lastAffected} (OSV events
//   collapsed, or synthetic fixtures)
// - {expression: '>= 1.0.0, < 1.2.3'} (GitHub vulnerable_version_range)
// introduced '0' means "from the beginning" in OSV.
function versionInRange(version, range) {
  if (!range || typeof range !== 'object') return false;
  if (typeof range.expression === 'string') {
    return range.expression.split(',').every((clause) => {
      const match = /^\s*(<=|>=|<|>|=)?\s*(\S+)\s*$/.exec(clause);
      if (!match) return false;
      const cmp = compareVersions(version, match[2]);
      switch (match[1] || '=') {
        case '<': return cmp < 0;
        case '<=': return cmp <= 0;
        case '>': return cmp > 0;
        case '>=': return cmp >= 0;
        default: return cmp === 0;
      }
    });
  }
  if (range.introduced && range.introduced !== '0'
      && compareVersions(version, range.introduced) < 0) return false;
  if (range.fixed && compareVersions(version, range.fixed) >= 0) return false;
  if (range.lastAffected
      && compareVersions(version, range.lastAffected) > 0) return false;
  return Boolean(range.introduced || range.fixed || range.lastAffected);
}

function collapseOsvEvents(events) {
  const ranges = [];
  let current = null;
  for (const event of events || []) {
    if (event.introduced !== undefined) {
      current = { introduced: event.introduced };
      ranges.push(current);
    } else if (event.fixed !== undefined && current) {
      current.fixed = event.fixed;
      current = null;
    } else if (event.last_affected !== undefined && current) {
      current.lastAffected = event.last_affected;
      current = null;
    }
  }
  return ranges;
}

// --- advisory normalization ---------------------------------------------
// Unified shape:
// {id, aliases, summary, severity, source, references,
//  affected: [{ecosystem, name, ranges, versions, symbols}]}
// symbols = affected function/module names when the record names
// them (GitHub vulnerable_functions, OSV ecosystem_specific imports,
// or synthetic fixtures); [] means the record does not say.

function symbolsFromOsvAffected(affected) {
  const symbols = [];
  const specific = affected.ecosystem_specific || {};
  for (const entry of specific.imports || []) {
    if (entry && entry.path) symbols.push(String(entry.path));
    for (const symbol of (entry && entry.symbols) || []) {
      symbols.push(String(symbol));
    }
  }
  for (const symbol of affected.symbols || []) symbols.push(String(symbol));
  return symbols;
}

function normalizeOsvAdvisory(record) {
  if (!record || typeof record !== 'object' || !record.id) {
    throw new TypeError('OSV advisory record needs an id');
  }
  return {
    id: String(record.id),
    aliases: (record.aliases || []).map(String),
    summary: String(record.summary || record.details || '').slice(0, 300),
    severity: String(
      (record.database_specific && record.database_specific.severity)
      || (record.severity && record.severity[0]
        && record.severity[0].score) || 'unknown'),
    source: 'osv',
    references: (record.references || []).map((ref) => String(ref.url || ref)),
    affected: (record.affected || []).map((affected) => ({
      ecosystem: normalizeEcosystem(
        affected.package && affected.package.ecosystem),
      name: String((affected.package && affected.package.name) || ''),
      ranges: (affected.ranges || []).flatMap(
        (range) => collapseOsvEvents(range.events)),
      versions: (affected.versions || []).map(String),
      symbols: symbolsFromOsvAffected(affected),
    })),
  };
}

function normalizeGithubAdvisory(record) {
  if (!record || typeof record !== 'object' || !record.ghsa_id) {
    throw new TypeError('GitHub advisory record needs a ghsa_id');
  }
  return {
    id: String(record.ghsa_id),
    aliases: record.cve_id ? [String(record.cve_id)] : [],
    summary: String(record.summary || '').slice(0, 300),
    severity: String(record.severity || 'unknown'),
    source: 'github-advisory',
    references: record.html_url ? [String(record.html_url)] : [],
    affected: (record.vulnerabilities || []).map((vuln) => ({
      ecosystem: normalizeEcosystem(vuln.package && vuln.package.ecosystem),
      name: String((vuln.package && vuln.package.name) || ''),
      ranges: vuln.vulnerable_version_range
        ? [{ expression: String(vuln.vulnerable_version_range) }] : [],
      versions: [],
      symbols: (vuln.vulnerable_functions || []).map(String),
    })),
  };
}

// Accepts OSV records, GitHub records, an OSV {vulns: [...]} envelope,
// or already-unified records (synthetic fixtures), mixed.
function normalizeAdvisories(input) {
  const records = Array.isArray(input) ? input : (input && input.vulns) || [];
  return records.map((record) => {
    if (record && record.ghsa_id) return normalizeGithubAdvisory(record);
    if (record && Array.isArray(record.affected)
        && record.affected.some((a) => a && a.package)) {
      return normalizeOsvAdvisory(record);
    }
    if (record && record.id && Array.isArray(record.affected)) {
      return {
        id: String(record.id),
        aliases: (record.aliases || []).map(String),
        summary: String(record.summary || '').slice(0, 300),
        severity: String(record.severity || 'unknown'),
        source: String(record.source || 'fixture'),
        references: (record.references || []).map(String),
        affected: record.affected.map((affected) => ({
          ecosystem: normalizeEcosystem(affected.ecosystem),
          name: String(affected.name || ''),
          ranges: affected.ranges || [],
          versions: (affected.versions || []).map(String),
          symbols: (affected.symbols || []).map(String),
        })),
      };
    }
    throw new TypeError('unrecognized advisory record shape');
  });
}

function advisoryAffects(advisory, dep) {
  const hits = [];
  for (const affected of advisory.affected) {
    if (!affected.ecosystem || affected.ecosystem !== dep.ecosystem) continue;
    // Registry names are case-insensitive in pip/npm practice;
    // compare folded, report as written.
    if (affected.name.toLowerCase() !== dep.name.toLowerCase()) continue;
    const inVersions = affected.versions.some(
      (version) => compareVersions(version, dep.version) === 0);
    const range = affected.ranges.find(
      (candidate) => versionInRange(dep.version, candidate));
    if (inVersions || range) hits.push({ affected, range: range || null });
  }
  return hits;
}

// --- reachability over held source --------------------------------------
// Textual import/symbol scan. Returns import sites pinned file:line
// and the set of package symbols observed in use (named imports,
// destructured requires, alias.member calls). Comments are not
// stripped here: a commented-out import counts as observed, which
// errs toward review, the conservative direction for this pass.

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Import specifiers that can name this package, per ecosystem shape:
// the bare name, subpaths (name/sub), and for pip the import name
// (dashes become underscores; also try the name as written).
function importNameVariants(dep) {
  const variants = new Set([dep.name]);
  if (dep.ecosystem === 'pip') {
    variants.add(dep.name.replace(/-/g, '_'));
    variants.add(dep.name.toLowerCase().replace(/[-.]/g, '_'));
  }
  return [...variants];
}

// File extensions that can import from each ecosystem. A same-named
// package in another language must not count as an import site
// (round-227 live example: JS require('web3') in docs/index.js is
// not the pip web3 package). Unknown/no extension still scans.
const ECOSYSTEM_EXTENSIONS = {
  npm: ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.sol'],
  pip: ['.py'],
  go: ['.go'],
  composer: ['.php'],
  rubygems: ['.rb'],
  rust: ['.rs'],
};
const KNOWN_EXTENSIONS = new Set(
  Object.values(ECOSYSTEM_EXTENSIONS).flat());

function fileCanImport(dep, filePath) {
  const allowed = ECOSYSTEM_EXTENSIONS[dep.ecosystem];
  if (!allowed) return true;
  const dot = String(filePath).lastIndexOf('.');
  const extension = dot >= 0 ? String(filePath).slice(dot).toLowerCase() : '';
  if (!KNOWN_EXTENSIONS.has(extension)) return true;
  return allowed.includes(extension);
}

function scanSourceForDependency(dep, sourceFiles) {
  const sites = [];
  const usedSymbols = new Set();
  const aliases = new Set();
  for (const file of sourceFiles || []) {
    if (!fileCanImport(dep, file.path)) continue;
    const lines = String(file.text || '').split('\n');
    lines.forEach((line, index) => {
      for (const variant of importNameVariants(dep)) {
        const name = escapeRegExp(variant);
        const patterns = [
          // JS/TS/Solidity: from 'name', require('name'), import 'name'
          new RegExp(`(?:from|require\\s*\\(|import)\\s*['"]${name}(?:/[^'"]*)?['"]`),
          // Python: import name / from name import x
          new RegExp(`^\\s*(?:import|from)\\s+${name}(?:\\.|\\s|$)`),
          // Go: "name" import path (module path contains the name)
          new RegExp(`^\\s*(?:[A-Za-z_]\\w*\\s+)?"[^"]*${name}[^"]*"`),
        ];
        if (!patterns.some((pattern) => pattern.test(line))) continue;
        sites.push({
          file: String(file.path), line: index + 1, text: line.trim().slice(0, 200),
        });
        // Named imports: from 'name' with {a, b as c}; from name import a, b
        const brace = /\{([^}]*)\}/.exec(line);
        if (brace) {
          for (const part of brace[1].split(',')) {
            const symbol = part.trim().split(/\s+as\s+/)[0].trim();
            if (/^[A-Za-z_$][\w$]*$/.test(symbol)) usedSymbols.add(symbol);
          }
        }
        const pyFrom = new RegExp(
          `^\\s*from\\s+${name}(?:\\.\\w+)?\\s+import\\s+(.+)$`).exec(line);
        if (pyFrom) {
          for (const part of pyFrom[1].replace(/[()]/g, '').split(',')) {
            const symbol = part.trim().split(/\s+as\s+/)[0].trim();
            if (/^[A-Za-z_]\w*$/.test(symbol)) usedSymbols.add(symbol);
          }
        }
        // Aliases: const x = require('name'); import x from 'name';
        // import name as x; import * as x from 'name'
        const aliasPatterns = [
          new RegExp(`(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\s*\\(\\s*['"]${name}`),
          new RegExp(`import\\s+(?:\\*\\s+as\\s+)?([A-Za-z_$][\\w$]*)\\s+from\\s+['"]${name}`),
          new RegExp(`^\\s*import\\s+${name}\\s+as\\s+([A-Za-z_]\\w*)`),
        ];
        for (const pattern of aliasPatterns) {
          const match = pattern.exec(line);
          if (match) aliases.add(match[1]);
        }
        // Destructured require: const {a, b} = require('name')
        const destructured = new RegExp(
          `\\{([^}]*)\\}\\s*=\\s*require\\s*\\(\\s*['"]${name}`).exec(line);
        if (destructured) {
          for (const part of destructured[1].split(',')) {
            const symbol = part.trim().split(':')[0].trim();
            if (/^[A-Za-z_$][\w$]*$/.test(symbol)) usedSymbols.add(symbol);
          }
        }
        break;
      }
    });
    // alias.member usage anywhere in the file (second pass, so use
    // before the import line still counts — conservative).
    for (const alias of aliases) {
      const memberRe = new RegExp(`\\b${escapeRegExp(alias)}\\.([A-Za-z_$][\\w$]*)`, 'g');
      let match = memberRe.exec(String(file.text || ''));
      while (match) {
        usedSymbols.add(match[1]);
        match = memberRe.exec(String(file.text || ''));
      }
    }
  }
  return { sites, usedSymbols: [...usedSymbols].sort() };
}

// Symbol match: advisory symbols may be bare ('parse'), qualified
// ('pkg.parse', 'Class.method'), or module paths ('pkg/sub'). A used
// symbol matches when it equals the advisory symbol or its last
// dotted/slashed segment.
function symbolMatches(advisorySymbols, usedSymbols) {
  const matched = [];
  for (const symbol of advisorySymbols) {
    const tail = symbol.split(/[./]/).filter(Boolean).pop();
    if (usedSymbols.includes(symbol) || usedSymbols.includes(tail)) {
      matched.push(symbol);
    }
  }
  return matched;
}

// --- assessment ----------------------------------------------------------
// Classes (review order): reachable-candidate first, then
// imported-unknown, then not-observed; not-vulnerable and
// no-advisory are informational, never "safe" claims.
const CLASS_ORDER = {
  'vulnerable-reachable-candidate': 0,
  'vulnerable-imported-reachability-unknown': 1,
  'vulnerable-not-observed-reachable': 2,
  'version-outside-affected-range': 3,
  'no-advisory-found': 4,
};

function assessDependency(depInput, advisories, sourceFiles) {
  const dep = validateDependency(depInput);
  const scan = scanSourceForDependency(dep, sourceFiles);
  const results = [];
  let sawAdvisoryForPackage = false;
  for (const advisory of advisories || []) {
    const namesPackage = advisory.affected.some((affected) => affected.ecosystem === dep.ecosystem
      && affected.name.toLowerCase() === dep.name.toLowerCase());
    if (!namesPackage) continue;
    sawAdvisoryForPackage = true;
    const hits = advisoryAffects(advisory, dep);
    if (hits.length === 0) {
      results.push({
        dependency: dep, advisoryId: advisory.id, aliases: advisory.aliases,
        summary: advisory.summary, severity: advisory.severity,
        class: 'version-outside-affected-range',
        verdict: 'not-a-candidate-version-outside-range',
        importSites: scan.sites, usedSymbols: scan.usedSymbols,
        affectedSymbols: [], matchedSymbols: [],
        note: 'advisory names this package but the pinned version is '
          + 'outside every affected range in the record consulted',
      });
      continue;
    }
    const affectedSymbols = [...new Set(
      hits.flatMap((hit) => hit.affected.symbols))];
    const matchedSymbols = symbolMatches(affectedSymbols, scan.usedSymbols);
    let klass;
    let note;
    if (scan.sites.length === 0) {
      klass = 'vulnerable-not-observed-reachable';
      note = dep.direct
        ? 'pinned version is in the affected range but no import of '
          + 'the package was observed in the held source; dynamic '
          + 'import, generated code, or use outside the held tree '
          + 'would not be seen — not proof of unreachability'
        : 'transitive dependency in the affected range with no import '
          + 'observed in the held source; a direct dependency may '
          + 'still call it — check the dependency path before killing';
    } else if (affectedSymbols.length === 0) {
      klass = 'vulnerable-imported-reachability-unknown';
      note = 'package is imported in the held source and the advisory '
        + 'names no affected functions/modules, so reachability '
        + 'cannot be narrowed statically; read the advisory and the '
        + 'import sites';
    } else if (matchedSymbols.length > 0) {
      klass = 'vulnerable-reachable-candidate';
      note = 'affected symbol(s) observed in use from the held '
        + 'source; candidate for manual review and the finding gate, '
        + 'not a confirmed finding';
    } else {
      klass = 'vulnerable-not-observed-reachable';
      note = 'package is imported but none of the advisory\'s '
        + 'affected symbols was observed in use; aliasing, '
        + 're-export, or dynamic dispatch would not be seen — not '
        + 'proof of unreachability';
    }
    results.push({
      dependency: dep, advisoryId: advisory.id, aliases: advisory.aliases,
      summary: advisory.summary, severity: advisory.severity,
      class: klass, verdict: 'candidate-not-a-finding',
      importSites: scan.sites, usedSymbols: scan.usedSymbols,
      affectedSymbols, matchedSymbols, note,
    });
  }
  if (!sawAdvisoryForPackage) {
    results.push({
      dependency: dep, advisoryId: null, aliases: [], summary: '',
      severity: 'unknown', class: 'no-advisory-found',
      verdict: 'not-a-candidate-no-advisory-in-records-consulted',
      importSites: scan.sites, usedSymbols: scan.usedSymbols,
      affectedSymbols: [], matchedSymbols: [],
      note: 'no advisory for this package in the records consulted; '
        + 'advisory databases are incomplete — this is not a safety claim',
    });
  }
  return results;
}

function assessDependencies(deps, advisories, sourceFiles) {
  const results = (deps || []).flatMap(
    (dep) => assessDependency(dep, advisories, sourceFiles));
  return results.sort((a, b) => (CLASS_ORDER[a.class] - CLASS_ORDER[b.class])
    || a.dependency.name.localeCompare(b.dependency.name));
}

// --- manifest parsing (held files only, exact pins only) ----------------

function parsePackageJson(text) {
  const manifest = JSON.parse(text);
  const deps = [];
  for (const field of ['dependencies', 'devDependencies']) {
    for (const [name, spec] of Object.entries(manifest[field] || {})) {
      const exact = /^=?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(
        String(spec).trim());
      deps.push(exact
        ? { name, version: exact[1], ecosystem: 'npm', direct: true }
        : {
          name, version: String(spec), ecosystem: 'npm', direct: true,
          unpinned: true,
        });
    }
  }
  return deps;
}

function parseRequirementsTxt(text) {
  const deps = [];
  for (const rawLine of String(text).split('\n')) {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('-')) continue;
    const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;]+)/.exec(line);
    if (match) {
      deps.push({
        name: match[1], version: match[2], ecosystem: 'pip', direct: true,
      });
    } else {
      const name = /^([A-Za-z0-9._-]+)/.exec(line);
      if (name) {
        deps.push({
          name: name[1], version: line.slice(name[1].length).trim(),
          ecosystem: 'pip', direct: true, unpinned: true,
        });
      }
    }
  }
  return deps;
}

function parseGoMod(text) {
  const deps = [];
  let inRequireBlock = false;
  for (const rawLine of String(text).split('\n')) {
    const line = rawLine.split('//')[0].trim();
    if (line === 'require (') { inRequireBlock = true; continue; }
    if (inRequireBlock && line === ')') { inRequireBlock = false; continue; }
    const match = /^(?:require\s+)?(\S+)\s+v(\S+)$/.exec(line);
    if (match && (inRequireBlock || line.startsWith('require '))) {
      deps.push({
        name: match[1], version: match[2], ecosystem: 'go',
        direct: !rawLine.includes('// indirect'),
      });
    }
  }
  return deps;
}

// --- live query construction (GET only, public name+version only) -------
// GitHub Advisory Database REST API, unauthenticated:
// GET https://api.github.com/advisories?ecosystem=<eco>&affects=<name>@<version>
// The URL is built here so tests can pin exactly what leaves the
// machine: ecosystem, package name, version. Nothing else.
const LIVE_ADVISORY_HOST = 'api.github.com';

function buildGithubAdvisoryUrl(depInput) {
  const dep = validateDependency(depInput);
  const url = new URL(`https://${LIVE_ADVISORY_HOST}/advisories`);
  url.searchParams.set('ecosystem', dep.ecosystem);
  url.searchParams.set('affects', `${dep.name}@${dep.version}`);
  url.searchParams.set('per_page', '100');
  return url.toString();
}

function formatResults(results) {
  const lines = [];
  for (const result of results) {
    const dep = result.dependency;
    lines.push(`[${result.class}] ${dep.ecosystem}:${dep.name}@${dep.version}`
      + (dep.direct ? '' : ' (transitive)')
      + (result.advisoryId
        ? ` — ${result.advisoryId}`
          + (result.aliases.length ? ` (${result.aliases.join(', ')})` : '')
          + ` severity=${result.severity}` : ''));
    if (result.summary) lines.push(`  ${result.summary}`);
    for (const site of result.importSites.slice(0, 10)) {
      lines.push(`  import ${site.file}:${site.line}  ${site.text}`);
    }
    if (result.affectedSymbols.length) {
      lines.push(`  affected symbols: ${result.affectedSymbols.join(', ')}`);
    }
    if (result.matchedSymbols.length) {
      lines.push(`  matched in use: ${result.matchedSymbols.join(', ')}`);
    }
    lines.push(`  verdict: ${result.verdict}`);
    lines.push(`  note: ${result.note}`);
  }
  return lines.join('\n');
}

module.exports = {
  ECOSYSTEMS,
  LIVE_ADVISORY_HOST,
  validateDependency,
  compareVersions,
  versionInRange,
  normalizeAdvisories,
  normalizeOsvAdvisory,
  normalizeGithubAdvisory,
  advisoryAffects,
  scanSourceForDependency,
  assessDependency,
  assessDependencies,
  parsePackageJson,
  parseRequirementsTxt,
  parseGoMod,
  buildGithubAdvisoryUrl,
  formatResults,
};
