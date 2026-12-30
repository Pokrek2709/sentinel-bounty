'use strict';
// nuclei-templates metadata corpus (round 497). Offline subset
// adapted from projectdiscovery/nuclei-templates (MIT, assessed
// 31 Dec 2026): template *metadata* only — id, name, severity,
// tags, CWE, CVE id, CVSS score, vendor/product — as a
// field-recall / detection-pattern corpus, plus static matcher
// shape analysis (matcher types and counts, protocol sections).
// Rejected, as in r478/r495: running nuclei or any template
// against a target, live scanning, third-party toolchain.
// Request paths, payloads, matcher words/regex bodies and
// extractor bodies are detection content: they are parsed only
// far enough to count and are never stored or returned.
// Pure functions over local text/JSON; no network, no YAML dep
// (small indentation parser for the template header shape).
// Output is corpus signal, never a finding.

const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical', 'unknown'];
const PROTOCOLS = ['http', 'dns', 'tcp', 'ssl', 'websocket', 'headless',
  'code', 'javascript', 'network', 'file', 'whois', 'workflows'];

function str(v) { return typeof v === 'string' && v.trim() ? v.trim() : null; }
function unquote(v) {
  const s = str(v);
  if (!s) return null;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1).trim() || null;
  }
  return s;
}
function normCveId(value) {
  const s = unquote(value);
  return s && CVE_ID.test(s) ? s.toUpperCase() : null;
}
function splitList(v) {
  const s = unquote(v);
  if (!s) return [];
  const inner = s.startsWith('[') && s.endsWith(']') ? s.slice(1, -1) : s;
  return [...new Set(inner.split(',').map((x) => unquote(x)).filter(Boolean)
    .map((x) => x.toLowerCase()))];
}
function parseCwes(v) {
  const s = unquote(v) || '';
  return [...new Set((s.match(/CWE-\d+/gi) || []).map((x) => x.toUpperCase()))];
}

// Parse one nuclei template YAML (text). Only the header/info
// block and matcher *shape* survive. Returns null without an id.
function parseNucleiTemplate(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const lines = text.split(/\r?\n/);
  const meta = {
    id: null, name: null, severity: 'unknown', tags: [], cwes: [],
    cveId: null, cvssScore: null, vendor: null, product: null,
    referenceCount: 0,
    protocols: [], matcherTypes: {}, matcherCount: 0,
    extractorCount: 0, negativeMatchers: 0, conditions: [],
  };
  let section = null; // current top-level key
  let infoSub = null; // classification | metadata | reference | null
  let inMatchers = false;
  let inExtractors = false;
  for (const raw of lines) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent === 0) {
      const m = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
      if (!m) { section = null; continue; }
      section = m[1].toLowerCase();
      infoSub = null; inMatchers = false; inExtractors = false;
      if (section === 'id') meta.id = unquote(m[2]);
      if (PROTOCOLS.includes(section) && !meta.protocols.includes(section)) {
        meta.protocols.push(section);
      }
      continue;
    }
    // Matcher/extractor shape: count types only, drop bodies.
    const mcond = line.match(/^matchers-condition:\s*(and|or)\b/i);
    if (mcond) {
      if (!meta.conditions.includes(mcond[1].toLowerCase())) meta.conditions.push(mcond[1].toLowerCase());
      continue;
    }
    if (/^matchers:/.test(line)) { inMatchers = true; inExtractors = false; continue; }
    if (/^extractors:/.test(line)) { inExtractors = true; inMatchers = false; continue; }
    if (/^(payloads|path|raw|body|headers|words|regex|dsl|part|status|size|binary|fuzzing|attack|redirects|max-redirects|host-redirects|cookie-reuse|req-condition|stop-at-first-match|pipeline|unsafe|race|threads|iterate-all|skip-variables-check):/.test(line)) {
      if (!/^(words|regex|dsl|part|status|size|binary):/.test(line)) {
        inMatchers = false; inExtractors = false;
      }
      continue;
    }
    if (inMatchers || inExtractors) {
      const type = line.match(/^-?\s*type:\s*(\S+)/);
      if (type) {
        if (inMatchers) {
          const t = type[1].toLowerCase();
          meta.matcherTypes[t] = (meta.matcherTypes[t] || 0) + 1;
          meta.matcherCount += 1;
        } else meta.extractorCount += 1;
        continue;
      }
      if (inMatchers && /^negative:\s*true/i.test(line)) meta.negativeMatchers += 1;
      if (inMatchers) {
        const cond = line.match(/^(?:matchers-)?condition:\s*(and|or)\b/i);
        if (cond && !meta.conditions.includes(cond[1].toLowerCase())) {
          meta.conditions.push(cond[1].toLowerCase());
        }
      }
      continue; // matcher/extractor bodies never stored
    }
    if (section !== 'info') continue;
    if (indent === 2) {
      const m = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
      if (!m) continue;
      const key = m[1].toLowerCase();
      infoSub = ['classification', 'metadata', 'reference'].includes(key) ? key : null;
      if (key === 'name') meta.name = unquote(m[2]);
      else if (key === 'severity') {
        const sev = (unquote(m[2]) || '').toLowerCase();
        meta.severity = SEVERITIES.includes(sev) ? sev : 'unknown';
      } else if (key === 'tags') meta.tags = splitList(m[2]);
      continue;
    }
    if (infoSub === 'reference') {
      if (line.startsWith('- ')) meta.referenceCount += 1;
      continue;
    }
    const m = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    if (infoSub === 'classification') {
      if (key === 'cve-id') meta.cveId = normCveId(m[2]);
      else if (key === 'cwe-id') meta.cwes = parseCwes(m[2]);
      else if (key === 'cvss-score') {
        const n = Number(unquote(m[2]));
        meta.cvssScore = Number.isFinite(n) && n >= 0 && n <= 10 ? n : null;
      }
    } else if (infoSub === 'metadata') {
      if (key === 'vendor') meta.vendor = unquote(m[2]);
      else if (key === 'product') meta.product = unquote(m[2]);
    }
  }
  if (!meta.id) return null;
  if (!meta.cveId) meta.cveId = normCveId(meta.id);
  meta.tags = meta.tags.filter((t) => !CVE_ID.test(t));
  return meta;
}

// Accept a pre-exported metadata dump: array of template
// objects (nuclei JSON-ish {id, info:{...}}) or plain metadata
// objects. Same metadata-only contract; bodies dropped.
function parseNucleiMetadataDump(data) {
  const list = Array.isArray(data) ? data
    : (data && Array.isArray(data.templates) ? data.templates : []);
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const info = item.info || item;
    const id = str(item.id || item.templateId || item['template-id']);
    if (!id) continue;
    const classification = info.classification || {};
    const metadata = info.metadata || {};
    const sev = (str(info.severity) || '').toLowerCase();
    out.push({
      id,
      name: str(info.name),
      severity: SEVERITIES.includes(sev) ? sev : 'unknown',
      tags: Array.isArray(info.tags) ? splitList(info.tags.join(','))
        : splitList(info.tags),
      cwes: parseCwes([].concat(classification['cwe-id'] || info.cwes || []).join(',')),
      cveId: normCveId(classification['cve-id'] || info.cveId) || normCveId(id),
      cvssScore: Number.isFinite(Number(classification['cvss-score']))
        && classification['cvss-score'] != null
        ? Number(classification['cvss-score']) : null,
      vendor: str(metadata.vendor || info.vendor),
      product: str(metadata.product || info.product),
      referenceCount: Array.isArray(info.reference) ? info.reference.length : 0,
      protocols: PROTOCOLS.filter((p) => item[p] != null),
      matcherTypes: {}, matcherCount: 0, extractorCount: 0,
      negativeMatchers: 0, conditions: [],
    });
  }
  return out;
}

// Build the field-recall corpus from template texts and/or
// metadata dumps. Aggregates are denominator-honest: counts
// over the supplied set only, never the upstream repo size.
function buildNucleiCorpus({ templateTexts = [], metadataDumps = [] } = {}) {
  const templates = [];
  let skipped = 0;
  for (const text of templateTexts) {
    const parsed = parseNucleiTemplate(text);
    if (parsed) templates.push(parsed); else skipped += 1;
  }
  for (const dump of metadataDumps) templates.push(...parseNucleiMetadataDump(dump));
  const count = (fn) => {
    const out = {};
    for (const t of templates) for (const k of fn(t)) out[k] = (out[k] || 0) + 1;
    return out;
  };
  return {
    templates,
    stats: {
      total: templates.length,
      skipped,
      withCve: templates.filter((t) => t.cveId).length,
      withCwe: templates.filter((t) => t.cwes.length).length,
      withMatchers: templates.filter((t) => t.matcherCount > 0).length,
      bySeverity: count((t) => [t.severity]),
      byCwe: count((t) => t.cwes),
      byTag: count((t) => t.tags),
      byMatcherType: templates.reduce((acc, t) => {
        for (const [k, v] of Object.entries(t.matcherTypes)) acc[k] = (acc[k] || 0) + v;
        return acc;
      }, {}),
      byProtocol: count((t) => t.protocols),
    },
    finding: false,
    severity: null,
  };
}

function queryNucleiCorpus(corpus, query = {}) {
  const cveId = normCveId(query.cveId);
  const cwe = str(query.cwe) ? query.cwe.trim().toUpperCase() : null;
  const tag = str(query.tag) ? query.tag.trim().toLowerCase() : null;
  const severity = str(query.severity) ? query.severity.trim().toLowerCase() : null;
  if (!cveId && !cwe && !tag && !severity) {
    return {
      ok: false, verdict: 'unverified', matches: [],
      reasons: ['empty query: give cveId, cwe, tag, or severity'],
      finding: false, severity: null,
    };
  }
  const matches = ((corpus && corpus.templates) || []).filter((t) =>
    (!cveId || t.cveId === cveId)
    && (!cwe || t.cwes.includes(cwe))
    && (!tag || t.tags.includes(tag))
    && (!severity || t.severity === severity));
  return {
    ok: true,
    // A template existing means the issue class is publicly
    // known/detectable — a duplicate/known-issue signal for
    // r237, not proof a given target is vulnerable.
    templateSignal: matches.length ? 'known-template-exists' : 'no-template-in-corpus',
    matches,
    corpusStats: (corpus && corpus.stats) || null,
    caveat: 'supplied corpus only; no-template does not prove '
      + 'the issue is unknown, and a template never proves a target is affected',
    finding: false,
    severity: null,
  };
}

// Annotate r495 index entries with template metadata by CVE
// id. Does not create entries from templates alone and does
// not change enrichment priority weights (r496).
function annotateCveIndexWithNuclei(index, corpus) {
  const byCve = new Map();
  for (const t of (corpus && corpus.templates) || []) {
    if (!t.cveId) continue;
    if (!byCve.has(t.cveId)) byCve.set(t.cveId, []);
    byCve.get(t.cveId).push(t);
  }
  const entries = ((index && index.entries) || []).map((entry) => {
    const hits = byCve.get(entry.cveId) || [];
    return {
      ...entry,
      nuclei: hits.length ? {
        templateExists: true,
        templateIds: hits.map((t) => t.id),
        severities: [...new Set(hits.map((t) => t.severity))],
        tags: [...new Set(hits.flatMap((t) => t.tags))],
        cwes: [...new Set(hits.flatMap((t) => t.cwes))],
      } : { templateExists: false, templateIds: [], severities: [], tags: [], cwes: [] },
    };
  });
  return {
    ...index,
    entries,
    stats: {
      ...(index && index.stats),
      withNucleiTemplate: entries.filter((e) => e.nuclei.templateExists).length,
      nucleiCorpusSize: corpus ? corpus.stats.total : 0,
    },
    finding: false,
    severity: null,
  };
}

module.exports = {
  parseNucleiTemplate, parseNucleiMetadataDump,
  buildNucleiCorpus, queryNucleiCorpus, annotateCveIndexWithNuclei,
};
