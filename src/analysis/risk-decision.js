'use strict';
// Risk-decision document generator (round 290): "keputusan risiko
// ini, persisnya apa yang dipertaruhkan?"
//
// Round 288 built the live-hunting pre-flight gate: grey programs
// (written rules silent on automated/AI assistance, safe harbor
// conditional or unrecorded) are no-go, and the gate's own limit
// note says such a program becomes huntable only when it states
// the rule or the user records an explicit risk decision against
// the no-go. Until now that decision had no document shape: the
// watchlist reasoning lived in prose notes of different ages, and
// a user asked to decide could not see, on one page, what the
// written rules actually permit, what is grey, what the
// consequences are, and what each choice commits to.
//
// This generator renders that page from a structured record:
//   - what the written rules permit, verbatim (quote + source pin)
//     — a recorded summary of a rule is NOT a verbatim quote and
//     is rendered as its own, weaker class, never upgraded;
//   - what is grey / unwritten (assessed unknown: checked on a
//     stated date and not stated — distinct from missing data);
//   - consequences per category (account ban, reward forfeit,
//     legal, KYC), each stated / possible / unknown with a pin;
//   - recorded opening conditions with met/unmet/unknown status;
//   - the current r288 pre-flight verdict, embedded by running
//     evaluateLiveHuntingPreflight on the record's preflightRecord
//     (absent record = not-run, stated as such, never assumed go);
//   - the three options (buka / tetap-watchlist / skip) with what
//     each commits to, a recommendation with its blockers, and the
//     exact reply phrases the user can give.
//
// Recommendation discipline (fail-closed):
//   skip            a written rule prohibits the planned method
//                   (verbatim or recorded — re-reading could
//                   revisit, hunting against it cannot);
//   unknown         data is missing (a dimension or consequence
//                   absent/unpinned, no provenance) — no
//                   recommendation is manufactured from gaps;
//   buka            only when every dimension is explicit-verbatim
//                   compliant, the r288 pre-flight verdict is go,
//                   every recorded opening condition is met, and
//                   no consequence is assessed unknown;
//   tetap-watchlist everything else that is fully assessed: grey
//                   dimensions, recorded-but-not-verbatim rules,
//                   pre-flight no-go/not-run, unmet conditions.
//                   Opening from here is possible only as an
//                   explicit user risk decision recorded against
//                   the named blockers — the document says so.
//
// The generator judges the record, not the program page, and it
// authorizes nothing: even a buka recommendation still needs the
// user's explicit word, a fresh verbatim re-read, and a pre-flight
// go at session time. Zero network; it never contacts a target.

const {
  RULE_DIMENSIONS,
  evaluateLiveHuntingPreflight,
} = require('./live-hunting-preflight.js');

const CONSEQUENCE_CATEGORIES = Object.freeze([
  'account-ban', 'reward-forfeit', 'legal', 'kyc',
]);
const CONSEQUENCE_LABELS = Object.freeze({
  'account-ban': 'Ban / penutupan akun',
  'reward-forfeit': 'Reward hangus',
  legal: 'Hukum / safe harbor',
  kyc: 'KYC / identitas pembayaran',
});
const DIMENSION_LABELS = Object.freeze({
  scope: 'Scope',
  'own-accounts': 'Akun sendiri',
  'rate-limit': 'Rate limit',
  'scanner-dos': 'Scanner / DoS',
  'safe-harbor': 'Safe harbor',
  'automated-ai': 'Automated / AI',
});
const RECOMMENDATIONS = Object.freeze([
  'buka', 'tetap-watchlist', 'skip', 'unknown',
]);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// Classify one rule dimension. The classes keep three things
// apart that prose notes blur: a verbatim quote held now, a
// recorded summary of an explicit rule (dated, weaker), and an
// assessed unknown (checked, not stated). Anything unpinned or
// absent is missing data, not grey.
function classifyDimension(entry) {
  if (!isObj(entry)) return 'missing';
  const pinned = nonEmptyString(entry.source) &&
    nonEmptyString(entry.recordedAt) &&
    !Number.isNaN(Date.parse(entry.recordedAt));
  if (entry.state === 'unknown') {
    return pinned ? 'unknown-assessed' : 'missing';
  }
  if (entry.state !== 'explicit-compliant' &&
      entry.state !== 'explicit-prohibits-plan') {
    return 'missing';
  }
  if (!pinned || !nonEmptyString(entry.quote)) return 'missing';
  const suffix = entry.state === 'explicit-compliant'
    ? 'compliant' : 'prohibits-plan';
  if (entry.quoteKind === 'verbatim') return `explicit-verbatim-${suffix}`;
  if (entry.quoteKind === 'recorded-summary') {
    return `explicit-recorded-${suffix}`;
  }
  return 'missing';
}

function classifyConsequence(entry) {
  if (!isObj(entry) || !nonEmptyString(entry.detail) ||
      !nonEmptyString(entry.pin)) {
    return 'missing';
  }
  if (!['stated', 'possible', 'unknown'].includes(entry.assessment)) {
    return 'missing';
  }
  return entry.assessment;
}

function generateRiskDecision(record, nowIso) {
  const now = Date.parse(nowIso);
  const rec = isObj(record) ? record : {};
  const program = nonEmptyString(rec.program) ? rec.program.trim() : null;

  const dimensions = {};
  for (const dim of RULE_DIMENSIONS) {
    dimensions[dim] = classifyDimension(
      isObj(rec.rules) ? rec.rules[dim] : undefined);
  }
  const consequences = {};
  for (const cat of CONSEQUENCE_CATEGORIES) {
    consequences[cat] = classifyConsequence(
      isObj(rec.consequences) ? rec.consequences[cat] : undefined);
  }
  const conditions = Array.isArray(rec.openingConditions)
    ? rec.openingConditions : null;

  // Missing-data inventory: fail-closed, named one by one.
  const missing = [];
  if (!program) missing.push('program');
  if (!nonEmptyString(rec.targetClass)) missing.push('targetClass');
  if (!nonEmptyString(rec.asOf) || Number.isNaN(Date.parse(rec.asOf))) {
    missing.push('asOf (tanggal data tercatat)');
  }
  if (!Array.isArray(rec.dataSources) || rec.dataSources.length === 0 ||
      !rec.dataSources.every((s) => isObj(s) &&
        nonEmptyString(s.pin) && nonEmptyString(s.date))) {
    missing.push('dataSources (pin + tanggal per sumber)');
  }
  if (!isObj(rec.reward) || !nonEmptyString(rec.reward.summary) ||
      !nonEmptyString(rec.reward.pin)) {
    missing.push('reward (ringkasan + pin)');
  }
  for (const dim of RULE_DIMENSIONS) {
    if (dimensions[dim] === 'missing') missing.push(`rules.${dim}`);
  }
  for (const cat of CONSEQUENCE_CATEGORIES) {
    if (consequences[cat] === 'missing') {
      missing.push(`consequences.${cat}`);
    }
  }
  if (conditions === null ||
      !conditions.every((c) => isObj(c) &&
        nonEmptyString(c.condition) &&
        ['met', 'unmet', 'unknown'].includes(c.status) &&
        nonEmptyString(c.pin))) {
    missing.push('openingConditions (kondisi + status + pin)');
  }

  // Current r288 pre-flight verdict, embedded, never assumed.
  let preflight;
  if (isObj(rec.preflightRecord) && !Number.isNaN(now)) {
    const verdict = evaluateLiveHuntingPreflight(rec.preflightRecord, nowIso);
    preflight = {
      decision: verdict.decision,
      huntingAllowed: verdict.huntingAllowed,
      failingGates: verdict.gates.filter((g) => !g.ok)
        .map((g) => ({ gate: g.gate, reasons: g.reasons })),
    };
  } else {
    preflight = { decision: 'not-run', huntingAllowed: false, failingGates: [] };
  }

  const grey = [];
  for (const dim of RULE_DIMENSIONS) {
    if (dimensions[dim] === 'unknown-assessed') {
      grey.push(`rules.${dim}: tidak dinyatakan tertulis ` +
        `(terkonfirmasi abu-abu per ${rec.rules[dim].recordedAt})`);
    } else if (dimensions[dim].startsWith('explicit-recorded-')) {
      grey.push(`rules.${dim}: tercatat eksplisit per ` +
        `${rec.rules[dim].recordedAt} tetapi kutipan verbatim ` +
        'belum dipegang — wajib baca ulang sebelum buka');
    }
  }
  for (const cat of CONSEQUENCE_CATEGORIES) {
    if (consequences[cat] === 'unknown') {
      grey.push(`consequences.${cat}: unknown — belum terkonfirmasi`);
    }
  }

  const blockers = [...grey];
  if (preflight.decision !== 'go') {
    blockers.push(preflight.decision === 'not-run'
      ? 'pre-flight r288 belum dijalankan (not-run) — verdict go ' +
        'tidak boleh diasumsikan'
      : 'pre-flight r288 saat ini: no-go');
  }
  if (conditions) {
    for (const c of conditions) {
      if (c.status !== 'met') {
        blockers.push(`syarat membuka belum terpenuhi (${c.status}): ` +
          c.condition);
      }
    }
  }

  const prohibits = RULE_DIMENSIONS.filter((dim) =>
    dimensions[dim].endsWith('prohibits-plan'));

  let recommendation;
  if (prohibits.length > 0) {
    recommendation = 'skip';
  } else if (missing.length > 0 || Number.isNaN(now)) {
    recommendation = 'unknown';
  } else if (blockers.length === 0 &&
      RULE_DIMENSIONS.every((dim) =>
        dimensions[dim] === 'explicit-verbatim-compliant')) {
    recommendation = 'buka';
  } else {
    recommendation = 'tetap-watchlist';
  }

  const result = {
    ok: recommendation !== 'unknown',
    program,
    recommendation,
    dimensions,
    consequences,
    grey,
    blockers,
    missing,
    preflight,
    options: ['buka', 'tetap-watchlist', 'skip'],
    userPhrases: program ? [
      `Buka ${program}`,
      `Tetap watchlist ${program}`,
      `Skip ${program}`,
    ] : [],
  };
  result.markdown = renderMarkdown(rec, result, now);
  return result;
}

function renderMarkdown(rec, r, now) {
  const program = r.program || '(program tidak tercatat)';
  const lines = [];
  const asOf = nonEmptyString(rec.asOf) ? rec.asOf : 'unknown';
  const ageDays = (!Number.isNaN(now) && !Number.isNaN(Date.parse(asOf)))
    ? Math.floor((now - Date.parse(asOf)) / 86400000) : null;
  lines.push(`# Dokumen keputusan risiko — ${program}`);
  lines.push('');
  lines.push(`- Kelas target: ${rec.targetClass || 'unknown'}`);
  lines.push(`- Reward tercatat: ${isObj(rec.reward) && rec.reward.summary
    ? `${rec.reward.summary} (pin: ${rec.reward.pin || 'unknown'})`
    : 'unknown'}`);
  lines.push(`- Data tercatat per: ${asOf}` +
    (ageDays !== null && ageDays > 0
      ? ` (${ageDays} hari sebelum dokumen ini dibuat)` : ''));
  lines.push('- Provenance: dokumen ini disusun dari data tercatat ' +
    'di bawah, bukan bacaan live halaman program hari ini. ' +
    'Kutipan verbatim + bacaan segar (≤24 jam) wajib sebelum ' +
    'kata "buka" dieksekusi.');
  if (Array.isArray(rec.dataSources)) {
    for (const s of rec.dataSources) {
      if (isObj(s)) {
        lines.push(`  - sumber: ${s.pin || 'unknown'} (${s.date || 'unknown'})` +
          (s.note ? ` — ${s.note}` : ''));
      }
    }
  }
  if (nonEmptyString(rec.plannedMethod)) {
    lines.push(`- Metode yang direncanakan: ${rec.plannedMethod}`);
  }
  lines.push('');

  lines.push('## Yang aturan tertulis izinkan (verbatim)');
  lines.push('');
  let anyVerbatim = false;
  for (const dim of RULE_DIMENSIONS) {
    if (r.dimensions[dim].startsWith('explicit-verbatim-')) {
      anyVerbatim = true;
      const e = rec.rules[dim];
      lines.push(`- **${DIMENSION_LABELS[dim]}** (${r.dimensions[dim]}): ` +
        `"${e.quote}" — pin: ${e.source}, dibaca ${e.recordedAt}`);
    }
  }
  if (!anyVerbatim) {
    lines.push('- Tidak ada kutipan verbatim yang dipegang saat ini. ' +
      'Yang ada hanya ringkasan tercatat di bawah — itu bukan ' +
      'kutipan, dan tidak dihitung sebagai izin tertulis.');
  }
  lines.push('');
  lines.push('### Tercatat eksplisit (ringkasan tercatat, bukan kutipan verbatim)');
  lines.push('');
  let anyRecorded = false;
  for (const dim of RULE_DIMENSIONS) {
    if (r.dimensions[dim].startsWith('explicit-recorded-')) {
      anyRecorded = true;
      const e = rec.rules[dim];
      lines.push(`- **${DIMENSION_LABELS[dim]}** (${r.dimensions[dim]}, ` +
        `tercatat ${e.recordedAt}): ${e.quote} — pin: ${e.source}`);
    }
  }
  if (!anyRecorded) lines.push('- (tidak ada)');
  lines.push('');

  lines.push('## Yang abu-abu / tidak tertulis');
  lines.push('');
  if (r.grey.length === 0) {
    lines.push('- Tidak ada: semua dimensi eksplisit verbatim dan ' +
      'semua konsekuensi terkonfirmasi.');
  } else {
    for (const g of r.grey) lines.push(`- ${g}`);
  }
  for (const dim of RULE_DIMENSIONS) {
    if (r.dimensions[dim] === 'unknown-assessed' &&
        nonEmptyString(rec.rules[dim].note)) {
      lines.push(`  - catatan ${dim}: ${rec.rules[dim].note}`);
    }
  }
  lines.push('');

  lines.push('## Konsekuensi');
  lines.push('');
  for (const cat of CONSEQUENCE_CATEGORIES) {
    const e = isObj(rec.consequences) ? rec.consequences[cat] : null;
    if (r.consequences[cat] === 'missing' || !isObj(e)) {
      lines.push(`- **${CONSEQUENCE_LABELS[cat]}**: unknown — ` +
        'data kurang, belum dinilai (fail-closed).');
    } else {
      lines.push(`- **${CONSEQUENCE_LABELS[cat]}** ` +
        `(${r.consequences[cat]}): ${e.detail} — pin: ${e.pin}`);
    }
  }
  lines.push('');

  lines.push('## Syarat membuka tercatat');
  lines.push('');
  if (Array.isArray(rec.openingConditions) &&
      rec.openingConditions.length > 0) {
    for (const c of rec.openingConditions) {
      if (isObj(c)) {
        lines.push(`- [${c.status || 'unknown'}] ${c.condition || 'unknown'}` +
          ` — pin: ${c.pin || 'unknown'}`);
      }
    }
  } else {
    lines.push('- (tidak ada syarat tercatat / data kurang)');
  }
  lines.push('');

  lines.push('## Verdict pre-flight r288 saat ini');
  lines.push('');
  if (r.preflight.decision === 'not-run') {
    lines.push('- **not-run**: record pre-flight tidak disertakan; ' +
      'verdict go tidak boleh diasumsikan. Jalankan gerbang r288 ' +
      'dengan bacaan verbatim segar sebelum sesi live apa pun.');
  } else {
    lines.push(`- **${r.preflight.decision}** ` +
      `(huntingAllowed: ${r.preflight.huntingAllowed})`);
    for (const g of r.preflight.failingGates) {
      lines.push(`  - gerbang gagal: ${g.gate}`);
      for (const reason of g.reasons) lines.push(`    - ${reason}`);
    }
    lines.push('- Catatan: gerbang r288 hanya menerima kutipan ' +
      'verbatim segar (≤24 jam); ringkasan tercatat lama di atas ' +
      'membaca unknown/stale di gerbang, dan itu disengaja.');
  }
  lines.push('');

  lines.push('## Opsi');
  lines.push('');
  lines.push('1. **Buka** — mulai persiapan hunting live: baca ulang ' +
    'aturan verbatim hari itu, enroll akun sendiri, jalankan ' +
    'pre-flight r288 sampai go, baru sesi pertama. ' +
    (r.recommendation === 'buka'
      ? 'Sesuai rekomendasi dokumen ini.'
      : 'Melawan rekomendasi dokumen ini' +
        (r.preflight.decision === 'no-go'
          ? ' dan melawan verdict no-go r288'
          : '') +
        ': hanya sah sebagai keputusan risiko eksplisit pengguna ' +
        'yang tercatat terhadap blocker di bawah.'));
  lines.push('2. **Tetap watchlist** — tidak ada hunting/login; ' +
    'target dipantau, dokumen ini diperbarui bila aturan tertulis ' +
    'berubah atau syarat membuka terpenuhi.');
  lines.push('3. **Skip** — target ditutup; tidak dipantau dan tidak ' +
    'dibuka lagi kecuali pengguna membuka ulang secara eksplisit.');
  lines.push('');

  lines.push('## Rekomendasi');
  lines.push('');
  if (r.recommendation === 'buka') {
    lines.push('**Buka** — semua dimensi eksplisit verbatim, ' +
      'pre-flight r288 go, syarat membuka terpenuhi, tidak ada ' +
      'konsekuensi unknown. Tetap butuh kata eksplisit pengguna; ' +
      'dokumen ini tidak mengotorisasi hunting dengan sendirinya.');
  } else if (r.recommendation === 'skip') {
    lines.push('**Skip** — aturan tertulis melarang metode yang ' +
      'direncanakan. Hunting melawan larangan tertulis bukan ' +
      'keputusan risiko yang ditawarkan dokumen ini; hanya ' +
      'bacaan ulang yang membuktikan sebaliknya yang mengubahnya.');
  } else if (r.recommendation === 'unknown') {
    lines.push('**Unknown (fail-closed)** — data kurang, rekomendasi ' +
      'tidak dibuat dari celah. Secara default target tetap ' +
      'watchlist sampai data berikut dilengkapi:');
    for (const m of r.missing) lines.push(`- data kurang: ${m}`);
  } else {
    lines.push('**Tetap watchlist** — data lengkap tetapi blocker ' +
      'berikut belum terangkat:');
    for (const b of r.blockers) lines.push(`- blocker: ${b}`);
    lines.push('');
    lines.push('Membuka dari posisi ini adalah keputusan risiko ' +
      'eksplisit pengguna melawan blocker di atas, dan harus ' +
      'tercatat sebagai itu — diam-diam menganggap abu-abu ' +
      'sebagai izin tidak pernah menjadi opsi.');
  }
  lines.push('');

  lines.push('## Kata pengguna (pilih satu, persis)');
  lines.push('');
  if (r.userPhrases.length > 0) {
    for (const p of r.userPhrases) lines.push(`- "${p}"`);
  } else {
    lines.push('- (program tidak tercatat — lengkapi data dulu)');
  }
  lines.push('');
  lines.push('Dokumen ini tidak mengotorisasi hunting, login, atau ' +
    'submit apa pun. Kata "buka" pun tetap melewati bacaan ' +
    'verbatim segar + pre-flight r288 go + enroll akun sendiri ' +
    'sebelum request live pertama.');
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  CONSEQUENCE_CATEGORIES,
  RECOMMENDATIONS,
  classifyDimension,
  classifyConsequence,
  generateRiskDecision,
};
