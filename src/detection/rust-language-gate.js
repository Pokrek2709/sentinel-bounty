// Language gate for the five regex-layer Rust detectors
// (round 164, G-13): rust-unwrap-expect, rust-unsafe-block,
// rust-transmute, rust-static-mut, rust-unchecked-arithmetic.
//
// The Rust regex detectors scan whatever text they are handed,
// so before this gate they fired on non-Rust text: 23
// rust-unchecked-arithmetic findings on `.sol` files over 118
// invocations (19.49 per 100), and one cross-language "caught"
// under override (dvd-naive-receiver, a Solidity file whose
// label carries `function: null`). The gate refuses such input
// with the shared G-03 reason name `language-mismatch`.
//
// Two signals, either one refuses (an absent signal is no
// signal — a record carrying neither scans as written, exactly
// as every detector treats an absent `language`):
//   - `record.language`, when set, must name Rust (`rust` /
//     `rs`, case-insensitive), mirroring the Python gate
//     (tainted-py-ssrf) and the Solidity gate
//     (solidity-reentrancy), which refuse a wrong language
//     and scan as written when it is absent.
//   - `record.filename`, when set, must end in `.rs`. The
//     filename is a dedicated field: `source` is NOT read as
//     a path, because its established meaning is a free-form
//     source label (for example `damn-vulnerable-defi`), and
//     reading it as a filename would misfire on labels. The
//     harness (scripts/measure-recall.cjs) and the FP
//     measurement pass the file path as `filename`, so the
//     gate engages on every measurement path; the CLI
//     (`sentinel detect`) passes the record through as-is,
//     so a record carrying `language` and/or `filename`
//     engages it there too. A filename with no extension is
//     not a `.rs` file and refuses.
// A refusal is a throw, caught per record by the detector's
// own loop and counted in `skipped` with the reason in
// `errors` — the same shape as the content-cap and
// missing-content refusals. The gate never fires on Rust
// input: the positive controls are the check.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const RUST_LANGUAGES = new Set(['rust', 'rs']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

// The extension of a filename: the text after the last `.`
// in the last path segment, lowercased; '' when the segment
// has no dot, or the dot is its first character (a dotfile
// such as `.rs` is not a Rust source file). Backslash and
// forward-slash both separate segments.
function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

// Refuse non-Rust input for one Rust detector, or return
// silently when the record carries no refusing signal.
// Throws `<detector>: language-mismatch: ...` on refusal.
function checkRustLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !RUST_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not Rust.`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (fileExtension(record.filename) !== 'rs') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not Rust source (.rs).`);
    }
  }
}

module.exports = { checkRustLanguageGate, fileExtension, RUST_LANGUAGES, LANGUAGE_MISMATCH_REASON };
module.exports.checkRustLanguageGate = checkRustLanguageGate;
module.exports.fileExtension = fileExtension;
module.exports.RUST_LANGUAGES = RUST_LANGUAGES;
module.exports.LANGUAGE_MISMATCH_REASON = LANGUAGE_MISMATCH_REASON;
