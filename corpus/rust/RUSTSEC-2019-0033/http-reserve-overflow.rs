// SYNTHETIC sample — NOT the `http` crate's actual source.
// Minimal reproduction of the vulnerable pattern described in
// RUSTSEC-2019-0033 (CVE-2019-25008, CVE-2020-25574):
// `http::header::HeaderMap::reserve` used `usize::next_power_of_two()`
// to compute the grown capacity; in release mode that silently wraps
// to 0 for a sufficiently large input, and a non-empty map then calls
// `grow(0)` and loops forever (denial of service).
// Advisory: https://github.com/RustSec/advisory-db/blob/main/crates/http/RUSTSEC-2019-0033.md
// Affected: http < 0.1.20, patched >= 0.1.20.
// CWE-190 (Integer Overflow or Wraparound). Expected detector: rust-unchecked-arithmetic.

/// Grow a header map's capacity. VULNERABLE: `next_power_of_two` wraps to 0.
pub fn reserve(current_cap: usize, additional: usize) -> usize {
    let wanted = current_cap + additional;
    // In release mode this wraps to 0 when `wanted` is huge; callers that
    // then grow(0) on a non-empty map spin forever.
    wanted.next_power_of_two()
}
