// SYNTHETIC sample — NOT the `transpose` crate's actual source.
// Minimal reproduction of the vulnerable pattern described in
// RUSTSEC-2023-0080 (CVE-2023-53156): `transpose::transpose` checks
// `input_width * input_height == output.len()`, but the multiplication
// itself can overflow in release mode, so the check can pass while the
// real product exceeds the output length, writing past the end of
// `output`. Advisory: https://github.com/RustSec/advisory-db/blob/main/crates/transpose/RUSTSEC-2023-0080.md
// Affected: transpose >= 0.1.0, patched >= 0.2.3.
// CWE-190 (Integer Overflow or Wraparound). Expected detector: rust-unchecked-arithmetic.

/// Transpose a row-major matrix. VULNERABLE: unchecked `*` in the guard.
pub fn transpose<T: Copy>(input: &[T], output: &mut [T], input_width: usize, input_height: usize) {
    // Guard overflows in release mode: if input_width * input_height wraps
    // to exactly output.len(), the check passes on a too-small output.
    assert!(input_width * input_height == output.len());
    assert!(input_width * input_height == input.len());
    for y in 0..input_height {
        for x in 0..input_width {
            output[x * input_height + y] = input[y * input_width + x];
        }
    }
}
