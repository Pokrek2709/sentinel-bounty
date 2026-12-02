// CLEAN sample for the G-15 noise review (round 166) — a FRESH
// file, not a corpus file. Every `next_power_of_two` use here is
// legitimate: a small literal, the checked kin, a constant, an
// assert, a log line, and two capacity-feeding uses on runtime
// values. The last two are the honest residual noise: a regex
// layer cannot tell them from the flaw shape in
// corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs:17,
// so they are counted, not hidden.
//
// Expected counts (measured by the round-166 noise probe,
// /tmp/r166-noise-probe.cjs):
//   raw pattern matches (no guard): 6
//   OR guard (capacity-feeding OR receiver not a small
//     literal): 5 — constant, assert, log, cap-assign,
//     with_capacity argument
//   AND guard (capacity-feeding AND receiver not a small
//     literal): 2 — cap-assign, with_capacity argument
// The OR count (5) exceeds the gap-plan target of at most 2,
// so the coordinator second pass narrowed the guard to AND:
// AND is the shipped behavior, yielding exactly the two
// residual-noise findings below. See
// docs/detection-rust-unchecked-arithmetic-v1.md for the
// per-finding list.

fn small_literals() {
    // Small literal: harmless, suppressed by guard (b) — the
    // receiver is the integer literal 8 (< 1024) and the call
    // feeds no capacity decision.
    let n = 8usize.next_power_of_two();
    let _ = n;
}

fn checked_kin(n: usize) -> Option<usize> {
    // Checked kin: returns Option, so the caller handles the
    // overflow explicitly — never matched by the pattern.
    n.checked_next_power_of_two()
}

const TABLE_SIZE: usize = 64;

fn from_constant() -> usize {
    // Constant receiver: not a literal, so leg (b) holds —
    // but the value is only returned, never fed to a
    // capacity, so leg (a) fails and the AND guard stays
    // silent. (Under the OR guard as first proposed this
    // fired — pure noise the AND narrowing removes.)
    TABLE_SIZE.next_power_of_two()
}

fn assert_and_log(n: usize) {
    // Assert use: the value is only observed, never fed to a
    // capacity — leg (a) fails, so the AND guard stays
    // silent even though the receiver is a runtime value.
    assert_eq!(n.next_power_of_two(), 16);
    // Log use: same shape, same verdict.
    println!("next power of two: {}", n.next_power_of_two());
}

fn grow_buffer(wanted: usize) -> Vec<u8> {
    // Capacity-feeding on a runtime value: assigned to a `cap`
    // variable — indistinguishable from the flaw shape at the
    // regex layer. Residual noise (counted).
    let cap = wanted.next_power_of_two();
    Vec::with_capacity(cap)
}

fn reserve_more(n: usize) -> usize {
    // Capacity-feeding on a runtime value: argument of
    // `with_capacity` — indistinguishable from the flaw shape
    // at the regex layer. Residual noise (counted).
    Vec::with_capacity(n.next_power_of_two()).len()
}
