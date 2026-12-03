// REAL-CRATE excerpt — verbatim code from the `macroquad` crate, NOT synthetic.
// Source: macroquad 0.4.16, `src/telemetry.rs`, lines 1-22
// (the `PROFILER` mutable static and its accessor `get_profiler`).
// Tarball: https://static.crates.io/crates/macroquad/macroquad-0.4.16.crate
// SHA-256 verified against the crates.io index:
//   1cbd54d99d4d3ac59deed7ee4927bbbf4eb33a55635530af3be9395a55746090
// No lines edited, no lines reordered; surrounding code omitted, nothing added.
// Advisory: RUSTSEC-2025-0035 (GHSA-gg76-hg3v-5q6c) — "unprincipled use of
// mutable statics is pervasive throughout the library, making it possible to
// cause use-after-free in safe code"; no fixed version exists (patched = []).
// `PROFILER` is a module-level mutable static handed out as a mutable
// reference with a `'static` lifetime from safe code via `get_profiler()`,
// with no synchronization: concurrent access is a data race / undefined
// behaviour.
// CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization).
// Expected detector: rust-static-mut.
// NOTE: the flaw site (the `PROFILER` declaration) sits at module level,
// outside every function, so no function name can pin it — see the label note.

use crate::{get_context, get_quad_context, time::get_time};

use std::collections::HashMap;

static mut PROFILER: Option<Profiler> = None;

fn get_profiler() -> &'static mut Profiler {
    unsafe {
        PROFILER.get_or_insert_with(|| Profiler {
            frame: Frame::new(),
            queries: HashMap::new(),
            active_query: None,
            prev_frame: Frame::new(),
            enabled: false,
            enable_request: None,
            capture_request: false,
            capture: false,
            drawcalls: vec![],
            strings: vec![],
        })
    }
}
