// SYNTHETIC sample — NOT the `mopa` crate's actual source.
// Minimal reproduction of the unsound pattern described in
// RUSTSEC-2021-0095 (CVE-2021-45695): `mopa` redefines the deprecated
// `core::raw::TraitObject` struct and transmutes `&dyn Trait` into it
// to read the `data` pointer for downcasting. The compiler reserves the
// right to change the layout of `&dyn Trait`, so the transmute can read
// the vtable as data (or vice versa) — unsound.
// Advisory: https://github.com/RustSec/advisory-db/blob/main/crates/mopa/RUSTSEC-2021-0095.md
// Affected: all versions (patched = none; crate unmaintained).
// CWE-704 (Incorrect Type Conversion or Cast). Expected detector: rust-transmute.

/// Redefinition of the deprecated `core::raw::TraitObject` layout.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct TraitObject {
    pub data: *mut (),
    pub vtable: *mut (),
}

/// VULNERABLE: transmutes `&dyn Trait` into `TraitObject` to steal the
/// data pointer. Layout of `&dyn Trait` is not guaranteed by the compiler.
pub unsafe fn downcast_data_ptr<T: ?Sized>(t: &T) -> *mut () {
    let obj: TraitObject = core::mem::transmute(t);
    obj.data
}
