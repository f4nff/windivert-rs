//! Build script.
//!
//! On the MSVC toolchain we hand the linker the same module-definition file
//! that upstream WinDivert ships (`windivert.def`). This guarantees the
//! produced `WinDivert.dll` exports *undecorated* symbol names on both x86 and
//! x64 (on x86, `extern "system"` is `stdcall`, which would otherwise be
//! name-mangled as `_WinDivertOpen@16` and break the documented ABI).
//!
//! On the GNU (mingw) toolchain `#[no_mangle] pub extern "system"` already
//! yields the correct undecorated names, so no `.def` is required.

fn main() {
    println!("cargo:rerun-if-changed=windivert.def");
    println!("cargo:rerun-if-changed=build.rs");

    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows") && target.contains("msvc") {
        let def = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("windivert.def");
        // /DEF:<file> tells link.exe which symbols to export, undecorated.
        println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def.display());
    }
}
