#[macro_use]
extern crate alloc;

mod allocator;
#[allow(dead_code)]
#[path = "../src/algorithms/blinding.rs"]
mod blinding;
mod exponent_blinding;
mod modulus_blinding;
mod pkcs1v15;
#[allow(dead_code)]
#[path = "../src/algorithms/pkcs1v15/selection.rs"]
mod selection;
// BINSEC 0.11.3 stops at `amoadd.w` in `Arc::clone` on RV32 and at
// `ldxr` and `dmb ishld` on AArch64 Linux. Re-enable these checks when
// the backend supports those instructions.
#[cfg(not(any(
    target_arch = "riscv32",
    all(target_arch = "aarch64", target_os = "linux")
)))]
mod raw_rsa;
#[allow(dead_code)]
#[path = "../src/algorithms/reduction.rs"]
mod reduction;

// Compile the actual private helper without adding a public API for the harness.
pub use rsa::errors;
#[allow(dead_code)]
#[path = "../src/algorithms/pad.rs"]
mod pad;
