//! Build script for `wimlib-sys`.
//!
//! S21: probe for `libwim` and gate the FFI on `cfg(wimlib_present)`.
//! The rest of the workspace must build and test green when the library
//! is absent: in its default configuration this script never panics and
//! never fails the build, it only decides whether `wimlib_present` is
//! set (the opt-in strict switch below is the sole exception).
//!
//! Probe order (first hit wins):
//!
//! 1. `WIMLIB_SYS_FORCE_UNLINKED` set to any non-empty value except
//!    `0` — skip linking entirely (graceful-skip path for CI/hosts
//!    without wimlib).
//! 2. `WIMLIB_LIB_DIR` set to a non-empty directory — emit a
//!    `rustc-link-search` for it plus `rustc-link-lib=wim`.
//! 3. `pkg-config --exists wimlib` succeeds — emit one
//!    `rustc-link-search` per `-L` path from `pkg-config --libs-only-L
//!    wimlib`, plus `rustc-link-lib=wim`.
//! 4. Last resort: a well-known file (`libwim.so` / `libwim.a`, plus
//!    `libwim.dylib` on macOS) exists in the target-matched Linux
//!    multiarch directory (e.g. `/usr/lib/x86_64-linux-gnu`,
//!    `/usr/lib/aarch64-linux-gnu`), `/usr/lib`, or `/usr/lib64` — emit
//!    `rustc-link-search=native=<dir>` when in a multiarch or
//!    non-default directory, plus `rustc-link-lib=wim`.
//!
//! `WIMLIB_SYS_REQUIRE_LINKED` is an opt-in strictness switch: when
//! set truthy, the final "not found" branch panics with an actionable
//! message instead of silently compiling the unlinked facade. It never
//! overrides `WIMLIB_SYS_FORCE_UNLINKED` (an explicit request to skip
//! linking stays graceful) and changes nothing when the library is
//! found. Default builds remain unconditionally graceful.
//!
//! Only `std::process::Command` is used: no new Cargo dependencies.

#![forbid(unsafe_code)]

use std::process::Command;

#[path = "src/probe.rs"]
mod probe;

/// Emit the "not found" warning. This is the only warning this script
/// ever prints; the happy path stays silent.
fn declare_absent() {
    println!(
        "cargo:warning=wimlib not found; \
         wimlib-sys builds without FFI (linked() == false)"
    );
}

/// Emit the gate cfg. Callers print their own link lines first.
fn declare_present() {
    println!("cargo:rustc-cfg=wimlib_present");
}

/// True when `WIMLIB_SYS_REQUIRE_LINKED` is set to a truthy value
/// (empty and `"0"` count as unset, matching `FORCE_UNLINKED`).
fn require_linked() -> bool {
    std::env::var("WIMLIB_SYS_REQUIRE_LINKED").is_ok_and(|value| !value.is_empty() && value != "0")
}

/// Final "not found" branch: fail loudly when the caller demanded a
/// linked library, otherwise keep the historical graceful warning.
fn declare_absent_or_fail() {
    if require_linked() {
        panic!(
            "wimlib-sys: WIMLIB_SYS_REQUIRE_LINKED is set but libwim was not found; \
             install libwim-dev (or set WIMLIB_LIB_DIR to a directory containing \
             libwim) so WIM/ESD support is linked into this build"
        );
    }
    declare_absent();
}

/// True when `pkg-config --exists wimlib` succeeds. A missing
/// `pkg-config` binary (or any failure) is `false`, never an error.
fn pkg_config_exists() -> bool {
    Command::new("pkg-config")
        .args(["--exists", "wimlib"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// The `-L...` tokens from `pkg-config --libs-only-L wimlib`, if any.
/// Failure (or unparsable output) yields an empty list, never an error.
fn pkg_config_lib_dirs() -> Vec<String> {
    let output = Command::new("pkg-config")
        .args(["--libs-only-L", "wimlib"])
        .output();
    match output {
        Ok(result) if result.status.success() => String::from_utf8_lossy(&result.stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/probe.rs");
    println!("cargo:rerun-if-env-changed=WIMLIB_SYS_FORCE_UNLINKED");
    println!("cargo:rerun-if-env-changed=WIMLIB_SYS_REQUIRE_LINKED");
    println!("cargo:rerun-if-env-changed=WIMLIB_LIB_DIR");
    // Keep `unexpected_cfgs` quiet for the gate this script controls.
    println!("cargo:rustc-check-cfg=cfg(wimlib_present)");

    // 1. Forced unlink wins over everything (empty and "0" count as
    // unset, matching the usual truthiness convention).
    if let Ok(forced) = std::env::var("WIMLIB_SYS_FORCE_UNLINKED")
        && !forced.is_empty()
        && forced != "0"
    {
        declare_absent();
        return;
    }

    // 2. Explicit library directory.
    if let Ok(dir) = std::env::var("WIMLIB_LIB_DIR")
        && !dir.is_empty()
    {
        println!("cargo:rustc-link-search=native={dir}");
        println!("cargo:rustc-link-lib=wim");
        declare_present();
        return;
    }

    // 3. pkg-config probe.
    if pkg_config_exists() {
        for token in pkg_config_lib_dirs() {
            if let Some(dir) = token.strip_prefix("-L")
                && !dir.is_empty()
            {
                println!("cargo:rustc-link-search=native={dir}");
            }
        }
        println!("cargo:rustc-link-lib=wim");
        declare_present();
        return;
    }

    // 4. Last resort: well-known file locations, checking the target's
    // Debian/Ubuntu multiarch directory first on Linux, then `/usr/lib`
    // and `/usr/lib64`. Emit `rustc-link-search` for multiarch or
    // non-default directories (`dir != "/usr/lib"`).
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if let Some(dir) =
        probe::find_fallback_lib_dir(&target_arch, &target_os, &target_env, |candidate| {
            candidate.exists()
        })
    {
        if dir != "/usr/lib" {
            println!("cargo:rustc-link-search=native={dir}");
        }
        println!("cargo:rustc-link-lib=wim");
        declare_present();
        return;
    }

    declare_absent_or_fail();
}
