//! Pure target-aware library search helper for `build.rs` and unit tests.
//!
//! Kept free of `unsafe` and free of external crates so `build.rs` and
//! `cargo test -p wimlib-sys` exercise the exact same multiarch mapping and
//! fallback search order.

use std::path::Path;

/// Map `(CARGO_CFG_TARGET_ARCH, CARGO_CFG_TARGET_OS, CARGO_CFG_TARGET_ENV)`
/// to the Debian/Ubuntu multiarch library directory where `libwim-dev`
/// installs `libwim.so` / `libwim.a`.
pub(crate) fn linux_multiarch_dir(arch: &str, os: &str, env: &str) -> Option<&'static str> {
    if os != "linux" {
        return None;
    }
    match (arch, env) {
        ("x86_64", "gnu") => Some("/usr/lib/x86_64-linux-gnu"),
        ("aarch64", "gnu") => Some("/usr/lib/aarch64-linux-gnu"),
        ("arm", "gnueabihf") => Some("/usr/lib/arm-linux-gnueabihf"),
        ("arm", "gnueabi") => Some("/usr/lib/arm-linux-gnueabi"),
        ("riscv64", "gnu") => Some("/usr/lib/riscv64-linux-gnu"),
        ("x86", "gnu") => Some("/usr/lib/i386-linux-gnu"),
        _ => None,
    }
}

/// Ordered fallback directories to probe when `WIMLIB_LIB_DIR` and
/// `pkg-config` did not locate `libwim`.
///
/// On Linux, the target-matched multiarch directory is probed first so a
/// multiarch `libwim-dev` install wins before `/usr/lib` and `/usr/lib64`.
pub(crate) fn fallback_lib_dirs(arch: &str, os: &str, env: &str) -> Vec<&'static str> {
    let mut dirs = Vec::with_capacity(3);
    if let Some(multiarch) = linux_multiarch_dir(arch, os, env) {
        dirs.push(multiarch);
    }
    dirs.push("/usr/lib");
    dirs.push("/usr/lib64");
    dirs
}

/// Library filenames to probe inside each fallback directory.
pub(crate) fn fallback_lib_filenames(os: &str) -> &'static [&'static str] {
    if os == "macos" {
        &["libwim.so", "libwim.a", "libwim.dylib"]
    } else {
        &["libwim.so", "libwim.a"]
    }
}

/// Return the first fallback directory containing a `libwim` shared or static
/// library according to `exists`.
pub(crate) fn find_fallback_lib_dir(
    arch: &str,
    os: &str,
    env: &str,
    mut exists: impl FnMut(&Path) -> bool,
) -> Option<&'static str> {
    let filenames = fallback_lib_filenames(os);
    for dir in fallback_lib_dirs(arch, os, env) {
        for filename in filenames {
            let candidate = Path::new(dir).join(filename);
            if exists(&candidate) {
                return Some(dir);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_multiarch_dir_maps_known_debian_ubuntu_targets() {
        assert_eq!(
            linux_multiarch_dir("x86_64", "linux", "gnu"),
            Some("/usr/lib/x86_64-linux-gnu")
        );
        assert_eq!(
            linux_multiarch_dir("aarch64", "linux", "gnu"),
            Some("/usr/lib/aarch64-linux-gnu")
        );
        assert_eq!(
            linux_multiarch_dir("arm", "linux", "gnueabihf"),
            Some("/usr/lib/arm-linux-gnueabihf")
        );
        assert_eq!(
            linux_multiarch_dir("arm", "linux", "gnueabi"),
            Some("/usr/lib/arm-linux-gnueabi")
        );
        assert_eq!(
            linux_multiarch_dir("riscv64", "linux", "gnu"),
            Some("/usr/lib/riscv64-linux-gnu")
        );
        assert_eq!(
            linux_multiarch_dir("x86", "linux", "gnu"),
            Some("/usr/lib/i386-linux-gnu")
        );
        assert_eq!(linux_multiarch_dir("x86_64", "linux", "musl"), None);
        assert_eq!(linux_multiarch_dir("x86_64", "macos", "gnu"), None);
    }

    #[test]
    fn fallback_search_prefers_target_multiarch_dir_then_usr_lib_then_lib64() {
        assert_eq!(
            fallback_lib_dirs("aarch64", "linux", "gnu"),
            vec!["/usr/lib/aarch64-linux-gnu", "/usr/lib", "/usr/lib64"]
        );
        assert_eq!(
            fallback_lib_dirs("x86_64", "macos", ""),
            vec!["/usr/lib", "/usr/lib64"]
        );

        // When both multiarch and /usr/lib exist, multiarch wins on Linux.
        let found = find_fallback_lib_dir("x86_64", "linux", "gnu", |path| {
            path == Path::new("/usr/lib/x86_64-linux-gnu/libwim.so")
                || path == Path::new("/usr/lib/libwim.so")
        });
        assert_eq!(found, Some("/usr/lib/x86_64-linux-gnu"));

        // Static archive in aarch64 multiarch dir is found.
        let found = find_fallback_lib_dir("aarch64", "linux", "gnu", |path| {
            path == Path::new("/usr/lib/aarch64-linux-gnu/libwim.a")
        });
        assert_eq!(found, Some("/usr/lib/aarch64-linux-gnu"));

        // macOS probes libwim.dylib.
        let found = find_fallback_lib_dir("aarch64", "macos", "", |path| {
            path == Path::new("/usr/lib/libwim.dylib")
        });
        assert_eq!(found, Some("/usr/lib"));

        // Linux does not probe libwim.dylib.
        let found = find_fallback_lib_dir("x86_64", "linux", "gnu", |path| {
            path == Path::new("/usr/lib/libwim.dylib")
        });
        assert_eq!(found, None);

        // /usr/lib64 fallback works when multiarch and /usr/lib are absent.
        let found = find_fallback_lib_dir("x86_64", "linux", "gnu", |path| {
            path == Path::new("/usr/lib64/libwim.so")
        });
        assert_eq!(found, Some("/usr/lib64"));
    }
}
