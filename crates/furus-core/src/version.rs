//! [`version`], [`git_hash`] and [`user_agent`] (S02).
//!
//! `GIT_HASH` is baked in at compile time by `crates/furus-core/build.rs`
//! (`git rev-parse --short HEAD`, `"unknown"` when git is unavailable).

/// Crate version (workspace version, e.g. `"0.1.1"`).
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Short git hash of the build, or `"unknown"` when it could not be
/// determined (missing `.git`, git not installed, ...).
pub fn git_hash() -> &'static str {
    option_env!("GIT_HASH").unwrap_or("unknown")
}

/// The crate version packed the VHD footer's creator-version way:
/// major in the high 16 bits, minor in the low 16 (the patch segment
/// has no footer slot and is dropped; overlong segments saturate).
/// Unparseable segments count as zero, so an exotic version string
/// still yields a sane value.
pub fn version_u32() -> u32 {
    version_u32_of(version())
}

/// [`version_u32`] for an arbitrary `version` string (the testable
/// core of the packing).
fn version_u32_of(version: &str) -> u32 {
    let mut parts = version.split('.');
    let major = parts
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0)
        .min(0xFFFF);
    let minor = parts
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0)
        .min(0xFFFF);
    (major << 16) | minor
}

/// `furus-linux/<version> (<hash>)`, e.g. for update-check HTTP requests.
pub fn user_agent() -> String {
    format!(
        "furus-linux/{version} ({hash})",
        version = version(),
        hash = git_hash()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_pinned_workspace_version() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn hash_and_agent_are_non_empty() {
        assert!(!git_hash().is_empty());
        let agent = user_agent();
        assert!(
            agent.starts_with(&format!("furus-linux/{} (", env!("CARGO_PKG_VERSION"))),
            "{agent}"
        );
        assert!(agent.ends_with(')'), "{agent}");
    }

    #[test]
    fn version_u32_packs_major_and_minor() {
        // Concrete packed values, independent of the implementation's
        // own arithmetic: major into the high half, minor into the low
        // half, patch segment dropped.
        assert_eq!(version_u32_of("4.16.3"), 0x0004_0010);
        assert_eq!(version_u32_of("0.1.1"), 0x1);
        assert_eq!(version_u32_of("7"), 0x0007_0000);
        assert_eq!(version_u32_of("not.a.version"), 0x0);
        // The crate's own version flows through the same packing.
        assert_eq!(version_u32(), version_u32_of(version()));
    }
}
