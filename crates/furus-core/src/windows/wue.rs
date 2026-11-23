//! Windows User Experience (S37, slice 1) — validation of the host-side
//! choices carried by [`furus_proto::WindowsCustomization`].
//!
//! The unattend XML generator lands in the next slice; this module owns
//! only the fail-closed checks that make a hand-built plan's username and
//! locale safe to interpolate into that XML. Every error is an
//! [`CoreError::InvalidInput`] with a message fit for the helper's
//! `invalid_username` / `invalid_locale` refusals.

use crate::error::CoreError;

/// Validate a local account username against the Windows SAM rules.
///
/// The SAM account name is limited to 20 characters and rejects control
/// characters, the characters Windows forbids in a NetBIOS/SAM name, and
/// leading/trailing dots or spaces. Built-in and reserved device names are
/// refused case-insensitively so setup cannot be tricked into creating a
/// second `Administrator` (or a `CON` device alias).
pub fn validate_username(name: &str) -> Result<(), CoreError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CoreError::invalid(
            "local account username must not be empty",
        ));
    }
    // Check the raw input here: `trim()` above only decides emptiness, so
    // a name padded with spaces is still refused rather than silently
    // rewritten.
    if name.starts_with([' ', '.']) || name.ends_with([' ', '.']) {
        return Err(CoreError::invalid(
            "local account username must not start or end with a dot or space",
        ));
    }
    if trimmed.chars().count() > 20 {
        return Err(CoreError::invalid(
            "local account username must be at most 20 characters (the Windows SAM limit)",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CoreError::invalid(
            "local account username must not contain control characters",
        ));
    }
    const FORBIDDEN: &str = "\\/\"[]:|<>+=;,?*@";
    if trimmed.chars().any(|c| FORBIDDEN.contains(c)) {
        return Err(CoreError::invalid(
            "local account username contains a forbidden character (\\ / \" [ ] : | < > + = ; , ? * @)",
        ));
    }
    const RESERVED: [&str; 8] = [
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "con",
        "prn",
        "aux",
        "nul",
    ];
    if RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
    {
        return Err(CoreError::invalid(
            "local account username is reserved by Windows; choose another name",
        ));
    }
    Ok(())
}

/// Validate a BCP-47-like locale tag for the installed Windows.
///
/// Deliberately a shape check, not a full BCP-47 registry lookup: the tag
/// is `[A-Za-z0-9-]+`, 2..=35 characters, without a leading or trailing
/// hyphen. That is enough to keep the value safe to place in unattend XML
/// and to reject a locale tag that was really a path or a shell fragment.
pub fn validate_locale_tag(tag: &str) -> Result<(), CoreError> {
    if tag.len() < 2 || tag.len() > 35 {
        return Err(CoreError::invalid(
            "regional locale must be between 2 and 35 characters",
        ));
    }
    if !tag
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(CoreError::invalid(
            "regional locale must contain only ASCII letters, digits and hyphens",
        ));
    }
    if tag.starts_with('-') || tag.ends_with('-') {
        return Err(CoreError::invalid(
            "regional locale must not start or end with a hyphen",
        ));
    }
    Ok(())
}

/// Best-effort default locale from the host environment, in the usual
/// POSIX priority order: `LC_ALL`, then `LC_MESSAGES`, then `LANG`.
///
/// The first *set, non-empty* variable wins; if it cannot be parsed the
/// result is `None` (the GUI then leaves the tag unset instead of guessing
/// from a later variable). `C`, `POSIX` (also with an encoding suffix)
/// are "no locale" and yield `None`.
#[must_use]
pub fn host_locale_to_windows_tag() -> Option<String> {
    let raw = ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|key| {
        std::env::var(key)
            .ok()
            .filter(|value| !value.trim().is_empty())
    })?;
    parse_host_locale(&raw)
}

/// Parse one POSIX locale value into a Windows tag. `en_US.UTF-8` becomes
/// `en-US`, `fa_IR.UTF-8` becomes `fa-IR`, `de_DE` becomes `de-DE`.
/// Private so tests can exercise the parsing without mutating the
/// process environment (which would race parallel unit tests).
fn parse_host_locale(raw: &str) -> Option<String> {
    let value = raw.trim();
    // POSIX shape: language[_territory][.codeset][@modifier].
    let locale = value.split_once('@').map_or(value, |(head, _)| head);
    let locale = locale.split_once('.').map_or(locale, |(head, _)| head);
    let locale = locale.trim();
    if locale.is_empty() || locale == "C" || locale == "POSIX" {
        return None;
    }
    let mut parts = locale.split('_');
    let language = parts.next()?;
    let region = parts.next();
    // More than `<language>_<region>` is not a locale we can map; fail
    // closed rather than inventing a tag.
    if language.is_empty() || parts.next().is_some() || region == Some("") {
        return None;
    }
    let mut tag = language.to_ascii_lowercase();
    if let Some(region) = region {
        tag.push('-');
        tag.push_str(&region.to_ascii_uppercase());
    }
    validate_locale_tag(&tag).ok()?;
    Some(tag)
}

#[cfg(test)]
mod tests {
    use super::parse_host_locale;
    use super::validate_locale_tag;
    use super::validate_username;

    fn refused(result: Result<(), crate::error::CoreError>) -> String {
        match result {
            Ok(()) => panic!("expected a refusal, got acceptance"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn valid_usernames_are_accepted() {
        for name in ["alice", "Alice_1", "user.name", "a", &"x".repeat(20)] {
            validate_username(name).unwrap_or_else(|error| panic!("'{name}': {error}"));
        }
    }

    #[test]
    fn reserved_usernames_are_refused_case_insensitively() {
        for name in [
            "Administrator",
            "ADMINISTRATOR",
            "guest",
            "DefaultAccount",
            "WDAGUtilityAccount",
            "con",
            "PRN",
            "aux",
            "nul",
        ] {
            let message = refused(validate_username(name));
            assert!(message.contains("reserved"), "'{name}': {message}");
        }
    }

    #[test]
    fn usernames_over_twenty_characters_are_refused() {
        let message = refused(validate_username(&"a".repeat(21)));
        assert!(message.contains("20 characters"), "{message}");
    }

    #[test]
    fn forbidden_and_control_characters_are_refused() {
        for name in [
            "bad\\name",
            "bad/name",
            "bad\"name",
            "bad[name]",
            "bad:name",
            "bad|name",
            "bad<name>",
            "bad+name",
            "bad=name",
            "bad;name",
            "bad,name",
            "bad?name",
            "bad*name",
            "bad@name",
            "bad\nname",
            "bad\u{0000}name",
        ] {
            refused(validate_username(name));
        }
    }

    #[test]
    fn leading_and_trailing_dots_or_spaces_are_refused() {
        for name in [".alice", "alice.", " alice", "alice ", "  "] {
            let message = refused(validate_username(name));
            assert!(
                message.contains("dot or space") || name.trim().is_empty(),
                "{message}"
            );
        }
        refused(validate_username(""));
    }

    #[test]
    fn valid_locale_tags_are_accepted() {
        for tag in ["en-US", "fa-IR", "de", "zh-Hans-CN", "en-US-POSIX", "a1-b2"] {
            validate_locale_tag(tag).unwrap_or_else(|error| panic!("'{tag}': {error}"));
        }
    }

    #[test]
    fn invalid_locale_tags_are_refused() {
        for tag in [
            "",
            "a",
            "-en",
            "en-",
            "en_US",
            "en US",
            "en/../../etc",
            "é-FR",
            &"a".repeat(36),
        ] {
            refused(validate_locale_tag(tag));
        }
    }

    #[test]
    fn host_locale_values_map_to_windows_tags() {
        assert_eq!(parse_host_locale("en_US.UTF-8").as_deref(), Some("en-US"));
        assert_eq!(parse_host_locale("fa_IR.UTF-8").as_deref(), Some("fa-IR"));
        assert_eq!(parse_host_locale("de_DE").as_deref(), Some("de-DE"));
        assert_eq!(parse_host_locale(" de_DE@euro ").as_deref(), Some("de-DE"));
        assert_eq!(parse_host_locale("C.UTF-8"), None);
        assert_eq!(parse_host_locale("C"), None);
        assert_eq!(parse_host_locale("POSIX"), None);
        assert_eq!(parse_host_locale(""), None);
        assert_eq!(parse_host_locale("not a locale"), None);
    }
}
