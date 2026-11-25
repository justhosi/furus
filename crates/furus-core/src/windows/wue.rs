//! Windows User Experience (S37, slice 2) — validation of the host-side
//! choices carried by [`furus_proto::WindowsCustomization`], plus the
//! unattend.xml generator those choices drive.
//!
//! The validators are defence in depth: they make a hand-built plan's
//! username and locale safe to interpolate even if it bypassed the helper's
//! pre-flight gate. [`render_unattend_xml`] emits only the setup passes the
//! chosen tweaks need and escapes every interpolated value. Every error is
//! a [`CoreError::InvalidInput`] with a message fit for the helper's
//! `invalid_username` / `invalid_locale` refusals.

use furus_proto::WindowsCustomization;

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
    // Windows also reserves the serial and parallel port device names
    // (`COM1`..`COM9`, `LPT1`..`LPT9`) and the console aliases with a
    // trailing `$`. Generate the numbered names so every digit is
    // covered without a literal list that could drift.
    let is_reserved = RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
        || (1..=9).any(|digit| trimmed.eq_ignore_ascii_case(&format!("com{digit}")))
        || (1..=9).any(|digit| trimmed.eq_ignore_ascii_case(&format!("lpt{digit}")))
        || ["conin$", "conout$"]
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(trimmed));
    if is_reserved {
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

/// Which Windows setup the answer file targets.
///
/// A Windows To Go image is not a bootable installer flow, so the
/// `windowsPE` LabConfig checks are emitted only for a standard install.
/// The `specialize` and `oobeSystem` passes are shared by both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMode {
    /// Regular Windows installer booted from the prepared media.
    StandardInstall,
    /// Windows To Go image written to the target.
    WindowsToGo,
}

/// Escape `value` for unattend XML text or attribute values.
///
/// `&` is replaced first so the ampersands introduced by the later entity
/// replacements are never escaped a second time.
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Append one indented line to the answer file under construction.
fn push_line(out: &mut String, indent: usize, text: impl AsRef<str>) {
    for _ in 0..indent {
        out.push_str("  ");
    }
    out.push_str(text.as_ref());
    out.push('\n');
}

/// Open a `<component>` element.
///
/// `name` is one of the fixed component names below and `arch` has been
/// normalised to `amd64`/`arm64` by the caller. Both still go through
/// [`xml_escape`] so no interpolated value can inject markup.
fn component_open(name: &str, arch: &str) -> String {
    let name = xml_escape(name);
    let arch = xml_escape(arch);
    format!(
        "<component name=\"{name}\" processorArchitecture=\"{arch}\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">"
    )
}

/// Build a pass's `RunSynchronous`/`RunSynchronousCommand` block, numbering
/// commands from 1 in insertion order.
fn push_synchronous_commands(out: &mut String, commands: &[&str]) {
    push_line(out, 3, "<RunSynchronous>");
    for (index, command) in commands.iter().enumerate() {
        let order = index + 1;
        let command = xml_escape(command);
        push_line(out, 4, "<RunSynchronousCommand wcm:action=\"add\">");
        push_line(out, 5, format!("<Order>{order}</Order>"));
        push_line(out, 5, format!("<CommandLine>{command}</CommandLine>"));
        push_line(out, 4, "</RunSynchronousCommand>");
    }
    push_line(out, 3, "</RunSynchronous>");
}

/// Render the unattend answer file for `cfg`, or `None` when no tweak needs
/// one.
///
/// The three registry command literals are fixed constants. The only values
/// interpolated from a plan are the username and the locale tag, both
/// revalidated here before escaping so a hand-built plan cannot smuggle
/// markup past the helper's pre-flight gate. `use_ca_2023_bootloaders` is a
/// boot-file-only choice and never produces XML on its own.
pub fn render_unattend_xml(
    cfg: &WindowsCustomization,
    mode: TargetMode,
    arch: &str,
) -> crate::Result<Option<String>> {
    if let Some(user) = cfg.local_account_username.as_deref() {
        validate_username(user)?;
    }
    if let Some(tag) = cfg.regional_locale.as_deref() {
        validate_locale_tag(tag)?;
    }

    let windows_pe = mode == TargetMode::StandardInstall && cfg.bypass_tpm_secure_boot_ram;
    let specialize = cfg.bypass_microsoft_account || cfg.disable_bitlocker;
    let oobe_system = cfg.local_account_username.is_some()
        || cfg.regional_locale.is_some()
        || cfg.disable_data_collection
        || cfg.bypass_microsoft_account;
    if !windows_pe && !specialize && !oobe_system {
        return Ok(None);
    }

    // The only component architecture Windows images need here is amd64 or
    // arm64; an "x86" description of an x86_64 image (or any other value)
    // falls back to amd64 so the answer file is never malformed.
    let arch = if arch == "arm64" { "arm64" } else { "amd64" };

    let mut xml = String::new();
    push_line(&mut xml, 0, "<?xml version=\"1.0\" encoding=\"utf-8\"?>");
    push_line(
        &mut xml,
        0,
        "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">",
    );

    if windows_pe {
        push_line(&mut xml, 1, "<settings pass=\"windowsPE\">");
        push_line(&mut xml, 2, component_open("Microsoft-Windows-Setup", arch));
        push_synchronous_commands(
            &mut xml,
            &[
                r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f",
                r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f",
                r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f",
            ],
        );
        push_line(&mut xml, 2, "</component>");
        push_line(&mut xml, 1, "</settings>");
    }

    if specialize {
        push_line(&mut xml, 1, "<settings pass=\"specialize\">");
        push_line(
            &mut xml,
            2,
            component_open("Microsoft-Windows-Deployment", arch),
        );
        let mut commands = Vec::new();
        if cfg.bypass_microsoft_account {
            commands.push(
                r"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f",
            );
        }
        if cfg.disable_bitlocker {
            commands.push(
                r"reg add HKLM\SYSTEM\CurrentControlSet\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f",
            );
        }
        push_synchronous_commands(&mut xml, &commands);
        push_line(&mut xml, 2, "</component>");
        push_line(&mut xml, 1, "</settings>");
    }

    if oobe_system {
        push_line(&mut xml, 1, "<settings pass=\"oobeSystem\">");
        if let Some(tag) = cfg.regional_locale.as_deref() {
            let tag = xml_escape(tag);
            push_line(
                &mut xml,
                2,
                component_open("Microsoft-Windows-International-Core", arch),
            );
            for element in ["InputLocale", "SystemLocale", "UILanguage", "UserLocale"] {
                push_line(&mut xml, 3, format!("<{element}>{tag}</{element}>"));
            }
            push_line(&mut xml, 2, "</component>");
        }

        let oobe = cfg.disable_data_collection || cfg.bypass_microsoft_account;
        let local_account = cfg.local_account_username.as_deref();
        if oobe || local_account.is_some() {
            push_line(
                &mut xml,
                2,
                component_open("Microsoft-Windows-Shell-Setup", arch),
            );
            if oobe {
                push_line(&mut xml, 3, "<OOBE>");
                push_line(&mut xml, 4, "<HideEULAPage>true</HideEULAPage>");
                push_line(
                    &mut xml,
                    4,
                    "<HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>",
                );
                if cfg.bypass_microsoft_account {
                    push_line(
                        &mut xml,
                        4,
                        "<HideOnlineAccountScreens>true</HideOnlineAccountScreens>",
                    );
                }
                push_line(
                    &mut xml,
                    4,
                    "<HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>",
                );
                if cfg.disable_data_collection {
                    push_line(&mut xml, 4, "<ProtectYourPC>3</ProtectYourPC>");
                }
                push_line(&mut xml, 3, "</OOBE>");
            }
            if let Some(user) = local_account {
                let user = xml_escape(user);
                push_line(&mut xml, 3, "<UserAccounts>");
                push_line(&mut xml, 4, "<LocalAccounts>");
                push_line(&mut xml, 5, "<LocalAccount wcm:action=\"add\">");
                push_line(&mut xml, 6, format!("<Name>{user}</Name>"));
                push_line(&mut xml, 6, format!("<DisplayName>{user}</DisplayName>"));
                push_line(&mut xml, 6, "<Group>Administrators</Group>");
                push_line(&mut xml, 6, "<Password>");
                push_line(&mut xml, 7, "<Value></Value>");
                push_line(&mut xml, 7, "<PlainText>true</PlainText>");
                push_line(&mut xml, 6, "</Password>");
                push_line(&mut xml, 5, "</LocalAccount>");
                push_line(&mut xml, 4, "</LocalAccounts>");
                push_line(&mut xml, 3, "</UserAccounts>");
            }
            push_line(&mut xml, 2, "</component>");
        }
        push_line(&mut xml, 1, "</settings>");
    }

    push_line(&mut xml, 0, "</unattend>");
    Ok(Some(xml))
}

#[cfg(test)]
mod tests {
    use super::TargetMode;
    use super::WindowsCustomization;
    use super::parse_host_locale;
    use super::render_unattend_xml;
    use super::validate_locale_tag;
    use super::validate_username;
    use super::xml_escape;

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
            "com1",
            "COM9",
            "lpt1",
            "LPT9",
            "conin$",
            "CONOUT$",
        ] {
            let message = refused(validate_username(name));
            assert!(message.contains("reserved"), "'{name}': {message}");
        }
        // Every numbered port, not just the representatives above.
        for digit in 1..=9 {
            for name in [format!("com{digit}"), format!("lpt{digit}")] {
                let message = refused(validate_username(&name));
                assert!(message.contains("reserved"), "'{name}': {message}");
            }
        }
    }

    #[test]
    fn near_misses_of_reserved_device_names_are_accepted() {
        for name in ["com0", "com10", "lpt0", "lpt10", "LPTA", "conin", "com"] {
            validate_username(name).unwrap_or_else(|error| panic!("'{name}': {error}"));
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

    fn full_customization() -> WindowsCustomization {
        WindowsCustomization {
            bypass_tpm_secure_boot_ram: true,
            bypass_microsoft_account: true,
            local_account_username: Some("alice".to_string()),
            regional_locale: Some("en-US".to_string()),
            disable_data_collection: true,
            disable_bitlocker: true,
            use_ca_2023_bootloaders: true,
        }
    }

    fn rendered(cfg: &WindowsCustomization, mode: TargetMode, arch: &str) -> String {
        match render_unattend_xml(cfg, mode, arch) {
            Ok(Some(xml)) => xml,
            Ok(None) => panic!("expected unattend XML, got None"),
            Err(error) => panic!("rendering failed: {error}"),
        }
    }

    #[test]
    fn xml_escape_replaces_all_five_entities_in_order() {
        assert_eq!(xml_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&apos;");
        assert_eq!(xml_escape("already safe"), "already safe");
        assert_eq!(
            xml_escape("a&b <c> \"d\" 'e'"),
            "a&amp;b &lt;c&gt; &quot;d&quot; &apos;e&apos;"
        );
    }

    #[test]
    fn empty_configuration_emits_no_xml() {
        assert!(matches!(
            render_unattend_xml(
                &WindowsCustomization::default(),
                TargetMode::StandardInstall,
                "amd64"
            ),
            Ok(None)
        ));
    }

    #[test]
    fn bootloaders_only_emits_no_xml() {
        let cfg = WindowsCustomization {
            use_ca_2023_bootloaders: true,
            ..WindowsCustomization::default()
        };
        assert!(matches!(
            render_unattend_xml(&cfg, TargetMode::StandardInstall, "amd64"),
            Ok(None)
        ));
    }

    #[test]
    fn full_customization_emits_every_pass() {
        let xml = rendered(&full_customization(), TargetMode::StandardInstall, "amd64");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"));
        assert!(xml.contains(
            "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">"
        ));
        // Passes are real `settings pass="..."` elements; the pass names
        // windowsPE/specialize/oobeSystem are their attribute values.
        assert!(xml.contains("pass=\"windowsPE\""));
        assert!(xml.contains("pass=\"specialize\""));
        assert!(xml.contains("pass=\"oobeSystem\""));
        for command in [
            r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f",
            r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f",
            r"reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f",
            r"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f",
            r"reg add HKLM\SYSTEM\CurrentControlSet\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f",
        ] {
            assert!(xml.contains(command), "'{command}' missing");
        }
        for order in ["<Order>1</Order>", "<Order>2</Order>", "<Order>3</Order>"] {
            assert!(xml.contains(order), "'{order}' missing");
        }
        for element in ["InputLocale", "SystemLocale", "UILanguage", "UserLocale"] {
            assert!(
                xml.contains(&format!("<{element}>en-US</{element}>")),
                "'{element}' missing"
            );
        }
        assert!(xml.contains("<ProtectYourPC>3</ProtectYourPC>"));
        assert!(xml.contains("<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"));
        assert!(xml.contains("<LocalAccount wcm:action=\"add\">"));
        assert!(xml.contains("<Name>alice</Name>"));
        assert!(xml.contains("<DisplayName>alice</DisplayName>"));
        assert!(xml.contains("<Group>Administrators</Group>"));
        assert!(xml.contains("<Value></Value>"));
        assert!(xml.contains("<PlainText>true</PlainText>"));
        assert!(xml.ends_with("</unattend>\n"));
        assert_eq!(
            xml.matches("RunSynchronousCommand wcm:action=\"add\"")
                .count(),
            5
        );
    }

    #[test]
    fn windows_to_go_skips_the_windows_pe_pass() {
        let xml = rendered(&full_customization(), TargetMode::WindowsToGo, "amd64");
        assert!(!xml.contains("pass=\"windowsPE\""));
        assert!(xml.contains("pass=\"specialize\""));
        assert!(xml.contains("pass=\"oobeSystem\""));
    }

    #[test]
    fn bitlocker_only_emits_the_specialize_pass() {
        let cfg = WindowsCustomization {
            disable_bitlocker: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(xml.contains("pass=\"specialize\""));
        assert!(xml.contains("PreventDeviceEncryption"));
        assert!(!xml.contains("pass=\"windowsPE\""));
        assert!(!xml.contains("pass=\"oobeSystem\""));
        assert!(!xml.contains("<OOBE>"));
        assert!(!xml.contains("<UserAccounts>"));
    }

    #[test]
    fn locale_only_emits_locale_tags_without_shell_setup() {
        let cfg = WindowsCustomization {
            regional_locale: Some("fa-IR".to_string()),
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(xml.contains("pass=\"oobeSystem\""));
        for element in ["InputLocale", "SystemLocale", "UILanguage", "UserLocale"] {
            assert!(
                xml.contains(&format!("<{element}>fa-IR</{element}>")),
                "'{element}' missing"
            );
        }
        assert!(!xml.contains("<OOBE>"));
        assert!(!xml.contains("<UserAccounts>"));
        assert!(!xml.contains("Microsoft-Windows-Shell-Setup"));
        assert!(!xml.contains("pass=\"windowsPE\""));
        assert!(!xml.contains("pass=\"specialize\""));
    }

    #[test]
    fn oobe_flags_gate_their_own_elements() {
        let account_only = WindowsCustomization {
            bypass_microsoft_account: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&account_only, TargetMode::StandardInstall, "amd64");
        assert!(xml.contains("<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"));
        assert!(!xml.contains("<ProtectYourPC>3</ProtectYourPC>"));

        let telemetry_only = WindowsCustomization {
            disable_data_collection: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&telemetry_only, TargetMode::StandardInstall, "amd64");
        assert!(xml.contains("<ProtectYourPC>3</ProtectYourPC>"));
        assert!(!xml.contains("<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"));
        assert!(xml.contains("<HideEULAPage>true</HideEULAPage>"));
    }

    #[test]
    fn architecture_is_normalized_to_amd64_or_arm64() {
        let cfg = full_customization();
        for (input, expected) in [
            ("arm64", "arm64"),
            ("x86_64", "amd64"),
            ("x86", "amd64"),
            ("", "amd64"),
        ] {
            let xml = rendered(&cfg, TargetMode::StandardInstall, input);
            let pattern = format!("processorArchitecture=\"{expected}\"");
            assert_eq!(xml.matches(&pattern).count(), 4, "'{input}' mapped wrongly");
            let other = if expected == "arm64" {
                "amd64"
            } else {
                "arm64"
            };
            assert!(!xml.contains(&format!("processorArchitecture=\"{other}\"")));
        }
    }

    #[test]
    fn invalid_username_in_cfg_is_refused_before_rendering() {
        let cfg = WindowsCustomization {
            local_account_username: Some("Administrator".to_string()),
            ..WindowsCustomization::default()
        };
        let error = match render_unattend_xml(&cfg, TargetMode::StandardInstall, "amd64") {
            Ok(_) => panic!("expected a refusal, got XML"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("reserved"), "{error}");
    }

    #[test]
    fn invalid_locale_in_cfg_is_refused_before_rendering() {
        let cfg = WindowsCustomization {
            regional_locale: Some("en_US".to_string()),
            ..WindowsCustomization::default()
        };
        let error = match render_unattend_xml(&cfg, TargetMode::StandardInstall, "amd64") {
            Ok(_) => panic!("expected a refusal, got XML"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("regional locale"), "{error}");
    }
}
