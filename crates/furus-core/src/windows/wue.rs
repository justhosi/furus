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

use std::path::Path;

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
    // `%` and `&` join the SAM-forbidden set because the name is
    // interpolated into a quoted `cmd` first-logon command: `cmd` expands
    // `%VAR%` even inside double quotes, and an `&` would terminate the
    // command the moment a quote was ever lost. Defence in depth.
    const FORBIDDEN: &str = "\\/\"&[]:|<>+=;,?*@%";
    if trimmed.chars().any(|c| FORBIDDEN.contains(c)) {
        return Err(CoreError::invalid(
            "local account username contains a forbidden character (\\ / \" & [ ] : | < > + = ; , ? * @ %)",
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

/// Validate a Windows time zone key name (e.g. `Iran Standard Time`).
///
/// Deliberately a shape check, not a lookup into the Windows time zone
/// registry: the name is non-empty, at most 128 characters, and free of
/// control characters and of the five XML markup characters, so a valid
/// value is always safe to place in unattend XML. A well-formed name the
/// mapping table does not know is still accepted — the mapping is
/// advisory and the caller falls back to no `<TimeZone>` element.
pub fn validate_windows_timezone(tz: &str) -> Result<(), CoreError> {
    if tz.is_empty() {
        return Err(CoreError::invalid("windows time zone must not be empty"));
    }
    if tz.chars().count() > 128 {
        return Err(CoreError::invalid(
            "windows time zone must be at most 128 characters",
        ));
    }
    if tz.chars().any(char::is_control) {
        return Err(CoreError::invalid(
            "windows time zone must not contain control characters",
        ));
    }
    const FORBIDDEN: [char; 5] = ['<', '>', '&', '"', '\''];
    if tz.chars().any(|c| FORBIDDEN.contains(&c)) {
        return Err(CoreError::invalid(
            "windows time zone must not contain < > & \" or '",
        ));
    }
    Ok(())
}

/// Best-effort Windows time zone key name for the host's configured zone.
///
/// The host IANA zone is resolved in the usual POSIX priority order (see
/// [`resolve_host_iana_zone`]) and then mapped through
/// [`windows_name_for_iana`]; an unknown zone yields `None` (the caller
/// leaves `<TimeZone>` out instead of guessing). Only the input gathering
/// below touches the environment — `std::env::set_var` is `unsafe` under
/// the 2024 edition and the workspace denies unsafe code, matching the
/// [`host_locale_to_windows_tag`] convention — so the resolver itself is
/// pure and unit-tested.
#[must_use]
pub fn host_timezone_to_windows_name() -> Option<String> {
    let tz = std::env::var("TZ").ok();
    let localtime_target = std::fs::read_link("/etc/localtime").ok();
    let etc_timezone = std::fs::read_to_string("/etc/timezone").ok();
    let id = resolve_host_iana_zone(
        tz.as_deref(),
        localtime_target.as_deref(),
        etc_timezone.as_deref(),
    )?;
    windows_name_for_iana(&id)
}

/// The pure resolver under [`host_timezone_to_windows_name`]: the host's
/// IANA time zone id, or `None` when nothing is configured or the
/// configuration cannot be interpreted.
///
/// POSIX priority order: a non-empty, trimmed `TZ` wins; otherwise a
/// `/etc/localtime` symlink target ([`localtime_target_to_iana`]);
/// otherwise the first (trimmed) line of `/etc/timezone`. Split out so
/// the priority order is unit-testable without touching the
/// environment; the caller never guesses.
#[must_use]
pub fn resolve_host_iana_zone(
    tz: Option<&str>,
    localtime_target: Option<&Path>,
    etc_timezone: Option<&str>,
) -> Option<String> {
    if let Some(tz) = tz {
        let value = tz.trim();
        if !value.is_empty() {
            return tz_value_to_iana(value);
        }
    }
    if let Some(target) = localtime_target
        && let Some(id) = localtime_target_to_iana(target)
    {
        return Some(id);
    }
    let line = etc_timezone?.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

/// The IANA id a `/etc/localtime` symlink target points at: the suffix
/// after the target's last `zoneinfo/` component, with the `posix/` or
/// `right/` sub-tree prefix dropped. `None` for a relative target (there
/// is no base directory to resolve it against), for a target outside
/// any `zoneinfo` tree, and for a target naming a `zoneinfo` or POSIX
/// TZ directory itself rather than a zone.
fn localtime_target_to_iana(target: &Path) -> Option<String> {
    if !target.is_absolute() {
        return None;
    }
    let suffix = target.to_str()?.rsplit_once("zoneinfo/")?.1;
    let id = strip_epoch_dir(suffix)?;
    if id == "posix" || id == "right" {
        return None;
    }
    Some(id)
}

/// One `TZ` value into an IANA id. Accepts the POSIX `:` prefix, an
/// absolute zoneinfo path and the `posix/` or `right/` sub-tree
/// spellings; anything else must already be an IANA id. `None` for a
/// shape we cannot interpret (the caller never guesses).
fn tz_value_to_iana(value: &str) -> Option<String> {
    let value = value.strip_prefix(':').unwrap_or(value);
    if value.contains("zoneinfo/") {
        zoneinfo_suffix(value)
    } else if value.starts_with('/') {
        None
    } else {
        strip_epoch_dir(value)
    }
}

/// The part of a zoneinfo path after its last `zoneinfo/` component.
fn zoneinfo_suffix(path: &str) -> Option<String> {
    strip_epoch_dir(path.rsplit_once("zoneinfo/")?.1)
}

/// Drop the `posix/` or `right/` sub-tree prefix of an IANA id.
fn strip_epoch_dir(id: &str) -> Option<String> {
    let id = id.strip_prefix("posix/").unwrap_or(id);
    let id = id.strip_prefix("right/").unwrap_or(id);
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

/// Map an IANA zone id to the canonical Windows time zone key name,
/// following the CLDR `windowsZones` table. Unknown ids yield `None` —
/// never a guess.
fn windows_name_for_iana(id: &str) -> Option<String> {
    // tzdata 2022b renamed several zone ids; hosts use either spelling,
    // CLDR's table carries the pre-rename ones. The ids that CLDR never
    // carried (`Europe/Uzhhorod`, `Europe/Zaporizhzhia`) map through the
    // zone they were split from, exactly as Windows does for Ukraine.
    let id = LEGACY_ZONE_ALIASES
        .iter()
        .find(|(modern, _)| *modern == id)
        .map_or(id, |(_, cldr)| *cldr);
    // `UTC` and its tzdata backward links are one zone for Windows.
    let id = if id == "Etc/UTC" || UTC_ZONE_SYNONYMS.contains(&id) {
        "Etc/UTC"
    } else {
        id
    };
    WINDOWS_ZONES
        .iter()
        .find(|(_, zones)| zones.contains(&id))
        .map(|(name, _)| (*name).to_string())
}

/// tzdata 2022b ids (the spellings modern hosts configure) mapped to the
/// pre-rename ids the CLDR `windowsZones` table carries. The Ukraine ids
/// have no CLDR entry of their own; both map to `Europe/Kiev`'s key.
const LEGACY_ZONE_ALIASES: &[(&str, &str)] = &[
    ("America/Argentina/Buenos_Aires", "America/Buenos_Aires"),
    ("America/Argentina/Catamarca", "America/Catamarca"),
    ("America/Argentina/Cordoba", "America/Cordoba"),
    ("America/Argentina/Jujuy", "America/Jujuy"),
    ("America/Argentina/Mendoza", "America/Mendoza"),
    ("America/Nuuk", "America/Godthab"),
    ("Asia/Ho_Chi_Minh", "Asia/Saigon"),
    ("Asia/Kathmandu", "Asia/Katmandu"),
    ("Asia/Kolkata", "Asia/Calcutta"),
    ("Asia/Yangon", "Asia/Rangoon"),
    ("Atlantic/Faroe", "Atlantic/Faeroe"),
    ("Europe/Kyiv", "Europe/Kiev"),
    ("Europe/Uzhhorod", "Europe/Kiev"),
    ("Europe/Zaporizhzhia", "Europe/Kiev"),
    ("Pacific/Kanton", "Pacific/Enderbury"),
];

/// `UTC`-equivalent IANA ids (tzdata backward links to `Etc/UTC`); every
/// one of them is the Windows `UTC` key.
const UTC_ZONE_SYNONYMS: &[&str] = &[
    "UTC",
    "GMT",
    "UCT",
    "Universal",
    "Zulu",
    "Etc/GMT",
    "Etc/GMT+0",
    "Etc/GMT-0",
    "Etc/GMT0",
    "Etc/Greenwich",
    "Etc/UCT",
    "Etc/Universal",
    "Etc/Zulu",
    "GMT+0",
    "GMT-0",
    "GMT0",
    "Greenwich",
];

/// IANA zone ids grouped under their canonical Windows time zone key
/// name, generated from the Unicode CLDR `windowsZones` table
/// (`common/supplemental/windowsZones.xml`, territory `001` plus every
/// territory whose zones map to the same key; the first id of each list
/// is CLDR's global default). `Europe/Uzhhorod` and
/// `Europe/Zaporizhzhia` are added to `FLE Standard Time`'s id list —
/// the two CLDR-absent 2022b Ukraine renames, mapped the way Windows
/// does (lookup is by `contains`, so their position does not matter).
const WINDOWS_ZONES: &[(&str, &[&str])] = &[
    ("AUS Central Standard Time", &["Australia/Darwin"]),
    (
        "AUS Eastern Standard Time",
        &["Australia/Sydney", "Australia/Melbourne"],
    ),
    ("Afghanistan Standard Time", &["Asia/Kabul"]),
    (
        "Alaskan Standard Time",
        &[
            "America/Anchorage",
            "America/Juneau",
            "America/Metlakatla",
            "America/Nome",
            "America/Sitka",
            "America/Yakutat",
        ],
    ),
    (
        "Alberta Standard Time",
        &["America/Edmonton", "America/Inuvik"],
    ),
    ("Aleutian Standard Time", &["America/Adak"]),
    ("Altai Standard Time", &["Asia/Barnaul"]),
    (
        "Arab Standard Time",
        &[
            "Asia/Riyadh",
            "Asia/Aden",
            "Asia/Bahrain",
            "Asia/Kuwait",
            "Asia/Qatar",
        ],
    ),
    (
        "Arabian Standard Time",
        &["Asia/Dubai", "Asia/Muscat", "Etc/GMT-4"],
    ),
    ("Arabic Standard Time", &["Asia/Baghdad"]),
    (
        "Argentina Standard Time",
        &[
            "America/Buenos_Aires",
            "America/Argentina/La_Rioja",
            "America/Argentina/Rio_Gallegos",
            "America/Argentina/Salta",
            "America/Argentina/San_Juan",
            "America/Argentina/San_Luis",
            "America/Argentina/Tucuman",
            "America/Argentina/Ushuaia",
            "America/Catamarca",
            "America/Cordoba",
            "America/Jujuy",
            "America/Mendoza",
        ],
    ),
    (
        "Astrakhan Standard Time",
        &["Europe/Astrakhan", "Europe/Ulyanovsk"],
    ),
    (
        "Atlantic Standard Time",
        &[
            "America/Halifax",
            "America/Glace_Bay",
            "America/Goose_Bay",
            "America/Moncton",
            "America/Thule",
            "Atlantic/Bermuda",
        ],
    ),
    ("Aus Central W. Standard Time", &["Australia/Eucla"]),
    ("Azerbaijan Standard Time", &["Asia/Baku"]),
    (
        "Azores Standard Time",
        &["Atlantic/Azores", "America/Scoresbysund"],
    ),
    ("Bahia Standard Time", &["America/Bahia"]),
    ("Bangladesh Standard Time", &["Asia/Dhaka", "Asia/Thimphu"]),
    ("Belarus Standard Time", &["Europe/Minsk"]),
    ("Bougainville Standard Time", &["Pacific/Bougainville"]),
    ("British Columbia Standard Time", &["America/Vancouver"]),
    (
        "Canada Central Standard Time",
        &["America/Regina", "America/Swift_Current"],
    ),
    (
        "Cape Verde Standard Time",
        &["Atlantic/Cape_Verde", "Etc/GMT+1"],
    ),
    ("Caucasus Standard Time", &["Asia/Yerevan"]),
    (
        "Cen. Australia Standard Time",
        &["Australia/Adelaide", "Australia/Broken_Hill"],
    ),
    (
        "Central America Standard Time",
        &[
            "America/Guatemala",
            "America/Belize",
            "America/Costa_Rica",
            "America/El_Salvador",
            "America/Managua",
            "America/Tegucigalpa",
            "Etc/GMT+6",
            "Pacific/Galapagos",
        ],
    ),
    (
        "Central Asia Standard Time",
        &[
            "Asia/Bishkek",
            "Antarctica/Vostok",
            "Asia/Urumqi",
            "Etc/GMT-6",
            "Indian/Chagos",
        ],
    ),
    (
        "Central Brazilian Standard Time",
        &["America/Cuiaba", "America/Campo_Grande"],
    ),
    (
        "Central Europe Standard Time",
        &[
            "Europe/Budapest",
            "Europe/Belgrade",
            "Europe/Bratislava",
            "Europe/Ljubljana",
            "Europe/Podgorica",
            "Europe/Prague",
            "Europe/Tirane",
        ],
    ),
    (
        "Central European Standard Time",
        &[
            "Europe/Warsaw",
            "Europe/Sarajevo",
            "Europe/Skopje",
            "Europe/Zagreb",
        ],
    ),
    (
        "Central Pacific Standard Time",
        &[
            "Pacific/Guadalcanal",
            "Antarctica/Casey",
            "Etc/GMT-11",
            "Pacific/Efate",
            "Pacific/Kosrae",
            "Pacific/Noumea",
            "Pacific/Ponape",
        ],
    ),
    (
        "Central Standard Time",
        &[
            "America/Chicago",
            "America/Indiana/Knox",
            "America/Indiana/Tell_City",
            "America/Matamoros",
            "America/Menominee",
            "America/North_Dakota/Beulah",
            "America/North_Dakota/Center",
            "America/North_Dakota/New_Salem",
            "America/Ojinaga",
            "America/Rankin_Inlet",
            "America/Resolute",
        ],
    ),
    (
        "Central Standard Time (Mexico)",
        &[
            "America/Mexico_City",
            "America/Bahia_Banderas",
            "America/Chihuahua",
            "America/Merida",
            "America/Monterrey",
        ],
    ),
    ("Chatham Islands Standard Time", &["Pacific/Chatham"]),
    (
        "China Standard Time",
        &["Asia/Shanghai", "Asia/Hong_Kong", "Asia/Macau"],
    ),
    ("Cuba Standard Time", &["America/Havana"]),
    ("Dateline Standard Time", &["Etc/GMT+12"]),
    (
        "E. Africa Standard Time",
        &[
            "Africa/Nairobi",
            "Africa/Addis_Ababa",
            "Africa/Asmera",
            "Africa/Dar_es_Salaam",
            "Africa/Djibouti",
            "Africa/Kampala",
            "Africa/Mogadishu",
            "Antarctica/Syowa",
            "Etc/GMT-3",
            "Indian/Antananarivo",
            "Indian/Comoro",
            "Indian/Mayotte",
        ],
    ),
    (
        "E. Australia Standard Time",
        &["Australia/Brisbane", "Australia/Lindeman"],
    ),
    ("E. Europe Standard Time", &["Europe/Chisinau"]),
    ("E. South America Standard Time", &["America/Sao_Paulo"]),
    ("Easter Island Standard Time", &["Pacific/Easter"]),
    (
        "Eastern Standard Time",
        &[
            "America/New_York",
            "America/Detroit",
            "America/Indiana/Petersburg",
            "America/Indiana/Vincennes",
            "America/Indiana/Winamac",
            "America/Iqaluit",
            "America/Kentucky/Monticello",
            "America/Louisville",
            "America/Nassau",
            "America/Toronto",
        ],
    ),
    ("Eastern Standard Time (Mexico)", &["America/Cancun"]),
    ("Egypt Standard Time", &["Africa/Cairo"]),
    ("Ekaterinburg Standard Time", &["Asia/Yekaterinburg"]),
    (
        "FLE Standard Time",
        &[
            "Europe/Kiev",
            "Europe/Uzhhorod",
            "Europe/Zaporizhzhia",
            "Europe/Helsinki",
            "Europe/Mariehamn",
            "Europe/Riga",
            "Europe/Sofia",
            "Europe/Tallinn",
            "Europe/Vilnius",
        ],
    ),
    ("Fiji Standard Time", &["Pacific/Fiji"]),
    (
        "GMT Standard Time",
        &[
            "Europe/London",
            "Atlantic/Canary",
            "Atlantic/Faeroe",
            "Atlantic/Madeira",
            "Europe/Dublin",
            "Europe/Guernsey",
            "Europe/Isle_of_Man",
            "Europe/Jersey",
            "Europe/Lisbon",
        ],
    ),
    (
        "GTB Standard Time",
        &[
            "Europe/Bucharest",
            "Asia/Famagusta",
            "Asia/Nicosia",
            "Europe/Athens",
        ],
    ),
    ("Georgian Standard Time", &["Asia/Tbilisi"]),
    ("Greenland Standard Time", &["America/Godthab"]),
    (
        "Greenwich Standard Time",
        &[
            "Atlantic/Reykjavik",
            "Africa/Abidjan",
            "Africa/Accra",
            "Africa/Bamako",
            "Africa/Banjul",
            "Africa/Bissau",
            "Africa/Conakry",
            "Africa/Dakar",
            "Africa/Freetown",
            "Africa/Lome",
            "Africa/Monrovia",
            "Africa/Nouakchott",
            "Africa/Ouagadougou",
            "America/Danmarkshavn",
            "Atlantic/St_Helena",
        ],
    ),
    ("Haiti Standard Time", &["America/Port-au-Prince"]),
    (
        "Hawaiian Standard Time",
        &[
            "Pacific/Honolulu",
            "Etc/GMT+10",
            "Pacific/Rarotonga",
            "Pacific/Tahiti",
        ],
    ),
    ("India Standard Time", &["Asia/Calcutta"]),
    ("Iran Standard Time", &["Asia/Tehran"]),
    ("Israel Standard Time", &["Asia/Jerusalem"]),
    ("Jordan Standard Time", &["Asia/Amman"]),
    ("Kaliningrad Standard Time", &["Europe/Kaliningrad"]),
    ("Korea Standard Time", &["Asia/Seoul"]),
    ("Libya Standard Time", &["Africa/Tripoli"]),
    (
        "Line Islands Standard Time",
        &["Pacific/Kiritimati", "Etc/GMT-14"],
    ),
    ("Lord Howe Standard Time", &["Australia/Lord_Howe"]),
    ("Magadan Standard Time", &["Asia/Magadan"]),
    (
        "Magallanes Standard Time",
        &["America/Punta_Arenas", "America/Coyhaique"],
    ),
    ("Manitoba Standard Time", &["America/Winnipeg"]),
    ("Marquesas Standard Time", &["Pacific/Marquesas"]),
    (
        "Mauritius Standard Time",
        &["Indian/Mauritius", "Indian/Mahe", "Indian/Reunion"],
    ),
    ("Middle East Standard Time", &["Asia/Beirut"]),
    ("Montevideo Standard Time", &["America/Montevideo"]),
    (
        "Morocco Standard Time",
        &["Africa/Casablanca", "Africa/El_Aaiun"],
    ),
    (
        "Mountain Standard Time",
        &[
            "America/Denver",
            "America/Boise",
            "America/Cambridge_Bay",
            "America/Ciudad_Juarez",
        ],
    ),
    ("Mountain Standard Time (Mexico)", &["America/Mazatlan"]),
    ("Myanmar Standard Time", &["Asia/Rangoon", "Indian/Cocos"]),
    ("N. Central Asia Standard Time", &["Asia/Novosibirsk"]),
    ("Namibia Standard Time", &["Africa/Windhoek"]),
    ("Nepal Standard Time", &["Asia/Katmandu"]),
    (
        "New Zealand Standard Time",
        &["Pacific/Auckland", "Antarctica/McMurdo"],
    ),
    ("Newfoundland Standard Time", &["America/St_Johns"]),
    ("Norfolk Standard Time", &["Pacific/Norfolk"]),
    ("North Asia East Standard Time", &["Asia/Irkutsk"]),
    (
        "North Asia Standard Time",
        &["Asia/Krasnoyarsk", "Asia/Novokuznetsk"],
    ),
    ("North Korea Standard Time", &["Asia/Pyongyang"]),
    ("Omsk Standard Time", &["Asia/Omsk"]),
    ("Pacific SA Standard Time", &["America/Santiago"]),
    ("Pacific Standard Time", &["America/Los_Angeles"]),
    ("Pacific Standard Time (Mexico)", &["America/Tijuana"]),
    ("Pakistan Standard Time", &["Asia/Karachi"]),
    ("Paraguay Standard Time", &["America/Asuncion"]),
    ("Qyzylorda Standard Time", &["Asia/Qyzylorda"]),
    (
        "Romance Standard Time",
        &[
            "Europe/Paris",
            "Africa/Ceuta",
            "Europe/Brussels",
            "Europe/Copenhagen",
            "Europe/Madrid",
        ],
    ),
    ("Russia Time Zone 10", &["Asia/Srednekolymsk"]),
    ("Russia Time Zone 11", &["Asia/Kamchatka", "Asia/Anadyr"]),
    ("Russia Time Zone 3", &["Europe/Samara"]),
    (
        "Russian Standard Time",
        &["Europe/Moscow", "Europe/Kirov", "Europe/Simferopol"],
    ),
    (
        "SA Eastern Standard Time",
        &[
            "America/Cayenne",
            "America/Belem",
            "America/Fortaleza",
            "America/Maceio",
            "America/Paramaribo",
            "America/Recife",
            "America/Santarem",
            "Antarctica/Palmer",
            "Antarctica/Rothera",
            "Atlantic/Stanley",
            "Etc/GMT+3",
        ],
    ),
    (
        "SA Pacific Standard Time",
        &[
            "America/Bogota",
            "America/Cayman",
            "America/Coral_Harbour",
            "America/Eirunepe",
            "America/Guayaquil",
            "America/Jamaica",
            "America/Lima",
            "America/Panama",
            "America/Rio_Branco",
            "Etc/GMT+5",
        ],
    ),
    (
        "SA Western Standard Time",
        &[
            "America/La_Paz",
            "America/Anguilla",
            "America/Antigua",
            "America/Aruba",
            "America/Barbados",
            "America/Blanc-Sablon",
            "America/Boa_Vista",
            "America/Curacao",
            "America/Dominica",
            "America/Grenada",
            "America/Guadeloupe",
            "America/Guyana",
            "America/Kralendijk",
            "America/Lower_Princes",
            "America/Manaus",
            "America/Marigot",
            "America/Martinique",
            "America/Montserrat",
            "America/Port_of_Spain",
            "America/Porto_Velho",
            "America/Puerto_Rico",
            "America/Santo_Domingo",
            "America/St_Barthelemy",
            "America/St_Kitts",
            "America/St_Lucia",
            "America/St_Thomas",
            "America/St_Vincent",
            "America/Tortola",
            "Etc/GMT+4",
        ],
    ),
    (
        "SE Asia Standard Time",
        &[
            "Asia/Bangkok",
            "Antarctica/Davis",
            "Asia/Jakarta",
            "Asia/Phnom_Penh",
            "Asia/Pontianak",
            "Asia/Saigon",
            "Asia/Vientiane",
            "Etc/GMT-7",
            "Indian/Christmas",
        ],
    ),
    ("Saint Pierre Standard Time", &["America/Miquelon"]),
    ("Sakhalin Standard Time", &["Asia/Sakhalin"]),
    ("Samoa Standard Time", &["Pacific/Apia"]),
    ("Sao Tome Standard Time", &["Africa/Sao_Tome"]),
    ("Saratov Standard Time", &["Europe/Saratov"]),
    (
        "Singapore Standard Time",
        &[
            "Asia/Singapore",
            "Asia/Brunei",
            "Asia/Kuala_Lumpur",
            "Asia/Kuching",
            "Asia/Makassar",
            "Asia/Manila",
            "Etc/GMT-8",
        ],
    ),
    (
        "South Africa Standard Time",
        &[
            "Africa/Johannesburg",
            "Africa/Blantyre",
            "Africa/Bujumbura",
            "Africa/Gaborone",
            "Africa/Harare",
            "Africa/Kigali",
            "Africa/Lubumbashi",
            "Africa/Lusaka",
            "Africa/Maputo",
            "Africa/Maseru",
            "Africa/Mbabane",
            "Etc/GMT-2",
        ],
    ),
    ("South Sudan Standard Time", &["Africa/Juba"]),
    ("Sri Lanka Standard Time", &["Asia/Colombo"]),
    ("Sudan Standard Time", &["Africa/Khartoum"]),
    ("Syria Standard Time", &["Asia/Damascus"]),
    ("Taipei Standard Time", &["Asia/Taipei"]),
    (
        "Tasmania Standard Time",
        &["Australia/Hobart", "Antarctica/Macquarie"],
    ),
    ("Tocantins Standard Time", &["America/Araguaina"]),
    (
        "Tokyo Standard Time",
        &[
            "Asia/Tokyo",
            "Asia/Dili",
            "Asia/Jayapura",
            "Etc/GMT-9",
            "Pacific/Palau",
        ],
    ),
    ("Tomsk Standard Time", &["Asia/Tomsk"]),
    ("Tonga Standard Time", &["Pacific/Tongatapu"]),
    ("Transbaikal Standard Time", &["Asia/Chita"]),
    ("Turkey Standard Time", &["Europe/Istanbul"]),
    ("Turks And Caicos Standard Time", &["America/Grand_Turk"]),
    (
        "US Eastern Standard Time",
        &[
            "America/Indianapolis",
            "America/Indiana/Marengo",
            "America/Indiana/Vevay",
        ],
    ),
    (
        "US Mountain Standard Time",
        &[
            "America/Phoenix",
            "America/Creston",
            "America/Dawson_Creek",
            "America/Fort_Nelson",
            "America/Hermosillo",
            "Etc/GMT+7",
        ],
    ),
    ("UTC", &["Etc/UTC", "Etc/GMT"]),
    (
        "UTC+12",
        &[
            "Etc/GMT-12",
            "Pacific/Funafuti",
            "Pacific/Kwajalein",
            "Pacific/Majuro",
            "Pacific/Nauru",
            "Pacific/Tarawa",
            "Pacific/Wake",
            "Pacific/Wallis",
        ],
    ),
    (
        "UTC+13",
        &["Etc/GMT-13", "Pacific/Enderbury", "Pacific/Fakaofo"],
    ),
    (
        "UTC-02",
        &["Etc/GMT+2", "America/Noronha", "Atlantic/South_Georgia"],
    ),
    ("UTC-08", &["Etc/GMT+8", "Pacific/Pitcairn"]),
    ("UTC-09", &["Etc/GMT+9", "Pacific/Gambier"]),
    (
        "UTC-11",
        &[
            "Etc/GMT+11",
            "Pacific/Midway",
            "Pacific/Niue",
            "Pacific/Pago_Pago",
        ],
    ),
    ("Ulaanbaatar Standard Time", &["Asia/Ulaanbaatar"]),
    ("Venezuela Standard Time", &["America/Caracas"]),
    (
        "Vladivostok Standard Time",
        &["Asia/Vladivostok", "Asia/Ust-Nera"],
    ),
    ("Volgograd Standard Time", &["Europe/Volgograd"]),
    ("W. Australia Standard Time", &["Australia/Perth"]),
    (
        "W. Central Africa Standard Time",
        &[
            "Africa/Lagos",
            "Africa/Algiers",
            "Africa/Bangui",
            "Africa/Brazzaville",
            "Africa/Douala",
            "Africa/Kinshasa",
            "Africa/Libreville",
            "Africa/Luanda",
            "Africa/Malabo",
            "Africa/Ndjamena",
            "Africa/Niamey",
            "Africa/Porto-Novo",
            "Africa/Tunis",
            "Etc/GMT-1",
        ],
    ),
    (
        "W. Europe Standard Time",
        &[
            "Europe/Berlin",
            "Arctic/Longyearbyen",
            "Europe/Amsterdam",
            "Europe/Andorra",
            "Europe/Busingen",
            "Europe/Gibraltar",
            "Europe/Luxembourg",
            "Europe/Malta",
            "Europe/Monaco",
            "Europe/Oslo",
            "Europe/Rome",
            "Europe/San_Marino",
            "Europe/Stockholm",
            "Europe/Vaduz",
            "Europe/Vatican",
            "Europe/Vienna",
            "Europe/Zurich",
        ],
    ),
    ("W. Mongolia Standard Time", &["Asia/Hovd"]),
    (
        "West Asia Standard Time",
        &[
            "Asia/Tashkent",
            "Antarctica/Mawson",
            "Asia/Almaty",
            "Asia/Aqtau",
            "Asia/Aqtobe",
            "Asia/Ashgabat",
            "Asia/Atyrau",
            "Asia/Dushanbe",
            "Asia/Oral",
            "Asia/Qostanay",
            "Asia/Samarkand",
            "Etc/GMT-5",
            "Indian/Kerguelen",
            "Indian/Maldives",
        ],
    ),
    ("West Bank Standard Time", &["Asia/Hebron", "Asia/Gaza"]),
    (
        "West Pacific Standard Time",
        &[
            "Pacific/Port_Moresby",
            "Antarctica/DumontDUrville",
            "Etc/GMT-10",
            "Pacific/Guam",
            "Pacific/Saipan",
            "Pacific/Truk",
        ],
    ),
    ("Yakutsk Standard Time", &["Asia/Yakutsk", "Asia/Khandyga"]),
    (
        "Yukon Standard Time",
        &["America/Whitehorse", "America/Dawson"],
    ),
];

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
///
/// The child element is `Path` — what Rufus 4.16 and the unattend schema
/// use inside `RunSynchronousCommand`; `CommandLine` is reserved for
/// `FirstLogonCommands`' `SynchronousCommand` ([`push_logon_commands`]).
fn push_synchronous_commands(out: &mut String, commands: &[&str]) {
    push_line(out, 3, "<RunSynchronous>");
    for (index, command) in commands.iter().enumerate() {
        let order = index + 1;
        let command = xml_escape(command);
        push_line(out, 4, "<RunSynchronousCommand wcm:action=\"add\">");
        push_line(out, 5, format!("<Order>{order}</Order>"));
        push_line(out, 5, format!("<Path>{command}</Path>"));
        push_line(out, 4, "</RunSynchronousCommand>");
    }
    push_line(out, 3, "</RunSynchronous>");
}

/// Build the `oobeSystem` `FirstLogonCommands` block from an owned command
/// list, numbering `SynchronousCommand`s from 1 in insertion order. Every
/// command line is XML-escaped (`&&` becomes `&amp;&amp;`, exactly the
/// entity Rufus 4.16 stores in its SkuSiPolicy command).
fn push_logon_commands(out: &mut String, commands: &[String]) {
    push_line(out, 3, "<FirstLogonCommands>");
    for (index, command) in commands.iter().enumerate() {
        let order = index + 1;
        let command = xml_escape(command);
        push_line(out, 4, "<SynchronousCommand wcm:action=\"add\">");
        push_line(out, 5, format!("<Order>{order}</Order>"));
        push_line(out, 5, format!("<CommandLine>{command}</CommandLine>"));
        push_line(out, 4, "</SynchronousCommand>");
    }
    push_line(out, 3, "</FirstLogonCommands>");
}

// The command literals below are the Rufus 4.16 ones (src/wue.c and its
// decompilation, functions 0x140063ac0 / 0x1400684b0), transcribed
// verbatim: hive, key, value, type and data must not drift. Only the
// SkuSiPolicy line is stored with its `&&` unescaped here — Rufus writes
// the XML entity form (`&amp;&amp;`) into its array, and this renderer
// applies the same escaping to every command line when emitting it.

/// `qol_tweaks`'s `specialize` half: disable OneDrive sync and remove
/// OneDrive, Outlook and Teams, in Rufus 4.16's order.
const SPECIALIZE_QOL_COMMANDS: [&str; 6] = [
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\OneDrive" /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f"#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Remove-Item -Path $env:SystemRoot\System32\OneDriveSetup.exe -Force -Confirm:$false; Remove-Item -Path $env:SystemRoot\SysWOW64\OneDriveSetup.exe -Force -Confirm:$false;""#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Get-AppxProvisionedPackage -Online | Where-Object {$_.PackageName -like '*Outlook*'} | Remove-AppxProvisionedPackage -Online""#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Get-AppxPackage -AllUsers *Outlook* | Remove-AppxPackage -AllUsers""#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Get-AppxProvisionedPackage -Online | Where-Object {$_.PackageName -like '*Teams*'} | Remove-AppxProvisionedPackage -Online""#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Get-AppxPackage -AllUsers *Teams* | Remove-AppxPackage -AllUsers""#,
];

/// Copy the installed system's `SkuSiPolicy.p7b` onto the EFI partition
/// (Rufus 4.16's `UNATTEND_APPLY_SKUSIPOLICY`, Microsoft KB5042562). The
/// volume is always the installed system's copy of the policy, never the
/// host's — Rufus notes the bootloaders of a stale host policy can
/// otherwise produce a `0xc0000428` boot error.
const SKU_SI_POLICY_COMMAND: &str = r"cmd /c mountvol S: /S && copy %WINDIR%\system32\SecureBootUpdates\SkuSiPolicy.p7b S:\EFI\Microsoft\Boot && mountvol S: /D";

/// `qol_tweaks`'s `oobeSystem` half: the first-logon registry tweaks, in
/// Rufus 4.16's order (Fast Startup, Copilot, search box, consumer
/// content, ads, News, Teams, Outlook taskbar pin, Edge first run, Start
/// layout, Start shortcuts, classic context menu).
const LOGON_QOL_COMMANDS: [&str; 17] = [
    r#"reg add "HKLM\System\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v ShowCopilotButton /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\WindowsCopilot" /v TurnOffWindowsCopilot /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Search" /v SearchboxTaskbarMode /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Search" /v SearchboxTaskbarModeCache /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\CloudContent" /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v SystemPaneSuggestionsEnabled /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search" /v BingSearchEnabled /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\Device Metadata" /v PreventDeviceMetadataFromNetwork /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Dsh" /v AllowNewsAndInterests /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\Windows Feeds" /v EnableFeeds /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Communications" /v ConfigureChatAutoInstall /t REG_DWORD /d 0 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Windows\CloudContent" /v DisableCloudOptimizedContent /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKLM\Software\Policies\Microsoft\Edge" /v HideFirstRunExperience /t REG_DWORD /d 1 /f"#,
    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" /v Start_Layout /t REG_DWORD /d 1 /f"#,
    r#"PowerShell -NonInteractive -WindowStyle Hidden -Command "Set-ItemProperty -Path 'Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Start' -Name 'VisiblePlaces' -Value $([convert]::FromBase64String('ztU0LVr6Q0WC8iLm6vd3PC+zZ+PeiVVDv85h83sYqTe8JIoUDNaJQqCAbtm7okiCRIF1/g0IrkKL2jTtl7ZjlEqwvXRK+WhPi9ZDmAcdqLyGCHNSqlFDQp97J3ZYRlnU')) -Type 'Binary'""#,
    r#"reg add "HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32" /ve /t REG_SZ /d "" /f"#,
];

/// The `oobeSystem` first-logon commands for `cfg`, in Rufus 4.16's
/// order: the local account's password commands, then the SkuSiPolicy
/// copy, then the QoL block. Empty when nothing contributes, in which
/// case the answer file carries no `FirstLogonCommands`.
///
/// The caller has already validated `local_account_username`; the
/// username interpolation stays inside the double quotes because
/// [`validate_username`] refuses every character that could break out of
/// a quoted `cmd` argument.
fn first_logon_commands(cfg: &WindowsCustomization) -> Vec<String> {
    let mut commands = Vec::new();
    if let Some(user) = cfg.local_account_username.as_deref() {
        commands.push(format!(r#"net user "{user}" /logonpasswordchg:yes"#));
        commands.push("net accounts /maxpwage:unlimited".to_string());
    }
    if cfg.apply_sku_si_policy {
        commands.push(SKU_SI_POLICY_COMMAND.to_string());
    }
    if cfg.qol_tweaks {
        commands.extend(
            LOGON_QOL_COMMANDS
                .iter()
                .map(|command| (*command).to_string()),
        );
    }
    commands
}

/// Render the unattend answer file for `cfg`, or `None` when no tweak needs
/// one.
///
/// The registry command literals are fixed constants (see
/// [`SPECIALIZE_QOL_COMMANDS`], [`LOGON_QOL_COMMANDS`],
/// [`SKU_SI_POLICY_COMMAND`]). The only values interpolated from a plan
/// are the username and the locale tag, both revalidated here before
/// escaping so a hand-built plan cannot smuggle markup past the helper's
/// pre-flight gate; the optional `time_zone` is revalidated the same way.
/// `use_ca_2023_bootloaders` is a boot-file-only choice and never
/// produces XML on its own.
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
    if let Some(tz) = cfg.time_zone.as_deref() {
        validate_windows_timezone(tz)?;
    }

    let windows_pe = mode == TargetMode::StandardInstall && cfg.bypass_tpm_secure_boot_ram;
    // `qol_tweaks` owns a `specialize` half as well (the OneDrive /
    // Outlook / Teams removals are Rufus 4.16 specialize commands).
    let specialize = cfg.bypass_microsoft_account || cfg.disable_bitlocker || cfg.qol_tweaks;
    let logon = first_logon_commands(cfg);
    let oobe_block = cfg.disable_data_collection || cfg.bypass_microsoft_account;
    let shell_setup = oobe_block
        || cfg.local_account_username.is_some()
        || cfg.time_zone.is_some()
        || !logon.is_empty();
    let oobe_system = shell_setup || cfg.regional_locale.is_some() || cfg.disable_bitlocker;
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
        if cfg.qol_tweaks {
            for command in SPECIALIZE_QOL_COMMANDS {
                commands.push(command);
            }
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
        let shell_setup =
            oobe || local_account.is_some() || cfg.time_zone.is_some() || !logon.is_empty();
        if shell_setup {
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
            // Rufus 4.16 emits the time zone between the `OOBE` block and
            // the local accounts, inside the same Shell-Setup component.
            if let Some(tz) = cfg.time_zone.as_deref() {
                let tz = xml_escape(tz);
                push_line(&mut xml, 3, format!("<TimeZone>{tz}</TimeZone>"));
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
            if !logon.is_empty() {
                push_logon_commands(&mut xml, &logon);
            }
            push_line(&mut xml, 2, "</component>");
        }
        // `disable_bitlocker` mirrors Rufus 4.16's two `oobeSystem`
        // components; the `specialize` `PreventDeviceEncryption` registry
        // command above is the furus-side belt and braces.
        if cfg.disable_bitlocker {
            push_line(
                &mut xml,
                2,
                component_open("Microsoft-Windows-SecureStartup-FilterDriver", arch),
            );
            push_line(
                &mut xml,
                3,
                "<PreventDeviceEncryption>true</PreventDeviceEncryption>",
            );
            push_line(&mut xml, 2, "</component>");
            push_line(
                &mut xml,
                2,
                component_open("Microsoft-Windows-EnhancedStorage-Adm", arch),
            );
            push_line(
                &mut xml,
                3,
                "<TCGSecurityActivationDisabled>1</TCGSecurityActivationDisabled>",
            );
            push_line(&mut xml, 2, "</component>");
        }
        push_line(&mut xml, 1, "</settings>");
    }

    push_line(&mut xml, 0, "</unattend>");
    Ok(Some(xml))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::LOGON_QOL_COMMANDS;
    use super::SKU_SI_POLICY_COMMAND;
    use super::TargetMode;
    use super::WindowsCustomization;
    use super::host_timezone_to_windows_name;
    use super::parse_host_locale;
    use super::render_unattend_xml;
    use super::resolve_host_iana_zone;
    use super::tz_value_to_iana;
    use super::validate_locale_tag;
    use super::validate_username;
    use super::validate_windows_timezone;
    use super::windows_name_for_iana;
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
    fn valid_windows_timezones_are_accepted() {
        for tz in [
            "Iran Standard Time",
            "UTC",
            "W. Europe Standard Time",
            &"a".repeat(128),
        ] {
            validate_windows_timezone(tz).unwrap_or_else(|error| panic!("'{tz}': {error}"));
        }
    }

    #[test]
    fn invalid_windows_timezones_are_refused() {
        for tz in [
            "",
            "a<b",
            "a>b",
            "a&b",
            "a\"b",
            "a'b",
            "bad\nname",
            "bad\u{0000}name",
            &"a".repeat(129),
        ] {
            let message = refused(validate_windows_timezone(tz));
            assert!(message.contains("time zone"), "'{tz}': {message}");
        }
    }

    // A compact well-formedness gate over the renderer's own XML
    // dialect: every `&` starts one of the five entities [`xml_escape`]
    // emits, every open tag is closed in LIFO order, and no tag is
    // self-closed (the renderer never emits one). Comments and CDATA
    // would need more; the renderer emits none.
    fn assert_well_formed(xml: &str) {
        let mut stack: Vec<&str> = Vec::new();
        let mut rest = xml;
        while let Some(index) = rest.find(['&', '<']) {
            match rest.as_bytes()[index] {
                b'&' => {
                    let tail = &rest[index..];
                    assert!(
                        tail.starts_with("&amp;")
                            || tail.starts_with("&lt;")
                            || tail.starts_with("&gt;")
                            || tail.starts_with("&quot;")
                            || tail.starts_with("&apos;"),
                        "a raw & or an unknown entity at: {tail:?}"
                    );
                    rest = &tail[1..];
                }
                _ => {
                    let tail = &rest[index..];
                    if let Some(after_decl) = tail.strip_prefix("<?") {
                        // The declaration carries no nesting.
                        rest = after_decl;
                        continue;
                    }
                    assert!(
                        !tail.starts_with("<!"),
                        "no comments or CDATA expected: {tail:?}"
                    );
                    let end = tail
                        .find('>')
                        .unwrap_or_else(|| panic!("an unclosed tag: {tail:?}"));
                    let tag = &tail[1..end]; // between the angle brackets
                    if let Some(name) = tag.strip_prefix('/') {
                        let open = stack.pop().unwrap_or_else(|| panic!("a stray </{name}>"));
                        assert_eq!(open, name, "misnested tags: <{open}> closed by </{name}>");
                    } else {
                        let name = tag
                            .split_whitespace()
                            .next()
                            .unwrap_or_else(|| panic!("an empty tag: {tail:?}"));
                        stack.push(name);
                    }
                    rest = &tail[end + 1..];
                }
            }
        }
        assert!(stack.is_empty(), "unclosed tags: {stack:?}");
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

    #[test]
    fn tz_wins_over_the_other_host_zone_sources() {
        assert_eq!(
            resolve_host_iana_zone(
                Some("Asia/Tehran"),
                Some(Path::new("/usr/share/zoneinfo/Europe/Berlin")),
                Some("Europe/Paris\n"),
            )
            .as_deref(),
            Some("Asia/Tehran")
        );
    }

    #[test]
    fn tz_accepts_the_posix_colon_prefix_and_the_bare_id() {
        assert_eq!(
            resolve_host_iana_zone(Some(":Asia/Tehran"), None, None).as_deref(),
            Some("Asia/Tehran")
        );
        assert_eq!(
            resolve_host_iana_zone(Some("Asia/Tehran"), None, None).as_deref(),
            Some("Asia/Tehran")
        );
    }

    #[test]
    fn a_localtime_target_yields_the_zoneinfo_suffix() {
        assert_eq!(
            resolve_host_iana_zone(
                None,
                Some(Path::new("/usr/share/zoneinfo/Europe/Berlin")),
                None,
            )
            .as_deref(),
            Some("Europe/Berlin")
        );
        // The `posix/` and `right/` sub-trees hold the same zones.
        assert_eq!(
            resolve_host_iana_zone(
                None,
                Some(Path::new("/usr/share/zoneinfo/posix/Europe/Berlin")),
                None,
            )
            .as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            resolve_host_iana_zone(
                None,
                Some(Path::new("/usr/share/zoneinfo/right/Asia/Tehran")),
                None,
            )
            .as_deref(),
            Some("Asia/Tehran")
        );
    }

    #[test]
    fn unresolvable_localtime_targets_yield_none() {
        // A POSIX TZ directory itself (not a zone inside it), a relative
        // path (no base directory to resolve it against) and a path
        // outside any zoneinfo tree are all unresolvable.
        for target in [
            "/usr/share/zoneinfo/posix",
            "/usr/share/zoneinfo/right",
            "usr/share/zoneinfo/Europe/Berlin",
            "/etc/localtime.copy",
        ] {
            assert_eq!(
                resolve_host_iana_zone(None, Some(Path::new(target)), None).as_deref(),
                None,
                "{target}"
            );
        }
    }

    #[test]
    fn etc_timezone_is_trimmed_and_uses_its_first_line() {
        assert_eq!(
            resolve_host_iana_zone(None, None, Some("Europe/Paris\n")).as_deref(),
            Some("Europe/Paris")
        );
        assert_eq!(
            resolve_host_iana_zone(None, None, Some("  Asia/Tokyo  \n")).as_deref(),
            Some("Asia/Tokyo")
        );
        // An empty or blank file is no configuration at all.
        assert_eq!(resolve_host_iana_zone(None, None, Some("")), None);
        assert_eq!(resolve_host_iana_zone(None, None, Some("\n\n")), None);
    }

    #[test]
    fn an_empty_or_whitespace_tz_falls_through() {
        for tz in ["", "   ", "\t"] {
            assert_eq!(
                resolve_host_iana_zone(
                    Some(tz),
                    Some(Path::new("/usr/share/zoneinfo/Europe/Berlin")),
                    None,
                )
                .as_deref(),
                Some("Europe/Berlin"),
                "TZ={tz:?} should be treated as unset"
            );
        }
    }

    #[test]
    fn no_zone_source_yields_none() {
        assert_eq!(resolve_host_iana_zone(None, None, None), None);
    }

    #[test]
    fn tz_values_map_to_iana_ids() {
        assert_eq!(
            tz_value_to_iana("Asia/Tehran").as_deref(),
            Some("Asia/Tehran")
        );
        assert_eq!(
            tz_value_to_iana(":Asia/Tehran").as_deref(),
            Some("Asia/Tehran")
        );
        assert_eq!(
            tz_value_to_iana("/usr/share/zoneinfo/Europe/Berlin").as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            tz_value_to_iana("posix/Europe/Berlin").as_deref(),
            Some("Europe/Berlin")
        );
        assert_eq!(
            tz_value_to_iana("right/Asia/Tehran").as_deref(),
            Some("Asia/Tehran")
        );
        // An absolute path outside a zoneinfo tree, a bare subtree
        // directory and the empty string are not zone ids.
        for value in ["/etc/localtime", "posix/", "right/", ""] {
            assert_eq!(tz_value_to_iana(value).as_deref(), None, "{value}");
        }
    }

    #[test]
    fn known_iana_zones_map_to_their_windows_names() {
        assert_eq!(
            windows_name_for_iana("Asia/Tehran").as_deref(),
            Some("Iran Standard Time")
        );
        assert_eq!(
            windows_name_for_iana("Europe/Berlin").as_deref(),
            Some("W. Europe Standard Time")
        );
        assert_eq!(windows_name_for_iana("Etc/UTC").as_deref(), Some("UTC"));
        assert_eq!(
            windows_name_for_iana("Europe/Kyiv").as_deref(),
            Some("FLE Standard Time")
        );
        assert_eq!(windows_name_for_iana("Mars/Olympus"), None);
    }

    #[test]
    fn a_resolved_host_zone_is_a_valid_windows_name() {
        // The composed host helper never returns a name the answer-file
        // gate would refuse — or nothing at all (environment-dependent,
        // which is exactly why the resolver above is the tested surface).
        if let Some(name) = host_timezone_to_windows_name() {
            validate_windows_timezone(&name).unwrap_or_else(|error| panic!("'{name}': {error}"));
        }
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
            time_zone: Some("Iran Standard Time".to_string()),
            qol_tweaks: true,
            apply_sku_si_policy: true,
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
        assert!(xml.contains("<TimeZone>Iran Standard Time</TimeZone>"));
        assert!(xml.contains("<PreventDeviceEncryption>true</PreventDeviceEncryption>"));
        assert!(xml.contains("<TCGSecurityActivationDisabled>1</TCGSecurityActivationDisabled>"));
        // FirstLogonCommands: account commands, SkuSiPolicy, QoL block.
        assert!(xml.contains(
            r#"<CommandLine>net user &quot;alice&quot; /logonpasswordchg:yes</CommandLine>"#
        ));
        assert!(xml.contains("<CommandLine>net accounts /maxpwage:unlimited</CommandLine>"));
        assert!(xml.contains(&format!(
            "<CommandLine>{}</CommandLine>",
            xml_escape(SKU_SI_POLICY_COMMAND)
        )));
        // `&&` must be escaped everywhere and never appear raw.
        assert!(
            xml.contains("<CommandLine>cmd /c mountvol S: /S &amp;&amp; copy %WINDIR%\\system32\\SecureBootUpdates\\SkuSiPolicy.p7b S:\\EFI\\Microsoft\\Boot &amp;&amp; mountvol S: /D</CommandLine>"),
            "the escaped SkuSiPolicy command is missing"
        );
        assert!(!xml.contains(" /S && "), "a raw && leaked into the XML");
        for command in LOGON_QOL_COMMANDS {
            assert!(
                xml.contains(&format!(
                    "<CommandLine>{}</CommandLine>",
                    xml_escape(command)
                )),
                "'{command}' missing"
            );
        }
        assert!(xml.ends_with("</unattend>\n"));
        // windowsPE LabConfig (3) + specialize (BypassNRO, 6 QoL,
        // BitLocker) = 11.
        assert_eq!(
            xml.matches("RunSynchronousCommand wcm:action=\"add\"")
                .count(),
            11
        );
        // 2 account + 1 SkuSiPolicy + 17 QoL = 20 first-logon commands
        // (the `<` distinguishes them from the `RunSynchronousCommand`s).
        assert_eq!(
            xml.matches("<SynchronousCommand wcm:action=\"add\"")
                .count(),
            20
        );
        for order in 1..=20 {
            assert!(
                xml.contains(&format!("<Order>{order}</Order>")),
                "{order} missing"
            );
        }
    }

    #[test]
    fn windows_to_go_skips_the_windows_pe_pass() {
        let xml = rendered(&full_customization(), TargetMode::WindowsToGo, "amd64");
        assert!(!xml.contains("pass=\"windowsPE\""));
        assert!(xml.contains("pass=\"specialize\""));
        assert!(xml.contains("pass=\"oobeSystem\""));
    }

    #[test]
    fn bitlocker_emits_its_specialize_command_and_both_oobe_components() {
        let cfg = WindowsCustomization {
            disable_bitlocker: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        // The furus-side specialize command stays (kept from the earlier
        // slice), and 4.16's oobeSystem components join it.
        assert!(xml.contains("pass=\"specialize\""));
        assert!(
            xml.contains(
                r"reg add HKLM\SYSTEM\CurrentControlSet\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f"
            ),
            "the specialize PreventDeviceEncryption command is missing"
        );
        assert!(xml.contains("pass=\"oobeSystem\""));
        assert!(xml.contains("<component name=\"Microsoft-Windows-SecureStartup-FilterDriver\""));
        assert!(xml.contains("<PreventDeviceEncryption>true</PreventDeviceEncryption>"));
        assert!(xml.contains("<component name=\"Microsoft-Windows-EnhancedStorage-Adm\""));
        assert!(xml.contains("<TCGSecurityActivationDisabled>1</TCGSecurityActivationDisabled>"));
        assert!(!xml.contains("pass=\"windowsPE\""));
        assert!(!xml.contains("<OOBE>"));
        assert!(!xml.contains("<UserAccounts>"));
        assert!(!xml.contains("<FirstLogonCommands>"));
        assert!(!xml.contains("<TimeZone>"));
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
            // 4 tweaked components (windowsPE Setup, specialize
            // Deployment, oobeSystem International-Core and Shell-Setup)
            // plus the two BitLocker components = 6.
            assert_eq!(xml.matches(&pattern).count(), 6, "'{input}' mapped wrongly");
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

    #[test]
    fn the_time_zone_element_appears_exactly_once_when_set() {
        let cfg = WindowsCustomization {
            // `bypass_microsoft_account` also forces the Shell-Setup
            // component, so this exercises one element, not the pass.
            bypass_microsoft_account: true,
            time_zone: Some("Iran Standard Time".to_string()),
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert_eq!(xml.matches("<TimeZone>").count(), 1);
        assert_eq!(xml.matches("</TimeZone>").count(), 1);
        // A valid name needs no escaping: it is emitted verbatim.
        assert!(xml.contains("<TimeZone>Iran Standard Time</TimeZone>"));
        assert_well_formed(&xml);
    }

    #[test]
    fn no_time_zone_emits_no_time_zone_element() {
        let cfg = WindowsCustomization {
            bypass_microsoft_account: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(!xml.contains("<TimeZone>"));
        assert!(!xml.contains("</TimeZone>"));
    }

    #[test]
    fn a_markup_carrying_time_zone_is_refused_before_rendering() {
        // `&` is one of the characters [`validate_windows_timezone`]
        // refuses, so a value that would need `&amp;` never reaches the
        // renderer's escaping at all.
        let cfg = WindowsCustomization {
            time_zone: Some("Iran & Standard Time".to_string()),
            ..WindowsCustomization::default()
        };
        let error = match render_unattend_xml(&cfg, TargetMode::StandardInstall, "amd64") {
            Ok(_) => panic!("expected a refusal, got XML"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("time zone"), "{error}");
    }

    #[test]
    fn the_qol_block_carries_the_4_16_commands_and_is_well_formed() {
        let cfg = WindowsCustomization {
            qol_tweaks: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        // The first-logon half's endpoints: the classic context menu's
        // InprocServer32 CLSID and the device-metadata network toggle,
        // plus Fast Startup's HiberbootEnabled. (The specialize half's
        // OneDrive/Outlook/Teams removals are covered by the full test.)
        for needle in [
            "InprocServer32",
            "PreventDeviceMetadataFromNetwork",
            "HiberbootEnabled",
        ] {
            let command = LOGON_QOL_COMMANDS
                .iter()
                .find(|command| command.contains(needle))
                .unwrap_or_else(|| panic!("no QoL command mentions {needle}"));
            assert!(
                xml.contains(&format!(
                    "<CommandLine>{}</CommandLine>",
                    xml_escape(command)
                )),
                "the {needle} command is missing"
            );
        }
        // 17 QoL first-logon commands, and nothing chained with a raw `&&`
        // (the QoL set has no chains; the escaping gate is the SkuSiPolicy
        // test below).
        assert_eq!(
            xml.matches("<SynchronousCommand wcm:action=\"add\"")
                .count(),
            LOGON_QOL_COMMANDS.len()
        );
        assert!(!xml.contains(" && "), "a raw && leaked into the XML");
        assert_well_formed(&xml);
    }

    #[test]
    fn the_sku_si_policy_command_is_emitted_escaped() {
        let cfg = WindowsCustomization {
            apply_sku_si_policy: true,
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(
            xml.contains(
                "<CommandLine>cmd /c mountvol S: /S &amp;&amp; copy \
                 %WINDIR%\\system32\\SecureBootUpdates\\SkuSiPolicy.p7b \
                 S:\\EFI\\Microsoft\\Boot &amp;&amp; mountvol S: /D</CommandLine>"
            ),
            "the escaped SkuSiPolicy command is missing"
        );
        assert!(!xml.contains(" && "), "a raw && leaked into the XML");
        // The policy copy is the configuration's only first-logon command.
        assert_eq!(
            xml.matches("<SynchronousCommand wcm:action=\"add\"")
                .count(),
            1
        );
        assert_well_formed(&xml);
    }

    #[test]
    fn a_local_account_renders_its_password_commands() {
        let cfg = WindowsCustomization {
            local_account_username: Some("user.name".to_string()),
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(
            xml.contains(
                "<CommandLine>net user &quot;user.name&quot; \
                 /logonpasswordchg:yes</CommandLine>"
            ),
            "the logon-password-change command is missing"
        );
        assert!(xml.contains("<CommandLine>net accounts /maxpwage:unlimited</CommandLine>"));
        // Exactly the two account commands.
        assert_eq!(
            xml.matches("<SynchronousCommand wcm:action=\"add\"")
                .count(),
            2
        );
        assert_well_formed(&xml);
    }

    #[test]
    fn hostile_local_account_names_are_refused_before_rendering() {
        // Every character that could break out of the quoted `cmd`
        // argument or the XML text — including `%`, which `cmd` expands
        // even inside double quotes.
        for name in ["bad\"name", "bad&name", "bad<name>", "bad%name"] {
            let cfg = WindowsCustomization {
                local_account_username: Some(name.to_string()),
                ..WindowsCustomization::default()
            };
            let error = match render_unattend_xml(&cfg, TargetMode::StandardInstall, "amd64") {
                Ok(_) => panic!("'{name}' rendered"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("forbidden character"),
                "'{name}': {error}"
            );
        }
    }

    #[test]
    fn bitlocker_components_appear_only_when_disable_bitlocker_is_set() {
        // An oobeSystem pass without the BitLocker choice (the locale
        // forces the pass): neither 4.16 component may appear.
        let cfg = WindowsCustomization {
            regional_locale: Some("en-US".to_string()),
            ..WindowsCustomization::default()
        };
        let xml = rendered(&cfg, TargetMode::StandardInstall, "amd64");
        assert!(xml.contains("pass=\"oobeSystem\""));
        assert!(!xml.contains("PreventDeviceEncryption"));
        assert!(!xml.contains("TCGSecurityActivationDisabled"));
        assert!(!xml.contains("SecureStartup-FilterDriver"));
        assert!(!xml.contains("EnhancedStorage-Adm"));
    }
}
