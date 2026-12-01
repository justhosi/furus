//! `i18n_bridge`: headless localisation bridge for the GUI (slice 7/7).
//!
//! All locale decisions live here; `main.rs` only marshals the strings and
//! flags this module produces into Slint properties. There is no global
//! state, no lazy static and no network access.
//!
//! A catalog is loaded from the system asset (`RCDATA_500.bin`, then
//! `rufus.loc`) when one is available, otherwise from [`EMBEDDED_CATALOG`],
//! a small but valid pollock-format `.loc` constant. The embedded fallback
//! makes catalog loading independent of `$APPDIR`, a broken asset directory
//! or a missing FHS install — unit tests stay deterministic and offline.
//!
//! # RTL limitation
//!
//! Slint 1.19 has **no right-to-left layout engine**. This module computes
//! `rtl` from the locale's primary subtag so the UI can mirror pure
//! presentation (text alignment, button order). It deliberately does not
//! invent any business rule from the locale: device, plan and safety
//! decisions stay language-independent.

use std::collections::HashMap;

use furus_core::i18n::Catalog;
use furus_core::i18n::Translator;

/// Locale used when neither config nor caller supplies one.
pub const DEFAULT_LOCALE: &str = "en-US";

/// Static form captions: `(msgid, English literal)`.
///
/// The English literal is used only when the catalog returns the msgid
/// unchanged (i.e. the id is not translated anywhere in that catalog).
pub const CAPTIONS: &[(&str, &str)] = &[
    ("MSG_138", "Language"),
    ("IDS_DEVICE_TXT", "Device"),
    ("IDS_BOOT_SELECTION_TXT", "Boot selection"),
    ("IDS_PARTITION_TYPE_TXT", "Partition scheme"),
    ("IDS_TARGET_SYSTEM_TXT", "Target system"),
    ("IDS_FILE_SYSTEM_TXT", "File system"),
    ("IDS_CLUSTER_SIZE_TXT", "Cluster size"),
    ("IDS_FORMAT_OPTIONS_TXT", "Format Options"),
    ("IDC_SELECT", "Select"),
    ("IDS_IMAGE_OPTION_TXT", "Image option"),
    ("IDS_LABEL_TXT", "Volume label"),
    ("IDC_EXTENDED_LABEL", "Create extended label and icon files"),
    ("IDC_QUICK_FORMAT", "Quick format"),
    (
        "IDC_UEFI_MEDIA_VALIDATION",
        "Enable runtime UEFI media validation",
    ),
    ("IDC_BAD_BLOCKS", "Check device for bad blocks"),
    ("IDC_START", "Start"),
    // `MSG_007` is the Cancel button in `IDD_DIALOG`; `IDCANCEL` is Close.
    // See TECHNICAL.md's S38 caption-ID deviation note.
    ("MSG_007", "Cancel"),
    ("IDCANCEL", "Close"),
    ("MSG_327", "Windows User Experience"),
    ("MSG_328", "Customize Windows installation?"),
    (
        "MSG_329",
        "Remove requirement for 4GB+ RAM, Secure Boot and TPM 2.0",
    ),
    (
        "MSG_330",
        "Remove requirement for an online Microsoft account",
    ),
    ("MSG_333", "Create a local account with username:"),
    (
        "MSG_334",
        "Set regional options to the same values as this user's",
    ),
    (
        "MSG_324",
        "QoL improvements (Don't force Copilot, OneDrive, Outlook, Fast Startup, etc.)",
    ),
    (
        "MSG_323",
        "Apply SkuSiPolicy.p7b on installation (See KB5042562)",
    ),
    (
        "MSG_331",
        "Disable data collection (Skip privacy questions)",
    ),
    ("MSG_335", "Disable BitLocker automatic device encryption"),
    (
        "MSG_350",
        "Use 'Windows CA 2023' signed bootloaders (Requires a compatible target PC)",
    ),
];

/// Private-use marker for a literal `&` while accelerator markers are
/// stripped. The shipped catalogs contain no private-use characters, so the
/// marker can never collide with real caption text.
const ESCAPED_AMPERSAND: char = '\u{E000}';

/// Make a catalog string safe to display as a static Slint caption.
///
/// The `.loc` asset is Win32 resource text: a single `&` is an accelerator
/// marker and `&&` is a literal ampersand, while some entries wrap RTL text in
/// bidi embedding controls. Slint renders neither construct, so collapse them
/// here. ZWNJ (`U+200C`) and the lone LRM/RLM marks (`U+200E`/`U+200F`) are
/// *content* in Persian and must survive verbatim.
pub fn sanitize_caption(text: &str) -> String {
    text.replace("&&", &ESCAPED_AMPERSAND.to_string())
        .chars()
        .filter_map(|ch| match ch {
            ESCAPED_AMPERSAND => Some('&'),
            '&' | '\u{202A}'..='\u{202E}' => None,
            other => Some(other),
        })
        .collect()
}

/// Minimal valid UTF-8 `.loc` catalog used when no system asset is present.
///
/// Grammar is the same pollock format as `assets/resources/RCDATA_500.bin`
/// (see `furus_core::i18n`): `l` opens a language block, `t` holds one
/// translation. The English block carries every caption so the fallback
/// chain always has a source text, and the RTL languages are listed so the
/// locale combo and the `rtl` flag stay meaningful offline.
const EMBEDDED_CATALOG: &str = "v 4.14\n\
l \"en-US\" \"English (English)\"\n\
t MSG_138 \"Language\"\n\
t IDS_DEVICE_TXT \"Device\"\n\
t IDS_BOOT_SELECTION_TXT \"Boot selection\"\n\
t IDS_PARTITION_TYPE_TXT \"Partition scheme\"\n\
t IDS_TARGET_SYSTEM_TXT \"Target system\"\n\
t IDS_FILE_SYSTEM_TXT \"File system\"\n\
t IDS_CLUSTER_SIZE_TXT \"Cluster size\"\n\
t IDS_FORMAT_OPTIONS_TXT \"Format Options\"\n\
t IDC_SELECT \"Select\"\n\
t IDS_IMAGE_OPTION_TXT \"Image option\"\n\
t IDS_LABEL_TXT \"Volume label\"\n\
t IDC_EXTENDED_LABEL \"Create extended label and icon files\"\n\
t IDC_QUICK_FORMAT \"Quick format\"\n\
t IDC_UEFI_MEDIA_VALIDATION \"Enable runtime UEFI media validation\"\n\
t IDC_BAD_BLOCKS \"Check device for bad blocks\"\n\
t IDC_START \"Start\"\n\
t MSG_007 \"Cancel\"\n\
t IDCANCEL \"Close\"\n\
t MSG_327 \"Windows User Experience\"\n\
t MSG_328 \"Customize Windows installation?\"\n\
t MSG_329 \"Remove requirement for 4GB+ RAM, Secure Boot and TPM 2.0\"\n\
t MSG_330 \"Remove requirement for an online Microsoft account\"\n\
t MSG_333 \"Create a local account with username:\"\n\
t MSG_334 \"Set regional options to the same values as this user's\"\n\
t MSG_324 \"QoL improvements (Don't force Copilot, OneDrive, Outlook, Fast Startup, etc.)\"\n\
t MSG_323 \"Apply SkuSiPolicy.p7b on installation (See KB5042562)\"\n\
t MSG_331 \"Disable data collection (Skip privacy questions)\"\n\
t MSG_335 \"Disable BitLocker automatic device encryption\"\n\
t MSG_350 \"Use 'Windows CA 2023' signed bootloaders (Requires a compatible target PC)\"\n\
l \"de-DE\" \"German (Deutsch)\"\n\
b \"en-US\"\n\
t IDS_DEVICE_TXT \"Gerät\"\n\
t IDS_BOOT_SELECTION_TXT \"Boot-Auswahl\"\n\
l \"fr-FR\" \"French (Français)\"\n\
b \"en-US\"\n\
t IDS_DEVICE_TXT \"Périphérique\"\n\
l \"ar-SA\" \"Arabic (العربية)\"\n\
a \"r\"\n\
b \"en-US\"\n\
l \"he-IL\" \"Hebrew (עברית)\"\n\
a \"r\"\n\
b \"en-US\"\n\
l \"fa-IR\" \"Persian (پارسی)\"\n\
a \"r\"\n\
b \"en-US\"\n\
t MSG_138 \"زبان\"\n\
t IDS_DEVICE_TXT \"درایو USB (حافظه فلش یا سایر ابزارهای ذخیره‌سازی قابل‌حمل)\"\n\
t IDS_BOOT_SELECTION_TXT \"نوع راه‌اندازی (Boot)\"\n\
t IDS_PARTITION_TYPE_TXT \"نوع پارتیشن\"\n\
t IDS_TARGET_SYSTEM_TXT \"سیستم موردنظر\"\n\
t IDS_FILE_SYSTEM_TXT \"سیستم فایل\"\n\
t IDS_CLUSTER_SIZE_TXT \"اندازه کلاستر\"\n\
t IDS_FORMAT_OPTIONS_TXT \"گزینه‌ها و تنظیمات\"\n\
t IDC_SELECT \"انتخاب\"\n\
t IDS_IMAGE_OPTION_TXT \"تنظیمات ایمیج\"\n\
t IDS_LABEL_TXT \"نام دلخواه برای درایو USB\"\n\
t IDC_EXTENDED_LABEL \"ایجاد آیکون و نام‌گذاری درایو USB با استفاده از فایل autorun.inf\"\n\
t IDC_QUICK_FORMAT \"فرمت کردن سریع (Quick format)\"\n\
t IDC_UEFI_MEDIA_VALIDATION \"فغال سازی زمان اجرا UEFI media  تایید\"\n\
t IDC_BAD_BLOCKS \"بررسی وجود بدسکتور در درایو به روش\u{650}\"\n\
t IDC_START \"شروع\"\n\
t MSG_007 \"لغو\"\n\
t IDCANCEL \"خروج\"\n\
t MSG_327 \"تجربه کاربری ویندوز\"\n\
t MSG_328 \"شخصی سازی نصب ویندوز؟\"\n\
t MSG_329 \"نیاز به رم 4 گیگابایتی، Secure Boot و TPM 2.0 را حذف کنید\"\n\
t MSG_330 \"نیاز به حساب آنلاین مایکروسافت را حذف کنید\"\n\
t MSG_333 \"یک حساب کاربری محلی با نام کاربری ایجاد کنید:\"\n\
t MSG_334 \"گزینه های منطقه ای را روی همان مقادیر این کاربر تنظیم کنید\"\n\
t MSG_324 \"بهبود های QoL (Don't force Copilot, OneDrive, Outlook, Fast Startup, etc.)\"\n\
t MSG_323 \"اعمال کردن SkuSiPolicy.p7b در هنگام نصب کردن  (نگاه کردن به KB5042562)\"\n\
t MSG_331 \"غیرفعال کردن جمع آوری داده ها (رد شدن از سوالات حریم خصوصی)\"\n\
t MSG_335 \"رمزگذاری خودکار دستگاه BitLocker را غیرفعال کنید\"\n\
t MSG_350 \"استفاده از بوتلودر امضا شده 'Windows CA 2023' (نیازمند به یک کامپیوتر سازگار است)\"\n\
l \"ur-PK\" \"Urdu (اردو)\"\n\
a \"r\"\n\
b \"en-US\"\n";

/// Read one `"..."` quoted value, returning it and the text after the
/// closing quote. Used only for `l "<tag>" "<display>" ...` header lines.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let rest = text.trim_start().strip_prefix('"')?;
    let end = rest.find('"')?;
    Some((&rest[..end], &rest[end + 1..]))
}

/// Extract `tag -> display name` from a `.loc` source.
///
/// `furus_core::Catalog` deliberately keeps only translations, so the
/// human-readable language names live in the `l` header lines. Parsing them
/// here keeps that presentation concern out of `furus-core`.
fn display_names(data: &[u8]) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let Ok(text) = std::str::from_utf8(data) else {
        return names;
    };
    for raw in text.lines() {
        let Some(rest) = raw.trim().strip_prefix("l ") else {
            continue;
        };
        let Some((tag, after_tag)) = quoted(rest) else {
            continue;
        };
        let Some((display, _)) = quoted(after_tag) else {
            continue;
        };
        if !tag.is_empty() {
            names.insert(tag.to_string(), display.to_string());
        }
    }
    names
}

/// English literal for a known caption id, when the catalog has no text.
fn english_literal(msgid: &str) -> Option<&'static str> {
    CAPTIONS
        .iter()
        .find(|(id, _)| *id == msgid)
        .map(|(_, english)| *english)
}

/// Asset-or-embedded locale catalog plus the active locale selection.
///
/// Owned data only (`Catalog` parses eagerly into plain Rust values), so
/// this type is `Send`/`Sync` and can be shared with Slint callbacks.
pub struct LocaleCatalog {
    catalog: Catalog,
    display_names: HashMap<String, String>,
    lang: String,
}

impl LocaleCatalog {
    /// Load the first catalog that parses: the system asset, else the
    /// embedded fallback. `lang` is the active selection (`None` → English).
    pub fn load(lang: Option<&str>) -> Self {
        let bytes = Self::asset_bytes().unwrap_or_else(|| EMBEDDED_CATALOG.as_bytes().to_vec());
        Self::from_bytes(&bytes, lang)
    }

    /// Force the embedded fallback (headless tests / deterministic startup).
    pub fn embedded(lang: Option<&str>) -> Self {
        Self::from_bytes(EMBEDDED_CATALOG.as_bytes(), lang)
    }

    /// Build from explicit `.loc` bytes (fixture catalogs in tests).
    pub fn from_bytes(data: &[u8], lang: Option<&str>) -> Self {
        let catalog = Catalog::from_bytes(data).expect("locale catalog bytes must be valid .loc");
        let display_names = display_names(data);
        let lang = Translator::new(&catalog, lang.unwrap_or(DEFAULT_LOCALE))
            .lang()
            .to_string();
        Self {
            catalog,
            display_names,
            lang,
        }
    }

    /// Resolve either shipped asset name. A missing or corrupt asset is not
    /// an error here: the caller falls back to [`EMBEDDED_CATALOG`].
    fn asset_bytes() -> Option<Vec<u8>> {
        // "rufus.loc" is the real upstream asset filename embedded in
        // RCDATA_500.bin; keep it verbatim so locale loading still finds it.
        for name in ["RCDATA_500.bin", "rufus.loc"] {
            let Ok(path) = furus_core::paths::asset_path(name) else {
                continue;
            };
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if Catalog::from_bytes(&bytes).is_ok() {
                return Some(bytes);
            }
        }
        None
    }

    /// Locale tags in catalog file order (stable across calls and runs for a
    /// given catalog asset).
    pub fn languages(&self) -> Vec<String> {
        self.catalog
            .languages()
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Human-readable name for `tag`, or the tag itself when unknown.
    pub fn display_name(&self, tag: &str) -> String {
        self.display_names
            .get(tag)
            .cloned()
            .unwrap_or_else(|| tag.to_string())
    }

    /// `(tag, display name)` pairs in stable order for a UI locale model.
    pub fn locale_entries(&self) -> Vec<(String, String)> {
        self.languages()
            .into_iter()
            .map(|tag| {
                let display = self.display_name(&tag);
                (tag, display)
            })
            .collect()
    }

    /// Resolve a UI display label back to its locale tag.
    pub fn tag_for_display(&self, display: &str) -> Option<String> {
        self.locale_entries()
            .into_iter()
            .find(|(_, name)| name == display)
            .map(|(tag, _)| tag)
    }

    /// Translate `msgid` for `lang` via the catalog's fallback chain
    /// (full tag → primary subtag → English). When no translation exists,
    /// the known English literal is used; otherwise the id is returned.
    pub fn translate(&self, lang: &str, msgid: &str) -> String {
        let text = Translator::new(&self.catalog, lang).t(msgid);
        let resolved = if text == msgid {
            english_literal(msgid).unwrap_or(msgid)
        } else {
            text
        };
        // The asset is Win32 resource text; strip accelerator marks and bidi
        // embedding controls before Slint renders the caption. This is the
        // only path `main.rs::caption` uses, so every static label is clean.
        sanitize_caption(resolved)
    }

    /// Whether `lang` is right-to-left, decided from its primary subtag.
    ///
    /// This is pure presentation: it never changes formatting behaviour.
    pub fn rtl(&self, lang: &str) -> bool {
        let translator = Translator::new(&self.catalog, lang);
        let primary = translator.lang().split('-').next().unwrap_or("");
        matches!(primary, "ar" | "he" | "fa" | "ur")
    }

    /// Active locale tag (normalised once at construction).
    pub fn lang(&self) -> &str {
        &self.lang
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Full tag → primary subtag → English → msgid, in one small fixture.
    const FIXTURE: &str = "l \"en-US\" \"English\"\n\
t FULL \"English full\"\n\
t PRIMARY \"English primary\"\n\
t ONLY_EN \"English only\"\n\
l \"de\" \"German\"\n\
t PRIMARY \"German primary\"\n\
l \"de-DE\" \"German (Deutsch)\"\n\
t FULL \"German full\"\n";

    #[test]
    fn embedded_catalog_supplies_english_fallback_without_the_asset() {
        // `embedded()` never touches the filesystem or `$APPDIR`.
        let bridge = LocaleCatalog::embedded(Some(DEFAULT_LOCALE));
        assert_eq!(bridge.display_name("en-US"), "English (English)");
        assert_eq!(bridge.display_name("de-DE"), "German (Deutsch)");
        assert_eq!(bridge.translate("en-US", "IDS_DEVICE_TXT"), "Device");
        assert_eq!(bridge.translate("de-DE", "IDS_DEVICE_TXT"), "Gerät");
        // Unknown locale resolves through the English block, and an unknown
        // msgid is returned verbatim.
        assert_eq!(bridge.translate("xx-YY", "IDS_DEVICE_TXT"), "Device");
        assert_eq!(bridge.translate("xx-YY", "NO_SUCH_ID"), "NO_SUCH_ID");
    }

    #[test]
    fn locale_list_is_stable_and_rtl_flags_only_rtl_languages() {
        let bridge = LocaleCatalog::embedded(Some(DEFAULT_LOCALE));
        let first = bridge.languages();
        assert_eq!(first, bridge.languages(), "order must be stable");
        assert!(first.iter().any(|tag| tag == "en-US"));
        assert!(first.iter().any(|tag| tag == "de-DE"));
        for lang in ["ar-SA", "he-IL", "fa-IR", "ur-PK", "ar", "UR_pk"] {
            assert!(bridge.rtl(lang), "{lang} must be RTL");
        }
        for lang in ["en-US", "de-DE", "fr-FR", "en", "xx-YY", ""] {
            assert!(!bridge.rtl(lang), "{lang} must not be RTL");
        }
    }

    #[test]
    fn translation_falls_back_full_tag_then_primary_then_msgid() {
        let bridge = LocaleCatalog::from_bytes(FIXTURE.as_bytes(), Some("de-DE"));
        assert_eq!(bridge.lang(), "de-de");
        assert_eq!(bridge.translate("de-DE", "FULL"), "German full");
        assert_eq!(bridge.translate("de-DE", "PRIMARY"), "German primary");
        assert_eq!(bridge.translate("de_DE.UTF-8", "PRIMARY"), "German primary");
        assert_eq!(bridge.translate("de-DE", "ONLY_EN"), "English only");
        assert_eq!(bridge.translate("de-DE", "NO_SUCH_ID"), "NO_SUCH_ID");
    }

    #[test]
    fn caption_sanitizer_strips_accelerators_and_bidi_controls_but_keeps_zwnj() {
        assert_eq!(sanitize_caption("&Start"), "Start");
        assert_eq!(sanitize_caption("&&"), "&");
        assert_eq!(sanitize_caption("&&&&"), "&&");
        // RLE/PDF and the other embedding/override controls are formatting,
        // not content: Slint would render them as zero-width or tofu.
        assert_eq!(
            sanitize_caption("\u{202b}درباره Rufus\u{202c}"),
            "درباره Rufus"
        );
        assert_eq!(sanitize_caption("a\u{202a}b\u{202d}c\u{202e}d"), "abcd");
        // ZWNJ joins Persian words and LRM/RLM disambiguate punctuation; all
        // three are content and must survive byte-for-byte.
        let persian = "خانه\u{200c}سازی\u{200e}x\u{200f}";
        assert_eq!(sanitize_caption(persian), persian);

        // `translate` is the single funnel: a catalog carrying accelerator
        // markers and bidi controls yields a clean caption.
        let fixture = "l \"en-US\" \"English\"\n\
t CAP \"&Start && \u{202b}x\u{202c}\"\n";
        let bridge = LocaleCatalog::from_bytes(fixture.as_bytes(), Some("en-US"));
        assert_eq!(bridge.translate("en-US", "CAP"), "Start & x");
    }

    #[test]
    fn real_asset_fa_ir_captions_are_persian_and_match_the_embedded_fallback() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets/resources/RCDATA_500.bin");
        let bytes = std::fs::read(&path).expect("read real .loc asset");
        let real = LocaleCatalog::from_bytes(&bytes, Some("fa-IR"));
        let embedded = LocaleCatalog::embedded(Some("fa-IR"));
        assert!(real.rtl("fa-IR"), "the shipped catalog marks fa-IR as RTL");
        assert!(
            embedded.rtl("fa-IR"),
            "the embedded catalog marks fa-IR as RTL"
        );

        for id in [
            "IDS_DEVICE_TXT",
            "IDC_SELECT",
            "IDC_START",
            "IDS_LABEL_TXT",
            "IDS_FILE_SYSTEM_TXT",
        ] {
            let from_asset = real.translate("fa-IR", id);
            let from_embedded = embedded.translate("fa-IR", id);
            assert_eq!(
                from_asset, from_embedded,
                "{id}: embedded fallback must match the shipped asset"
            );
            assert_ne!(from_asset, id, "{id}: untranslated id leaked");
            assert!(
                from_asset
                    .chars()
                    .any(|ch| ch.is_alphabetic() && !ch.is_ascii()),
                "{id}: expected non-English (Persian) text, got {from_asset:?}"
            );
        }

        for (id, english) in CAPTIONS {
            let from_asset = real.translate("fa-IR", id);
            let text = embedded.translate("fa-IR", id);
            assert_eq!(
                from_asset, text,
                "{id}: embedded fallback must match the shipped asset"
            );
            assert_ne!(text, *english, "{id}: English default leaked into fa-IR");
            assert_ne!(text, *id, "{id}: untranslated id leaked into fa-IR");
        }
        // Clean English fallback keys pass through the sanitizer untouched.
        assert_eq!(
            embedded.translate("en-US", "Show all devices"),
            "Show all devices"
        );
        assert_eq!(embedded.translate("en-US", "&SAVE"), "SAVE");
    }
}
