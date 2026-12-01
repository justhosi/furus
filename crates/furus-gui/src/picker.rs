//! Boot-image file picker for the SELECT button (S32).
//!
//! The primary backend is the native XDG Desktop Portal `FileChooser`
//! interface, which works on Wayland/Omarchy sessions where legacy
//! `zenity`/`kdialog` helpers are absent. zbus 6 has no `blocking` module, so
//! [`pick_image_path`] drives one async block with `zbus::block_on` on whatever
//! thread the caller supplies (the UI hands this to a background worker).
//!
//! Two rules govern the fallback chain in [`resolve_chain`]:
//! * a user cancelling the portal dialog is a terminal `Cancelled` — we never
//!   pop a second dialog on top of a cancelled first one;
//! * only a technical `Unavailable` (no session bus, no portal service, a
//!   malformed reply) falls through to `zenity`/`kdialog`;
//! * the same rule holds inside the legacy chain: a helper's exit 1 with no
//!   selection is a `Cancelled` decision and never a "no picker" failure.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zbus::export::futures_core::Stream;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

const PORTAL_DEST: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const FILE_CHOOSER_IFACE: &str = "org.freedesktop.portal.FileChooser";
const REQUEST_IFACE: &str = "org.freedesktop.portal.Request";

/// The portal `FileChooser` filter list shape: named groups of glob
/// patterns with their filter kinds.
type FileFilters = Vec<(&'static str, Vec<(u32, &'static str)>)>;

/// Monotonic token suffix so concurrent pickers never share a Request path.
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of asking the user for a boot image. `Unavailable` is the only
/// outcome that triggers the legacy fallback chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerOutcome {
    Selected(PathBuf),
    Cancelled,
    Unavailable(String),
}

impl PickerOutcome {
    /// Whether the fallback chain should be attempted after this outcome.
    #[must_use]
    pub fn falls_through(&self) -> bool {
        matches!(self, PickerOutcome::Unavailable(_))
    }
}

/// Synchronous entry point. Runs the portal picker on the current thread and,
/// only if it is technically unavailable, tries the legacy helpers.
#[must_use]
pub fn pick_image_path() -> PickerOutcome {
    resolve_chain(pick_via_xdg_portal(), pick_via_fallbacks)
}

/// Synchronous entry point for the MS-DOS system-files folder
/// (Rufus 4.16 slice 7/9 part c). Same chain and rules as
/// [`pick_image_path`], with the portal's `directory: true` choice and
/// the legacy helpers' directory flags; no file filters apply.
#[must_use]
pub fn pick_directory_path() -> PickerOutcome {
    resolve_chain(
        pick_via_xdg_portal_directory(),
        pick_directory_via_fallbacks,
    )
}

/// Synchronous entry point for the "Save drive to image" dialog (S40
/// 4.16 slice 9/9 part c). Same chain and rules as [`pick_image_path`]:
/// the portal's `FileChooser.SaveFile` mode with a suggested name and
/// an extension-hint filter list, falling back to `zenity
/// --file-selection --save --confirm-overwrite` and `kdialog
/// --getsavefilename`. All three backends ask for a replacement
/// confirmation before they return an existing path, so a
/// [`PickerOutcome::Selected`] is also the overwrite confirmation the
/// destination opener acts on. A non-absolute result is refused as
/// [`PickerOutcome::Unavailable`] (it never re-opens a second dialog on
/// top of the first).
#[must_use]
pub fn pick_save_path(default_name: &str, vhd_only_hint: bool) -> PickerOutcome {
    let outcome = resolve_chain(
        pick_via_xdg_portal_save(default_name, vhd_only_hint),
        || pick_save_via_fallbacks(default_name),
    );
    checked_save_outcome(outcome)
}

/// Refuse a non-absolute dialog result: the destination opener and the
/// helper both require a real absolute path, and a relative one would
/// land somewhere the user did not choose.
fn checked_save_outcome(outcome: PickerOutcome) -> PickerOutcome {
    match outcome {
        PickerOutcome::Selected(path) if !path.is_absolute() => {
            PickerOutcome::Unavailable(format!(
                "the save dialog returned a relative path, refusing it: {}",
                path.display()
            ))
        }
        outcome => outcome,
    }
}

/// The save filter list (the extension hint): `vhd_only_hint` offers
/// only Fixed-VHD names, otherwise disk images (`*.vhd`, `*.img`) and
/// all files.
fn save_filters(vhd_only: bool) -> FileFilters {
    if vhd_only {
        vec![
            ("Fixed VHD images", vec![(0, "*.vhd")]),
            ("All files", vec![(0, "*")]),
        ]
    } else {
        vec![
            ("Disk images", vec![(0, "*.vhd"), (0, "*.img")]),
            ("All files", vec![(0, "*")]),
        ]
    }
}

/// Run the primary portal save picker. One `block_on` drives the whole
/// async flow, including waiting for the `Response` signal.
fn pick_via_xdg_portal_save(default_name: &str, vhd_only_hint: bool) -> PickerOutcome {
    match zbus::block_on(portal_file_dialog(
        "Save drive to image",
        Some(default_name),
        false,
        Some(save_filters(vhd_only_hint)),
    )) {
        Ok(outcome) => outcome,
        Err(error) => {
            PickerOutcome::Unavailable(format!("XDG desktop portal unavailable: {error}"))
        }
    }
}

/// Run the primary portal picker. One `block_on` drives the whole async flow,
/// including waiting for the `Response` signal.
fn pick_via_xdg_portal() -> PickerOutcome {
    match zbus::block_on(portal_file_dialog(
        "Select boot image",
        None,
        false,
        Some(image_filters()),
    )) {
        Ok(outcome) => outcome,
        Err(error) => {
            PickerOutcome::Unavailable(format!("XDG desktop portal unavailable: {error}"))
        }
    }
}

/// Run the primary portal picker in directory mode (slice 7c): the
/// portal's `directory: true` variant with the MS-DOS folder title and
/// no file filters.
fn pick_via_xdg_portal_directory() -> PickerOutcome {
    match zbus::block_on(portal_file_dialog("Select MS-DOS folder", None, true, None)) {
        Ok(outcome) => outcome,
        Err(error) => {
            PickerOutcome::Unavailable(format!("XDG desktop portal unavailable: {error}"))
        }
    }
}

/// The `Boot images` / `All files` filter pair the image picker shows.
fn image_filters() -> FileFilters {
    let boot_patterns: Vec<(u32, &str)> = [
        "*.iso", "*.img", "*.wim", "*.esd", "*.vhd", "*.vhdx", "*.raw", "*.bin", "*.gz", "*.xz",
        "*.zst", "*.bz2",
    ]
    .into_iter()
    .map(|pattern| (0, pattern))
    .collect();
    vec![
        ("Boot images", boot_patterns),
        ("All files", vec![(0, "*")]),
    ]
}

/// One portal `FileChooser` dialog. `directory` selects the portal's
/// directory variant (a folder pick, no filters consulted); `filters`
/// is the file-filter list of the file picks (`None` in directory
/// mode); `suggested_name` is the `current_name` of the save variant
/// (`SaveFile`, slice 9c) and selects that method over `OpenFile`.
async fn portal_file_dialog(
    title: &str,
    suggested_name: Option<&str>,
    directory: bool,
    filters: Option<FileFilters>,
) -> Result<PickerOutcome, zbus::Error> {
    let connection = zbus::Connection::session().await?;
    let unique_name = connection
        .unique_name()
        .map(|name| name.as_str().to_string())
        .unwrap_or_default();
    let token = format!(
        "furus_open_{}_{}",
        std::process::id(),
        REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let request_path = request_object_path(&unique_name, &token);

    // Subscribe to the Request's Response signal BEFORE calling the
    // chooser method: a fast portal must not emit the response in the gap
    // between the method reply and our subscription.
    let request = zbus::Proxy::new(&connection, PORTAL_DEST, request_path, REQUEST_IFACE).await?;
    let mut responses = request.receive_signal("Response").await?;

    let chooser =
        zbus::Proxy::new(&connection, PORTAL_DEST, PORTAL_PATH, FILE_CHOOSER_IFACE).await?;

    let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
    options.insert("handle_token", Variant::from(token.as_str()));
    options.insert("modal", Variant::from(true));
    options.insert("multiple", Variant::from(false));
    // The portal's directory variant: a folder pick ignores file
    // filters entirely (slice 7c).
    options.insert("directory", Variant::from(directory));
    if let Some(filters) = filters {
        options.insert("filters", Variant::from(filters));
    }
    // The save variant's suggested name (slice 9c): the dialog opens
    // with it pre-filled; the user's final choice decides the file.
    if let Some(name) = suggested_name {
        options.insert("current_name", Variant::from(name));
    }

    let method = if suggested_name.is_some() {
        "SaveFile"
    } else {
        "OpenFile"
    };
    let _reply: OwnedObjectPath = chooser.call(method, &("", title, options)).await?;

    // Stay inside the single outer block_on: poll the signal stream directly
    // instead of nesting another block_on on this thread.
    let message =
        std::future::poll_fn(|cx| Stream::poll_next(std::pin::Pin::new(&mut responses), cx)).await;
    let Some(message) = message else {
        return Ok(PickerOutcome::Unavailable(
            "portal returned no file URI".into(),
        ));
    };
    let (response, results): (u32, HashMap<String, OwnedVariant>) = message.body().deserialize()?;

    match response {
        0 => {
            let path = results
                .get("uris")
                .and_then(|value| match &**value {
                    Variant::Array(array) => array.iter().next(),
                    _ => None,
                })
                .and_then(|item| String::try_from(item).ok())
                .and_then(|uri| decode_file_uri(&uri));
            match path {
                Some(path) => Ok(PickerOutcome::Selected(path)),
                None => Ok(PickerOutcome::Unavailable(
                    "portal returned no file URI".into(),
                )),
            }
        }
        // 1 (cancel), 2 and any other code: the user's decision is final.
        _ => Ok(PickerOutcome::Cancelled),
    }
}

/// Build the well-known Request object path for a portal handle token.
/// A bus unique name such as `:1.42` becomes `1_42` in the path.
fn request_object_path(unique_name: &str, handle_token: &str) -> String {
    let owner = unique_name.strip_prefix(':').unwrap_or(unique_name);
    format!(
        "/org/freedesktop/portal/desktop/request/{}/{}",
        owner.replace('.', "_"),
        handle_token
    )
}

/// Decode a portal `file://` URI into a local absolute path. Percent escapes
/// are decoded to raw bytes and validated as UTF-8; `+`, `#` and `?` are never
/// given special meaning (the portal sends them percent-encoded).
fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if !rest.starts_with('/') {
        return None;
    }

    let bytes = rest.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let high = hex_value(*bytes.get(index + 1)?)?;
                let low = hex_value(*bytes.get(index + 2)?)?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok().map(PathBuf::from)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Return the fallback only when the primary attempt could not run. A real
/// user decision (`Selected`/`Cancelled`) is never second-guessed.
fn resolve_chain(
    primary: PickerOutcome,
    fallback: impl FnOnce() -> PickerOutcome,
) -> PickerOutcome {
    if primary.falls_through() {
        fallback()
    } else {
        primary
    }
}

/// Classify one legacy helper's exit so a user's Cancel is never surfaced as a
/// "No file picker found" failure. Both zenity and kdialog use exit status 1
/// with an empty stdout for "user dismissed the dialog"; that is a terminal
/// decision, exactly like the portal's response code 1. Everything else
/// (success without a path, a signal kill, a real error code) is technical and
/// falls through to the next helper. Kept pure for table-driven tests.
fn classify_legacy_output(exit_code: Option<i32>, stdout: &[u8]) -> LegacyOutcome {
    match exit_code {
        Some(0) => {
            let path = String::from_utf8_lossy(stdout).trim().to_string();
            if path.is_empty() {
                LegacyOutcome::Retry
            } else {
                LegacyOutcome::Selected(PathBuf::from(path))
            }
        }
        Some(1) if stdout.iter().all(u8::is_ascii_whitespace) => LegacyOutcome::Cancelled,
        _ => LegacyOutcome::Retry,
    }
}

/// Result of one legacy helper attempt. Mirrors `PickerOutcome` but keeps
/// "try the next helper" explicit instead of overloading `Unavailable`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LegacyOutcome {
    Selected(PathBuf),
    Cancelled,
    Retry,
}

/// Legacy helpers, used only when the portal is unavailable. Args mirror the
/// historical `pick_image_path()` in `main.rs`.
fn pick_via_fallbacks() -> PickerOutcome {
    legacy_pick(
        vec![
            (
                "zenity",
                vec![
                    "--file-selection".to_string(),
                    "--title=Select boot image".to_string(),
                    "--file-filter=Images | *.iso *.img *.dd *.vhd *.vhdx *.wim *.esd".to_string(),
                    "--file-filter=All files | *".to_string(),
                ],
            ),
            (
                "kdialog",
                vec![
                    "--title".to_string(),
                    "Select boot image".to_string(),
                    "--getopenfilename".to_string(),
                    ".".to_string(),
                ],
            ),
        ],
        "No file picker found: install xdg-desktop-portal (recommended), or zenity/kdialog. \
         You can also pass the image path directly: furus-gui /path/to/image.iso",
    )
}

/// Legacy folder helpers (slice 7c), same chain rules: zenity's
/// `--directory` flag and kdialog's `--getexistingdirectory`.
fn pick_directory_via_fallbacks() -> PickerOutcome {
    legacy_pick(
        vec![
            (
                "zenity",
                vec![
                    "--file-selection".to_string(),
                    "--directory".to_string(),
                    "--title=Select MS-DOS folder".to_string(),
                ],
            ),
            (
                "kdialog",
                vec![
                    "--title".to_string(),
                    "Select MS-DOS folder".to_string(),
                    "--getexistingdirectory".to_string(),
                    ".".to_string(),
                ],
            ),
        ],
        "No folder picker found: install xdg-desktop-portal (recommended), or zenity/kdialog.",
    )
}

fn save_fallback_helpers(default_name: &str) -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "zenity",
            vec![
                "--file-selection".to_string(),
                "--save".to_string(),
                "--confirm-overwrite".to_string(),
                format!("--filename={default_name}"),
                "--title=Save drive to image".to_string(),
            ],
        ),
        (
            "kdialog",
            vec![
                "--title".to_string(),
                "Save drive to image".to_string(),
                "--getsavefilename".to_string(),
                format!("./{default_name}"),
                "*.vhd *.img|Disk images".to_string(),
            ],
        ),
    ]
}

/// Legacy save-dialog helpers (slice 9c), same chain rules: zenity's
/// `--save --confirm-overwrite` with the suggested `--filename`, and
/// kdialog's `--getsavefilename` (which confirms replacements itself).
/// Both confirm an existing file's replacement before returning, so a
/// selection carries the overwrite confirmation the destination opener
/// acts on.
fn pick_save_via_fallbacks(default_name: &str) -> PickerOutcome {
    legacy_pick(
        save_fallback_helpers(default_name),
        "No file picker found: install xdg-desktop-portal (recommended), or zenity/kdialog.",
    )
}

/// Run one legacy helper chain: the first helper that returns a real
/// decision (`Selected`/`Cancelled`) wins; only a technical failure
/// (`Retry`) moves on to the next helper. `unavailable` is the
/// outcome when no helper could run at all. Arguments are owned
/// strings so the save chain can pass a runtime suggested name.
fn legacy_pick(
    helpers: Vec<(&'static str, Vec<String>)>,
    unavailable: &'static str,
) -> PickerOutcome {
    for (program, args) in helpers {
        let Ok(output) = std::process::Command::new(program).args(&args).output() else {
            continue;
        };
        match classify_legacy_output(output.status.code(), &output.stdout) {
            LegacyOutcome::Selected(path) => return PickerOutcome::Selected(path),
            LegacyOutcome::Cancelled => return PickerOutcome::Cancelled,
            LegacyOutcome::Retry => continue,
        }
    }
    PickerOutcome::Unavailable(unavailable.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        LegacyOutcome, PickerOutcome, classify_legacy_output, decode_file_uri, request_object_path,
        resolve_chain, save_fallback_helpers,
    };

    #[test]
    fn decode_file_uri_handles_spaces_utf8_and_reserved_characters() {
        assert_eq!(
            decode_file_uri("file:///home/user/My%20Images/boot%20image.iso"),
            Some("/home/user/My Images/boot image.iso".into())
        );
        assert_eq!(
            decode_file_uri("file:///home/user/caf%C3%A9.iso"),
            Some("/home/user/caf\u{e9}.iso".into())
        );
        assert_eq!(
            decode_file_uri("file:///home/user/a%23b%3Fc.iso"),
            Some("/home/user/a#b?c.iso".into())
        );
        assert_eq!(
            decode_file_uri("file:///home/user/plain.iso"),
            Some("/home/user/plain.iso".into())
        );
        assert_eq!(
            decode_file_uri("file:///home/user/a+b.iso"),
            Some("/home/user/a+b.iso".into())
        );
    }

    #[test]
    fn decode_file_uri_accepts_localhost_authority_and_rejects_bad_uris() {
        assert_eq!(
            decode_file_uri("file://localhost/home/user/boot.iso"),
            Some("/home/user/boot.iso".into())
        );
        assert_eq!(
            decode_file_uri("file://localhost/home/user/a%20b.iso"),
            Some("/home/user/a b.iso".into())
        );

        assert_eq!(decode_file_uri("http://example.com/boot.iso"), None);
        assert_eq!(decode_file_uri("/home/user/boot.iso"), None);
        assert_eq!(decode_file_uri("file://localhostrelative/boot.iso"), None);
        assert_eq!(decode_file_uri("file://%2Fhome/boot.iso"), None);
        assert_eq!(decode_file_uri("file:///home/%ZZ.iso"), None);
        assert_eq!(decode_file_uri("file:///home/%2.iso"), None);
        assert_eq!(decode_file_uri("file:///home/trailing%"), None);
        assert_eq!(decode_file_uri("file:///home/%FF.iso"), None);
    }

    #[test]
    fn request_object_path_transforms_the_unique_name() {
        assert_eq!(
            request_object_path(":1.42", "furus_open_1_0"),
            "/org/freedesktop/portal/desktop/request/1_42/furus_open_1_0"
        );
        assert_eq!(
            request_object_path(":1.1234", "token"),
            "/org/freedesktop/portal/desktop/request/1_1234/token"
        );
        assert_eq!(
            request_object_path("1.42", "token"),
            "/org/freedesktop/portal/desktop/request/1_42/token"
        );
    }

    #[test]
    fn resolve_chain_only_falls_through_on_unavailable() {
        let cancelled = resolve_chain(PickerOutcome::Cancelled, || panic!("must not fall back"));
        assert_eq!(cancelled, PickerOutcome::Cancelled);

        let selected = resolve_chain(PickerOutcome::Selected("/x.iso".into()), || {
            panic!("must not fall back")
        });
        assert_eq!(selected, PickerOutcome::Selected("/x.iso".into()));

        let unavailable = resolve_chain(PickerOutcome::Unavailable("no portal".into()), || {
            PickerOutcome::Selected("/fallback.iso".into())
        });
        assert_eq!(unavailable, PickerOutcome::Selected("/fallback.iso".into()));
    }

    #[test]
    fn falls_through_matches_only_unavailable() {
        assert!(PickerOutcome::Unavailable("x".into()).falls_through());
        assert!(!PickerOutcome::Cancelled.falls_through());
        assert!(!PickerOutcome::Selected("/x".into()).falls_through());
    }

    #[test]
    fn legacy_helper_output_distinguishes_cancel_from_a_real_error() {
        // zenity/kdialog: exit 0 + path = selection; exit 1 + empty stdout =
        // user dismissed the dialog (a decision, not a failure); everything
        // else is technical and retries the next helper.
        let cases: [(Option<i32>, &[u8], LegacyOutcome); 7] = [
            (
                Some(0),
                b"/home/user/boot.iso\n",
                LegacyOutcome::Selected("/home/user/boot.iso".into()),
            ),
            (
                Some(0),
                b"/home/user/My Images/boot image.iso\n",
                LegacyOutcome::Selected("/home/user/My Images/boot image.iso".into()),
            ),
            (Some(0), b"", LegacyOutcome::Retry),
            (Some(1), b"", LegacyOutcome::Cancelled),
            (Some(1), b"  \n", LegacyOutcome::Cancelled),
            (Some(2), b"", LegacyOutcome::Retry),
            (None, b"", LegacyOutcome::Retry), // killed by a signal
        ];
        for (exit_code, stdout, expected) in cases {
            assert_eq!(
                classify_legacy_output(exit_code, stdout),
                expected,
                "exit={exit_code:?} stdout={stdout:?}"
            );
        }
    }

    #[test]
    fn save_fallback_helpers_pass_kdialog_start_dir_and_filter() {
        let helpers = save_fallback_helpers("sdb-20261201.vhd");
        assert_eq!(helpers.len(), 2);

        let (zenity, zenity_args) = &helpers[0];
        assert_eq!(*zenity, "zenity");
        assert!(zenity_args.contains(&"--save".to_string()));
        assert!(zenity_args.contains(&"--confirm-overwrite".to_string()));
        assert!(zenity_args.contains(&"--filename=sdb-20261201.vhd".to_string()));

        let (kdialog, kdialog_args) = &helpers[1];
        assert_eq!(*kdialog, "kdialog");
        let pos = kdialog_args
            .iter()
            .position(|arg| arg == "--getsavefilename")
            .expect("kdialog passes --getsavefilename");
        assert_eq!(
            kdialog_args.get(pos + 1).map(String::as_str),
            Some("./sdb-20261201.vhd"),
            "first argument after --getsavefilename must be [startDir] with suggested name"
        );
        assert_eq!(
            kdialog_args.get(pos + 2).map(String::as_str),
            Some("*.vhd *.img|Disk images"),
            "second argument after --getsavefilename must be [filter]"
        );
    }
}
