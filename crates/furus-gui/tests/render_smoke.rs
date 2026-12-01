//! Headless, unprivileged render smoke tests for the Slint shell.
//!
//! Slice S29-C2: instantiate `ui/main.slint` through the software renderer with
//! no window system and no root, push representative state (including every
//! conditionally-rendered overlay), render at least one frame, and assert that
//! nothing panics and that something was actually drawn. It deliberately
//! asserts no exact text metrics or colours — only deterministic offscreen
//! behaviour.
//!
//! Slice S33.8 adds a second scenario: render the destructive-confirm modal at
//! a realistic window size into an RGB buffer and assert that the centred
//! dialog card is not a solid monochrome box (several distinct colours from
//! its surface, text and buttons) and that it is bounded rather than stretched
//! over the full-height scrim. Together these guard the regression where an
//! unbounded dynamic overlay rendered as a blank white sheet.
//!
//! Lint note: this is a NEW integration-test binary that expands
//! `slint::include_modules!()`. Slint's generated code hardcodes
//! `#[allow(unsafe_code)]` (via `vtable-macro`'s `ItemTreeVTable_static!`),
//! which is the hard error E0453 under a crate-level `forbid`. So, exactly like
//! `src/main.rs`, this file uses `#![deny(unsafe_code)]` — NOT `forbid`. Every
//! hand-written line here is safe; only the macro expansions are exempt. The
//! workspace `[lints] unsafe_code = "deny"` is left untouched.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Mutex, Once};

use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType, TargetPixel,
};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::{ComponentHandle, ModelRc, PhysicalSize, SharedString, VecModel};

slint::include_modules!();

const WIDTH: usize = 320;
const HEIGHT: usize = 240;

const CONFIRM_WIDTH: usize = 700;
const CONFIRM_HEIGHT: usize = 640;

/// A target pixel that only records whether *anything* was drawn over it.
/// Rendering text/widgets calls `blend`/`from_rgb`; an unused pixel stays
/// `false`, so a blank frame leaves the whole buffer `false`.
#[derive(Clone, Copy, Default)]
struct DrawnPixel(bool);

impl TargetPixel for DrawnPixel {
    fn blend(&mut self, _color: PremultipliedRgbaColor) {
        self.0 = true;
    }

    fn from_rgb(_red: u8, _green: u8, _blue: u8) -> Self {
        Self(true)
    }
}

/// A target pixel that keeps the *actual* composited RGB colour. `blend`
/// mirrors Slint's own `Rgb8Pixel` premultiplied-alpha composition so the
/// recorded value is what would really appear on screen. This lets the modal
/// test look for colour contrast instead of just "was anything drawn".
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
struct RgbPixel(u8, u8, u8);

impl TargetPixel for RgbPixel {
    fn blend(&mut self, color: PremultipliedRgbaColor) {
        let inverse_alpha = (u8::MAX - color.alpha) as u16;
        self.0 = (self.0 as u16 * inverse_alpha / 255) as u8 + color.red;
        self.1 = (self.1 as u16 * inverse_alpha / 255) as u8 + color.green;
        self.2 = (self.2 as u16 * inverse_alpha / 255) as u8 + color.blue;
    }

    fn from_rgb(red: u8, green: u8, blue: u8) -> Self {
        Self(red, green, blue)
    }
}

// Slint 1.19 keeps the installed platform in a *thread-local* context
// (`GLOBAL_CONTEXT`), so `set_platform` must be called once per test thread —
// a process-wide `Once` would leave the second test thread with no software
// adapter at all. A `Once` in thread-local storage gives each thread exactly
// one install. The software window is likewise thread-local so each component
// (which must live on its creating thread) gets its own adapter. A global
// mutex serializes the two scenarios so their rendering never overlaps.
thread_local! {
    static PLATFORM_INSTALLED: Once = const { Once::new() };
    static WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
}

static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Minimal platform that hands out the calling thread's offscreen window.
struct TestPlatform;

impl Platform for TestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(current_window())
    }
}

fn install_platform_once() {
    PLATFORM_INSTALLED.with(|once| {
        once.call_once(|| {
            slint::platform::set_platform(Box::new(TestPlatform))
                .expect("install the headless software-renderer platform once per test thread");
        });
    });
}

/// Replace this thread's window with a fresh one (no state from an earlier
/// scenario) and return a clone the test can resize and render into.
fn fresh_window() -> Rc<MinimalSoftwareWindow> {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    WINDOW.with(|slot| *slot.borrow_mut() = Some(window.clone()));
    window
}

/// The window `create_window_adapter` handed to the component on this thread.
fn current_window() -> Rc<MinimalSoftwareWindow> {
    WINDOW.with(|slot| {
        slot.borrow()
            .as_ref()
            .expect("a test window must exist before a component is created")
            .clone()
    })
}

fn strings(items: &[&str]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items
            .iter()
            .map(|item| SharedString::from(*item))
            .collect::<Vec<_>>(),
    ))
}

#[test]
fn main_window_renders_offscreen_with_all_overlays() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(WIDTH as u32, HEIGHT as u32));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");

    // Representative main-form state (scalars + the combo models that feed
    // the ComboBox bindings).
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_device_info(SharedString::from(
        "/dev/sdb — 8 GB — Model — Serial — /mnt",
    ));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_image_option_model(strings(&["DD image"]));
    ui.set_image_option_current(SharedString::from("DD image"));
    ui.set_image_option_visible(true);
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_fs_enabled(true);
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));
    ui.set_volume_label(SharedString::from("FURUS"));
    ui.set_step_text(SharedString::from("Allocating"));
    ui.set_status_text(SharedString::from("Ready"));
    ui.set_log_text(SharedString::from("line one\nline two"));
    ui.set_progress_value(0.5);
    ui.set_form_enabled(true);
    ui.set_select_enabled(true);
    ui.set_checksum_enabled(true);
    ui.set_start_enabled(true);
    ui.set_cancel_enabled(true);

    // Exercise every conditionally-rendered overlay at once so their bindings
    // (including the `checksum-digests[0..3]` indexes) are evaluated. Rendering
    // all of them together is fine for a smoke test; it is not meant to mirror
    // a reachable user state.
    ui.set_advanced_visible(true);
    ui.set_hash_md5_checked(true);
    ui.set_hash_sha1_checked(true);
    ui.set_hash_sha256_checked(true);
    ui.set_hash_sha512_checked(true);
    ui.set_log_open(true);
    ui.set_confirm_visible(true);
    ui.set_confirm_facts(SharedString::from("Device /dev/sdb will be erased."));
    ui.set_checksum_visible(true);
    ui.set_checksum_digests(strings(&["d41d8cd9", "da39a3ee", "e3b0c442", "cf83e135"]));
    ui.set_checksum_status(SharedString::from("Hashing"));
    ui.set_checksum_progress(0.25);
    ui.set_checksum_cancel_enabled(true);
    ui.set_wue_visible(true);
    ui.set_wue_bypass_tpm(true);
    ui.set_wue_bypass_nro(true);
    ui.set_wue_create_local_account(true);
    ui.set_wue_local_username(SharedString::from("alice"));
    ui.set_wue_match_locale(true);
    ui.set_wue_disable_privacy(true);
    ui.set_wue_disable_bitlocker(true);
    ui.set_wue_ca_2023(true);
    ui.set_wue_error(SharedString::from("invalid input: bad username"));

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    // Render into a fixed-size buffer. A true `draw_if_needed` proves a redraw
    // was pending; any non-default pixel proves the frame was non-blank.
    let mut buffer = vec![DrawnPixel(false); WIDTH * HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()"
    );
    assert!(
        buffer.iter().any(|pixel| pixel.0),
        "expected at least one drawn pixel (non-blank frame)"
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

#[test]
fn confirm_modal_renders_with_contrast() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));

    // Only the confirm modal is visible. A concrete fact string makes the
    // dialog body non-empty so its Text node has glyphs to paint.
    ui.set_confirm_visible(true);
    ui.set_confirm_facts(SharedString::from("Device /dev/sdb will be erased."));

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut buffer = vec![RgbPixel::default(); CONFIRM_WIDTH * CONFIRM_HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()",
    );
    assert!(
        buffer.iter().any(|pixel| *pixel != RgbPixel::default()),
        "expected at least one drawn pixel (non-blank frame)"
    );

    // The dialog card is centred and at most 560px wide. Looking at the
    // central half of the window keeps the sample inside the card whether the
    // theme is light or dark. A solid monochrome box (the S33.8 regression)
    // would yield a single colour here; the card surface, themed foreground
    // text and buttons must produce several distinct ones.
    let mut colors = HashSet::new();
    for y in (CONFIRM_HEIGHT / 4)..(CONFIRM_HEIGHT * 3 / 4) {
        for x in (CONFIRM_WIDTH / 4)..(CONFIRM_WIDTH * 3 / 4) {
            colors.insert(buffer[y * CONFIRM_WIDTH + x]);
        }
    }
    assert!(
        colors.len() >= 3,
        "expected >= 3 distinct colours inside the dialog, got {}: {:?}",
        colors.len(),
        colors
    );

    // The card must be a bounded, centred dialog rather than a card stretched
    // over the whole window: the top-centre pixel sits on the dimming scrim,
    // while the window centre sits on the card surface. Equal colours would
    // mean the full-height regression from S33.8 is back.
    let top_center = buffer[10 * CONFIRM_WIDTH + CONFIRM_WIDTH / 2];
    let center = buffer[(CONFIRM_HEIGHT / 2) * CONFIRM_WIDTH + CONFIRM_WIDTH / 2];
    assert_ne!(
        top_center, center,
        "the dialog card must be centred and content-sized, not full-height"
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

/// S37 slice 5: the Windows User Experience modal is a persistent overlay,
/// so setting `wue-visible` must produce a bounded, centred card whose themed
/// text is clearly distinct from its surface. This is the same concrete
/// threshold used by the confirm-modal smoke test (>= 3 distinct colours),
/// plus an explicit RGB gap between the card's dominant surface colour and
/// the most contrasting colour inside it.
#[test]
fn wue_modal_renders_with_contrast() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["NTFS"]));
    ui.set_fs_current(SharedString::from("NTFS"));
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));

    // Only the WUE modal is visible. Populate every field so all seven
    // controls have real values, and leave the inline error empty so it is
    // hidden (validation is performed in Rust, not by this smoke test).
    ui.set_confirm_visible(false);
    ui.set_checksum_visible(false);
    ui.set_wue_bypass_tpm(true);
    ui.set_wue_bypass_nro(true);
    ui.set_wue_create_local_account(true);
    ui.set_wue_local_username(SharedString::from("alice"));
    ui.set_wue_match_locale(true);
    ui.set_wue_disable_privacy(true);
    ui.set_wue_disable_bitlocker(true);
    ui.set_wue_ca_2023(false);
    ui.set_wue_error(SharedString::from(""));
    ui.set_wue_visible(true);

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut buffer = vec![RgbPixel::default(); CONFIRM_WIDTH * CONFIRM_HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()"
    );
    assert!(
        buffer.iter().any(|pixel| *pixel != RgbPixel::default()),
        "expected at least one drawn pixel (non-blank frame)"
    );

    // The card is centred and at most 560px wide, so the central half of
    // the window stays inside it for both light and dark themes.
    let mut colors = HashSet::new();
    let mut counts: HashMap<RgbPixel, usize> = HashMap::new();
    for y in (CONFIRM_HEIGHT / 4)..(CONFIRM_HEIGHT * 3 / 4) {
        for x in (CONFIRM_WIDTH / 4)..(CONFIRM_WIDTH * 3 / 4) {
            let pixel = buffer[y * CONFIRM_WIDTH + x];
            colors.insert(pixel);
            *counts.entry(pixel).or_default() += 1;
        }
    }
    assert!(
        colors.len() >= 3,
        "expected >= 3 distinct colours inside the WUE card, got {}: {:?}",
        colors.len(),
        colors
    );

    // The dominant colour is the card surface; text glyphs and buttons are
    // the contrasting ones. A white-on-white card (the S33.8 regression)
    // would collapse this gap to zero.
    let surface = counts
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(color, _)| *color)
        .expect("the sampled region is non-empty");
    let rgb_gap = counts
        .keys()
        .map(|color| {
            color
                .0
                .abs_diff(surface.0)
                .max(color.1.abs_diff(surface.1))
                .max(color.2.abs_diff(surface.2))
        })
        .max()
        .expect("the sampled region is non-empty");
    assert!(
        rgb_gap >= 40,
        "card surface {:?} and foreground must differ by >= 40 in RGB, got {rgb_gap}",
        surface
    );

    // A persistent, content-sized card: the top-centre pixel sits on the
    // dimming scrim while the window centre sits on the card. Equal colours
    // mean the full-height dynamic-overlay regression is back.
    let top_center = buffer[10 * CONFIRM_WIDTH + CONFIRM_WIDTH / 2];
    let center = buffer[(CONFIRM_HEIGHT / 2) * CONFIRM_WIDTH + CONFIRM_WIDTH / 2];
    assert_ne!(
        top_center, center,
        "the WUE card must be centred and content-sized, not full-height"
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

#[test]
fn log_drawer_renders_with_contrast() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));

    // Both modals closed so the drawer is unobstructed; log closed for the
    // baseline frame.
    ui.set_confirm_visible(false);
    ui.set_checksum_visible(false);
    ui.set_log_open(false);

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut buffer = vec![RgbPixel::default(); CONFIRM_WIDTH * CONFIRM_HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()"
    );
    assert!(
        buffer.iter().any(|pixel| *pixel != RgbPixel::default()),
        "expected at least one drawn pixel (non-blank baseline frame)"
    );
    let baseline = buffer.clone();

    // Open the log drawer with two distinct lines. Reuse the SAME buffer so
    // ReusedBuffer semantics update only the dirty region in place, leaving a
    // faithful before/after pair to diff.
    ui.set_log_text(SharedString::from("log line alpha\nlog line beta"));
    ui.set_log_open(true);
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after opening the log drawer"
    );

    // Diff against the closed-log baseline to locate the drawer region. This
    // ties every colour assertion below to the drawer: without `log-open`
    // the region is byte-identical, so we cannot pass by sampling unrelated
    // window chrome.
    let mut min_x = CONFIRM_WIDTH;
    let mut min_y = CONFIRM_HEIGHT;
    let mut max_x = 0usize;
    let mut max_y = 0usize;
    let mut changed = 0usize;
    for y in 0..CONFIRM_HEIGHT {
        for x in 0..CONFIRM_WIDTH {
            let index = y * CONFIRM_WIDTH + x;
            if buffer[index] != baseline[index] {
                changed += 1;
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    assert!(changed > 0, "opening the log drawer must change the frame");
    assert!(
        max_y - min_y >= 100,
        "the log drawer must occupy vertical space (min-height 120px), got {}px",
        max_y - min_y
    );

    // The drawer is a wide horizontal band; the rows through its interior
    // change across (nearly) the full content width, unlike the single button
    // whose label swapped from "Show log" to "Hide log". Select only those
    // near-full-width rows so the colour check covers the drawer itself and
    // not the buttons shifted below it. Themed background, border and the two
    // contrasting log-text lines must produce several distinct colours — the
    // original white-on-white drawer would collapse this band to one colour.
    let peak_count = (min_y..=max_y)
        .map(|y| {
            (min_x..=max_x)
                .filter(|x| buffer[y * CONFIRM_WIDTH + x] != baseline[y * CONFIRM_WIDTH + x])
                .count()
        })
        .max()
        .expect("the changed region is non-empty");
    let threshold = peak_count * 9 / 10;
    let mut colors = HashSet::new();
    for y in min_y..=max_y {
        let row_count = (min_x..=max_x)
            .filter(|x| buffer[y * CONFIRM_WIDTH + x] != baseline[y * CONFIRM_WIDTH + x])
            .count();
        if row_count >= threshold {
            for x in min_x..=max_x {
                colors.insert(buffer[y * CONFIRM_WIDTH + x]);
            }
        }
    }
    assert!(
        colors.len() >= 3,
        "the log drawer band must show >= 3 distinct colours (background, border, text), got {}: {:?}",
        colors.len(),
        colors
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

/// S36.3: the new Copy log button must not break the main window. The button
/// shares the log row with Show/Hide log and is enabled from `log-text`, so
/// a non-empty log exercises its binding. `invoke_copy_log_clicked()` proves
/// the callback was generated and is a harmless no-op without a Rust handler.
#[test]
fn copy_log_button_renders_cleanly() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));

    // A non-empty log makes the Copy log button enabled; no modal is shown so
    // the button row is unobstructed.
    ui.set_log_text(SharedString::from("copied line one\ncopied line two"));
    ui.set_log_open(false);
    ui.set_confirm_visible(false);
    ui.set_checksum_visible(false);
    ui.invoke_copy_log_clicked();

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut buffer = vec![DrawnPixel(false); CONFIRM_WIDTH * CONFIRM_HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()"
    );
    assert!(
        buffer.iter().any(|pixel| pixel.0),
        "expected at least one drawn pixel with the Copy log button present"
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

/// S36.4: toggling the new `close-enabled` property in both directions must
/// keep the main window rendering cleanly (disabled CLOSE while a write is in
/// flight, re-enabled once it reaches a terminal state).
#[test]
fn close_enabled_toggle_renders_cleanly() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["Standard"]));
    ui.set_boot_current(SharedString::from("Standard"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));

    ui.show()
        .expect("show must succeed on the offscreen window");

    for enabled in [false, true] {
        ui.set_close_enabled(enabled);
        slint::platform::update_timers_and_animations();
        ui.window().request_redraw();
        let mut buffer = vec![DrawnPixel(false); CONFIRM_WIDTH * CONFIRM_HEIGHT];
        let mut redrew = false;
        window.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, CONFIRM_WIDTH);
            redrew = true;
        });
        assert!(
            redrew,
            "expected a pending redraw for close-enabled={enabled}"
        );
        assert!(
            buffer.iter().any(|pixel| pixel.0),
            "expected at least one drawn pixel for close-enabled={enabled}"
        );
    }

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

/// S38.4: the main form with `rtl = true` and every static caption replaced by
/// its Persian translation must still render a clean, themed frame. The two
/// newly translated text labels (Image option, Volume label) take the RTL
/// alignment branch, and the translated buttons/checkboxes exercise the rest
/// of the caption properties. This is a non-modal view, so unlike the three
/// overlay tests it asserts contrast but not a centred card.
#[test]
fn rtl_persian_captions_render_cleanly() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(
        CONFIRM_WIDTH as u32,
        CONFIRM_HEIGHT as u32,
    ));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["Persian (پارسی)"]));
    ui.set_locale_current(SharedString::from("Persian (پارسی)"));
    ui.set_rtl(true);
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_device_info(SharedString::from(
        "/dev/sdb — 8 GB — Model — Serial — /mnt",
    ));
    ui.set_boot_model(strings(&["استاندارد"]));
    ui.set_boot_current(SharedString::from("استاندارد"));
    ui.set_image_option_model(strings(&["ایمیج DD"]));
    ui.set_image_option_current(SharedString::from("ایمیج DD"));
    ui.set_image_option_visible(true);
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["FAT32"]));
    ui.set_fs_current(SharedString::from("FAT32"));
    ui.set_fs_enabled(true);
    ui.set_cluster_model(strings(&["32 KiB"]));
    ui.set_cluster_current(SharedString::from("32 KiB"));
    ui.set_passes_model(strings(&["1 pass"]));
    ui.set_passes_current(SharedString::from("1 pass"));
    ui.set_volume_label(SharedString::from("FURUS"));
    ui.set_step_text(SharedString::from("تخصیص"));
    ui.set_status_text(SharedString::from("آماده"));
    ui.set_log_text(SharedString::from("خط اول\nخط دوم"));
    ui.set_progress_value(0.5);
    ui.set_form_enabled(true);
    ui.set_select_enabled(true);
    ui.set_checksum_enabled(true);
    ui.set_start_enabled(true);
    ui.set_cancel_enabled(true);
    ui.set_advanced_visible(true);
    ui.set_log_open(false);
    ui.set_confirm_visible(false);
    ui.set_checksum_visible(false);
    ui.set_wue_visible(false);

    // All 16 translated captions, including the nine new S38.4 ids.
    ui.set_caption_device(SharedString::from("دستگاه"));
    ui.set_caption_boot(SharedString::from("نوع راه\u{200c}اندازی (Boot)"));
    ui.set_caption_partition(SharedString::from("نوع پارتیشن"));
    ui.set_caption_target(SharedString::from("سیستم موردنظر"));
    ui.set_caption_fs(SharedString::from("سیستم فایل"));
    ui.set_caption_cluster(SharedString::from("اندازه کلاستر"));
    ui.set_caption_format_options(SharedString::from("گزینه\u{200c}ها و تنظیمات"));
    ui.set_caption_select(SharedString::from("انتخاب"));
    ui.set_caption_image_option(SharedString::from("تنظیمات ایمیج"));
    ui.set_caption_volume_label(SharedString::from("نام دلخواه برای درایو USB"));
    ui.set_caption_extended_label(SharedString::from("ایجاد آیکون و نام\u{200c}گذاری"));
    ui.set_caption_quick_format(SharedString::from("فرمت کردن سریع"));
    ui.set_caption_bad_blocks(SharedString::from("بررسی وجود بدسکتور"));
    ui.set_caption_start(SharedString::from("شروع"));
    ui.set_caption_cancel(SharedString::from("لغو"));
    ui.set_caption_close(SharedString::from("خروج"));

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut buffer = vec![RgbPixel::default(); CONFIRM_WIDTH * CONFIRM_HEIGHT];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut buffer, CONFIRM_WIDTH);
        redrew = true;
    });
    assert!(
        redrew,
        "expected a pending redraw after show()/request_redraw()"
    );
    assert!(
        buffer.iter().any(|pixel| *pixel != RgbPixel::default()),
        "expected at least one drawn pixel in the RTL frame"
    );

    // The central region spans the form's surface, themed text and buttons.
    // A blank or monochrome RTL frame would collapse both assertions.
    let mut colors = HashSet::new();
    let mut counts: HashMap<RgbPixel, usize> = HashMap::new();
    for y in (CONFIRM_HEIGHT / 4)..(CONFIRM_HEIGHT * 3 / 4) {
        for x in (CONFIRM_WIDTH / 4)..(CONFIRM_WIDTH * 3 / 4) {
            let pixel = buffer[y * CONFIRM_WIDTH + x];
            colors.insert(pixel);
            *counts.entry(pixel).or_default() += 1;
        }
    }
    assert!(
        colors.len() >= 3,
        "expected >= 3 distinct colours in the RTL form, got {}: {:?}",
        colors.len(),
        colors
    );
    let surface = counts
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(color, _)| *color)
        .expect("the sampled region is non-empty");
    let rgb_gap = counts
        .keys()
        .map(|color| {
            color
                .0
                .abs_diff(surface.0)
                .max(color.1.abs_diff(surface.1))
                .max(color.2.abs_diff(surface.2))
        })
        .max()
        .expect("the sampled region is non-empty");
    assert!(
        rgb_gap >= 40,
        "form surface {:?} and foreground must differ by >= 40 in RGB, got {rgb_gap}",
        surface
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}

/// Min-height (560x520) renders both the scrollable main form (with advanced
/// options, log drawer, MS-DOS row and WIM edition row visible) and the
/// scrollable WUE modal cleanly without clipping past the scrim cap.
#[test]
fn min_height_main_form_and_wue_modal_scroll_without_overflow() {
    const MIN_W: usize = 560;
    const MIN_H: usize = 520;
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    install_platform_once();
    let window = fresh_window();
    window.set_size(PhysicalSize::new(MIN_W as u32, MIN_H as u32));

    let ui = MainWindow::new().expect("MainWindow must instantiate offscreen");
    ui.set_locale_model(strings(&["English"]));
    ui.set_locale_current(SharedString::from("English"));
    ui.set_device_model(strings(&["/dev/sdb — 8 GB"]));
    ui.set_device_current(SharedString::from("/dev/sdb — 8 GB"));
    ui.set_boot_model(strings(&["MS-DOS"]));
    ui.set_boot_current(SharedString::from("MS-DOS"));
    ui.set_msdos_visible(true);
    ui.set_msdos_dir(SharedString::from("/tmp/dos"));
    ui.set_image_option_visible(true);
    ui.set_image_option_model(strings(&["Windows To Go"]));
    ui.set_image_option_current(SharedString::from("Windows To Go"));
    ui.set_wim_edition_visible(true);
    ui.set_wim_edition_model(strings(&["Windows 11 Pro"]));
    ui.set_wim_edition_current(SharedString::from("Windows 11 Pro"));
    ui.set_scheme_model(strings(&["GPT"]));
    ui.set_scheme_current(SharedString::from("GPT"));
    ui.set_target_model(strings(&["UEFI"]));
    ui.set_target_current(SharedString::from("UEFI"));
    ui.set_fs_model(strings(&["NTFS"]));
    ui.set_fs_current(SharedString::from("NTFS"));
    ui.set_cluster_model(strings(&["4 KB"]));
    ui.set_cluster_current(SharedString::from("4 KB"));
    ui.set_passes_model(strings(&["1"]));
    ui.set_passes_current(SharedString::from("1"));
    ui.set_advanced_visible(true);
    ui.set_log_open(true);
    ui.set_log_text(SharedString::from("line 1\nline 2"));

    ui.show()
        .expect("show must succeed on the offscreen window");
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut form_buf = vec![RgbPixel::default(); MIN_W * MIN_H];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut form_buf, MIN_W);
        redrew = true;
    });
    assert!(redrew);
    assert!(form_buf.iter().any(|pixel| *pixel != RgbPixel::default()));

    // Now show the WUE modal at min-height 520px with an error line visible
    // so its preferred height exceeds the window height and ScrollView caps it
    // cleanly within parent.height - 32px.
    ui.set_wue_error(SharedString::from("Validation error line"));
    ui.set_wue_visible(true);
    slint::platform::update_timers_and_animations();
    ui.window().request_redraw();

    let mut wue_buf = vec![RgbPixel::default(); MIN_W * MIN_H];
    let mut redrew = false;
    window.draw_if_needed(|renderer| {
        renderer.render(&mut wue_buf, MIN_W);
        redrew = true;
    });
    assert!(redrew);

    // The top 16px margin (y=4) sits on the dimming scrim, while the center
    // sits on the bounded card.
    let top_scrim = wue_buf[4 * MIN_W + MIN_W / 2];
    let center = wue_buf[(MIN_H / 2) * MIN_W + MIN_W / 2];
    assert_ne!(
        top_scrim, center,
        "WUE card must stay capped inside parent.height - 32px at min-height 520px"
    );

    ui.hide()
        .expect("hide must succeed on the offscreen window");
}
