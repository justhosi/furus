//! Windows image handling (S21, slice 8 of 12): WIM apply and split, BCD stores, boot files, To Go tweaks.
//!
//! A Windows USB needs the installer image from `install.wim` (or
//! `install.esd`) laid onto the target filesystem — the equivalent of
//! what Furus does with wimlib's apply step — and, when that image
//! outgrows what FAT32 can hold, split into `.swm` parts first. This
//! module owns both sides: [`wim`] opens a WIM through the safe
//! `wimlib-sys` facade, lists its images, and extracts one into an
//! existing directory with byte/file progress and cancellation, while
//! [`split`] turns an oversized `install.wim` into FAT32-sized parts
//! with the same progress and cancellation shape. [`bcd`] builds the
//! UEFI and BIOS stores by patching the applied image's own
//! `BCD-Template`, [`boot_files`] copies the boot manager (the
//! standard files by default, the 2023-signed `_EX` builds only on
//! opt-in), the memory diagnostics, the fonts and the built stores
//! onto the ESP and the data partition, and [`to_go`]
//! applies the offline SAN policy and disabled-recovery tweaks host-side
//! (plus the [`install`](to_go::install) post-apply executor that builds
//! both BCD stores, places the boot files, disables recovery and sets the
//! offline SAN policy on an already-applied image — [`apply`] and
//! [`apply::apply_ntfs`] are what apply the WIM);
//! the hive writers share the small in-crate `regf` editor.
//!
//! The reader side stays where it is: [`crate::wim`] (S16) parses the
//! header and XML for inspection without the library. Anything that
//! needs the bytes out of an image comes here instead.
//!
//! Not here yet: ESD solid resources, integrity-checked opens,
//! pipeline wiring for the BCD stores.

/// Apply one WIM image onto the mounted data partition.
pub mod apply;
/// Architecture detection from the image's EFI loader file name.
pub(crate) mod arch;
/// BCD store builder: patches the applied image's `BCD-Template` host-side.
pub mod bcd;
/// Boot file placement: the boot manager, fonts and BCD store onto the target.
pub mod boot_files;
/// Windows To Go edition-payload resolution: WIM/ESD/SWM out of the plan image.
pub(crate) mod install_source;
/// Generic `regf` hive editor backing the BCD and To Go writers.
pub(crate) mod regf;
/// Shared symlink-free path guard for writes into a mounted tree.
pub(crate) mod safe_paths;
/// Private scratch directories for host-side WIM materialisation.
pub(crate) mod scratch;
/// The in-place-upgrade setup.exe wrapper and appraiserres swap.
pub(crate) mod setup_wrapper;
pub mod split;
/// Windows To Go tweaks: offline SAN policy and disabled recovery, host-side.
pub mod to_go;
pub mod wim;
/// Windows User Experience (S37): validation of the unattend choices.
pub mod wue;
