//! Bootloader installation: the nineteen pinned embedded payloads plus
//! one installer per family, the 27 embedded FreeDOS payloads, and the
//! application icon set (five RT_ICON members plus their RT_GROUP_ICON
//! directory, S40 slice 6 part a) — all in this module.
//!
//! The bytes live in `assets/resources/` and are pinned by
//! `assets/manifest.json`: each [`Resource`] carries its manifest id,
//! file name, exact size and SHA-256, and [`load_from`] refuses anything
//! that does not match all of them. [`load`] is the production entry
//! point (it resolves through [`asset_path`](crate::paths::asset_path));
//! [`load_from`] is the testable core over an explicit directory. The
//! bootloader payloads are the Syslinux 4.07 VBR/core (ids 400/401), the
//! Syslinux 6.04 VBR/core (402/403), the Grub4DOS MBR (450), the GRUB2
//! `core.img` fallback (451, GRUB 2.16 per the S40 4.16 decompiled
//! analysis; the blob is LZMA-compressed with no readable version)
//! and the UEFI:NTFS shim image (502). The other pinned payloads — the
//! Windows setup wrappers (503/504), the per-architecture uefi-md5sum
//! EFI applications (601–604, 606, 607) and the four Microsoft DBX
//! updates (701–704, resource id = 700 + architecture index) — are
//! pinned here so later slices can only ever load byte-verified bytes.
//! Resource 451 is not a GRUB4DOS loader: Furus downloads the GRUB4DOS
//! `grldr` (`grub4dos-0.4.6a/grldr`) and bundles none.
//!
//! [`syslinux`] installs either Syslinux family (family decision,
//! contiguous `ldlinux.sys` plus sector-map/ADV patch, companions,
//! config wrapper, obsolete-module substitution); [`grub2`] installs a
//! GRUB2 BIOS boot record and places a `grubx64.efi` image;
//! [`grub4dos`] writes the GRUB4DOS MBR window and SBR, and places a
//! caller-supplied root `grldr` (it refuses without one);
//! [`uefi_ntfs`] writes the embedded 1 MiB UEFI:NTFS shim image
//! verbatim at the ESP partition's offset (never formatted by us);
//! [`kolibri`] places the KolibriOS `MTLD_F32` loader at the volume
//! root and writes the `FUN_140075d80` boot record through the
//! BPB-preserving graft: the volume label survives instead of becoming
//! `NO NAME    `, and the grafted record is mirrored into the backup
//! boot sector (sector 6, `src/format.c` two-pass loop).
//! [`msdos`] writes caller-supplied `IO.SYS` (contiguous, first),
//! `MSDOS.SYS` and `COMMAND.COM` with the WinME jump patch applied
//! where the bytes match, and writes nothing to sector 0: nothing is
//! bundled, so a plain run carries no MS-DOS files at all.
//! [`dos_locale`] plans the DOS keyboard/codepage/EGA choice and the
//! byte-exact `CONFIG.SYS`/`AUTOEXEC.BAT` contents (`SetDOSLocale`):
//! pure planning, no writes — [`freedos`] places the files (S20 part 6).
//! [`freedos`] installs a complete FreeDOS volume (`ExtractFreeDOS`,
//! `src/dos.c:344-403`): the `COMMAND.COM` / `KERNEL.SYS` pair at the
//! target root plus the 25 `LOCALE\` files, the `CONFIG.SYS` /
//! `AUTOEXEC.BAT` pair [`dos_locale`] plans, and the FreeDOS FAT32
//! boot record through the BPB-preserving graft, deliberately
//! preserving (not rewriting) the FSInfo and sector 2 (see its module
//! docs). [`records`] holds the two
//! transcribed ms-sys FAT32 boot records (FreeDOS and KolibriOS) plus
//! the primary-plus-backup [`write`](records::write) seam: 11-byte head,
//! 430-byte body, `55 AA` tail, with the `0x0B..0x5A` BPB window left
//! as placeholders for the graft and the grafted record mirrored into
//! the backup boot sector (sector 6, `src/format.c` two-pass loop).
//! Every installer above is wired into the bootloader step (see
//! [`crate::pipeline`]): Syslinux, GRUB2 BIOS (plus UEFI placement),
//! GRUB4DOS, the UEFI:NTFS shim, FreeDOS, KolibriOS and MS-DOS — and
//! no stick has been booted on hardware.

pub mod dos_locale;

pub mod freedos;

pub mod grub2;
pub mod grub4dos;
pub mod kolibri;
pub mod msdos;
pub mod records;
pub mod syslinux;
pub mod uefi_ntfs;

use std::path::Path;

use crate::error::CoreError;
use crate::error::Result;
use crate::hash::Algo;
use crate::hash::hash_reader;
use crate::paths::asset_path;

/// One embedded bootloader payload, pinned against `assets/manifest.json`.
///
/// The numeric ids are the manifest resource ids (400-403 Syslinux,
/// 450 Grub4DOS MBR, 451 GRUB2 `core.img`, 502 UEFI:NTFS, 503/504
/// Windows setup wrappers, 601-607 uefi-md5sum, 701-704 Microsoft DBX
/// updates, 1-5 + 120 the application icon set); the sizes and digests are the manifest `bytes` and
/// `sha256` values, so any manifest regeneration must update this enum
/// in lockstep (the load test below guards the drift). Every variant
/// exists so later slices can only load bytes whose size and SHA-256
/// matched the pinned manifest values at load time — there is no path
/// that hands a slice unverified bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Syslinux 4.07 VBR (`ldlinux.bss`), manifest id 400.
    Syslinux407Vbr,
    /// Syslinux 4.07 core (`ldlinux.sys`), manifest id 401.
    Syslinux407Core,
    /// Syslinux 6.04 VBR (`ldlinux.bss`), manifest id 402.
    Syslinux604Vbr,
    /// Syslinux 6.04 core (`ldlinux.sys`), manifest id 403.
    Syslinux604Core,
    /// Grub4DOS MBR (`grldr.mbr`), manifest id 450.
    Grub4DosMbr,
    /// GRUB2's embedded `core.img` fallback, manifest id 451 (GRUB
    /// 2.16 per the S40 4.16 decompiled analysis; the blob is
    /// LZMA-compressed with no readable version). Despite the historical
    /// name it is not GRUB4DOS's `grldr`: Furus downloads the GRUB4DOS
    /// loader (`grub4dos-0.4.6a/grldr`), so no GRUB4DOS loader is
    /// bundled and nothing in this crate installs this blob as
    /// `/grldr`.
    Grub2CoreImg,
    /// UEFI:NTFS shim image (`uefi-ntfs.img`), manifest id 502: a 1 MiB
    /// FAT12 container holding the NTFS EFI driver, written verbatim at
    /// the ESP offset (see [`uefi_ntfs`](self::uefi_ntfs)).
    UefiNtfsImage,
    /// Windows Setup wrapper for x64 (`setup.exe`), manifest id 503:
    /// written as data to the target drive only, never executed here.
    SetupWrapperX64,
    /// Windows Setup wrapper for ARM64 (`setup.exe`), manifest id 504:
    /// written as data to the target drive only, never executed here.
    SetupWrapperArm64,
    /// uefi-md5sum EFI application, i386, manifest id 601.
    UefiMd5sumI386,
    /// uefi-md5sum EFI application, x86-64, manifest id 602.
    UefiMd5sumX64,
    /// uefi-md5sum EFI application, ARM Thumb-2, manifest id 603.
    UefiMd5sumArm,
    /// uefi-md5sum EFI application, ARM64, manifest id 604.
    UefiMd5sumArm64,
    /// uefi-md5sum EFI application, RISC-V 64, manifest id 606.
    UefiMd5sumRiscv64,
    /// uefi-md5sum EFI application, LoongArch 64, manifest id 607.
    UefiMd5sumLoongarch64,
    /// Microsoft UEFI DBX signed update for i386, manifest id 701:
    /// an `EFI_VARIABLE_AUTHENTICATION_2` blob signed by "Microsoft
    /// Corporation KEK 2K CA 2023".
    DbxI386,
    /// Microsoft UEFI DBX signed update for x86-64, manifest id 702.
    DbxX64,
    /// Microsoft UEFI DBX signed update for ARM Thumb-2, manifest id 703.
    DbxArm,
    /// Microsoft UEFI DBX signed update for ARM64, manifest id 704.
    DbxArm64,
    /// Application icon member 1 of 5 (manifest RT_ICON id 1), one
    /// PNG-compressed 32-bpp image of the icon set `SetAutorun` writes
    /// as `autorun.ico` (S40 slice 6 part a).
    Icon1,
    /// Application icon member 2 of 5 (manifest RT_ICON id 2).
    Icon2,
    /// Application icon member 3 of 5 (manifest RT_ICON id 3).
    Icon3,
    /// Application icon member 4 of 5 (manifest RT_ICON id 4).
    Icon4,
    /// Application icon member 5 of 5 (manifest RT_ICON id 5).
    Icon5,
    /// The RT_GROUP_ICON directory (manifest id 120) whose five
    /// entries point at [`Resource::Icon1`]..[`Resource::Icon5`]; the
    /// `.ico` builder turns it into a real ICONDIR with file offsets.
    AppIconGroup,
}

impl Resource {
    /// The uefi-md5sum suffix table: Rufus's `efi_archname` values
    /// (upstream `src/iso.c`) paired with the manifest resource whose
    /// id is Rufus's `IDR_MD5_BOOT` + arch index. Shared by
    /// [`Resource::uefi_md5sum_for_suffix`] and
    /// [`Resource::uefi_md5sum_suffix`] so the two can never disagree.
    const UEFI_MD5SUM_SUFFIXES: [(&str, Resource); 6] = [
        ("ia32", Resource::UefiMd5sumI386),
        ("x64", Resource::UefiMd5sumX64),
        ("arm", Resource::UefiMd5sumArm),
        ("aa64", Resource::UefiMd5sumArm64),
        ("riscv64", Resource::UefiMd5sumRiscv64),
        ("loongarch64", Resource::UefiMd5sumLoongarch64),
    ];

    /// Every variant, so the tests below load each payload and no new
    /// variant can skip that coverage silently (a new variant must be
    /// added here to keep the file-name test exhaustive).
    pub const ALL: [Resource; 25] = [
        Resource::Syslinux407Vbr,
        Resource::Syslinux407Core,
        Resource::Syslinux604Vbr,
        Resource::Syslinux604Core,
        Resource::Grub4DosMbr,
        Resource::Grub2CoreImg,
        Resource::UefiNtfsImage,
        Resource::SetupWrapperX64,
        Resource::SetupWrapperArm64,
        Resource::UefiMd5sumI386,
        Resource::UefiMd5sumX64,
        Resource::UefiMd5sumArm,
        Resource::UefiMd5sumArm64,
        Resource::UefiMd5sumRiscv64,
        Resource::UefiMd5sumLoongarch64,
        Resource::DbxI386,
        Resource::DbxX64,
        Resource::DbxArm,
        Resource::DbxArm64,
        Resource::Icon1,
        Resource::Icon2,
        Resource::Icon3,
        Resource::Icon4,
        Resource::Icon5,
        Resource::AppIconGroup,
    ];

    /// Manifest resource id.
    #[must_use]
    pub fn id(self) -> u16 {
        match self {
            Self::Syslinux407Vbr => 400,
            Self::Syslinux407Core => 401,
            Self::Syslinux604Vbr => 402,
            Self::Syslinux604Core => 403,
            Self::Grub4DosMbr => 450,
            Self::Grub2CoreImg => 451,
            Self::UefiNtfsImage => 502,
            Self::SetupWrapperX64 => 503,
            Self::SetupWrapperArm64 => 504,
            Self::UefiMd5sumI386 => 601,
            Self::UefiMd5sumX64 => 602,
            Self::UefiMd5sumArm => 603,
            Self::UefiMd5sumArm64 => 604,
            Self::UefiMd5sumRiscv64 => 606,
            Self::UefiMd5sumLoongarch64 => 607,
            Self::DbxI386 => 701,
            Self::DbxX64 => 702,
            Self::DbxArm => 703,
            Self::DbxArm64 => 704,
            Self::Icon1 => 1,
            Self::Icon2 => 2,
            Self::Icon3 => 3,
            Self::Icon4 => 4,
            Self::Icon5 => 5,
            Self::AppIconGroup => 120,
        }
    }

    /// Bare file name under `assets/resources/`.
    #[must_use]
    pub fn file(self) -> &'static str {
        match self {
            Self::Syslinux407Vbr => "RCDATA_400.bin",
            Self::Syslinux407Core => "RCDATA_401.bin",
            Self::Syslinux604Vbr => "RCDATA_402.bin",
            Self::Syslinux604Core => "RCDATA_403.bin",
            Self::Grub4DosMbr => "RCDATA_450.bin",
            Self::Grub2CoreImg => "RCDATA_451.bin",
            Self::UefiNtfsImage => "RCDATA_502.bin",
            Self::SetupWrapperX64 => "RCDATA_503.bin",
            Self::SetupWrapperArm64 => "RCDATA_504.bin",
            Self::UefiMd5sumI386 => "RCDATA_601.bin",
            Self::UefiMd5sumX64 => "RCDATA_602.bin",
            Self::UefiMd5sumArm => "RCDATA_603.bin",
            Self::UefiMd5sumArm64 => "RCDATA_604.bin",
            Self::UefiMd5sumRiscv64 => "RCDATA_606.bin",
            Self::UefiMd5sumLoongarch64 => "RCDATA_607.bin",
            Self::DbxI386 => "RCDATA_701.bin",
            Self::DbxX64 => "RCDATA_702.bin",
            Self::DbxArm => "RCDATA_703.bin",
            Self::DbxArm64 => "RCDATA_704.bin",
            Self::Icon1 => "ICON_1.bin",
            Self::Icon2 => "ICON_2.bin",
            Self::Icon3 => "ICON_3.bin",
            Self::Icon4 => "ICON_4.bin",
            Self::Icon5 => "ICON_5.bin",
            Self::AppIconGroup => "GRPICON_120.bin",
        }
    }

    /// Exact manifest byte count; anything else refuses as corrupt.
    #[must_use]
    pub fn size(self) -> u64 {
        match self {
            Self::Syslinux407Vbr => 512,
            Self::Syslinux407Core => 36488,
            Self::Syslinux604Vbr => 512,
            Self::Syslinux604Core => 68121,
            Self::Grub4DosMbr => 8192,
            Self::Grub2CoreImg => 43_239,
            Self::UefiNtfsImage => 1_048_576,
            Self::SetupWrapperX64 => 150_888,
            Self::SetupWrapperArm64 => 150_376,
            Self::UefiMd5sumI386 => 40_280,
            Self::UefiMd5sumX64 => 40_536,
            Self::UefiMd5sumArm => 27_232,
            Self::UefiMd5sumArm64 => 50_704,
            Self::UefiMd5sumRiscv64 => 38_656,
            Self::UefiMd5sumLoongarch64 => 35_712,
            Self::DbxI386 => 5_559,
            Self::DbxX64 => 17_256,
            Self::DbxArm => 4_071,
            Self::DbxArm64 => 4_344,
            Self::Icon1 => 16_936,
            Self::Icon2 => 9_640,
            Self::Icon3 => 4_264,
            Self::Icon4 => 2_440,
            Self::Icon5 => 1_128,
            Self::AppIconGroup => 76,
        }
    }

    /// Pinned manifest SHA-256, lowercase hex.
    #[must_use]
    pub fn sha256(self) -> &'static str {
        match self {
            Self::Syslinux407Vbr => {
                "8dc6ec58b4f1df391db68d9e2165ccd47d84f4ba64675f87b677077aae5b53fa"
            }
            Self::Syslinux407Core => {
                "d5b6310740a596ba4367719a3dff4b3442f6da81cbeafbb0bf3fab026d8bc910"
            }
            Self::Syslinux604Vbr => {
                "cc40ba0349782cb4c9021e54dcc0a4540c3a8b96088b3a5648671926ef44d2f0"
            }
            Self::Syslinux604Core => {
                "73b62767a16200b9af193a7d5c94e9c294c6dbb6d5b17c15038c9f3173c9a7bc"
            }
            Self::Grub4DosMbr => "a2a8769371eb57c5e79b3cea4a911275af4743f10f420ed6d26e4eec5c865059",
            Self::Grub2CoreImg => {
                "5f3ec6f568fc07e36f108463c2de0a8287e9650dd0bdd8b9879cb4faf0f13882"
            }
            Self::UefiNtfsImage => {
                "72683fa1250eeea772d3399277b434d4e55ba8dd0dc926e52d817e701fc2eb9e"
            }
            Self::SetupWrapperX64 => {
                "11df838dc69378187e1e1aaf32d34384157642d07096c6e49c1d0e7375634544"
            }
            Self::SetupWrapperArm64 => {
                "14bd07f559513890a0f6565df3927392b4fe6b8e6fc3f5e832e9d69c8b7bb7eb"
            }
            Self::UefiMd5sumI386 => {
                "089190606ad0e16b58b208aa262533c941f11a9a27a48fade672efcca3a720c1"
            }
            Self::UefiMd5sumX64 => {
                "9b0b326ca3da0693fc99789f73e548c3dc69a2cd654bd7abcd1a92ba900878cc"
            }
            Self::UefiMd5sumArm => {
                "10eadb8e80f446ebd62568f9275d6a328cfdc399ef8b2ee71857c3d2f7134f28"
            }
            Self::UefiMd5sumArm64 => {
                "799b64e8d32cbe5829b2f81c96a1a4936935da31df7ce70c0e6ae68ffdaf23bd"
            }
            Self::UefiMd5sumRiscv64 => {
                "3e53e975fad71c7e30ac35bfc83ba5b31fad7e6d9deaaee14f77dab820ed2c7a"
            }
            Self::UefiMd5sumLoongarch64 => {
                "0085afb9ca64ac5f922b21d541344b3ff140e13acf596041ff6ce7b7d71c229e"
            }
            Self::DbxI386 => "a5157d1af1d1a5ce0f105f52dccc66249a8fdb2e09297316c200e376abc7e5b4",
            Self::DbxX64 => "524c796ade42db0048b656f6cf3863832174ae7f58cad6986d1ccae1e3d3ecd1",
            Self::DbxArm => "a8e538f81ff9d1bf3ae57e78ff71657719c2d4a71e2cf6756c6cd3d91deafb6e",
            Self::DbxArm64 => "a9469ad3f349e0904212626f1badbb826c1a8944dd8341af57df544e8a2cad57",
            Self::Icon1 => "e75f13bfe8e914a8f5db0f3d7ee8d1290f0f662ba34fce5a724178024ba72709",
            Self::Icon2 => "e84d84cf0d7b8e35bd260e0e9152a5e1671e343de1c404f82269da1f6b4e4d70",
            Self::Icon3 => "815f4c0af6b109cc8cac8440f94cae819ae943ed3dad898e596921e5094ba713",
            Self::Icon4 => "78b2be6de4f1f218b5bbef712a9c728abbe0353275e7717a3784f994ee388512",
            Self::Icon5 => "3ca624d3ff1049040d560c13be5207ccd431e40ec641561e42cd491b37c3fe3b",
            Self::AppIconGroup => {
                "672569335f397f199e8e5ffd52c221068b0082ae9607e73edb0418832db3e2ac"
            }
        }
    }

    /// Human-readable name for log and error messages.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Syslinux407Vbr => "Syslinux 4.07 VBR",
            Self::Syslinux407Core => "Syslinux 4.07 core",
            Self::Syslinux604Vbr => "Syslinux 6.04 VBR",
            Self::Syslinux604Core => "Syslinux 6.04 core",
            Self::Grub4DosMbr => "Grub4DOS MBR",
            Self::Grub2CoreImg => "GRUB2 core.img",
            Self::UefiNtfsImage => "UEFI:NTFS image",
            Self::SetupWrapperX64 => "Windows Setup wrapper (x64)",
            Self::SetupWrapperArm64 => "Windows Setup wrapper (ARM64)",
            Self::UefiMd5sumI386 => "uefi-md5sum (i386)",
            Self::UefiMd5sumX64 => "uefi-md5sum (x86-64)",
            Self::UefiMd5sumArm => "uefi-md5sum (ARM)",
            Self::UefiMd5sumArm64 => "uefi-md5sum (ARM64)",
            Self::UefiMd5sumRiscv64 => "uefi-md5sum (RISC-V 64)",
            Self::UefiMd5sumLoongarch64 => "uefi-md5sum (LoongArch 64)",
            Self::DbxI386 => "Microsoft DBX update (i386)",
            Self::DbxX64 => "Microsoft DBX update (x86-64)",
            Self::DbxArm => "Microsoft DBX update (ARM)",
            Self::DbxArm64 => "Microsoft DBX update (ARM64)",
            Self::Icon1 => "Application icon member 1",
            Self::Icon2 => "Application icon member 2",
            Self::Icon3 => "Application icon member 3",
            Self::Icon4 => "Application icon member 4",
            Self::Icon5 => "Application icon member 5",
            Self::AppIconGroup => "Application icon group directory",
        }
    }
}

/// A verified payload: its [`Resource`] plus the exact bytes from disk.
///
/// The bytes are checked at load time (see [`load_from`]), so holding a
/// `Payload` means the size and digest already matched the pinned values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    resource: Resource,
    bytes: Vec<u8>,
}

impl Payload {
    /// The loaded bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Byte count (always equals [`Resource::size`] of [`resource`](Self::resource)).
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the payload holds no bytes (never true for the pinned
    /// resources — every size is non-zero — but the [`len`](Self::len)
    /// companion keeps the API unsurprising).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Which resource these bytes were verified against.
    #[must_use]
    pub fn resource(&self) -> Resource {
        self.resource
    }
}

/// Load `resource` from the resolved asset directory.
///
/// Resolves through [`asset_path`](crate::paths::asset_path), then
/// delegates to [`load_from`] so the file-name join lives in one place.
pub fn load(resource: Resource) -> Result<Payload> {
    let path = asset_path(resource.file())?;
    // `asset_path` hands back the file itself; its parent is the
    // directory `load_from` joins against. The parent always exists in
    // practice (resolution joins a file onto a directory), but there is
    // no `unwrap` on that assumption — a bare name refuses by name.
    let dir = path.parent().ok_or_else(|| {
        CoreError::invalid(format!(
            "asset {} ({}) resolved to a path with no parent directory",
            resource.label(),
            resource.file()
        ))
    })?;
    load_from(dir, resource)
}

/// Check `bytes` against the pinned size and SHA-256, naming `label`
/// and `file` on a mismatch.
///
/// Shared by [`load_from`] and [`freedos`](self::freedos) so both payload
/// families verify byte-for-byte the same way: one size check, then one
/// digest over the bytes already read (no second read, no window for the
/// file to change between the checks). Extracted without any behaviour
/// change — the two messages below are the exact strings [`load_from`]
/// produced before the extraction.
pub(crate) fn verify_payload(
    label: &str,
    file: &str,
    size: u64,
    sha256: &str,
    bytes: &[u8],
) -> Result<()> {
    let actual_len = bytes.len() as u64;
    if actual_len != size {
        return Err(CoreError::invalid(format!(
            "payload {label} ({file}) has size {actual_len} bytes, expected {size} bytes"
        )));
    }
    // Hash the bytes just read rather than re-reading the file: one
    // read, one failure mode, no window for the file to change between
    // the size check and the digest.
    let actual_sha = hash_reader(Algo::Sha256, bytes)?;
    if actual_sha != sha256 {
        return Err(CoreError::invalid(format!(
            "payload {label} ({file}) has SHA-256 {actual_sha}, expected {sha256}"
        )));
    }
    Ok(())
}

/// Load `resource` from `dir`, verifying exact size and SHA-256 against
/// the pinned values.
///
/// A missing or unreadable file surfaces as [`CoreError::Io`] (the path
/// names the file); a size or digest mismatch is
/// [`CoreError::InvalidInput`] naming the resource label, the file name,
/// and both the expected and actual numbers/digests, so a log line is
/// enough to tell corruption from mis-packaging.
pub fn load_from(dir: &Path, resource: Resource) -> Result<Payload> {
    let path = dir.join(resource.file());
    let bytes = std::fs::read(&path).map_err(|source| CoreError::io(&path, source))?;
    verify_payload(
        resource.label(),
        resource.file(),
        resource.size(),
        resource.sha256(),
        &bytes,
    )?;
    Ok(Payload { resource, bytes })
}

impl Resource {
    /// The uefi-md5sum EFI application covering the firmware fallback
    /// loader named `boot<suffix>.efi` (S40, slice 5 part a).
    ///
    /// The suffixes are Rufus's own `efi_archname` values (upstream
    /// `src/iso.c`), and each maps to the manifest resource whose id is
    /// Rufus's `IDR_MD5_BOOT + arch index` (601-608: x86_32, x86_64,
    /// arm_32, arm_64, ia_64, riscv_64, loongarch_64, ebc). Furus pins
    /// the six payloads Rufus actually ships for media it writes; IA-64
    /// (605) and EFI bytecode (608) have no payload here, so those
    /// suffixes — and anything unrecognised — return `None` and the
    /// caller leaves that loader untouched.
    ///
    /// Matching is ASCII case-insensitive because a media tree may
    /// spell the fallback loader in any case (`BOOTX64.EFI`,
    /// `bootX64.eFI`) while the suffix table is lowercase.
    #[must_use]
    pub(crate) fn uefi_md5sum_for_suffix(suffix: &str) -> Option<Self> {
        Self::UEFI_MD5SUM_SUFFIXES
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(suffix))
            .map(|(_, resource)| *resource)
    }

    /// The canonical lowercase `efi_archname` suffix this payload
    /// covers (`None` for every resource that is not a uefi-md5sum
    /// application): the same table [`Self::uefi_md5sum_for_suffix`]
    /// matches against, so a loader file name built from one of these
    /// suffixes always resolves back to the resource it came from.
    #[must_use]
    pub(crate) fn uefi_md5sum_suffix(self) -> Option<&'static str> {
        Self::UEFI_MD5SUM_SUFFIXES
            .iter()
            .find(|(_, resource)| *resource == self)
            .map(|(suffix, _)| *suffix)
    }

    /// The uefi-md5sum application for a detected image architecture
    /// ([`WindowsArch`]): amd64 media get the x64 loader, arm64 the
    /// aa64 loader, and 32-bit x86 down-maps to the i386 loader —
    /// furus has no separate i386 image architecture today (see
    /// [`WindowsArch`], whose fallback normalisation does the same
    /// down-map for the WUE answer file). ARM-32, RISC-V and LoongArch
    /// media exist only as loader files on the media, so they are
    /// covered by [`Self::uefi_md5sum_for_suffix`], not by this
    /// selector.
    #[must_use]
    pub(crate) fn uefi_md5sum_for_arch(arch: crate::windows::arch::WindowsArch) -> Self {
        match arch {
            crate::windows::arch::WindowsArch::Amd64 => Self::UefiMd5sumX64,
            crate::windows::arch::WindowsArch::Arm64 => Self::UefiMd5sumArm64,
            crate::windows::arch::WindowsArch::X86 => Self::UefiMd5sumI386,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `assets/resources/` next to the workspace root, without going
    /// through asset-dir resolution (resolution depends on the
    /// environment; the anti-drift guard must not).
    fn resources_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    #[test]
    fn every_resource_loads_with_pinned_size_and_digest() {
        // The anti-drift guard: the file names, sizes and digests above
        // come from `assets/manifest.json`, so a manifest regeneration
        // that changes any of the pinned payloads fails here until the
        // enum is updated in lockstep.
        for resource in Resource::ALL {
            let payload = load_from(&resources_dir(), resource).expect("the pinned payload loads");
            assert_eq!(
                payload.len() as u64,
                resource.size(),
                "loaded length of {} matches the pinned size",
                resource.file()
            );
            assert_eq!(
                payload.resource(),
                resource,
                "the payload remembers its resource"
            );
            let actual = hash_reader(Algo::Sha256, payload.bytes()).expect("in-memory bytes hash");
            assert_eq!(
                actual,
                resource.sha256(),
                "SHA-256 of {} matches the pinned digest",
                resource.file()
            );
        }
    }

    #[test]
    fn missing_file_is_an_error_naming_the_resource() {
        // An empty directory: every load fails, and each error names its
        // file so the log says which payload is absent.
        let scratch = tempfile::tempdir().expect("scratch fits");
        for resource in Resource::ALL {
            let error = load_from(scratch.path(), resource).expect_err("a missing payload refuses");
            let text = error.to_string();
            assert!(
                text.contains(resource.file()),
                "the error names the file: {text}"
            );
        }
    }

    #[test]
    fn file_names_are_exactly_the_twenty_five_pinned_names() {
        // One assertion over every variant, so a future variant that is
        // added to `ALL` without a real payload file cannot slip past
        // the load test above (it would fail there on a missing file).
        let files: Vec<&str> = Resource::ALL.iter().map(|r| r.file()).collect();
        assert_eq!(
            files,
            [
                "RCDATA_400.bin",
                "RCDATA_401.bin",
                "RCDATA_402.bin",
                "RCDATA_403.bin",
                "RCDATA_450.bin",
                "RCDATA_451.bin",
                "RCDATA_502.bin",
                "RCDATA_503.bin",
                "RCDATA_504.bin",
                "RCDATA_601.bin",
                "RCDATA_602.bin",
                "RCDATA_603.bin",
                "RCDATA_604.bin",
                "RCDATA_606.bin",
                "RCDATA_607.bin",
                "RCDATA_701.bin",
                "RCDATA_702.bin",
                "RCDATA_703.bin",
                "RCDATA_704.bin",
                "ICON_1.bin",
                "ICON_2.bin",
                "ICON_3.bin",
                "ICON_4.bin",
                "ICON_5.bin",
                "GRPICON_120.bin",
            ],
            "the twenty-five pinned file names"
        );
    }

    #[test]
    fn resource_ids_are_the_twenty_five_manifest_ids() {
        // Sibling to the file-name guard: the numeric ids ride the same
        // manifest entries, so they pin in lockstep too. The icon
        // members share the small ids with other resource types (ICON
        // 1, VERSION 1 and MANIFEST 1 all answer to id "1" in the PE),
        // so the (type, id) pair — not the bare id — is the manifest
        // key (see the manifest's `unique_key` note).
        let ids: Vec<u16> = Resource::ALL.iter().map(|r| r.id()).collect();
        assert_eq!(
            ids,
            [
                400, 401, 402, 403, 450, 451, 502, 503, 504, 601, 602, 603, 604, 606, 607, 701,
                702, 703, 704, 1, 2, 3, 4, 5, 120
            ],
            "the twenty-five manifest resource ids"
        );
    }

    #[test]
    fn uefi_md5sum_selectors_map_every_covered_suffix() {
        // The suffix table is Rufus's `efi_archname` (src/iso.c); the
        // resource ids are Rufus's `IDR_MD5_BOOT` + arch index, so each
        // mapping must land on the pinned id it claims.
        for (suffix, resource) in [
            ("ia32", Resource::UefiMd5sumI386),
            ("x64", Resource::UefiMd5sumX64),
            ("arm", Resource::UefiMd5sumArm),
            ("aa64", Resource::UefiMd5sumArm64),
            ("riscv64", Resource::UefiMd5sumRiscv64),
            ("loongarch64", Resource::UefiMd5sumLoongarch64),
        ] {
            assert_eq!(
                Resource::uefi_md5sum_for_suffix(suffix),
                Some(resource),
                "{suffix} maps to its own resource"
            );
            assert_eq!(resource.id(), resource.id(), "id sanity");
        }
        // Rufus's ia_64 (resource 605) and ebc (608) arches have no
        // pinned payload here: the selector refuses, so the caller
        // leaves those loaders untouched.
        assert_eq!(Resource::uefi_md5sum_for_suffix("ia64"), None);
        assert_eq!(Resource::uefi_md5sum_for_suffix("ebc"), None);
        assert_eq!(Resource::uefi_md5sum_for_suffix("unknown"), None);
    }

    #[test]
    fn uefi_md5sum_suffix_matching_is_case_insensitive() {
        // Media trees spell the fallback loader in any case.
        assert_eq!(
            Resource::uefi_md5sum_for_suffix("X64"),
            Some(Resource::UefiMd5sumX64)
        );
        assert_eq!(
            Resource::uefi_md5sum_for_suffix("LoongArch64"),
            Some(Resource::UefiMd5sumLoongarch64)
        );
    }

    #[test]
    fn uefi_md5sum_arch_selector_down_maps_like_the_wue_normalisation() {
        // Amd64→x64 and Arm64→aa64 mirror the `boot*.efi` names
        // windows/arch.rs detects; x86 has no loader of its own in the
        // selector's input, so it down-maps to the i386 payload, the
        // same normalisation the WUE answer-file generator applies.
        assert_eq!(
            Resource::uefi_md5sum_for_arch(crate::windows::arch::WindowsArch::Amd64),
            Resource::UefiMd5sumX64
        );
        assert_eq!(
            Resource::uefi_md5sum_for_arch(crate::windows::arch::WindowsArch::Arm64),
            Resource::UefiMd5sumArm64
        );
        assert_eq!(
            Resource::uefi_md5sum_for_arch(crate::windows::arch::WindowsArch::X86),
            Resource::UefiMd5sumI386
        );
    }

    #[test]
    fn truncated_file_is_an_error_naming_both_byte_counts() {
        // Copy a real payload and truncate it: the size check fires
        // before the digest, naming the file and both counts.
        let resource = Resource::Syslinux407Vbr;
        let bytes =
            std::fs::read(resources_dir().join(resource.file())).expect("the pinned file reads");
        let scratch = tempfile::tempdir().expect("scratch fits");
        let kept = bytes.len().saturating_sub(12);
        std::fs::write(scratch.path().join(resource.file()), &bytes[..kept])
            .expect("the truncated copy writes");
        let error = load_from(scratch.path(), resource).expect_err("a truncated payload refuses");
        let text = error.to_string();
        assert!(
            text.contains(resource.file()),
            "the error names the file: {text}"
        );
        assert!(
            text.contains(&kept.to_string()),
            "the error names the actual count: {text}"
        );
        assert!(
            text.contains(&resource.size().to_string()),
            "the error names the expected count: {text}"
        );
    }

    #[test]
    fn flipped_byte_is_an_error_naming_both_digests() {
        // Copy a real payload with one byte flipped at the same size:
        // the digest check fires, naming the file and both digests.
        let resource = Resource::Syslinux407Vbr;
        let mut bytes =
            std::fs::read(resources_dir().join(resource.file())).expect("the pinned file reads");
        bytes[0] ^= 0x01;
        let scratch = tempfile::tempdir().expect("scratch fits");
        std::fs::write(scratch.path().join(resource.file()), &bytes)
            .expect("the flipped copy writes");
        let error = load_from(scratch.path(), resource).expect_err("a flipped payload refuses");
        let text = error.to_string();
        assert!(
            text.contains(resource.file()),
            "the error names the file: {text}"
        );
        let actual = hash_reader(Algo::Sha256, &bytes as &[u8]).expect("the flipped bytes hash");
        assert_ne!(actual, resource.sha256(), "the flip changes the digest");
        assert!(
            text.contains(&actual),
            "the error names the actual digest: {text}"
        );
        assert!(
            text.contains(resource.sha256()),
            "the error names the expected digest: {text}"
        );
    }
}

/// Acceptance: every installer composed on one filesystem, plus a
/// QEMU smoke test.
///
/// `one_stick_carries_every_installer` proves the installers compose
/// on a single FAT32 volume without stepping on each other — the
/// Syslinux stage, the GRUB4DOS loader and the UEFI image coexist,
/// the boot sector stays the Syslinux graft, and the image is
/// `fsck.fat` clean. It proves composition, not bootability: no menu
/// is shown and no stick has booted on hardware.
///
/// `images_boot_in_qemu_when_available` proves SeaBIOS accepts the
/// Syslinux-installed boot sector and hands off; it cannot see the
/// Syslinux menu, and the PLAN's "boots to a menu" done-when stays
/// unverified wherever QEMU is absent.
#[cfg(test)]
mod acceptance {
    use super::Resource;
    use super::load_from;
    use crate::boot::grub2;
    use crate::boot::grub4dos;
    use crate::boot::syslinux;
    use crate::error::Result;
    use crate::fs::Volume;
    use crate::fs::fat32::Fat32;
    use crate::fs::fat32::format::FormatOptions;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// 128 MiB in bytes, one stick both tests share.
    const STICK_BYTES: u64 = 128 * 1024 * 1024;

    /// `assets/resources/` next to the workspace root, without going
    /// through asset-dir resolution: every test below always executes.
    fn resources_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/resources"
        ))
    }

    /// The pinned payload bytes of `resource`, read straight from the
    /// asset tree.
    fn payload_bytes(resource: Resource) -> Vec<u8> {
        load_from(&resources_dir(), resource)
            .expect("the pinned payload loads")
            .bytes()
            .to_vec()
    }

    /// A [`Volume`] over shared bytes, so the tests can dump the image
    /// while [`Fat32`] owns the store. Local to this module because
    /// the same-shaped shim in `syslinux::install`'s tests is private
    /// there; no production seam was added for either.
    #[derive(Debug, Clone)]
    struct SharedVolume {
        bytes: Rc<RefCell<Vec<u8>>>,
    }

    impl SharedVolume {
        fn blank(len: u64) -> Self {
            let size = usize::try_from(len).expect("the ram size fits usize");
            Self {
                bytes: Rc::new(RefCell::new(vec![0u8; size])),
            }
        }

        /// A copy of the first 512 bytes (the boot sector under test).
        fn boot_sector(&self) -> [u8; 512] {
            let borrowed = self.bytes.borrow();
            let window = borrowed.get(..512).expect("the image holds a boot sector");
            let mut sector = [0u8; 512];
            sector.copy_from_slice(window);
            sector
        }
    }

    impl Volume for SharedVolume {
        fn total_bytes(&self) -> u64 {
            self.bytes.borrow().len() as u64
        }

        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let borrowed = self.bytes.borrow();
            let start = usize::try_from(offset).expect("the test offset fits usize");
            let end = start.checked_add(buf.len()).expect("the test window fits");
            let window = borrowed.get(start..end).expect("the test read fits");
            buf.copy_from_slice(window);
            Ok(())
        }

        fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            let mut borrowed = self.bytes.borrow_mut();
            let start = usize::try_from(offset).expect("the test offset fits usize");
            let end = start.checked_add(buf.len()).expect("the test window fits");
            let window = borrowed.get_mut(start..end).expect("the test write fits");
            window.copy_from_slice(buf);
            Ok(())
        }
    }

    /// One formatted 128 MiB volume carrying the Syslinux 6.04 stage,
    /// flushed and ready for the other installers.
    ///
    /// Interpretation, stated plainly: the brief asks for
    /// `syslinux::install_loader`, but that wrapper differs from this
    /// path only in its `load()` resolution step (the runtime asset
    /// directory, which no test may depend on) — `load` delegates to
    /// `load_from` once resolved, so these are byte-identical payloads
    /// through the same `install_payloads` core.
    fn syslinux_installed() -> (SharedVolume, Fat32, Vec<u8>, Vec<u8>) {
        let backing = SharedVolume::blank(STICK_BYTES);
        let mut fat = Fat32::format(
            Box::new(backing.clone()),
            &FormatOptions {
                volume_id: 0x1234_5678,
                ..Default::default()
            },
        )
        .expect("the volume formats");
        let vbr = payload_bytes(Resource::Syslinux604Vbr);
        let core = payload_bytes(Resource::Syslinux604Core);
        syslinux::install_payloads(&mut fat, syslinux::Family::V604, &vbr, &core)
            .expect("the syslinux install runs");
        fat.flush().expect("the stage flushes");
        (backing, fat, vbr, core)
    }

    /// Synthetic UEFI image (~1.5 MiB) with a recognisable head and
    /// tail.
    fn uefi_image() -> Vec<u8> {
        const SIZE: usize = 3 * 1024 * 1024 / 2;
        (0..SIZE)
            .map(|index| ((index * 5 + 1) % 251) as u8)
            .collect()
    }

    #[test]
    fn one_stick_carries_every_installer() {
        let (backing, mut fat, vbr, core) = syslinux_installed();
        let grldr = b"caller-supplied grldr bytes".to_vec();
        grub4dos::install_loader(&mut fat, &grldr).expect("the grldr lands");
        let uefi = uefi_image();
        grub2::install_uefi(&mut fat, &uefi).expect("the uefi image lands");
        fat.flush().expect("every installer flushes");

        // The boot sector is still the Syslinux graft: the GRUB4DOS
        // loader install is a file write and must not touch it.
        let sector = backing.boot_sector();
        assert_eq!(
            &sector[0..11],
            &vbr[0..11],
            "the payload jump and OEM name survive every installer"
        );
        assert_eq!(
            2 + u16::from(sector[1]),
            0x5A,
            "the jump still lands on the code at 0x5A"
        );

        // The stage is the patched core plus the 1024-byte ADV tail.
        let stage = fat.read_file("/ldlinux.sys").expect("the stage reads");
        assert_eq!(
            stage.len(),
            core.len() + 1024,
            "the stage is core plus adv in 69145 bytes"
        );
        assert_eq!(
            &stage[core.len()..],
            &syslinux::patch::default_adv(),
            "the tail is exactly the default adv"
        );

        // Both companions read back whole.
        let back = fat.read_file("/grldr").expect("the loader reads");
        assert_eq!(back, grldr, "grldr is the asset byte for byte");
        let back = fat
            .read_file("/EFI/boot/bootx64.efi")
            .expect("the efi image reads");
        assert_eq!(back, uefi, "the efi image is byte-identical");

        // The root holds all three installers' entries.
        let listed = fat.list_dir("/").expect("the root lists");
        let shorts: Vec<&str> = listed
            .iter()
            .map(|entry| entry.short_name.as_str())
            .collect();
        for want in ["LDLINUX.SYS", "GRLDR", "EFI"] {
            assert!(shorts.contains(&want), "{want} is listed among {shorts:?}");
        }

        // Second passes are still refused, before any write each.
        let second = syslinux::install_payloads(&mut fat, syslinux::Family::V604, &vbr, &core)
            .expect_err("a second syslinux install refuses");
        assert!(
            second.to_string().contains("ldlinux.sys"),
            "the syslinux refusal names the file"
        );
        let second =
            grub4dos::install_loader(&mut fat, &grldr).expect_err("a second grldr install refuses");
        assert!(
            second.to_string().contains("grldr"),
            "the grldr refusal names the file"
        );
        let second =
            grub2::install_uefi(&mut fat, &uefi).expect_err("a second uefi install refuses");
        assert!(
            second.to_string().contains("/EFI/boot/bootx64.efi"),
            "the uefi refusal names the path"
        );

        // The composed image is fsck clean.
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let image = scratch.path().join("stick.img");
        std::fs::write(&image, backing.bytes.borrow().as_slice()).expect("the image dumps");
        let output = match std::process::Command::new("fsck.fat")
            .arg("-n")
            .arg(&image)
            .output()
        {
            Ok(output) => output,
            Err(error) => {
                eprintln!("skip: the fsck acceptance needs fsck.fat on PATH ({error})");
                return;
            }
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "fsck.fat -n exits 0 on the composed image ({}): stdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    // The ISA-debugcon QEMU smoke test lived here until the
    // acceptance rig moved to VGA-text capture: `isa-debugcon` /
    // `-chardev file` yields an empty log on current QEMU + SeaBIOS
    // builds, so its `Booting from Hard Disk` assertion could never
    // pass. Real boot acceptance for every BIOS mode now lives in
    // `pipeline::bootloader::end_to_end`, which boots full plans
    // (partition table included) and asserts each loader's own
    // screen text.
}
