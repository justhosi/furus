# LICENSES.md — asset licence audit for the 86 resources of the original Windows utility (4.16)

Subject of this audit: the 86 payloads extracted verbatim from
the original Windows utility (version 4.16.2445; the 78 payloads unchanged
from 4.15.2396 were carried over, the 8 that differ were re-extracted), listed
in `../example/resources/README.md` and fingerprinted in `assets/manifest.json` (sizes + SHA-256). Identification
method: static reverse engineering (`../example/ANALYSIS.md`); where the build
manifest is not embedded in the payload, resource names are content-based
inferences. No lawyer was consulted — this is an engineering sanity pass, as
planned in S00.

Baseline: the rewrite is licensed **GPL-3.0-or-later** (approved 2026-11-19, decision A1),
and the assets are reused as embedded data (proposed decision A6). Component
licences below use SPDX identifiers.

## Component licences

| Component | SPDX | Role |
|---|---|---|
| The original Windows utility itself (code, dialogs, icons, glyphs, `.loc` translation database, console launcher, setup wrapper) | `GPL-3.0-or-later` | The upstream program we reuse as data. |
| FreeDOS (`COMMAND.COM`, `KERNEL.SYS`, `DISPLAY`, `KEYB`, `MODE`, keyboard layouts, EGA codepage fonts) | `GPL-2.0-or-later` | DOS boot payloads written to the target. |
| Syslinux 4.07 / 6.04 | `GPL-2.0-or-later` | Bootloader payloads written to the target. |
| GRUB4DOS | `GPL-2.0-or-later` | Legacy boot helper payload. |
| ms-sys (`br_fat32fd_0x52.h`, `br_fat32kos_0x52.h`, `br_fat32_0x0.h`) | `GPL-2.0-or-later` | FreeDOS and KolibriOS FAT32 boot records transcribed into `crates/furus-core/src/boot/records.rs`. |
| GRUB2 | `GPL-3.0-or-later` | Bootloader payload read from the image's own `/boot/grub` tree in S19; the bundled `core.img` fallback is RCDATA 451. |
| UEFI:NTFS (`uefi-ntfs.img`) | `GPL-3.0-or-later` | NTFS UEFI driver payload written to the target. |
| wimlib (not embedded; linked per A5) | `LGPL-3.0-or-later` | C library for WIM/ESD apply. |
| ntfs-3g (`mkntfs`; external tool per A4) | `GPL-2.0-or-later` | Runtime system tool, not shipped in the binary. |
| Microsoft UEFI DBX updates | public signed **data** | `EFI_VARIABLE_AUTHENTICATION_2` Secure Boot revocation blobs used by the Secure Boot analysis. |

## Resource groups

### Icons — `ICON_1..5` + `GRPICON_120` (6 payloads)

What: RT_ICON RGBA icons (256/96/64/48/32/16 px, PNG-compressed inside) and the
RT_GROUP_ICON directory referencing them. Licence: **`GPL-3.0-or-later`**
(the original utility's own icon set). Uncertainty: the per-file size→icon mapping is not
verified element-by-element; irrelevant to licensing.

### Dialogs `101–110` (10 payloads)

What: `DLGTEMPLATEEX` dialog templates (main window, About, message box,
choice, license, log, update policy, check-for-updates, checksums, list).
Licence: **`GPL-3.0-or-later`** (original utility UI definitions). No uncertainty. On
Linux they are reimplemented in Slint (A7); the templates serve as the
behavioural spec.

### `VERSION_1` (1 payload)

What: `VS_VERSION_INFO` block (upstream version 4.16.2445, © 2011–2026 Pete
Batard, GPL v3, Akeo Consulting). Licence: **`GPL-3.0-or-later`** (upstream
metadata).
Used only as provenance data; do not copy version strings into our binary.

### `MANIFEST_1` (1 payload)

What: Windows application manifest (`requireAdministrator`, Common-Controls 6,
DPI/long-path/UTF-8 aware). Licence: **`GPL-3.0-or-later`**. Windows-only
metadata, unused at runtime on Linux.

### UI PNG glyphs — RCDATA `121–146` (18 payloads)

What: modern flat toolbar/status glyphs loaded by `ui.c` through
`FindResourceA` + `LockResource` into `ImageList`/GDI+. Licence:
**`GPL-3.0-or-later`** (original utility artwork). No uncertainty beyond licensing
conservatism: if we reuse them in the Linux GUI (A6/A7), they stay under our
GPLv3 umbrella; if we draw our own glyphs, these payloads are not distributed.

### FreeDOS — RCDATA `300–326` (27 payloads)

What: DOS boot set used by the original utility's FreeDOS target, re-verified in S20 against
the `v4.15` tag (`res_name[]`, `src/dos.c:346-351`): `COMMAND.COM` (300),
`KERNEL.SYS` (301), `DISPLAY.EXE` (302), `KEYB.EXE` (303), `MODE.COM` (304),
the 4-part keyboard layout library (305–308, Jiri Malak / Henrique Peron) and
18 EGA codepage fonts (309–326, `EGA.CPX` .. `EGA18.CPX`). Licence:
**`GPL-2.0-or-later`** (FreeDOS family per decision A6), compatible with our
GPLv3-or-later use. S20 corrected the manifest's earlier content-based
guesses: ids 309–326 are UPX-compressed EGA codepage fonts, not "utilities",
and id 304 is `MODE.COM`, not a boot stub. The boot record itself is not in
this set: it comes from ms-sys (see the next section), transcribed into
`crates/furus-core/src/boot/records.rs`.

### ms-sys FAT32 boot records — transcribed (not extracted)

What: the FreeDOS and KolibriOS FAT32 boot records in
`crates/furus-core/src/boot/records.rs`, transcribed programmatically from the
readable upstream ms-sys headers (nothing was retyped or carved out of the
unpacked exe): the FreeDOS body is the first 430 bytes of
`src/ms-sys/inc/br_fat32fd_0x52.h`, the KolibriOS body the 430 bytes of
`src/ms-sys/inc/br_fat32kos_0x52.h`, and the 11-byte head is
`src/ms-sys/inc/br_fat32_0x0.h`. The FreeDOS code is the ANI (substring gmbh)
bootstrap named in that header's comment, adapted for FreeDOS; the KolibriOS
code carries the `MTLD_F32` loader name. Licence: **`GPL-2.0-or-later`**
(ms-sys), compatible with GPLv3 use. The reconstructed sectors were verified
byte-identical against the records the original utility generates, so the ms-sys source is
the authoritative transcription source for both records. No uncertainty.

### Syslinux — RCDATA `400–404` (5 payloads)

What: Syslinux 4.07 VBR + core (400/401), Syslinux 6.04 VBR + core (402/403),
and the DOS installer `syslinux.com` (404). Licence: **`GPL-2.0-or-later`**
(Syslinux, per decision A6) — compatible with GPLv3 use. Uncertainty: the
4.07/6.04 version pair is inferred from embedded version strings; payload
identity is confirmed by their role in the S19 `syslinux` installer. The installer also
patches files on FAT filesystems; Syslinux's own freestanding bits (ldlinux
binaries) are GPLv2+ data/code reused, not absorbed.

### GRUB4DOS MBR, GRUB2 `core.img` and the UEFI-only error screen — RCDATA `450–452` (3 payloads)

What: `grldr.mbr` (450) is the GRUB4DOS MBR/SBR used for legacy boot of
UEFI-only media. Resource 451 was first catalogued as GRUB4DOS's
`grldr` but is in fact GRUB2's embedded `core.img` (the code names it
`Resource::Grub2CoreImg`); in 4.16.2445 the payload is GRUB 2.16 per the
S40 4.16-parity decompiled analysis — the blob is LZMA-compressed, so no
version string is readable from the file itself (43239 bytes, re-pinned
in S40 slice 1/9). The original utility downloads the real GRUB4DOS
loader `grub4dos-0.4.6a/grldr` and bundles none, so the GRUB4DOS arm
refuses unless the volume already carries a root `/grldr`. Resource 452 is the
ANSI-art "ERROR: BIOS/LEGACY BOOT OF UEFI-ONLY MEDIA" screen.

Licence: **`GPL-2.0-or-later`** for `grldr.mbr` (450, GRUB4DOS per
decision A6); **`GPL-3.0-or-later`** for 451 (GRUB2) and 452 (the original
utility's own file, resolved below).

452 is resolved, not third-party GRUB4DOS artwork: upstream
`src/resource.h:68` defines `IDR_SBR_MSG 452` and its resource
script (line 475) maps it to RCDATA of `../res/mbr/msg.txt`; the v4.15 file
is 1244 bytes with LF endings, and converting every `\n` to CRLF gives 1265
bytes with SHA-256
`8d39acfbb9c662a891ed897659631f17e9b837286bcd2d9976cc319db6977667`,
byte-identical to `assets/resources/RCDATA_452.bin`. It is the original
utility's own GPL-3.0-or-later file, and no code in this port consumes it (no
`Resource` variant).

### `RCDATA_500` — the upstream `.loc` translation database (1 payload)

What: the `pollock v1.0`-generated translation database (v4.14 header markers
unchanged upstream), all
languages shipped by the original utility; the 4.16.2445 payload differs
from 4.15.2396 only in the it-IT and nb-NO entries. Licence: **`GPL-3.0-or-later`**
(upstream project asset; its translations are contributed under the project's
terms). Reused only if A11 (reuse of the upstream `.loc` database) is
confirmed. Uncertainty: none for licensing
at audit level; distribution note — the `.loc` must ship complete with the
GPLv3 source offer, unmodified.

### `RCDATA_501` — the upstream console launcher (1 payload)

What: 2 KB PE32 console launcher/"hogger" that re-launches the original utility on
the console command line (parsed by `cregex_parse.c`). Licence:
**`GPL-3.0-or-later`** (the original utility's own code). Linux: not used;
the rewrite has a native `furus` CLI (S03). Keep only as behavioural
reference.

### `RCDATA_502` — `uefi-ntfs.img` (1 payload)

What: 1 MiB FAT12 image (`mkfs.fat`, with a pinned upstream volume label
kept byte-identical in the protected asset) holding the
`uefi-ntfs.efi` NTFS UEFI driver. Licence: **`GPL-3.0-or-later`** (the
UEFI:NTFS project, per decision A6; same author as the original utility).
Compatible. No
distribution problem: the whole FAT image ships as data under GPLv3. S20 wires
it into the `uefi-ntfs` bootloader mode as `Resource::UefiNtfsImage` (manifest
id 502), written verbatim at the ESP partition offset.

### Setup wrapper — RCDATA `503–504` (2 payloads)

What: Windows-only `setup.exe` wrapper (x64 503, ARM64 504) that bypasses
Windows 11 requirement checks during Windows To Go/unattended setup. Licence:
**`GPL-3.0-or-later`** (the original utility's own code, same as the rest of the program).
These are Windows PE assets **written as data to the target drive**; plan
constraint 4 (`PLAN.md` §2) forbids executing them on Linux. No licence issue.

### uefi-md5sum — RCDATA `601–607` (6 payloads)

What: the `uefi-md5sum` EFI checksum application in six architectures
(601 i386, 602 x86-64, 603 ARM Thumb-2, 604 ARM64, 606 RISC-V 64, 607
LoongArch 64; ID 605 is absent from the extraction). Used to verify installs
from the booted media. Licence: **`GPL-3.0-or-later`** (Pete Batard's
project). Compatible. Uncertainty: the licence id is taken from the public
uefi-md5sum project, not from the binary itself; confirm when the payloads are
copied into `assets/` in S01 and during the S23 rebuild. Note ID 5 (`605`) is
absent in the 4.15 resource tree — do not invent it.

### Microsoft UEFI DBX updates — RCDATA `701–704` (4 payloads)

What: four signed Microsoft UEFI DBX updates (`EFI_VARIABLE_AUTHENTICATION_2`
blobs signed by "Microsoft Corporation KEK 2K CA 2023"), one per
architecture: 701 i386 (PE machine 0x14c), 702 x86-64 (0x8664), 703 ARM
Thumb-2 (0x1c0), 704 ARM64 (0xaa64). The mapping is verified, no longer a
content-based inference: the decompiled 4.16 code (`FUN_140031290`,
`FUN_140044e80`) selects the resource as `700 + arch index`. Redistributed as
publicly published Secure Boot data, not as licensed work.
SPDX for the manifest: `NOASSERTION` (data, no asserted licence; not a
Microsoft program). The 4.16 payloads replaced the 4.15 ones in S40 slice
1/9; the earlier "KEK/DB certificate bundle" identification was wrong and
has been corrected.

## Compatibility conclusion

A `GPL-3.0-or-later` application (A1) may include **all** of the above:

* The original-utility-owned assets (icons, dialogs, VERSION, MANIFEST,
  glyphs 121–146, the `.loc` translation database, console launcher,
  uefi-ntfs.img, the setup wrapper 503/504) are the same licence as the
  rewrite itself — inclusion is trivially fine, with
  preserved attribution and the GPLv3 source offer.
* FreeDOS, Syslinux, GRUB4DOS and the transcribed ms-sys boot records are
  `GPL-2.0-or-later`. "or-later" allows redistribution under GPL-3.0, and the
  rewrite is GPLv3-or-later, so combined distribution is licence-clean.
* **wimlib (`LGPL-3.0-or-later`, decision A5) is linked** through an FFI
  boundary, not statically absorbed into a proprietary product — and the
  product would not be proprietary in any case (GPLv3, A1). LGPL-3.0's
  relink/metadata requirements are satisfied by shipping the library as a
  separate package or noting the static-link source offer along with the
  GPLv3 source.
* `ntfs-3g`/`mkntfs` (`GPL-2.0-or-later`, A4) is executed as an external
  system tool, not embedded.
* Microsoft DBX update blobs are publicly published Secure Boot data used
  by the analysis; no incompatible licence attaches to redistributing them.

**No asset with an incompatible licence was found in the 86 resources.** The
only non-code item is `NOASSERTION` DBX update data (701–704), which is not a
licence conflict but an attribution/identification task for S23.

## Open items tracked from this audit

1. Certificate bundle parsing (701–704): the DBX/architecture mapping is
   verified from the decompiled 4.16 code; parsing the blobs (as planned for
   **S23**, which ports `hash`/`hash-efi`) is still open.
2. uefi-md5sum licence id: confirm from the public project when copying
   assets in S01 and rebuilding in **S23**.
3. Trademark: the public name deliberately differs from the original Windows
   utility's (decision A2; working name `furus-linux`). Keep the original
   trademark out of the distributed product identity.
