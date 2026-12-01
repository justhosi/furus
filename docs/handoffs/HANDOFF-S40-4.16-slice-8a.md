# S40 4.16 slice 8/9 part a — filesystem and firmware magic probes — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Starting HEAD
was `1159efa` (slice 7/9 part c committed). This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without
explicit user permission. `cargo` lives in `~/.cargo/bin`; every gate
below was run with `export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 8/9 part a**.

## State

All five gates green at the working tree (re-run after the review
fix-up below):

```
cargo fmt --all -- --check                                  → exit 0 (clean)
cargo clippy --workspace --all-targets -- -D warnings       → exit 0 (Finished ... 8.76s)
cargo test -p furus-core fsprobe                            → 24 passed; 0 failed
cargo test --workspace                                      → 2347 passed; 0 failed (no FAILED line)
cargo xtask contract --check                                → "contract: all identifiers match the single source of truth"
```

## Scope as implemented

Two recognition halves, recognition only:

1. **`fsprobe::FsKind`** gained `Apfs`, `Erofs`, `F2fs`, `Cramfs`,
   `MdRaid`. Only `MdRaid` is refusable (joined
   `Lvm2`/`Btrfs`/`Xfs`/`Zfs` in `FsKind::refusable()`); the other
   four are erasable-data filesystems per the module's existing
   volume-manager-only policy. Exact offsets (all inside the
   pre-existing 64 KiB `Sample::prefix`, so **no read growth was
   needed** — the existing `WINDOW_MAIN` preads already reach
   `0x1004`):
   - Cramfs `0x28cd3d45` LE **or** BE at `0x0` only (a `0x200`
     "behind a preamble" placement was considered during review and
     dropped for lack of evidence — the decompile only compares
     offset 0 and the UAPI header defines no preamble), plus
     `"Compressed ROMFS"` (16 bytes) at superblock+16.
   - APFS `NXSB` at `0x20`.
   - EROFS `0xE0F5E1E2` LE at `0x400`.
   - F2FS `0xF2F52010` LE at `0x400`.
   - MD RAID `0xa92b4efc` LE at `0x0` (v1.1) and `0x1000` (v1.2) —
     same magic, both placements; the offset-0 magic `fc 4e 2b a9`
     is disjoint from every other offset-0 magic already probed
     (CramFS `45 3d cd 28`/`28 cd 3d 45`, XFS `58 46 53 42`), so the
     v1.1 slot reclassifies nothing. v1.0 (superblock at the end of
     the device) remains uncovered.
   The five run after LVM2 and before the `+64K`/`+128K` far windows
   in `probe()`; magics/windows are disjoint from the older families,
   so pre-S40 answers are byte-identical.

2. **`fsprobe::FwKind` + `probe_firmware`** — informational only,
   never read by any write path, never refusable. Four-byte tags at
   offset 0 (on-disk byte order): uImage `27 05 19 56`, FDT/FIT
   `d0 0d fe ed`, Android sparse `3a ff 26 ed`, `AVB0`, `QCDT`,
   Rockchip `RSCE`/`KRNL`/`PARM`/`RKFW`, Amlogic `@AML`, Allwinner
   `eGON`, MediaTek `88 16 88 58` and extension `88 16 89 58` (the
   extension bytes were mis-pinned `89 16 88 58` in the first draft
   and corrected; the two tags differ only in the third byte).
   Surfaced as `ImageReport.firmware: Option<FwKind>` (appended
   last, `skip_serializing_if = "Option::is_none"`), set only on the
   raw arm of `analyze` via one `read_exact_at` of ≤ `0x2000` bytes
   at offset 0 (window-clipped to the volume; one pread, no loops).
   Human `analyze` adds one `firmware: <tag>` line only when present
   (`output.rs::firmware_line`, both human arms of `cmd_analyze`).
   `analyze --json` is byte-identical whenever the field is `None`.

## Evidence per magic

- Everything except the CramFS signature field comes from the
  decompiled Rufus 4.16 magic table:
  `~/.gemini/antigravity/brain/dd40b066-6def-4edd-958c-610bfb8bf2bb/scratch/rufus-4.16/decompiled/functions/0x14000b810.c`
  (constants cross-checked against the summary in
  `~/.gemini/antigravity/brain/dd40b066-6def-4edd-958c-610bfb8bf2bb/rufus-4.16-vs-furus.md`).
- The CramFS `"Compressed ROMFS"` signature field (16 bytes at
  superblock+16) comes from the Linux UAPI header
  `/usr/include/linux/cramfs_fs.h`
  (`__u8 signature[16]; /* "Compressed ROMFS" */`).

## Deliberately omitted (present in Rufus 4.16's table, out of scope)

- Device Tree Overlay tag `0xd7b7ab1e` (on-disk `d7 b7 ab 1e`) — not
  in the slice's enumerated tag list.
- SquashFS (`0x73717368`, on-disk `hsqs`) — not in the enumerated list.
- The LUKS1 tag (`0x534b554c` — the little-endian read of ASCII
  `LUKS`, on-disk `4c 55 4b 53`) — the first draft wrongly glossed
  the constant as `LUSB`; review identified it as the LUKS1 header
  magic. It stays omitted, out of the slice's enumerated tag list.
  Consequence, stated plainly: a LUKS-encrypted volume is currently
  **neither recognised nor refused** — out of scope for this slice,
  and nothing in the report implies it is safe; it is simply not
  named, like any other unrecognised magic.
All five scope-listed vendors (Rockchip, Amlogic, Allwinner,
MediaTek, Qualcomm) were readable and are implemented in full.
Nothing was invented.

## Files changed (all unstaged)

- `crates/furus-core/src/fsprobe.rs` — constants, five `FsKind`
  variants + `as_str` + `refusable`, five probe fns, `u32_be` helper,
  `FwKind`/`probe_firmware` + tag constants, wiring in `probe()`,
  module doc; tests for every new kind (both endiannesses at offset 0
  for CramFS plus the dropped-`0x200` negative, both MD placements,
  decoys, truncated buffers), firmware tags, the MediaTek
  literal-bytes pin, `refusable` table (20 kinds), `as_str` pins.
- `crates/furus-core/src/report.rs` — `firmware` field (serde
  skipped, appended last), `raw_firmware_tag` +
  `FIRMWARE_PROBE_WINDOW = 0x2000`, raw-arm wiring, doc touches, the
  raw-uImage test (tag set, `kind: "raw"`, `Ok`, toml round-trip,
  blank volume leaves the key out) and the ISO-with-uImage-magic
  test (`kind: "iso"`, no `firmware` key).
- `crates/furus-cli/src/output.rs` — `firmware_line` helper.
- `crates/furus-cli/src/commands/mod.rs` — one-line human output in
  both arms + import.
- `crates/furus-cli/src/output/tests.rs` —
  `firmware_line_prints_only_when_present` + import.
- `crates/furus-core/src/lib.rs`, `crates/furus-core/src/safety.rs` —
  doc comments updated to "five kinds (... md_raid)" / rule 9 text.
- `TECHNICAL.md` — `### slice 8/9 part a: filesystem and firmware
  magic probes` appended (offsets, per-magic evidence, omissions,
  gates).

## Gotchas

- The two MediaTek tags differ **only in the third byte** (after the
  review fix of the extension constant); the test decoy therefore
  flips the **last** byte (`decoy[3] ^= 1`), which separates both
  tags from every other tag either way.
- CramFS images built with the reserved
  `CRAMFS_FLAG_WRONG_SIGNATURE` flag will *not* classify (the
  signature field is deliberately not `"Compressed ROMFS"` there) —
  a documented false negative, chosen over Rufus's bare-`u32` match.
  The `0x200` "behind a preamble" placement was reviewed and
  dropped for lack of evidence; a well-formed superblock there
  stays unrecognised (pinned by a test).
- The report's firmware probe runs only on the raw arm: an ISO/UDF
  image never carries the field even if adversarial bytes would
  match at offset 0 (pinned by the ISO-with-uImage-magic test).

## Review-fix-up note (still uncommitted)

Reviewer findings fixed in place, nothing re-committed: MediaTek
extension constant `0x58891688` → on-disk `88 16 89 58` (blocker,
pinned by literal-bytes test); FwKind doc's Android-sparse
endianness corrected (LE; only uImage and FDT are BE); CramFS
`0x200` offset dropped; `LUSB` → LUKS1 with the neither-recognised-
nor-refused note; MD RAID v1.1 probe added at offset 0 (v1.0 still
uncovered); ISO-with-uImage-magic test added in `report.rs`. Gates
re-run green after the fixes (see State, updated).

## Next steps

1. Reviewer audits this diff (structure + security), commits on
   `main`; nothing is pushed.
2. Slice 8/9 part b (whatever the parent session assigns next) starts
   from the new HEAD.
