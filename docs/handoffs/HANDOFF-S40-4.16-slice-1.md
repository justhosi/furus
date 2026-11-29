# S40 (Rufus 4.16 parity) slice 1/9 — embedded asset refresh to 4.16.2445

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Base HEAD
`d927454` (`fix(s40): make GUI IPC cancellable and fix GUI facts and
reaping (slice 12/12)`). This file is the handoff for the **9-slice
Rufus 4.16.2445 parity plan**, not the older 12-slice audit plan whose
handoff is `HANDOFF-S40-slice-1.md` (do not confuse or overwrite it).

`cargo` lives in `~/.cargo/bin`; every command in this project is
prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`.

Status: **implemented, reviewed, all gates green, committed** in the
same commit that adds this file (`feat(s40): refresh embedded assets for
Rufus 4.16.2445 (Rufus 4.16 slice 1/9)`). It is local only — nothing was
pushed or tagged.

## What changed (13 modified files)

- `assets/resources/` — 8 of 86 payloads replaced byte-for-byte with the
  4.16.2445 extraction. A full-tree `diff -rq` against the read-only
  reference (`~/.gemini/.../scratch/rufus-4.16/resources/`) shows all
  86 files identical; the other 78 are unchanged from 4.15.2396.
  Old → new size (new SHA-256):
  - `RCDATA_451.bin` 42742 → 43239, `5f3ec6f568fc…f13882` — GRUB `core.img`
  - `RCDATA_500.bin` 1357987 → 1358485, `a040a6ab6de3…7da4adb` — `rufus.loc`
  - `RCDATA_701.bin` 5477 → 5559, `a5157d1af1d1…7e5b4` — DBX i386
  - `RCDATA_702.bin` 24053 → 17256, `524c796ade42…3ecd1` — DBX x86-64
  - `RCDATA_703.bin` 8645 → 4071, `a8e538f81ff9…fb6e` — DBX ARM Thumb-2
  - `RCDATA_704.bin` 4613 → 4344, `a9469ad3f349…ad57` — DBX ARM64
  - `DIALOG_101.bin` 2286 → 2286, `2ea54522f480…c06c` — title string only
  - `VERSION_1.bin` 892 → 892, `e3518cb5924b…5a29` — version string only
- `assets/manifest.json` — `bytes`/`sha256` updated for exactly those 8;
  `name`/`notes` corrected; ordering and `meta.resource_count: 86`
  untouched (verified structurally against `git show HEAD:`: id/type/file
  order identical, only those 8 entries differ in bytes/sha).
- `crates/furus-core/src/boot/mod.rs` — `Grub2CoreImg` re-pinned
  (43239 / `5f3ec6f5…`); **12 new `Resource` variants**; `ALL` grown
  7 → 19; both exhaustive tests assert 19 file names and 19 ids. All 19
  size/sha/id/file values cross-check exactly against `manifest.json`.
- `assets/README.md`, `LICENSES.md`, `TECHNICAL.md` — moved to the 4.16
  baseline (see review blockers about the GRUB-version attribution).

## Why

Rufus shipped 4.16.2445 while `assets/` was pinned to 4.15.2396. Loading
4.15 bytes into a 4.16 target would install stale GRUB/DBX/loc payloads.
Equally important, later slices must consume the setup wrappers,
uefi-md5sum EFI applications and DBX updates; pinning them now as
`Resource` variants means **any later load goes through `boot::load` /
`load_from`, which refuse a file whose size or SHA-256 does not match the
manifest**. There is no path that hands a slice unverified bytes: a new
payload requires a new variant, which `Resource::ALL` plus the exhaustive
name/id tests force into lockstep with `assets/manifest.json`.

## DBX architecture mapping (verified evidence)

The four 701–704 payloads were previously catalogued as content-inferred
"Microsoft UEFI KEK/DB certificate bundles". The decompiled 4.16 code
settles role and per-file architecture: `FUN_140031290` and
`FUN_140044e80` select the resource as **`700 + arch index`** over PE
machine values `{0x14c, 0x8664, 0x1c0, 0xaa64}`:

| Resource id | Arch index | PE machine | Architecture |
|---|---|---|---|
| 701 | 1 | 0x14c | i386 |
| 702 | 2 | 0x8664 | x86-64 |
| 703 | 3 | 0x1c0 | ARM Thumb-2 |
| 704 | 4 | 0xaa64 | ARM64 |

All four are `EFI_VARIABLE_AUTHENTICATION_2` DBX updates; the signer
string `Microsoft Corporation KEK 2K CA 2023` is present verbatim in
each blob (confirmed with `strings`), so the signer claim is verified
from payload bytes, not inferred. The manifest names/notes,
`LICENSES.md` and the new `Resource::Dbx*` variants all carry this
mapping; the old "KEK/DB certificate bundle" wording was wrong and is
removed.

## Verification (run on this tree)

- `cargo fmt --all -- --check` → exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` → exit 0.
- `cargo test --workspace` → exit 0 (30 result lines, 0 failed; core lib
  `boot::*` five anti-drift tests pass, including
  `every_resource_loads_with_pinned_size_and_digest`,
  `file_names_are_exactly_the_nineteen_pinned_names`,
  `resource_ids_are_the_nineteen_manifest_ids`).
- `cargo xtask assets --check` → `assets: 86 entries, 86 files verified`,
  exit 0.
- `cargo xtask contract --check` → **could not be run**: `contract` is
  not dispatched by `xtask/src/main.rs` (see residual risk). Not a
  failure of this slice's data.
- `git diff --check` reports trailing whitespace only inside
  `RCDATA_500.bin` — those are verbatim CRLF bytes of the upstream `.loc`
  text payload and must not be altered (the file is byte-identical to
  the reference).

## Documentation honesty — resolved in review

The first review pass blocked on `LICENSES.md` stating "the payload is
GRUB 2.16" as if read from the file (the 451 blob is LZMA-compressed and
`strings` finds no version) and on a severed sentence
(`"...slice 1/9). the original utility..."`). `coder` fixed both, and the
same provenance is now on all four attribution sites, and the earlier
release-only wording is gone from the tree:

- `LICENSES.md` — "GRUB 2.16 per the S40 4.16-parity decompiled analysis
  — the blob is LZMA-compressed, so no version string is readable from
  the file itself (43239 bytes, re-pinned in S40 slice 1/9)." Sentence
  repaired to "The original utility downloads the real GRUB4DOS loader".
  Licence facts and the 43239 byte count unchanged.
- `TECHNICAL.md` — slice-1 table row carries "(per the S40 4.16
  decompiled analysis; blob is LZMA-compressed, no readable version)".
- `crates/furus-core/src/boot/mod.rs` — module doc and the
  `Grub2CoreImg` variant doc both carry the same attribution.

The pass was documentation-only: the 8 payload SHA-256 values, the
manifest (86 entries, order/ids identical to `HEAD`, zero size/sha
mismatches), and the `boot/mod.rs` functional diff are unchanged from
the first review pass.

## Gotchas / residual risk

- **`cargo xtask contract` is dead code (pre-existing).** `xtask/src/main.rs`
  declares `mod contract;` but has no `"contract" =>` dispatch arm, while
  `xtask/src/contract.rs` defines `pub(crate) fn cmd_contract`. The task
  therefore does not exist at runtime and has never run. Introduced in
  `127bbc0`, unrelated to this slice; worth its own slice to wire it up
  or delete it.
- `git diff --check` cannot be clean while `RCDATA_500.bin` embeds CRLF
  upstream text; that is expected and must not be "fixed" in the payload.
- `cargo xtask ci` / `cargo xtask qa` are intentionally NOT run here —
  they belong to the final 9-slice acceptance gate.
- The report assumed the 4.16 reference extraction is authoritative and
  read-only; nothing under it was modified (verified by full-tree diff).

## Gates after the docs pass

`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
-- -D warnings` and `cargo xtask assets --check` were re-run (all exit 0).
The full `cargo test --workspace` was not re-run because this pass
touched comments only — no code, payload or manifest bytes changed; the
suite was green on the pre-docs tree.

## Next steps

1. Slice 2/9 of the 4.16 parity plan may begin.
2. Later slices must load payloads only via `boot::load` / `load_from`
   so unverified bytes are impossible; adding a payload means adding a
   `Resource` variant (forced into lockstep with the manifest by
   `Resource::ALL` and the exhaustive name/id tests).
3. Wire up or delete the dead `xtask contract` task (residual risk
   below) in its own slice.

Nothing was pushed or tagged. Do not push, tag, or invoke the publisher
without explicit user permission.
