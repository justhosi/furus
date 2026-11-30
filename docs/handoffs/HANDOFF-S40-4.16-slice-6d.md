# Handoff — S40 4.16, slice 6/9 part d: ISO and UDF bounds

Date: 2026-12-01. Repo: `/home/hosi/dev/REA-Rufus/furus`. Base: `bc6ccaac`
(`feat(s40): skip the image Syslinux stage so the installer owns it`).
Branch `main`. **Nothing committed, nothing pushed** (per slice rules:
reviewer signs off before any commit).

## Current state

Six bounds gaps found by an audit against Rufus are closed. All
production changes live in `crates/furus-core/src/{iso,udf}`:

1. `iso/reader.rs` — `read_dir_records` refuses a directory whose
   `data_len` exceeds `MAX_DIR_DATA_LEN` (`0xffff_f800`, Rufus's cap),
   naming the extent, length and cap.
2. `iso/rock.rs` — `assemble_target` refuses a symlink target whose
   first byte is `\`, `?` or `:`; `parse_nm_entry` refuses `NM` name
   bytes containing `\`, `:` or NUL. Refusals name the byte; no
   rewriting, no truncation.
3. `iso/reader.rs` — `rock_join_name` checked-adds each `NM` part and
   refuses past `MAX_ROCK_NAME_BYTES` (1024), naming the path, the cap
   and the joined length.
4. `iso/reader.rs` + `udf/reader.rs` — both `walk_dir`s refuse at
   `crate::report::MAX_ENTRIES` (200000) before pushing an entry,
   naming the cap and the path. The constant is imported, not
   duplicated. `TreeIndex::from_iso/from_udf` already mark refused
   walks `truncated`, so report behaviour is unchanged.
5. `iso/record.rs` — `parse_record` refuses `ident_len == 0`.
6. `iso/reader.rs` — the opened-file read window uses
   `pos.checked_add(take_usize)` instead of `pos + take_usize`; the
   slice bounds and error message reuse the computed `end`.

## The one decision made (user-approved via Telegram + question tool)

Audit item 5 also asked to refuse a **1-byte identifier other than
`0x00`/`0x01`**. That half was **refuted and dropped** with the user's
explicit choice (option 1): a 1-byte identifier is a valid
single-character name — ECMA-119 permits it, Rufus/libcdio treats it
as a plain name (only exact `0x00`/`0x01` map to `.`/`..`), and this
repo's own fixture carries `b"A"` with tests asserting the `/A`
listing and lookup. Refusing would break valid images and violate the
byte-identical contract. Evidence for the check that *was* kept:
Rufus's directory cap was verified in
`src/libcdio/iso9660/iso9660_fs.c::iso9660_directory_block_count`
(clone at `/tmp/opencode/rufus-src`, shallow). The refutation is
pinned by `iso::record::tests::one_byte_identifiers_are_plain_names`.

## Tests added (all passing)

- `iso::reader::tests::oversized_directory_length_refused`
- `iso::reader::tests::rock_nm_join_past_the_cap_refuses` (both the
  1250-byte refusal and the 500-byte legal join; parts travel through
  a `CE` area because a record's own 255-byte system-use tail cannot
  hold them — same channel the hostile case uses)
- `iso::reader::tests::walk_past_the_entry_cap_refuses` (real ~7 MiB
  fixture: flat root, 200100 children with alternating 1-byte
  identifiers `0x02`/`0x03`, 60 records/sector after `.`/`..`)
- `iso::rock::tests::sl_target_starting_with_a_separator_refused`
- `iso::rock::tests::nm_name_with_an_illegal_byte_refused`
- `iso::record::tests::zero_length_identifier_refused`
- `iso::record::tests::one_byte_identifiers_are_plain_names`
- `udf::reader::tests::walk_past_the_entry_cap_refuses` — **counter
  helper tested directly** (pre-filled `out` vector), because a
  >200000-entry UDF fixture is not buildable: 200000 FIDs at ~40 bytes
  each need ~8 MiB of directory data, past the existing
  `MAX_DIR_BYTES = 8 MiB` cap. Stated in TECHNICAL.md too.

Pre-run fixture sweep: grepped all existing NM/SL fixture names for
`\`, `:` and NUL — none carry them, so the new refusals break nothing
(verified again by the full green run).

## Gate results (exact tails)

All run with `export PATH="$HOME/.cargo/bin:$PATH"`:

- `cargo fmt --all -- --check` → clean (no output, exit 0).
- `cargo clippy --workspace --all-targets -- -D warnings` →
  `Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 12.68s`.
- `cargo test -p furus-core iso` (lib filter) →
  `test result: ok. 170 passed; 0 failed; 0 ignored; 0 measured; 1381 filtered out`.
- `cargo test -p furus-core udf` (lib filter) →
  `test result: ok. 140 passed; 0 failed; 0 ignored; 0 measured; 1411 filtered out`.
- `cargo test --workspace` → `passed=2301 failed=0` (0 `FAILED` lines).
- `cargo xtask assets --check` →
  `assets: 86 entries, 86 files verified`.

## Remaining / next steps

1. This slice awaits the `reviewer` subagent pass (structure +
   security), then the parent session's next slice command. Per
   working rules nothing is committed until review passes and no push
   happens without explicit permission.
2. Changed files for the reviewer: `crates/furus-core/src/iso/reader.rs`,
   `iso/rock.rs`, `iso/record.rs`, `udf/reader.rs` (production);
   test additions live in the same files' `mod tests`; docs in
   `TECHNICAL.md` (new `### slice 6/9 part d: ISO and UDF bounds`
   section at the end) and this handoff.
3. Gotchas for a fresh context: `MAX_ROCK_NAME_BYTES` (1024) and
   `MAX_DIR_DATA_LEN` (`0xffff_f800`) are module-private consts in
   `iso/reader.rs`; the NM-join test needs the `CE` channel (a single
   record cannot carry >211 bytes of system use); the ISO walk-cap
   fixture depends on adjacent same-identifier records grouping into
   one run, hence the alternating identifiers.
