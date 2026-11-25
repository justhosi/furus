# S40 slice 5/12 — `ri` index lists, `lh` hash and case-insensitive names — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. `HEAD` is
`4feda95` (slice 4/12); slices 1–4 are committed. This slice is
**implemented and gate-verified but NOT committed** — the reviewer
audits and commits it. Nothing may be pushed or tagged without explicit
user permission. `cargo` lives in `~/.cargo/bin`; every command below
was prefixed with `export PATH="$HOME/.cargo/bin:$PATH"`. The untracked
`build/` directory is the user's and was never staged or touched.

Tag for this work: **Slice 5/12**. Next up: **Slice 6/12** — Windows
path hardening (see the last section). Wait for the main session's
diagnosis; do not start it here.

## Root cause

Three independent defects in `crates/furus-core/src/windows/regf.rs`,
the registry-hive reader/writer behind the BCD editor:

1. **`ri` index lists were read as key lists.** regf stores the subkeys
   of a key with many children in an `ri` cell whose entries point at
   *other subkey-list cells* (`lf`/`lh`/`li`/`ri`), not at `nk` cells.
   `list_child` read the list head of the top cell and required every
   entry's tag to be `nk`, so a key whose subkeys Windows indexed in a
   multi-level tree was refused with `points at a non-key cell`. The
   bundled 101-entry BCD template is small enough to always be a single
   flat list, so no existing test or fixture exposed it.
2. **`lh` lists were written with the `lf` hash.** `write_subkey_list`
   computed one value (`lf_hash`, the first four stored name bytes as a
   little-endian `u32`) and stamped it into both `lf` and `lh` cells.
   `lh`'s documented convention is
   `hash = hash * 37 + upper(unit)` over the whole name, and Windows
   filters `lh` lookups by it. Every rewrite of an `lh`-tagged list
   therefore wrote hashes Windows would never match.
3. **Names were compared and sorted case-sensitively.** The registry is
   case-insensitive; `name_matches` compared raw bytes and `list_insert`
   sorted with `Vec<u8>` byte order. `find_child(parent, b"description")`
   missed a stored `Description`, and each rewrite reordered sibling
   lists in an order Windows does not produce.

## What changed, file by file

- **`crates/furus-core/src/windows/regf.rs`**
  - New `upper_unit` (ASCII-only `a`..=`z` fold), `name_unit` (index a
    code unit out of a latin-1 or UTF-16LE stored name) and
    `name_cmp(a, a_latin1, b, b_latin1) -> Ordering`: allocation-free,
    encoding-independent, case-insensitive.
  - `name_matches` keeps its exact signature and is now
    `name_cmp(stored, latin1, want, true).is_eq()`; the old explicit
    length check and UTF-16 widening are subsumed by unit-wise
    comparison (different lengths can never compare equal).
  - New `pub(crate) fn lh_hash(name: &[u8], latin1: bool) -> u32`:
    `hash = hash.wrapping_mul(37).wrapping_add(upper(unit))` over the
    whole name. `lf_hash` is untouched byte for byte.
  - New constants `LIST_MAX_DEPTH = 16` and `LIST_MAX_LEAVES = 1 << 20`
    with the rationale in their doc comments.
  - New `SubkeyList { leaves, cells }` and `subkey_list` /
    `walk_subkey_list`: flatten a list through `ri` index cells into
    leaf `nk` offsets in list order, recording every list cell visited.
    `ri` entries must point at `lf`/`lh`/`li`/`ri`; non-index entries
    must point at `nk`. Cycles (a list cell reached twice), depth past
    `LIST_MAX_DEPTH` and more than `LIST_MAX_LEAVES` leaves are all
    `CoreError::invalid`.
  - New `pub(crate) fn list_leaves(&self, list) -> Result<Vec<usize>>`.
  - `first_child` and `find_child` now flatten and compare the leaf
    count against `nk_u32(parent, 0x14, "subkey count")`; the old
    `list_head` count check is gone because for an `ri` root that count
    is the number of sub-lists, not subkeys. `first_child` returns the
    first flattened leaf; `find_child` iterates flattened leaves with
    the now case-insensitive `name_matches`.
  - `list_child` is `ri`-aware but is now `#[cfg(test)]`: production
    callers were the only non-test users and they enumerate
    `list_leaves` instead.
  - New `SubkeyEntry { name, latin1, offset }`, `subkey_entries` (leaves
    → entries plus the visited list cells) and `sort_entries`
    (`name_cmp`, then raw bytes, encoding flag and child offset as
    deterministic tiebreaks).
  - `list_insert`: reads through `subkey_entries`, validates the leaf
    count, keeps the existing tag (`ri` becomes `lf`), appends the new
    entry, sorts with `sort_entries`, then either grows a flat list in
    place via the unchanged `try_grow_subkey_list` or allocates a fresh
    list, repoints the parent and frees every replaced list cell (so a
    converted `ri` tree leaves no orphaned index cells).
  - `remove_child`: reads through `subkey_entries`, removes the entry
    whose `offset` is the `find_child` result, keeps the tag (`ri`
    becomes `lf`), and either rewrites a flat list in place with its
    slack zeroed, or — for an `ri` root — allocates the flat
    replacement, repoints the parent, then frees all index cells; the
    last leaf releases the list and stores `NONE`. A missing name still
    returns `Ok(false)` before any write.
  - `write_subkey_list` takes `&[SubkeyEntry]` and recomputes each hash
    from the entry's stored name with the tag's own convention
    (`lf_hash` for `lf`, `lh_hash` for `lh`), so a list can never mix
    the two. Layout, count width and `hashed` detection are unchanged.
  - Eight new tests plus helpers `alloc_list`, `alloc_index`,
    `set_index_entry`, `make_two_level_ri`, `reference_lh`,
    `allocated_tags`, `ordered_names`, `widen_name` (all synthetic,
    built on `two_bin_hive`).
- **`crates/furus-core/src/windows/bcd.rs`**
  - `element_ids` enumerates `hive.list_leaves(list)` instead of
    `list_head` + `list_child`, so an `ri`-indexed `Elements` key
    enumerates in full. Behaviour for a flat list is identical.
  - `find_template_object` cross-checks `leaves.len()` against `nsub`
    and then iterates `leaves`; every failure path is still `Ok(None)`
    (the guarded best-effort scan), so `objects_count_mismatch_refuses_promptly`
    is unaffected.
  - `assert_tiling` is tag-aware: `lf` entries must carry `lf_hash`,
    `lh` entries `lh_hash`. The `latin1` assertion and the byte-exact
    `lf` coverage of the 101 template entries are unchanged.
- **`TECHNICAL.md`** — new `### Slice 5/12` section: the three root
  causes, flatten-on-read/write and why replaced index cells are freed,
  both hash conventions and why `lf` must stay byte-exact, the shared
  comparator, the hostile-hive bounds, and the honest limits.
- **`docs/handoffs/HANDOFF.md`** — §0 now records slice 5/12 as current,
  slices 1–4 as previous, and slice 6/12 as next.
- **`docs/handoffs/HANDOFF-S40-slice-5.md`** (this file) — the record.

## Design decisions / gotchas

- **`lf_hash` is frozen.** All 101 entries of the bundled BCD template
  are first-four-bytes words and `bcd.rs`'s tiling assertion pins them.
  `lh` is a *second* convention selected per list tag, never a
  replacement; `write_subkey_list` derives the hash from the tag it is
  writing, not from what the list held before.
- **One comparator, two users.** Lookup (`find_child`) and ordering
  (`sort_entries`) call the same `name_cmp`, so a rewritten list is
  ordered exactly as a search expects. `order == search` is the
  invariant; two separate implementations could drift.
- **ASCII-only folding, documented.** A one-code-unit ASCII fold keeps
  the comparator allocation-free and the ordering a total order, and
  every name furus writes is ASCII. A Unicode fold cannot always be
  single-unit (`ß` → `SS`), and Windows' own upcase table is
  unavailable here. The consequence — non-ASCII names are
  case-sensitive to furus and may hash differently from Windows — is in
  the code docs and in `TECHNICAL.md`.
- **The count check moved to the leaves.** For an `ri` root the list
  head counts sub-lists; comparing that to `nk`'s subkey count would
  reject every valid `ri` hive. `first_child`, `find_child`,
  `list_insert` and `remove_child` all compare `leaves.len()` (or
  `entries.len()`) against `nk_u32(parent, 0x14)` instead, so a forged
  count is still refused.
- **`list_child` demoted to `#[cfg(test)]`.** Its two production
  callers (`bcd::element_ids`, `bcd::find_template_object`) moved to
  `list_leaves` to keep full `ri` enumeration with one validation pass;
  leaving an `ri`-aware index accessor with no production caller would
  have been dead code under `-D warnings`.
- **`ri` is rewritten as `lf`, not preserved.** regf accepts any of the
  four tags for a parent's list, and a flat list needs no index cells.
  Preserving `ri` would mean reconstructing a tree and recomputing its
  sub-list offsets for a handful of entries; converting is simpler,
  correct, and shrink-safe. The old cells are freed, not orphaned.
- **`lk` is refused.** It is a legal regf tag but describes a different
  layout; treating it as a non-list cell fails closed with a clear
  message rather than guessing.
- **The removal test is honest about stored names.** `add_child_key`
  writes the literal name it is handed, so removing `Delta` and
  re-adding `delta` legitimately stores `delta` and sorts it where
  `Delta` was. The test asserts exactly that and then proves
  `find_child(root, b"DELTA")` still reaches it.

## Verification — exact gate results

All from the repo root on top of committed slices 1–4 (`4feda95`):

1. `cargo fmt --all -- --check` → **exit 0**, no output. The initial
   check reported 9 rustfmt diffs in `regf.rs` (multi-line `match`,
   `if`/`else` tag selection, two long fixture lines); `cargo fmt --all`
   was applied and only `regf.rs`/`bcd.rs`/`TECHNICAL.md` are touched.
2. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings. Last line: `Finished \`dev\` profile [unoptimized +
   debuginfo] target(s) in 16.23s`.
3. `cargo test --workspace` → **exit 0**, 30 result lines, **2058
   passed / 0 failed / 29 ignored** (slice-4 floor: 2050 passed; +8 new
   tests, no new ignores). The eight new tests:
   - `windows::regf::tests::ri_index_lists_are_followed_when_looking_up_keys`
   - `windows::regf::tests::ri_cycles_and_excess_depth_are_refused`
   - `windows::regf::tests::lh_hash_follows_the_documented_multiply_by_37_convention`
   - `windows::regf::tests::lh_tagged_lists_store_the_multiply_by_37_hash`
   - `windows::regf::tests::key_lookup_ignores_ascii_case_in_both_encodings`
   - `windows::regf::tests::list_insert_orders_names_case_insensitively`
   - `windows::regf::tests::remove_child_flattens_an_ri_root_and_spares_other_leaves`
   - `windows::regf::tests::remove_child_refuses_a_list_that_repeats_a_leaf`
   Targeted run: `cargo test -p furus-core --lib windows::` →
   147 passed / 0 failed / 5 ignored (pre-existing ignores).
4. `git diff --check` → **exit 0**, no output.

`git status --short` showed the four intended modified files
(`TECHNICAL.md`, `bcd.rs`, `regf.rs`, `docs/handoffs/HANDOFF.md`) plus
this new handoff, plus the pre-existing untracked, user-owned `build/`
directory. No commit, push or tag was performed.

## Acceptance criteria — for the reviewer

- [x] Two-level `ri` (root `ri` → nested `ri` → `lf` leaves) is found
      by `first_child`, `find_child` and index-addressed enumeration;
      a missing name stays `None`.
- [x] Cycles and nesting past `LIST_MAX_DEPTH` are refused with
      `CoreError::InvalidInput` — no panic, no hang, hive still parses.
- [x] `lh_hash` matches an independent multiply-by-37 reference loop for
      latin-1 and UTF-16LE names; an `lh`-tagged list written by
      `list_insert` stores exactly those values and never `lf` words.
- [x] Case-only queries match in both encodings (latin-1 and widened
      UTF-16LE children); a truncation is still a miss.
- [x] `list_insert` orders siblings by the case-insensitive comparator,
      not raw byte order, and survives a case-insensitive removal.
- [x] `remove_child` on an `ri` root removes only the named leaf, leaves
      the rest, releases all index cells, and returns `Ok(false)` with a
      byte-identical hive when the name is missing.
- [x] `lf_hash` unchanged; the BCD template's 101 `lf` entries still
      verify; `objects_count_mismatch_refuses_promptly` still passes.
- [x] `TECHNICAL.md` and both handoff documents updated; all four gates
      green.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 6/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- **All `ri`/`lh` coverage is synthetic.** No Windows-produced hive
  containing either was available, so the fixture shapes were built by
  hand in the test module. The `lh` hash is validated against an
  independent reference implementation, not a captured Windows value;
  the `ri` layout follows the documented cell structure but was never
  cross-checked against a real multi-level hive from Windows.
- **Non-ASCII case folding is ASCII-only.** `É`/`é` stay distinct names
  and a non-ASCII `lh` hash may differ from Windows'. Acceptable because
  every name furus writes is ASCII and hashes are never used to find a
  key here, but it is a real divergence for a hive with non-ASCII
  sibling names.
- **`first_child` is now strict about `leaves.len() == nsub`.** Any
  fixture that under-counts becomes an error instead of silently
  returning a short list. `to_go.rs`'s `ensure_child` calls
  `find_child` first, so its behaviour is unchanged; the stricter
  failure is fail-closed and intended.
- **`ri` → `lf` conversion changes the written shape.** A hive that
  arrived with an `ri` root leaves with a flat `lf` root after any edit.
  regf accepts both and Windows rebuilds its own index on demand, but
  the byte image no longer mirrors the input's list shape.
- **Freeing replaced cells changes free-cell topology.** The converted
  `ri` cells become free granules that `try_grow_subkey_list` may
  absorb later; `check_bins` still tiles (asserted in the removal
  test), but a reviewer comparing cell maps before/after will see the
  difference.
- **`lk` is rejected rather than understood.** A hive using `lk` for a
  parent's list is refused, not read. No caller needs it and the
  task scope did not include it, but it is a legal tag.

## Next slice (6/12) — Windows path hardening

Do **not** start without the main session's diagnosis and a single
command handoff. Planned scope:

- ancestor symlink validation on the Windows install path,
- FAT32 WIM split when `install.wim >= 4 GiB`,
- propagate the Windows architecture instead of hardcoding `amd64`,
- case-insensitive matching of `EFI/BOOT`,
- reserved device names in `wue::validate_username`.
