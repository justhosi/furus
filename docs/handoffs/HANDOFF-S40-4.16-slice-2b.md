# HANDOFF — S40 4.16, slice 2/9 part b (GUI Windows edition selector)

**Status: committed** in the same commit that adds this file
(`feat(s40): choose the Windows edition in the GUI (Rufus 4.16 slice 2/9)`), branch
`main`, base `da4ea9c` (slice 2/9 part a). Local only — nothing pushed, nothing tagged.

Part a shipped the ingestion side (`Options.wim_image_index`, `set_wim_image_index`, the
`--win-image-index` CLI flag, the helper mirror, the executor reading the plan field) but
left `planner::build` hard-coding `wim_image_index: None` and no GUI entry point. This part
closes both: the planner takes the index from its own `Options`, and the GUI form offers
the editions of the analysed image.

## What changed and why

- `crates/furus-core/src/planner/mod.rs`
  - `Options.wim_image_index: Option<u32>` — the planner's front-end options grew the field
    so every front end (CLI, GUI, future ones) reaches the edition index through `build`
    instead of each one re-sealing a finished plan.
  - `build` now assigns `wim_image_index: options.wim_image_index` into the plan, then:
    `Some(i)` → `set_wim_image_index(&mut plan, i)?` **instead of** its own `plan.confirm()`
    call; `None` → the unchanged pre-S40 `plan.confirm()` line. One validation/reseal path
    for the index, the same function a front end uses on an already-built plan, so the
    "Windows plan, index >= 1" rules and the confirm re-hash cannot drift apart between
    `build` and the post-hoc helper. `None` keeps the byte-identical pre-S40 hash (the
    proto field is `skip_serializing_if = "Option::is_none"`, `PLAN_VERSION` stays 6).
  - New test `build_carries_the_wim_index_through_the_shared_reseal`: a `windows` plan
    seals with the index and `plan.confirm == plan.confirm()`; the same request on a
    non-Windows plan is refused (`PlanError::Usage`, exact message), never dropped.
- `crates/furus-cli/src/main.rs` — struct-literal update (`wim_image_index: None`) plus a
  comment saying the CLI still applies `--win-image-index` after `build`. Mandatory compile
  fix for the new field, no behaviour change; the file is outside the slice's nominal list
  for that reason only.
- `crates/furus-gui/src/state.rs`
  - `GuiState.wim_image_index: Option<u32>` (public, like the other form fields; written
    only through `select_wim_image`).
  - `wim_image_labels()` — `"<index>: <display-name or NAME>"` (bare index when neither
    name exists), in report order, from `report.wim_images` only.
  - `wim_selection_visible()` — Windows To Go option selected **and** the image option is
    live (`image.is_windows`) **and** the report publishes at least one edition. That set is
    exactly the set where `effective_bootloader` returns `BootloaderOpt::Windows`, so a
    visible picker can never describe a plan that will not take the index.
  - `wim_edition_current()` — the selected entry's label, `""` when nothing is selected;
    resolved by `index` lookup in the current report, so it cannot print a label the plan
    would not carry.
  - `select_wim_image(label)` — maps the combo label back to the **report entry's** index;
    unknown labels return `false` and change nothing.
  - `build_plan_inner` passes `Some(index)` only when `effective_bootloader(...) ==
    BootloaderOpt::Windows` **and** the index is still present in `report.wim_images`;
    every other case is `None` (old serialization and hash).
- `crates/furus-gui/ui/main.slint` — `wim-edition-visible/-model/-current` properties,
  `wim-edition-selected(string)` callback, and a labelled `ComboBox` row directly after the
  image-option row: `visible: root.wim-edition-visible`, `enabled: root.form-enabled`, label
  width 110px like its neighbours, no colours of its own, no new modal.
- `crates/furus-gui/src/main.rs` — `render` marshals model/visibility/current;
  `on_wim_edition_selected` calls `state.select_wim_image` (dropping `note`, like the other
  option callbacks) and re-renders.

## Label → index mapping decision

The combo model is a list of strings but the plan needs an integer, so the state keeps a
single function, `wim_edition_labels`, that produces `(index, label)` pairs, and both the
model and `select_wim_image` go through it:

- The label is built **from** the report entry (`format!("{}: {name}", edition.index)`), and
  the index returned to the plan comes from the same tuple, never from parsing the label
  text. A spoofed or duplicated display name therefore cannot select a different index.
- Because the label is prefixed with the index, two entries with the same display name still
  produce distinct labels; selecting either maps to its own index. (Duplicate `INDEX`
  attributes inside one crafted WIM would repeat a label, but both resolve to the same
  index, so no mis-mapping is possible — the ambiguity is in the corrupt image, not here.)
- The picker shows no selection until the user chooses (the combo's `current-value` is
  empty). That is deliberate: `None` means "the WIM's boot index", which is the documented
  pre-S40 plan and the hash the contract pins.
- A (crafted) WIM whose metadata declares `INDEX="0"` would still be listed; selecting it
  makes `build` fail closed with `image indices start at 1` and START disabled. Such an
  image is unplannable with or without a selection, so this is an accepted cosmetic edge
  (nit noted at review), not a wrong-write path.

## Staleness / reset rules

- `begin_image_analysis` clears the selection with the rest of the form (`image = None`),
  so no plan can be built against stale facts while analysis runs.
- `apply_image_metadata` clears it again when the fresh report lands: the edition list comes
  from that report, so a retained index could only describe a different image.
- Those are the only two places `self.image` is (re)assigned to a new image, so
  `wim_edition_current` can never pair an old index with a new report — the two are always
  written together.
- Switching the image option away from Windows To Go hides the picker and sends `None`; the
  remembered index is kept in the state so switching back restores the user's choice. The
  row is hidden in that state, so no "shows 2: Pro, plan has no index" mismatch is visible.

## Gates (run at review time on the committed tree, base `da4ea9c`)

- `cargo fmt --all -- --check` → exit 0, no diff.
- `cargo check -p furus-gui` (Slint compiles) → `Finished dev profile`, exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings` → exit 0, no warnings.
- `cargo test -p furus-gui` → exit 0: lib `127 passed`, `helper_wire` `24 passed`,
  a `1 passed` integration binary, `render_smoke` `7 passed`, doc-tests `0`.
- `cargo test -p furus-core --lib planner` → `23 passed; 0 failed; 1428 filtered out`.
- `cargo test --workspace` → exit 0, every suite `ok` (furus-core lib
  `1445 passed; 0 failed; 6 ignored`).
- `cargo xtask contract --check` → `contract: all identifiers match the single source of
  truth`, exit 0.
- `cargo xtask assets --check` → `assets: 86 entries, 86 files verified`, exit 0.

The four new GUI tests (`--lib wim`): `wim_edition_selection_records_the_index_and_reseals_the_confirm`,
`unselected_wim_edition_keeps_the_plan_field_absent`, `out_of_range_wim_edition_falls_back_to_none`,
`a_fresh_image_analysis_clears_the_wim_edition_selection` — all green.

## Verified by reading, not just by green tests

- `PLAN_VERSION` is still `6` and `furus-proto` is untouched by this slice; the
  "no selection keeps the field off the wire" claim is asserted by
  `furus_proto::options::wim_image_index_absent_keeps_the_pre_s40_bytes` (part a) and by the
  new GUI test.
- No `.unwrap()`/`.expect()` added in production code — every `expect(` in the diff is
  inside `#[cfg(test)]`.
- No new crates; no `Cargo.toml`/`Cargo.lock` change.
- The executor honours the field: `pipeline/mod.rs:170` passes `plan.options.wim_image_index`
  into the Windows bootloader, which resolves it through `resolve_image_index` (refuses 0 and
  out-of-range), so the value the GUI sets is the value that is applied.
- `git diff --stat` touched only planner, GUI state/main/Slint, and the CLI struct literal.

## Accepted gaps

- No render smoke test for the new row; the `visible = false` default keeps the
  no-edition case covered and the row reuses the neighbouring `ComboBox` pattern.
- The caption `"Windows edition"` is a literal in the `.slint`, like the file's existing
  "Language", "CHECKSUM" and WUE-modal text, not a `caption-*` property from the i18n
  bridge. The shipped catalog has `MSG_137 "Edition"`, so a future slice can translate it.
- No GUI-level end-to-end test that the built plan reaches the helper with the index: the
  helper re-validates the same rules (`furus-helper/src/validate.rs:784`) and the CLI path
  is covered by part a.

## Next steps

1. Slice 3/9 per `docs/S40.md`.
2. Optional: `caption-windows-edition` + `("MSG_137", "Edition")` in `i18n_bridge.rs` so the
   row translates with the rest of the form.
3. Optional: filter `index == 0` in `wim_edition_labels` so the picker lists only
   plannable editions.
