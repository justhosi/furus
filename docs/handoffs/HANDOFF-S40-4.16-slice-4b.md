# Handoff — S40 (Rufus 4.16 parity) slice 4/9, part b: surfacing the audit

**Status:** built on top of the slice-4a commit (`6284ae9`). Not committed,
nothing pushed or tagged, per slice instructions.

## What landed

### `crates/furus-cli/src/output.rs`

- **`report_summary`** — new final comma-joined entry, only when the vec is
  non-empty: `secure boot: N warning(s)` (singular `1 warning`), placed
  after the `boot <mode>` entry. Same wording style as the existing parts.
- **`secure_boot_lines`** (new pure helper) — one
  `secure boot:  <path>: <detail>` line per finding in report order (two
  spaces after the label, matching the device `warning:` loop), capped at
  the first ten findings plus a trailing `secure boot:  ... and N more`
  line. Empty for an audited-clean image.

### `crates/furus-cli/src/commands/mod.rs` (`cmd_analyze`)

- Both human branches (image-only and `--device`) print the
  `secure_boot_lines` output immediately after the existing `report:` line.
- `--json` untouched: the report struct already serialises
  `secure_boot_warnings`, and `skip_serializing_if = "Vec::is_empty"` keeps
  a clean report byte-identical.

### `crates/furus-gui/src/state.rs`

- **`secure_boot_notice(&ImageReport) -> Option<String>`** (new,
  module-private — the only caller is `analysis_summary` — headless and
  pure) — `None` when there are no findings; otherwise a multi-line
  block: `Secure Boot: N warning(s)` head, up to three
  `  <path>: <detail>` lines, then `  ... and N more` when truncated.
  Each finding's `path` and `detail` (image- and `.sbat`-derived text)
  route through the shared `furus_core::text::device_text` sanitiser, so
  the block is ASCII only *after* sanitisation, not by construction.
- **`analysis_summary`** appends the notice after the existing
  `Analyzed: …` line. Every status transition rebuilds the summary from the
  current report (`apply_image_metadata`, `update_image_digest_progress`,
  `apply_image_digest`), so a fresh analysis without findings clears the
  notice with no extra state and no stale text.
- No banner element and no new colour: the notice rides the existing
  multi-line `status` text (`ui/main.slint` `Text { wrap: word-wrap; }`),
  the established analogue. `ui/main.slint` itself is untouched.

### Tests

- `crates/furus-cli/src/output/tests.rs`:
  - `report_summary_counts_secure_boot_warnings` — 0 findings → no
    `secure boot` entry; 1 → `…, secure boot: 1 warning`; 2 →
    `… secure boot: 2 warnings` last.
  - `secure_boot_lines_render_findings_with_a_ten_line_cap` — empty vec →
    no lines; exact single-finding line spelling; 12 findings → 10 lines
    plus `... and 2 more`, findings beyond the cap dropped.
  - `secure_boot_lines_at_the_boundary_ten_stay_whole_eleven_get_a_tail` —
    exactly ten findings → ten lines and no `... and` tail; eleven → the
    tenth finding stays, the eleventh becomes `... and 1 more`.
  - `secure_boot_lines_sanitise_the_image_derived_path_and_detail` — an ESC
    sequence in `path` and a newline in `detail` collapse to `?`, so the
    line stays single and carries no raw ESC or newline.
  - `image_report_json_round_trips_secure_boot_warnings` — the JSON of a
    clean report omits `secure_boot_warnings`; a report with a finding
    contains the key and deserialises back equal.
- `crates/furus-gui/src/state.rs` tests module:
  - `a_clean_audit_yields_no_notice_and_no_status_marker` (empty report →
    `None`, status has no `Secure Boot:`),
  - `a_fresh_analysis_without_findings_clears_the_notice`,
  - `a_single_finding_names_its_path_and_detail` (exact block),
  - `five_findings_show_three_and_a_more_line`,
  - `three_findings_stay_whole_and_four_get_a_more_line` — exactly three
    findings → four lines and no `... and` tail; four → `... and 1 more`,
  - `the_notice_sanitises_the_image_derived_path_and_detail` — ESC in
    `path` and newline in `detail` collapse to `?`, block stays two lines,
  - `the_summary_keeps_the_analyzed_line_first_with_the_notice_after`.

## Gates (all green, exact tails)

```
cargo fmt --all -- --check          → (clean, exit 0)
cargo clippy --workspace --all-targets -- -D warnings
                                    → "Finished `dev` profile [unoptimized + debuginfo]
                                       target(s)", exit 0
cargo test --workspace              → 2236 passed; 0 failed; 29 ignored (all crates)
cargo test -p furus-cli             → "test result: ok. 71 passed; 0 failed; …"
cargo test -p furus-gui             → "test result: ok. 134 passed; 0 failed; …"
                                      (+ 27, 1, 7 passed; 0 failed)
cargo xtask assets --check          → "assets: 86 entries, 86 files verified", exit 0
cargo xtask contract --check        → "contract: all identifiers match the single
                                       source of truth", exit 0
```

Re-run by the reviewer on the post-fix tree; every gate exited 0.

## Invariants kept

- No new crates; no `.unwrap()`/`.expect()` in production code (tests only).
- `PLAN_VERSION`, `Options`, `assets/`, `ui/main.slint` untouched.
- `--json` shape unchanged; a clean image's JSON is byte-identical to
  slice 4a.
- CLI human `analyze` output is additive only (new lines after `report:`);
  every image-derived field (`path`/`detail`) is sanitised through
  `device_text` before display.
- **README note:** `README.md`'s `analyze` report paragraph still says the
  human summary is "kind, label, Windows version/build, distro and boot mode
  only" and does not list `secure_boot_warnings`. README updates are
  Publisher-owned, so that paragraph is left for the Publisher's docs commit
  (same deferral as slice 4a).

## Known minor (polish, not blocking)

- While the digest is still being computed, `apply_image_metadata` /
  `update_image_digest_progress` append `" (computing SHA-256… N%)"` to
  the whole summary string, which is now multi-line — so during hashing
  the suffix lands at the end of the block's last line (the third finding
  or the `... and N more` line) rather than after the `Analyzed: …` head.
  It is transient (the completed digest rebuilds the status) and only
  cosmetic; a tidy-up would append the progress to the head line or
  prefix it. Deferred rather than widening this slice.

## Remaining work (next slices)

- Slice 5/9: runtime validation gating (the audit findings influencing the
  write-time CA 2023 bootloader choice), per the S40 plan.
- First end-to-end pass over a real vendor ISO (owed from part a).
