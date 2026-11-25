# S40 slice 3/12 — libwim CI/packaging contract, image-index validation and split progress — HANDOFF

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Slice 1 is committed
as `34f73ea`, slice 2 as `fbde481`; this slice was reviewed and committed
by the reviewer (`git log` shows the `(slice 3/12)` commit). Nothing may
be pushed or tagged without explicit user permission. `cargo` lives in
`~/.cargo/bin`; every command below was prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

Tag for this work: **Slice 3/12**. Next up: **Slice 4/12** — not yet
diagnosed or scoped; wait for the main session's diagnosis and hand it
through coder → reviewer one command at a time. Do not start it here.

## Root causes

**Finding #2.** `crates/wimlib-sys/build.rs` gracefully compiles an
unbound facade when `libwim` is absent. Neither `.github/workflows/ci.yml`
nor `.github/workflows/release.yml` installed `libwim-dev`, so every
official build had `linked() == false`: the WIM/ESD apply and split paths
were never exercised by CI and release binaries shipped with those paths
dead. Meanwhile the distro manifests declared the wimlib shared library
as `Recommends`/`optdepends`, although `libwim-sys` links it into all
three shipped binaries at build time — a package could install
"successfully" and still not start.

**Finding #24.** `Wim::extract_image` cast `image: u32` straight to
`c_int`: `0` became `WIMLIB_NO_IMAGE` and `u32::MAX` became `-1`
(`WIMLIB_ALL_IMAGES`), so an invalid request could apply every image.
`split_trampoline` only handled `SPLIT_BEGIN_PART`/`SPLIT_END_PART`,
ignoring `WIMLIB_PROGRESS_MSG_WRITE_STREAMS` (12) which wimlib 1.13.4+
emits during `wimlib_split` with per-part byte counts. A multi-GiB split
therefore had no intra-part byte progress and could not be cancelled
between part boundaries.

## What changed, file by file

- **`.github/workflows/ci.yml`** — `libwim-dev` added to the Ubuntu
  apt install; `WIMLIB_SYS_REQUIRE_LINKED: "1"` on the `xtask ci` and
  `xtask qa` steps so a missing library fails the build instead of
  silently dropping WIM/ESD support.
- **`.github/workflows/release.yml`** — `libwim-dev` added to the build
  job's apt install and the same env var set on `xtask ci`, `xtask qa`
  and `xtask dist`. The aarch64 leg builds **natively** on
  `ubuntu-24.04-arm`, so apt supplies the matching ARM library; no
  `libwim-dev:arm64` multiarch install was added. The Fedora/Arch
  packaging jobs do not compile Rust and were left unchanged.
- **`crates/wimlib-sys/build.rs`** — new opt-in
  `WIMLIB_SYS_REQUIRE_LINKED`: truthy (non-empty and not `"0"`) makes
  the final "not found" branch panic with an actionable message.
  `WIMLIB_SYS_FORCE_UNLINKED` is checked first and still wins; the
  variable is registered with `cargo:rerun-if-env-changed`; unset keeps
  the old graceful behaviour.
- **`packaging/deb/control`** — `libwim15` moved from `Recommends:` to
  `Depends:`; description now states it is linked at build time.
- **`packaging/rpm/furus.spec`** — `wimlib` moved from `Recommends:` to
  `Requires:`; `%description` updated.
- **`packaging/arch/PKGBUILD`** — `'wimlib'` moved from `optdepends` to
  `depends`, with a comment explaining why.
- **`xtask/src/packaging.rs`** — `validate_deb_control`,
  `validate_rpm_spec` and `validate_arch_pkgbuild` now assert the hard
  dependency on the *exact* field line (via a new `field_line` helper)
  **and** reject the weak slot. `arch_array` was factored out of the
  old optdepends-only parser so both `depends=(...)` and
  `optdepends=(...)` are checked.
- **`xtask/src/packaging/tests.rs`** — three new tests with positive and
  negative fixtures (wrong slot / missing token);
  `finalized_packaging_validates` now pins the new deb `Depends:` line.
- **`crates/wimlib-sys/src/ffi.rs`** — new
  `WimlibProgressInfoWriteStreams` (`total_bytes`, `total_streams`,
  `completed_bytes`, `completed_streams`, `num_threads`,
  `compression_type`, `total_parts`, `completed_parts`,
  `completed_compressed_bytes`), added to `WimlibProgressInfo`; the
  `WRITE_METADATA_BEGIN = 13` constant was added for an ignored-message
  test. Two layout tests pin field offsets, the 56-byte struct and the
  112-byte union; stale doc comments about "no write_streams member"
  were corrected.
- **`crates/wimlib-sys/src/safe/bound.rs`** — `checked_image` validates
  `image` with `i32::try_from(image).ok().filter(|&n| n >= 1)` before
  any path conversion, callback registration or FFI call, returning
  `Code(WIMLIB_ERR_INVALID_IMAGE)`; `SplitCtx` gained
  `part_base_bytes`; `fold_split_sample` records `split.completed_bytes`
  at every 19/20 boundary; `fold_write_streams_sample` adds the
  part-local compressed byte count (falling back to `completed_bytes`)
  to that base with saturating add, clamp at `total_bytes` and `.max`
  for monotonicity; `split_callback_status` shares the existing
  catch-unwind/abort handling. Six direct trampoline/validator unit
  tests were added.
- **`crates/wimlib-sys/src/safe/mod.rs`** — `SplitProgress` docs
  describe the new 19/20 + 12 folding contract.
- **`crates/wimlib-sys/tests/roundtrip.rs`** — live tests: invalid
  image indices (`0`, `u32::MAX`, `i32::MAX + 1`) report code 18 and
  extract nothing; a 64-file split reports many intra-part byte
  advances and a mid-part `false` yields code 76 before all parts are
  written.
- **`TECHNICAL.md`** — stale dependency/CI statements corrected and a
  new `### Slice 3/12` section recording all decisions, the header
  code discrepancy, the C probe and the runtime-dependency trade-off.
- **`README.md`**, **`packaging/README.md`** — wording changed so the
  formatters remain optional/recommended while wimlib is a hard
  runtime dependency.
- **`docs/handoffs/HANDOFF-S40-slice-3.md`** (this file) and
  **`docs/handoffs/HANDOFF.md`** — current status and next-slice
  pointer.

## Design decisions / gotchas

- **Split codes are 19/20, not the ticket's 15/16.** `/usr/include/wimlib.h`
  1.14.5 defines `SPLIT_BEGIN_PART = 19`, `SPLIT_END_PART = 20`; 15 is
  `RENAME` and 16 is `VERIFY_INTEGRITY`. The existing correct codes were
  kept. A small C probe against the installed library showed that
  during a split `WRITE_STREAMS` byte counts restart at 0 for every
  part, `completed_compressed_bytes == completed_bytes` for
  incompressible data, and `split.completed_bytes` at each 19/20
  boundary equals the whole-WIM total copied so far — exactly the
  accumulator design used here.
- **No `_pad` union field was invented.** The Rust union already sizes
  to the header's 112 bytes via its largest member (`extract`); the
  new 56-byte `write_streams` member fits inside it, and tests pin
  both sizes. Adding a synthetic `[u64; 32]` padding member would misstate
  the C layout.
- **Forced unlink wins over the new strict env var** by design: an
  explicit `WIMLIB_SYS_FORCE_UNLINKED=1` remains the graceful test
  path and was re-verified. The pre-existing `strict-link` Cargo
  feature is untouched (it still trips under forced unlink).
- **Hard dependency is a deliberate trade-off.** Distro packages will
  now refuse to install on systems without the wimlib shared library,
  even for FAT32/exFAT-only users. That is preferable to a package that
  installs and cannot start; the other external formatters remain
  runtime-checked recommendations.
- **Error contract kept consistent.** Invalid indices return
  `WimlibError::Code { code: 18, .. }` rather than a new variant, so
  `furus-core::windows::apply` and the facade's callers keep matching
  on numeric codes, the same way they handle abort (76).

## Verification — exact gate results

All from the repo root on top of uncommitted slices 2 + 3:

1. `cargo fmt --all -- --check` → **first run exit 1** (rustfmt diffs
   only, in `build.rs`, `ffi.rs`, `bound.rs`, `roundtrip.rs` and
   `xtask/src/packaging{,.tests}.rs`). Applied `cargo fmt --all`, then
   `cargo fmt --all -- --check` → **exit 0**, no output.
2. `cargo clippy --workspace --all-targets -- -D warnings` → **exit 0**,
   no warnings. Last line: `Finished \`dev\` profile [unoptimized +
   debuginfo] target(s) in 26.21s`.
3. `cargo test --workspace` → **exit 0**, 30 result lines,
   **2046 passed / 0 failed / 29 ignored** (slice-2 floor: 2033
   passed). `wimlib-sys`: 19 unit + 12 integration tests passed;
   `xtask`: 34 passed; `tests/cli.rs`: 66 passed. Log:
   `/tmp/opencode/s40-slice3-workspace-test.log`.
4. `WIMLIB_SYS_FORCE_UNLINKED=1 cargo test -p wimlib-sys` → **exit 0**:
   unlinked build warning printed; 6 unit + 11 integration tests passed
   (backend-dependent tests take the skip path). Log:
   `/tmp/opencode/s40-slice3-unlinked-test.log`.
5. `cargo test -p xtask` → **exit 0**, 34 passed / 0 failed.
6. `git diff --check` → **exit 0**, no output.
7. Extra (host has `/usr/include/wimlib.h` and `libwim.so.15`):
   `cargo test -p wimlib-sys` → **exit 0**, 19 unit + 12 integration
   tests passed with the real linked library. Log:
   `/tmp/opencode/s40-slice3-linked-test.log`.
8. Extra: `WIMLIB_SYS_REQUIRE_LINKED=1 cargo check -p wimlib-sys` →
   exit 0 with libwim present; adding `WIMLIB_SYS_FORCE_UNLINKED=1`
   → exit 0 with the graceful-warning path (forced wins).
   Both workflows also parse as valid YAML (`python3 -c "import yaml"`).

**Configuration coverage:** both configurations were genuinely
exercised on this host. The linked path ran the new layout tests,
`checked_image` tests, all trampoline tests and the live
capture/split/apply integration tests; the forced-unlinked path ran the
crate's 6 unit + 11 integration tests (no FFI, skip gates). The
*negative* build-script branch (strict env set with libwim absent) was
not executed end-to-end because this host always has `libwim.so` in
`/usr/lib`; the forced-unlink precedence check above is the closest
available proof.

`git status --short` showed only the 16 intended modified files plus
this new handoff, plus the pre-existing untracked, user-owned `build/`
directory, which was never staged or touched. No commit, push or tag was performed.

## Acceptance criteria — for the reviewer

- [x] `libwim-dev` installed in both workflows; strict env var set on
      every workspace/release build step; both native architectures
      covered without cross-compilation changes.
- [x] `WIMLIB_SYS_REQUIRE_LINKED` opt-in implemented with rerun hook,
      forced-unlink precedence and unchanged default behaviour.
- [x] libwim promoted to hard dependency in deb/rpm/Arch manifests,
      with validators and tests rejecting the old weak slots.
- [x] Invalid image indices rejected before any FFI/callback; live
      test confirms no extraction.
- [x] `WRITE_STREAMS` folded into monotonic whole-WIM progress with
      mid-part abort; direct and live tests pass in both build configs.
- [x] `TECHNICAL.md`, `README.md`, `packaging/README.md` and both
      handoff documents updated; all gates green after formatting fix.
- [ ] Reviewer sign-off; commit by reviewer when clean.
- [ ] Slice 4/12 scope/diagnosis from the main session; explicit user
      permission before any publication.

## Risks / residual items for the reviewer

- The build-script panic path for "strict env set and no library" was
  reasoned through and the env-precedence path tested, but not run
  against a machine without `libwim.so` (see coverage note above).
- CI YAML was parsed locally but no GitHub runner was executed; the
  aarch64 leg's native `libwim-dev` availability on
  `ubuntu-24.04-arm` is an assumption from Ubuntu's standard archive.
- The live split test asserts many intra-part advances and a partial
  abort but does not pin exact byte counts (wimlib part boundaries can
  overshoot for a single large resource); fixtures use incompressible
  16 KiB files to make the counts deterministic in practice.
