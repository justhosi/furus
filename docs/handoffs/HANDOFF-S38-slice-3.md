# HANDOFF — S38 slice 3/4: Locale catalog packaging

Base commit: `b759200f` (S38.2, clean and committed). The working tree holds
S38.3 and is **uncommitted**; nothing was pushed or tagged. The untracked,
user-owned `build/` directory was never touched.

## State

All required code, packaging, workflow, test and docs changes for S38.3 are
in place. Every required gate is green, `cargo xtask dist` produced the
tarball, and the catalog blob was verified inside it by path, mode, size and
SHA256. No size-baseline refresh was needed: this is a data asset, not a
binary, and `size: within committed baseline allowance, all budgets OK`.

## What changed

* `xtask/src/dist.rs` — `stage_tree` now calls `stage_copy` for
  `assets/resources/RCDATA_500.bin`, staging it at
  `usr/share/furus-linux/assets/RCDATA_500.bin` with mode `0o644`. The
  existing `collect_staged` walk and deterministic `write_dist_archive`
  pick it up automatically, and `.deb` is built from the same staging tree.
* `xtask/src/dist/tests.rs` — added
  `("usr/share/furus-linux/assets/RCDATA_500.bin", 0o644)` to
  `STAGED_LAYOUT`; `staged_layout_has_exact_paths_and_modes` therefore
  asserts its existence and mode, and the `STAGED_LAYOUT.len()` count
  assertion now covers 13 paths. Both "12 paths" comments were updated to
  "13 paths".
* `packaging/rpm/furus.spec` — `%install` copies the staged asset into
  `%{buildroot}/usr/share/furus-linux/assets/RCDATA_500.bin` (0644), and
  `%files` owns `%{_datadir}/furus-linux/assets/RCDATA_500.bin`.
* `packaging/arch/PKGBUILD` — `package()` installs the staged asset into
  `${pkgdir}/usr/share/furus-linux/assets/RCDATA_500.bin` (`-Dm644`).
* `packaging/README.md` — added the asset/source row to the "What installs
  where" table.
* `.github/workflows/release.yml` — added the asset to the RPM file-list
  verification (absolute form, as `rpm -qlp` prints it) and to the Arch
  file-list verification (relative form, as `tar --zstd -tf` prints it).
* `TECHNICAL.md` — appended `## S38 — Locale catalog packaging
  (slice 3/4)`: the FHS path resolved by `furus_core::paths::asset_path`, why
  all four formats must carry the asset, and the unchanged release
  manifest/`SHA256SUMS` handling.
* This handoff document.

## Gate results (verbatim, from the repo root with
`export PATH="$HOME/.cargo/bin:$PATH"`)

`cargo fmt --all -- --check` — exit 0, no output.

`cargo clippy --workspace --all-targets -- -D warnings` — exit 0:

    Checking xtask v0.1.1 (/home/hosi/dev/REA-Rufus/furus/xtask)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.69s

`cargo test --workspace` — exit 0, 30 result lines, 2013 passed / 0 failed /
29 ignored. The staging test line:

    test dist::tests::staged_layout_has_exact_paths_and_modes ... ok

`cargo xtask ci` — exit 0; selected verbatim lines:

    ==> fmt
    ==> clippy
    ==> test
    ==> assets --check
    PASS RCDATA_500.bin (1357987 bytes, sha256 ok)
    ==> parity --check
    parity: data/parity.csv is fresh (regeneration changes nothing)
    parity: 2709 data rows
    parity: address sets of parity.csv and functions.csv match (2,709)
    ==> contract --check
    contract: all identifiers match the single source of truth
    ==> size
    furus: 1846232 bytes (budget 3000000) [OK]
    furus-helper: 2181072 bytes (budget 2500000) [OK]
    furus-gui: 12851336 bytes (budget 14000000) [OK]
    size: within committed baseline allowance, all budgets OK
    ==> cargo-deny
    advisories ok, bans ok, licenses ok, sources ok
    SKIP (not installed): cargo-audit
    ci: all gates passed

`cargo xtask qa` — exit 0; ending lines:

    PASS  tier2/bios-bootloaders
    PASS  tier2/uefi-ntfs-ovmf
    qa: all suites passed

`cargo xtask dist` — exit 0, full verbatim output:

    dist: building release workspace for x86_64-unknown-linux-gnu...
        Finished `release` profile [optimized] target(s) in 0.25s
    dist: furus: 1846232 bytes (budget 3000000) [OK]
    dist: furus-helper: 2181072 bytes (budget 2500000) [OK]
    dist: furus-gui: 12851336 bytes (budget 14000000) [OK]
    dist: validated 11 packaging files
    dist: staged bundle into /home/hosi/dev/REA-Rufus/furus/target/dist-staging/x86_64-unknown-linux-gnu
    dist: wrote /home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu/furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz
    skip .deb: dpkg-deb not available
    dist: target=x86_64-unknown-linux-gnu out_dir=/home/hosi/dev/REA-Rufus/furus/target/dist/x86_64-unknown-linux-gnu
    dist: artifacts: furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz

`git diff --check` — exit 0, no output.

Tarball proof (`tar -tzf ... | grep usr/share/furus-linux/assets/RCDATA_500.bin`):

    usr/share/furus-linux/assets/RCDATA_500.bin

`tar -tvzf` entry and extracted digest:

    -rw-r--r-- 0/0         1357987 1970-01-01 02:00 usr/share/furus-linux/assets/RCDATA_500.bin
    ffeef3ab9f2369105021fdf3220f013f51e9f832fe3cf2598b096432e67e2d6c  -

The extracted digest matches the repository asset and the `sha256` declared
for id 500 in `assets/manifest.json`. The deterministic-header invariants
(mtime 0, uid/gid 0) are preserved because `stage_copy` produces a regular
file that `write_dist_archive` rewrites into a pinned tar header.

Pre-existing environment skips remain: absent `dpkg-deb` (no local `.deb`),
absent `cargo-audit`, `tier1/pipeline-loop` privilege skip, the
caller-supplied-`grldr` QEMU ignore, and cargo-deny duplicate-crate warnings
from Slint's dependency tree (`zbus`, `thiserror`, etc.).

## Gotchas

* In `.github/workflows/release.yml` the RPM loop's paths are absolute
  (`/usr/share/...`, from `rpm -qlp`) and the Arch loop's are relative
  (`usr/share/...`, from `tar --zstd -tf` after the `sed 's#^\./##'`). They
  are deliberately different; copying one form into the other loop would
  make CI fail.
* Each `for path in \` list needs a trailing backslash on every line except
  the last. Adding the new entry required turning the previous `LICENSES.md`
  line from the last item into a continued one.
* `SHA256SUMS` handling is unchanged — same publish job, same four artifact
  kinds, no new entry. Its tarball digest value naturally changes because
  the tarball now contains one more file; that is expected, not a gate
  failure.
* The Arch recipe keeps `sha256sums=('SKIP')` on purpose: the dist tarball is
  verified by the workflow before `makepkg` sees it.
* The `.deb` path is shared with the tarball via staging, so no separate deb
  payload edit exists; the local `dist` run only skipped building the deb
  because `dpkg-deb` is not installed here.
* No size baseline was touched in this slice. Do not "restore" or refresh
  `size-baseline.json` for a data asset.

## Exact next steps — Slice 4/4

1. Implement only S38.4 as specified in the parent plan; do not broaden this
   slice's packaging changes.
2. Keep the guardrails: no new crates, no `unsafe`, no production
   `.unwrap()`/`.expect()`, no changes to untracked `build/`.
3. Re-run the full gate after the next slice: `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `cargo xtask ci`, `cargo xtask qa`,
   `cargo xtask dist`, `git diff --check`. Refresh the size baseline only if
   `ci` actually fails its size check.
4. Hand this slice (and the next) to the reviewer subagent. Do not commit,
   push or publish without explicit user permission.

## Acceptance criteria

### Closed in slice 3

* All eight commands above exit 0; asset present in the tarball with mode
  `0644`, size 1,357,987 B, digest
  `ffeef3ab9f2369105021fdf3220f013f51e9f832fe3cf2598b096432e67e2d6c`.
* `stage_tree` stages the asset and the xtask unit test asserts its path and
  mode within the exact 13-path layout.
* `.tar.gz` and `.deb` share the staging tree; `.rpm` and `.pkg.tar.zst`
  recipes and their CI file-list checks include the asset.
* `TECHNICAL.md` and this handoff exist, are clean markdown and end with a
  newline.

### Still open

* Slice 4/4, reviewer sign-off and the final acceptance gate.
* Commit/push/publication remains unauthorized.
