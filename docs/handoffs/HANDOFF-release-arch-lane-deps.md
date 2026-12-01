# Handoff — release `package-arch` lane: runtime dependency resolution

Status: **fixed and verified locally, committed, not pushed**. No release was
re-cut: tag `v0.2.1` stays as it is until the user asks for a new one.

Working dir: `/home/hosi/dev/REA-Rufus/furus` (nested git repo, branch `main`,
base commit `84ee68c`).

## What failed

Tag `v0.2.1` release run: the `package-arch` job failed on **both** matrix
legs — x86_64 (job `142727107050`) and aarch64 (job `142727107025`) — during
"Build and verify Arch package":

```
==> Checking runtime dependencies...
==> Missing dependencies:
  -> wimlib
==> ERROR: Could not resolve all dependencies.
```

`makepkg` exited 8 (missing package deps). The step installs only
`base-devel zstd tar git`, while `packaging/arch/PKGBUILD` declares
`depends=('glibc>=2.31' 'wimlib')`.

## Root cause

`makepkg` validates `depends` (runtime dependencies) with `pacman -T` before
building, whether or not anything is compiled or linked. This lane only
repackages binaries that `cargo xtask dist` already built and stripped under
`options=(!strip)` — it compiles nothing, links nothing, and runs no wimlib
code. The runtime libraries are metadata for the installed system, not build
inputs, so resolving them at package time is a check with nothing behind it.
On x86_64 the check fails because `wimlib` is simply not installed in the
`archlinux:latest` container; on aarch64 the ports image
(`lfdevs/archlinux-ports:base-devel`) is additionally not guaranteed to carry
the package at all.

## Fix

`.github/workflows/release.yml`, `package-arch` job only:

* `--nodeps` on the existing `makepkg -f --noconfirm --skipchecksums`
  invocation, with a comment saying why (repackaging only, AArch64 ports image
  may lack `wimlib`).
* Immediately after the existing `pkg_file` existence/size check and before
  `listing=`, an assertion that the produced package still declares the
  dependency:

  ```
  tar --zstd -xOf "$pkg_file" .PKGINFO | grep -qx 'depend = wimlib' || {
    echo 'Arch package does not declare its wimlib runtime dependency' >&2; exit 1; }
  ```

  `--nodeps` therefore cannot silently drop runtime metadata: the declaration
  moves from "resolved before the build" to "asserted from the package after
  the build". The assertion sits in the same `set -euo pipefail` `run:` block,
  before `mkdir -p out` / `cp`, so a package missing the dependency is never
  uploaded (the upload step would see `out/` without it).

`packaging/README.md` and `TECHNICAL.md` gained one short paragraph/bullet each
matching the new command. Nothing else changed: `package-rpm`, both `build`
jobs, `publish`, and `PKGBUILD` are untouched.

## Local proof (`archlinux:latest` container, verbatim step text)

The step's `run:` block was extracted from the YAML (at `HEAD` and from the
working tree) with `${{ matrix.target }}` → `x86_64-unknown-linux-gnu`, and run
against a staged repo (`dist/` holding the real
`furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz` build, `packaging/arch/PKGBUILD`)
in `archlinux:latest` with `base-devel zstd tar git` installed and `wimlib`
absent — the same image and package set as CI.

* Original (`HEAD`) form: `==> Checking runtime dependencies... ==> Missing
  dependencies: -> wimlib ==> ERROR: Could not resolve all dependencies.`,
  exit **8** — the CI failure, reproduced.
* New form: exit **0**. `makepkg` logs `WARNING: Skipping dependency checks`,
  produces `furus-0.1.1-1-x86_64.pkg.tar.zst`, the `.PKGINFO` assertion passes,
  all eleven install paths are present and the asset count check passes with
  **86** assets. `tar --zstd -xOf … .PKGINFO` still reports
  `depend = glibc>=2.31` and `depend = wimlib` plus all six `optdepend` lines.
* Fail-closed check: with `depends` mutated to drop `wimlib`, the same step
  builds the package, then the assertion fires
  (`Arch package does not declare its wimlib runtime dependency`) and exits
  **1** without creating `out/`.
* Missing-source check: `makepkg --skipchecksums --nodeps` in a build dir with
  no tarball still fails
  (`ERROR: furus-0.1.1-x86_64-unknown-linux-gnu.tar.gz was not found in the
  build directory and is not a URL.`, exit 1) — `--nodeps` affects dependency
  resolution only, never source retrieval. The step's own
  "exactly one dist tarball" guard makes an absent source unreachable anyway.
* `pipefail` shape: `tar … | grep -qx … || { … }` was run 200 times on the
  built package from the host and 200 times inside the container; 0 failures.
  `.PKGINFO` here is ~600 bytes, written in a single `write` before `grep -q`
  can close the pipe, and `tar` writes nothing after the only extracted member,
  so no SIGPIPE race exists at this size.

### Remaining risk

The aarch64 leg was **not** exercised locally (no ARM runner here and no
network pull of the pinned ports image). Its behaviour rests on the ARM image
also (a) shipping `makepkg` with support for `--nodeps` (unchanged since
makepkg 6) and (b) generating `.PKGINFO` with `depend = wimlib` from the same
`PKGBUILD` — both arch-independent, but the next tag is the real proof. If the
ARM lane still fails, look at the `.PKGINFO` line format first (`makepkg`
writes `depend = <entry>`), then at whether the ports image ships a makepkg
that skips dependency checks identically.

## Gates run here

* `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/release.yml'))"`
  → parsed clean (`YAML OK`). `actionlint` is not installed in this
  environment.
* `bash -n` on the modified step's `run:` text → syntax OK.
* `cargo fmt --all -- --check` → clean (no output).
* `git diff --check` → clean.
* Rust suite not re-run: the change is YAML plus documentation.

## Next steps

* Publish only when the user asks: `reviewer` already committed this; nothing
  was pushed or tagged here.
* On the next `v*` tag, confirm both `package-arch` legs go green and that the
  published `furus-<ver>-1-x86_64.pkg.tar.zst` / `-aarch64` still show
  `depend = wimlib` in `.PKGINFO` (now asserted in CI).
* Untouched, uncommitted by design: `TECHNICAL-arch-local-build.md` and
  `docs/handoffs/HANDOFF-arch-local-build.md` (local-build notes, separate
  work).
