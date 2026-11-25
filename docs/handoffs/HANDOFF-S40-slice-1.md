# S40 slice 1/12 — whole-disk release before copy mount; FreeDOS short-circuit

Repo: `/home/hosi/dev/REA-Rufus/furus`, branch `main`. Base HEAD
`2f06371`. This slice was implemented, reviewed and **committed** as:

```
34f73ea fix(s40): release whole-disk handle before copy mount and short-circuit FreeDOS (slice 1/12)
```

It is local only — nothing was pushed or tagged. `cargo` lives in
`~/.cargo/bin`; every command in this project is prefixed with
`export PATH="$HOME/.cargo/bin:$PATH"`.

## What changed (commit `34f73ea`)

- `crates/furus-core/src/pipeline/write.rs` — `run_copy` now calls
  `ctx.release_device()?` after `open_image_source` and before
  `ctx.opener.mount_partition(...)`. The opener's cached exclusive
  whole-disk handle from the format step made mounting `/dev/sdX1`
  fail with `EBUSY` on real media. The tree source is still built
  first, so a malformed image touches neither handle nor mount.
  Two new tests use a recording opener to pin `["release", "mount"]`
  (with the cached target gone after the release) and to prove a
  missing image triggers neither event.
- `crates/furus-core/src/pipeline/bootloader/mod.rs` and
  `.../bootloader/dos_kolibri.rs` — `BootloaderMode::Freedos` now
  short-circuits to a new `run_freedos` immediately after the shared
  kind/FAT32 gates, before the image-tree setup. The installer reads
  embedded payloads and rendered locale files only, so a plan whose
  image has no readable tree still installs. `MsDos` keeps its
  independent, pre-existing short-circuit; both paths end with one
  flush of the FAT32 partition.
- `crates/furus-core/src/pipeline/bootloader/tests/run.rs` — removed
  `Freedos` from the "reaches the image tree" table and added a
  `FreedosOpener` test proving the install succeeds without any
  readable image tree while the kind/FAT32 gates still fire.

## Why

The two defects have different failure modes but the same root: a
step paid a cost for state it never uses. `run_copy` held a stale
exclusive handle across a mount; `Freedos` opened an image tree it
never reads. The fixes remove that state at the point where the next
step needs its own claim, without loosening either gate.

## Verification

The slice was reviewed and committed; the workspace gates were
re-run on the resulting tree during slice 2/12 (all green):
`cargo fmt --all -- --check` exit 0, `cargo clippy --workspace
--all-targets -- -D warnings` exit 0, `cargo test --workspace` exit 0
with 2033 passed / 0 failed / 29 ignored across 30 result lines.
The S39 floor was 2023 passed; three of the ten added tests are this
slice's, seven are slice 2's.

## Gotchas / residual risk

- Real-device `EBUSY` behaviour was reasoned from the opener's
  `O_EXCL` handle and the Windows arm's existing pre-mount release;
  no privileged loop-device mount was performed in this environment.
- FreeDOS still requires a FAT32 data partition and a serviceable
  image kind — the shared gates run before the short-circuit.
- No commit after this one is authorized by this document; slice 2
  is uncommitted at the time of writing. Do not push, tag or invoke
  the publisher without explicit user permission.
