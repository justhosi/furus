# assets/

Binary payloads reused from the original Windows utility (version 4.16.2445;
GPLv3 family, see `LICENSES.md`).

* `manifest.json` — frozen S00 deliverable, refreshed by S40 slice 1/9: 86
  entries with `id`, `name`, `bytes`, `sha256`, `source` and `licence`.
  The set now reflects `rufus-4.16.exe (4.16.2445)`: the eight payloads
  that differ from 4.15.2396 (RCDATA 451, 500, 701–704, DIALOG 101,
  VERSION 1) were replaced and re-pinned; the other 78 are byte-identical
  between the two releases.
* `resources/` — copied verbatim from the 4.16 extraction (78 files carried
  over unchanged from the original 4.15 installer extraction, 8 replaced
  from the 4.16 binary): 86 files, sizes and hashes pinned by
  `manifest.json`. Not regenerated here; `cargo xtask assets --check`
  verifies every file.
