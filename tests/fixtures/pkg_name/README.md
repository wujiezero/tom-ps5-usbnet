# The reference implementation's packages

These packages were built by ps5upload's own package builder (`ps5upload_fpkg::build`) and
renamed by its `pkg_name` module, the implementation `src/pkg_name.c` is ported from. Nothing
here was made by this project: the point is that our plan must produce the same bytes as the
reference's, digest for digest.

Each folder is one `param.json` shape:

| folder | what it is |
| --- | --- |
| `pretty` | three languages (two sharing the default name), indented JSON with CRLF line ends |
| `compact` | one language, no whitespace anywhere in `param.json` |
| `topname` | like `pretty`, plus a top-level `titleName` that `pfsimage.xml` repeats |

Per folder:

- `original.pkg` — the package as built.
- `names.txt` — what `pkg_name::read` says about it (`name`, `default_language`, each
  `entry`, and the `room` a new name has).
- `<plan>.patches` — the reference's plan: `u32` count, then per patch `u64` offset, `u32`
  length and the bytes (`shorter.default`, `longer.all`, `all.every`, `each.keys`, `same`,
  `at_room`).
- `<plan>.call.txt` — the call that produced it (`how=one` with `name`/`all`, or `how=names`
  with one `key=<lang>|<name>` line per language).
- `<plan>.plan.txt` — the plan's own fields (`previous`, `name`, `changed`, `write_bytes`,
  `len`, the names afterwards).
- `<plan>.renamed.sha3` — SHA3-256 of the package with the patches written in. `tests/
  test_pkg_name.c` compares its own patches byte for byte and the hash of its own result, so a
  wrong digest chain, ZIP field or same-length edit fails there rather than on a console.
- `too_long.error` / `over_room.error` — the reference's refusal text for a name over 127
  bytes and for one over the package's room.

`tests/test_pkg_name.c` reads these; `tests/test_pkg.c` and `tests/test_mgmt.c` install them
through the real streaming paths and check the installer was served the reference's renamed
bytes.

Regenerating them (needs a Rust toolchain and network for the workspace's crates): the
harness is a small crate in ps5upload's workspace that calls `ps5upload_fpkg::pkg_name`; keep
it out of this repository. The fixtures only change if the reference's formulas do.
