# qcowkit

Sans-I/O reader and writer for qcow2 disk images

Status: unreleased, `publish = false`. `no_std` with `alloc`, no dependencies, no `unsafe`. The caller supplies bytes
through `ByteSource` and `ByteSink`; the crate never opens a file. Hostile input fails with an `Error`, never an abort
or an unbounded allocation.

What works (each row in `ROADMAP.md` names its tests and what was checked against `qemu-img` 11.1.4):

- Read: qcow2 version 2 and 3, L1 and L2 lookup, zero and unallocated clusters, extended L2 entries (subclusters),
  deflate and zstd compressed clusters, external data files (the caller supplies the data file as a second source),
  images with internal snapshots (the active table is read; `snapshots::list` names the snapshots).
- Write: raw to qcow2 version 3 (`convert`, `convert_with`): backing file name, explicit zero clusters, refcount
  widths of 1 to 64 bits, optional deflate compression.
- Check: a read-only consistency check (`check::check`) whose counts match `qemu-img check` on the tested images,
  with the differences documented in the module.

Not done: encryption, writing zstd-compressed clusters, writing extended L2 entries or snapshots, writing an external
data file. Plans are in `ROADMAP.md` and `PLAN.md`.

## Use

The name `qcowkit` on crates.io is a 0.0.1 placeholder reserved by b1tninja; it is not this crate. The first real
release will be a new version, after `qcow2.read` and `qcow2.write` are done. Until then nothing is published.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
