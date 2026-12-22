# qcowkit

Sans-I/O reader and writer for qcow2 disk images

Status: scaffold. Nothing here is implemented beyond `name()`; see `ROADMAP.md` and `PLAN.md`.

## Use

The name `qcowkit` on crates.io is a 0.0.1 placeholder reserved by b1tninja; it is not this crate. The first real
release will be a new version, after `qcow2.read` and `qcow2.write` are done. Until then nothing is published.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
