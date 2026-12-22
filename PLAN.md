# qcowkit: plan

Status: shell only (2026-12-21). Nothing below is built.

## Role

A sans-I/O reader and writer for the qcow2 disk image format. One format per crate, in the family of `vhdkit`,
`diskkit`, `isokit` and `wimkit`. A converter in the `qemu-img` role (`imgkit`) may depend on it later behind
features; it is not this crate's job. The qcow2 work began as rows in `imgkit` and moved here on 2026-12-21.

## Design stance

- The core does no I/O, reads no clock and draws no randomness. The caller supplies bytes through a `ByteSource`
  (`len`, exact `read_at`) and receives bytes to write through a sink; the shape follows `diskkit::ByteSource`.
- Hostile input fails with an error, never an abort, a panic or an unbounded allocation. No length, count, offset or
  shift taken from the file sizes an allocation or loop before it is checked against the source length and a cap
  (a cluster-size bound, an L1 and refcount table bound, a backing-name bound).
- `unsafe` is forbidden. No dependencies. Edition 2024, MSRV 1.85.
- The backing file is a name the core reports; the core never opens it.
- No field offset, magic or constant is written before the specification is read (`docs/sources.md`).

## Milestones

1. M0: specification supplied and pinned (`ROADMAP.md` D1).
2. M1 read: header v2 and v3, L1 and L2 lookup, zero and unallocated clusters, bounded hostile input;
   fuzz-style truncation and bit-flip sweeps.
3. M2 write: raw to qcow2 v3 without compression, encryption or snapshots; refcounts consistent; round trip through
   the reader.
4. M3 oracle: where `qemu-img` is installed (WSL `archlinux`, 11.1.4), `check`, `info --output=json` and
   `convert -O raw` agree with the source bytes; tests skip with a printed reason when absent.
