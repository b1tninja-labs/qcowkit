# qcowkit roadmap: the obligation matrix and the open decisions

Written 2026-12-21. `qcowkit` is a sans-I/O Rust reader and writer for qcow2 disk images, split out of `imgkit` on
2026-12-21 (the owner agreed: one format per crate; a converter with features comes later). `qcow2.read`, `qcow2.write` and `oracle.qemu-img` were built and checked on 2026-12-23. `PLAN.md` holds the design. Rows are `Status | Obligation | Anchor | Test`, the grammar
`projecthub sync` reads for Rust projects; the row id leads the Obligation cell and the milestone closes it.

Status:

- `[ok]` the named tests exist and passed, and each was shown to fail when the behaviour it checks was broken once
  (mutation run, then reverted). `qcow2.read` is `[ok]` (2026-12-23); the others are not.
- `[open]` not built; every named test is a `(to be written)` `#[ignore]` stub under `tests/` whose reason names the
  row id (never deleted, filled in when the row is built).

Sources. The qcow2 specification (QEMU `docs/interop/qcow2.rst`, v11.1.4) is on disk and was read raw on 2026-12-23
(lines 1-840), but is **not yet in `primarysource`**; `docs/sources.md` records the file and its hash. No row's detail is written from memory: every Anchor says
`unverified` until the spec is supplied and read.

## Milestones

| Milestone | Ends with | Rows |
|---|---|---|
| M0 | The qcow2 specification supplied and pinned (done 2026-12-21: QEMU v11.1.4); oracle fixtures recorded (`tests/oracle/`) | none |
| M1 | Read: header v2 and v3, L1 and L2 lookup, zero and unallocated clusters, hostile input bounded | `qcow2.read` |
| M2 | Write: raw to qcow2 v3, refcounts consistent, round trip through the reader | `qcow2.write` |
| M3 | Output checked against `qemu-img` where installed | `oracle.qemu-img` |

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `qcow2.read`: read a qcow2 image (version 2 and 3): header, L1 and L2 tables, cluster size, backing file named and never opened by the core, zero clusters, unallocated clusters read as zeros, compressed clusters refused until a row says otherwise; hostile input (counts, offsets and shifts sized from the file) fails with an error, not an abort. The caller supplies bytes through a `ByteSource` (M1) | qcow2.rst (QEMU v11.1.4) read raw 2026-12-23, lines 14-246 (header), 249-291 (extensions), 453-622 (refcounts, L1/L2), recorded in `docs/sources.md`; not yet in `primarysource`; moved from `imgkit/ROADMAP.md` on 2026-12-21 | `qcow2_read::header::header_fields_by_hand`; `qcow2_read::mapping::l1_l2_lookup_reads_a_mapped_cluster`; `qcow2_read::mapping::unallocated_and_zero_clusters_read_as_zeros`; `qcow2_read::hostile::hostile_counts_error_without_allocating`; unit tests in `src/ext.rs`. Each check was broken once and seen to fail (about 60 mutations across header, extensions and mapping, plus the l1_size cap for the integrated test) |
| [ok] | `qcow2.write`: write a qcow2 image from raw (version 3, no compression, no encryption, no snapshots): refcount table and blocks consistent with the L2 tables, zero clusters not allocated; round trip through `qcow2.read`, and the result accepted by `qemu-img check` where it is installed (M2) | qcow2.rst (QEMU v11.1.4) read raw 2026-12-23, lines 14-246 (header), 249-291 (extensions), 453-622 (refcounts, L1/L2), recorded in `docs/sources.md`; not yet in `primarysource`; moved from `imgkit/ROADMAP.md` on 2026-12-21 | `qcow2_write::round_trip::raw_to_qcow2_round_trips`; `qcow2_write::round_trip::refcounts_match_the_allocated_clusters`; `qcow2_write::zero::zero_clusters_are_not_allocated`; `qcow2_write::round_trip::a_source_that_changes_between_passes_is_an_error`; unit tests in `src/layout.rs` and `src/encode.rs`. Built 2026-12-23 and checked against our own reader and an independent refcount reader; accepted by `qemu-img check` 11.1.4 on every tested image (row `oracle.qemu-img`); the stored virtual size is rounded up to a whole 512-byte sector, because qemu drops a partial last sector (found by the oracle tests 2026-12-23) (each check was broken once and seen to fail) |
| [ok] | `oracle.qemu-img`: where `qemu-img` is installed (not on the Windows PATH as of 2026-12-16; version 11.1.4 is in the WSL distro `archlinux`, seen 2026-12-21), the writer's output is checked with `qemu-img check`, `qemu-img info --output=json` and `qemu-img convert -O raw` back to the source bytes; the tests skip with a printed reason when the binary is absent and are never counted as passing then. This is the qcow2 part of the row moved from imgkit; the VHD and VHDX oracle checks stay in imgkit (M3) | `qemu-img(1)`; **unverified** locally (no man page in the corpus) | `oracle::qcow2_is_accepted_by_qemu_img_check`; `oracle::qcow2_round_trips_through_qemu_img_convert`; `oracle::skips_when_qemu_img_is_absent`; also `oracle::unaligned_virtual_size_survives_qemu_convert`, `oracle::qemu_made_images_read_through_image`, `oracle::qemu_zero_flag_and_unallocated_clusters_read_as_qemu_does`, `oracle::qemu_compressed_images_are_refused_cleanly`, `oracle::qemu_images_with_features_we_refuse_give_a_named_error`. Ran against `qemu-img` 11.1.4 in WSL `archlinux` on 2026-12-23 (21 mutations, each seen to fail); a run without `qemu-img` prints `SKIPPED: ...` lines and proves nothing |
| [ok] | `qcow2.write-options`: the writer takes `Options` (`convert_with`): a backing file name and format extension recorded in the first cluster (`backing::first_cluster`), explicit zero clusters (`zero::l2_zero_entry`, forced when a backing file is given so it does not show through), and refcount entries of 1 to 64 bits (`refcount::fill_block`, `Layout::plan_with_order`); each piece compared with what `qemu-img` 11.1.4 stores | `qcow2.rst` lines 25-37, 177-182, 249-291, 453-509, 561-622 (`qemuspecs:qcow2@v11.1.4` §1, §4, §5, §10, §11; line-to-section map in `docs/sources.md`) | `backing::tests`, `zero::tests`, `refcount::tests`, `layout::tests` (unit); `oracle::every_refcount_width_is_accepted_by_qemu_img`, `oracle::explicit_zero_clusters_are_recorded_and_read_as_zero_by_qemu`, `oracle::a_backing_file_is_recorded_and_zero_clusters_do_not_show_it_through` (3 mutations of `convert_with` each fail one of them, 2026-12-23) |
| [ok] | `qcow2.read-extended-l2`: read images with extended L2 entries (128-bit entries, 32 subclusters); `Image::map_subcluster`, `map_cluster` returns a kind only when all subclusters agree; compressed clusters stay `Unsupported`; backing files are never read | `qemuspecs:qcow2@v11.1.4` §1, §11, §12 | `qcow2_read::extl2::*`, `header::extended_l2_*`; `oracle_extl2::*` (recorded `extl2-16k`/`extl2-32k` and live images at 16K to 2M clusters match `qemu-img convert` and `qemu-img map`); 13 mutations caught, 2026-12-24 |
| [ok] | `qcow2.snapshots-list`: list the snapshot table (`snapshots::list`): id, name, dates, VM state size, optional disk size and icount; caps 65536 entries and 16 MiB (crate choices, the spec gives none); `Header::parse` still refuses an image with snapshots | `qemuspecs:qcow2@v11.1.4` §1, §13 | `snapshots::tests`; `oracle_snapshots::*` (0, 1, 3 snapshots, long name, v2 and v3 against `qemu-img info`); 14 mutations caught, 2026-12-24 |
| [ok] | `qcow2.check`: a read-only consistency check (`check::check`): computed against stored refcounts, reserved bits, misalignment, overlaps, references past EOF; the report counts differ from `qemu-img check` where the definitions differ (refcount past EOF, shared L2 tables, misaligned L2 offsets; see `check` module docs) | `qemuspecs:qcow2@v11.1.4` §1, §10, §11 | `check::tests`; `qcow2_check::*`; `oracle_check::*` (clean images at every refcount width and six damage kinds agree with `qemu-img check`); 21 mutations caught, 2026-12-24 |

## Owner decisions

| # | Decision | Recommended |
|---|---|---|
| D1 | The qcow2 specification | Resolved 2026-12-21: `qcow2.rst` at QEMU v11.1.4 fetched to `D:\reference\qcow2\` (sha256 in `docs/sources.md`); import into `primarysource` is pending, and the file was read raw on 2026-12-23 at the owner's instruction |
| D2 | `ByteSource`: depend on `diskkit`'s trait or define a same-shaped one here | Own, same shape as `diskkit::ByteSource` (`len`, exact `read_at`, plus a write side), zero dependencies, adapter later; revisit when `diskkit` is published |
| D3 | Compressed clusters (deflate, zstd) and encryption, writing extended L2 or snapshots, opening an image that has snapshots, internal and external data files | Out of scope for the first release; refuse with a named error |
| D4 | First release: the crates.io name `qcowkit` is a 0.0.1 placeholder owned by b1tninja; the first real release is a new version | Publish only after `qcow2.read` and `qcow2.write` are `[ok]`; `publish = false` until then |
