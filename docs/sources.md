# qcowkit sources: the specification spine

Written 2026-12-21. **Not found in corpus** means a `primarysource` query returned nothing for it.

## What was searched

Only the `primarysource` MCP tools were used (no files were read directly). `primarysource_collections` serves 38
collections; none is a QEMU or qcow2 collection. Queries on 2026-12-21:

- `man_search("qcow2 qemu-img")`: no sections matched (the Linux man-pages carry no `qemu-img(1)`).
- `info_search("qcow2")`: no sections matched (GNU manuals only).
- `msdocs_search("qcow2")`: no matches.
- `virtio_search("qcow2 image format cluster refcount")`: only unrelated virtio hits; nothing on qcow2.

## What is in the corpus

Nothing about qcow2. No field offset, magic, version number or constant is recorded here, on purpose.

## What is not, and what would need fetching

The qcow2 specification, QEMU `docs/interop/qcow2.rst` (older releases `qcow2.txt`), from
<https://gitlab.com/qemu-project/qemu> (mirror <https://github.com/qemu/qemu>), rendered at
<https://www.qemu.org/docs/master/interop/qcow2.html>. Pin the tag that matches the oracle (QEMU 11.1.4 if such a tag
exists; check) and record the tag and file hash here. The same document covers the extended L2 and compression-type
extensions. `qemu-img(1)` (`docs/tools/qemu-img.rst`) would give the oracle's command behaviour. Nothing was
downloaded for this step; fetching and importing into `primarysource` is the owner's call (`ROADMAP.md` D1).

## Oracle

`qemu-img` 11.1.4 runs in the WSL distro `archlinux` (`wsl -d archlinux -- qemu-img --version`, seen 2026-12-21). It
gives behaviour, not text. Earlier notes: `../imgkit/docs/qcow2.md` (research, unverified).

## Update 2026-12-21: the specification was fetched (ROADMAP D1 resolved)

The owner approved the download to another session, which fetched it; this project downloaded nothing.

- File: `D:\reference\qcow2\qcow2.rst`, 40,032 bytes, sha256 `55c4d0fa03fe0690f444b3ed5ba58e7b075b7ba3f30778a6087e92ac6bc0d5d4`
  (re-checked here against `qcow2.rst.sha256`).
- Source: <https://gitlab.com/qemu-project/qemu/-/raw/v11.1.4/docs/interop/qcow2.rst>, tag `v11.1.4` (tag object
  `1f34a7bb17f843421ad2e4d5744f9c7a2c53ffe9`, commit `d82d183997549b1c62836a19621dad1cb48fbaf5`), the tag matching the
  oracle. `SOURCE.txt` sits beside the file.
- **Not yet in `primarysource`** (another session is changing the `qemuspecs` collection). The raw file is the source
  until it is imported; it has not been read for this project yet, so every row's Anchor still says unverified. Read it
  through the MCP tools once imported, and replace the section numbers here only after reading.

### Oracle fixtures

`tests/oracle/make.sh` builds the images with `qemu-img` and `qemu-io` 11.1.4 (WSL `archlinux`) and records
`info`, `check` and `map` output (`--output=json`, `-U`): `wsl.exe -d archlinux -e sh /mnt/d/code/qcowkit/tests/oracle/make.sh <outdir>`.
`tests/oracle/recorded/` holds the recorded output, `SHA256SUMS`, `version.txt` and the one image under 64 KiB
(`v3-4k.qcow2`, 28 KiB); the other images are not committed and are rebuilt by the script (byte-identical across two
runs on 2026-12-21, except `zero.qcow2`, rebuilt after the fix below).

Images: `v2` (compat 0.10), `v3`, `v3-4k` (4 KiB clusters), `empty`, `overlay` (backing `v3.qcow2`), `compressed` (two
compressed clusters, `map` shows `compressed: true`), `prealloc` (metadata), `zero`, `corrupt-refcount`.

Findings: `corrupt-refcount` gives `check-errors` 7 and `corruptions` 1 with a "refcount block 0 is outside image"
message (`corrupt-refcount.check.err`). The first `zero` fixture, written with `qemu-img write`, which does not exist,
was an all-unallocated image. It is now built with `qemu-io` (`write -P`, then `write -z`): `map` shows clusters 0 and 2
as `present: true, zero: true, data: false` (explicit zero-flag L2 entries) and cluster 1 unallocated, `check` is clean.

## Update 2026-12-23: the specification was read (raw file, owner's instruction)

`primarysource` still does not serve qcow2 (`qemuspecs` covers `docs/specs` only; importing `docs/interop` needs a
fetch the owner has not approved). On 2026-12-23 the owner told this session in chat to read the raw file directly, so
`D:\reference\qcow2\qcow2.rst` (sha256 above, tag v11.1.4) was read **raw**, lines 1 to 840, up to the start of the
bitmap directory. Anchors below are line ranges of that file; replace them with `primarysource` refs once imported.

| Topic | Lines | What the rows may now rely on (read, not recalled) |
|---|---|---|
| Byte order, clusters | 5-12 | everything is big endian; the cluster is the unit of allocation |
| Header v2 and v3 | 14-188 | fields at fixed byte offsets 0 to 103; v2 header is exactly 72 bytes; v3 at least 104 and a multiple of 8; version 2 or 3; `cluster_bits` at least 9 (at least 14 with extended L2); `backing_file_size` at most 1023; `refcount_order` at most 6, assumed 4 for v2; unknown incompatible feature bit means refuse |
| Additional v3 fields, padding | 191-246 | `compression_type` at 104, present only when `header_length` exceeds the offset; zero equals absent |
| Header extensions | 249-291 | type, length, data, padding to 8; terminator type 0; unknown types are skipped; backing format name, feature table, bitmaps, encryption pointer, external data file name; the backing file name sits after the extensions in the first cluster |
| Refcount tables | 453-509 | two levels, blocks one cluster; table entry bits 9-63 are the offset, zero means unallocated; block entry width `1 << refcount_order` |
| L1 and L2 mapping | 511-622 | `l2_entries = cluster_size / 8`; L1 entry bits 9-55; L2 bit 62 compressed, bit 63 copied flag; standard descriptor bit 0 is the zero flag (always 0 in v2 and with extended L2), bits 9-55 the host offset, offset 0 with bit 63 clear is unallocated; compressed descriptor `x = 62 - (cluster_bits - 8)`; unallocated reads the backing file, else zeros |
| Extended L2 | 624-677 | 128-bit entries, 32 subclusters, allocation bits 0-31 and zero bits 32-63 |
| Snapshots | 679-752 | table entry layout; v3 extra data at least to byte 55 |

Not read yet: the bitmap directory and bitmap table (lines 840 onward), outside the first release. The bitmaps,
snapshot, encryption, extended L2 and compression sections are read but the first release refuses those features
(ROADMAP D3).

Checked against the oracle fixtures: the `zero` image's `map` output (`present: true, zero: true`) agrees with the
standard cluster descriptor's zero flag at lines 580-587.
