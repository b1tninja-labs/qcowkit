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
`comp-512`, `comp-4k` and `comp-extl2-16k` (2026-12-25; `convert -c` of one deterministic 69 KB source, cluster sizes 512 and
4096 and 16384 with extended L2 entries) with the `.raw` that `qemu-img convert -O raw` made of each and the `.check.json`.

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

## Readings where the specification is silent (qcow2.read, 2026-12-23)

Choices made and tested; none is stated by the spec, so none is a conformance claim.

- Dirty bit (incompatible bit 0): accepted, since the read path does not use refcounts. Corrupt bit (bit 1): refused.
- `crypt_method` above 2: Malformed. `l1_size` 0: accepted. Header padding (bytes 105 to `header_length`) is not required to be zero.
- Caps (crate choices): cluster_bits at most 21 (the spec's note on QEMU's 2 MB limit, lines 43-45), L1 table and refcount table
  at most 32 MiB (L1, from the note at lines 53-54) and 8 MiB (refcount table, from the note at lines 474-479; this was
  32 MiB until the 2026-12-23 review, which pointed at the spec's 8 MB), strings in extensions at most 1023 bytes.
- Extensions: no terminator is tolerated (the area ends at the first cluster's end); a repeated known extension type is
  Malformed (lines 272-273); the backing name must lie after the extension area.
- Mapping: an L1 index at or past `l1_size` is Malformed (the spec is silent; QEMU may read it as unallocated, not
  verified); a Standard cluster needs only its first byte inside the source and a short tail reads as zeros (qemu-img can
  leave the file short); offset 0 with bit 63 set is Malformed (lines 593-595 allow it only with an external data file);
  a zero-flag cluster's host offset must still be cluster-aligned.
- The autoclear text at lines 166-167 says "incompatible feature bit 1" for external data, but the incompatible list
  (lines 109-119) puts it at bit 2; the list is followed.

## Update 2026-12-23: `primarysource` now serves the specification

`qemuspecs` serves the document `qcow2` (a search returns refs of the form `qemuspecs:qcow2@88504569ca0b§10`, the
v11.2.0 pin, whose bytes the other session reports are identical to v11.1.4; its sha256 matches the file recorded
above). Section numbers there are the `qemuspecs` sections (for example §1 Header, §10 Host cluster management), not
the printed numbers; the line-range anchors above remain the citation until each is mapped to a ref. I have not
verified that the `@v11.1.4` form of the ref resolves.

## Readings for `qcow2.write`

- Layout (ours, not qemu's): header cluster, refcount table, refcount blocks, L1, allocated L2 tables, data clusters.
  Any order is valid; every cluster has a refcount of exactly 1, including the table and block clusters.
- 16-bit refcounts (`refcount_order` 4) only; version 3, `header_length` 104 (qemu writes 112 with a compression type byte
  and padding); no features, extensions, backing file, snapshots or encryption.
- All-zero clusters are not allocated, so they read as zeros through the unallocated path (lines 619-622); the zero flag
  (lines 580-587) is not written.
- Refcount table entries carry no flag bits (lines 492-498), so an offset of 2^56 or above is accepted there but not in L1 and
  L2 entries (bits 9-55).
- The file is capped below 2^56 bytes (lines 469-471, 524-525).

## Review of 2026-12-23 (two read-only agents) and what was done

- **Fixed:** a backing file name that directly follows the header with no extension area and no terminator (old images)
  was refused because the name bytes were parsed as an extension. The extension walk now ends where the name begins
  (spec lines 275-278). A name that starts inside an extension is still refused.
- **Fixed:** the refcount table cap is 8 MiB (reader and writer), see above.
- **Kept, deliberately:** the corrupt bit (incompatible bit 1) is refused for reading although the spec only forbids
  writing (lines 104-107); an L1 index at or past `l1_size`, a standard cluster wholly past the end of the file, and
  `cluster_bits` above 21 are errors (the spec is silent or only notes QEMU's limits).
- **Not checked:** the autoclear combinations (raw-external-data needs external-data; bitmaps bit needs the extension);
  the reader consumes neither bit. Header padding is not required to be zero.
- The writer review ran 88 images (cluster_bits 9, 12 and 16; sizes at every cluster and L2 boundary, the empty image,
  a multi-refcount-block image) through `qemu-img check` 11.1.4: no error, leak or corruption.

## Oracle findings (2026-12-23, qemu-img 11.1.4)

- **Virtual size is kept in 512-byte sectors.** An image whose `size` header field is not a multiple of 512 loses its
  tail in qemu (`info` reports the size rounded down: a 1-byte source gave 0, a 513-byte source gave 512), although the
  spec calls the field a size in bytes (line 50-51). `qemu-img convert` from a raw source rounds up instead. The writer
  now rounds the stored size up to a whole sector and the bytes past the source read as zeros. Our reader still gives
  the exact byte size the header holds.
- Reading qemu's own images (compat 0.10 and 1.1; cluster sizes 512, 4096, 65536; zero-flag and unallocated clusters;
  lazy refcounts with 64-bit refcounts) through `Image` matches `qemu-img convert -O raw` byte for byte. Compressed
  clusters give `Unsupported` and extended L2 is refused on open, as designed.
- `qemu-img check` keys relied on: exit status, `check-errors`, `corruptions` and `leaks` (absent counts as 0),
  `format`, `allocated-clusters` (absent when 0). `info`: top-level `format`, `virtual-size`, `cluster-size`.

## Write options (2026-12-23)

- Backing file: the name goes directly after the extension area (terminated by the type-0 extension), with no null byte;
  `backing_file_offset` points at it. The format extension is optional. qemu 11.1.4 reports `backing-filename` and
  `backing-filename-format` for the result. An empty format string is allowed (the spec is silent).
- Zero clusters: qemu stores a plain zero cluster as L2 entry `0x1` (bit 0 only) and a zero cluster that kept a host
  cluster as `offset | 1 | 1<<63`; `l2_zero_entry` produces both. With a backing file every all-zero source cluster is
  written as `0x1`, otherwise it would read the backing file.
- Refcount widths: sub-byte entries are packed least significant bit first; 21 `qemu-img`-made images (widths 1 to 64
  bits, three cluster sizes) matched `fill_block` byte for byte.
- These pieces were written from the raw copy `D:\reference\qcow2\qcow2.rst` (read directly on the owner's say-so), so
  their comments cite raw line numbers; since 2026-12-24 the module docs also cite `qemuspecs:qcow2@v11.1.4` sections (map below).

## Anchors through the qemuspecs tools (2026-12-24)

`qemuspecs:qcow2@v11.1.4` (commit d82d18399754, the same tag as the raw copy; imported into primarysource 2026-12-24) is
the spec as served by the MCP tools. Its sections map to the line numbers cited in the code comments, which are lines of
`qcow2.rst` at that tag. The code was first written against the raw copy; the section heading lines below were
recomputed from it, and `§10` was re-read through `qemuspecs_read` and matches (the 8 MB refcount table note, the
refcount formula, the table entry and block entry bit layouts). Sections other than `§10` were mapped by heading
position only and not re-read through the tool.

| Lines | Ref | Section |
|---|---|---|
| 2-13 | `qemuspecs:qcow2@v11.1.4§0` | Qcow2 Image File Format (big endian, 8-byte entries) |
| 14-190 | `§1` | Header |
| 191-238 | `§2` | Additional fields (version 3 and higher) |
| 239-248 | `§3` | Header padding |
| 249-282 | `§4` | Header extensions (types, padding, terminator, backing name placement) |
| 283-293 | `§5` | String header extensions (backing format name) |
| 453-510 | `§10` | Host cluster management (refcount table and blocks) |
| 511-623 | `§11` | Cluster mapping (L1, L2, standard and zero descriptors) |
| 624-678 | `§12` | Extended L2 entries (refused) |
| 679-754 | `§13` | Snapshots (refused) |

To cite a line, find its row, then read the section with `qemuspecs_read` and `¶n` for the block. The `@v11.1.4` form
resolves now that the tag is imported; a bare `qemuspecs:qcow2` reads the default pin, v11.2.0.

## Update 2026-12-27: external data files (`qcow2.data-file`)

Read through `qemuspecs:qcow2@v11.1.4` (MCP, no files): `§1` incompatible bit 2 and autoclear bit 1, `§4`/`§5` the name
extension 0x44415441, `§11` L2 entry and standard descriptor, `§10`/`§11` for refcounts. What the code does with them:

- The data file's clusters "are not refcounted" and "the offset field ... must match the guest offset" (`§1`); an L2 entry may
  have offset 0 with bit 63 set only with a data file (`§11`). `Image::open_with_data_file(meta, data)` reads guest clusters
  from `data` at that offset; `Image::open` refuses such an image with `Unsupported("external data file: supply the data
  source with Image::open_with_data_file")`. Compressed descriptors and internal snapshots are Malformed with a data file (`§1`).
- Autoclear bit 1 (raw external data) is informational: `qemu-img convert` still follows L2 with it set (an entry cleared by
  hand reads zeros though the data file has bytes; `oracle_datafile::live_unallocated_and_zero_clusters_read_zeros_with_the_raw_bit_too`).
  The spec's "may only be set with the data file bit" and "conflicts with backing files" are writer constraints and are not checked.
- `check::check` reads the metadata file only: data file clusters take no reference, an allocated descriptor whose offset is not
  its guest offset and a compressed descriptor are corruptions, and `data_clusters` equals qemu's `allocated-clusters` on the
  recorded `df-on`/`df-off` images. Whether the data file exists or is long enough is not checked.
- Fixtures `df-on`/`df-off` (`make.sh`): the `.data` file is what qemu left, the `.raw` is `qemu-img convert -O raw`.
