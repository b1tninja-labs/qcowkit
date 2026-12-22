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
