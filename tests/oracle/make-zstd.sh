#!/bin/sh
# Deterministic Zstandard fixture builder for tests/zstd.rs. Read-only oracle use of `zstd`; writes only under $OUT.
# `<content>.raw` is the plain bytes (python's seeded Random, so the same on every machine); `<content>.<variant>.zst`
# is `zstd` output for it. The variants cover: levels 1/3/9/19 (different block mixes and literal modes), a frame
# without a content checksum (--no-check), a frame from a pipe (no Frame_Content_Size, a Window_Descriptor instead) and
# a 1 KiB window (--zstd=wlog=10), where blocks may not exceed the window.
set -eu
OUT="$1"; mkdir -p "$OUT"; cd "$OUT"
rm -f *.raw *.zst SHA256SUMS
zstd --version | head -1 > version.txt
python3 - <<'PY'
import random
words = ("the of and to in qcow2 cluster refcount table header offset snapshot backing file image virtual disk "
         "compressed zstd frame block literal sequence match length state huffman weight stream window").split()
def text(n, seed):
    r = random.Random(seed); out = bytearray()
    while len(out) < n:
        out += (r.choice(words) + (" " if r.random() < 0.9 else ".\n")).encode()
    return bytes(out[:n])
def mixed(n, seed):
    r = random.Random(seed); out = bytearray()
    while len(out) < n:
        k = r.randrange(3); m = r.randrange(200, 4000)
        out += text(m, r.random()) if k == 0 else bytes(m) if k == 1 else r.randbytes(m)
    return bytes(out[:n])
files = {
    "text-300": text(300, 1),
    "text-20k": text(20000, 2),
    "random-4k": random.Random(3).randbytes(4096),
    "zeros-20k": bytes(20000),
    "pattern-20k": bytes((i * 7 + (i >> 8)) % 251 for i in range(20000)),
    "mixed-60k": mixed(60000, 4),
}
for name, data in files.items():
    open(name + ".raw", "wb").write(data)
PY
z() { zstd -q -f "$@"; }
for l in 1 3; do z -$l -o text-300.l$l.zst text-300.raw; done
for l in 1 3 9 19; do z -$l -o text-20k.l$l.zst text-20k.raw; done
z -3 --no-check -o text-20k.nocheck.zst text-20k.raw
z -3 -c < text-20k.raw > text-20k.stdin.zst
z -3 --zstd=wlog=10 -o text-20k.wlog10.zst text-20k.raw
z -3 -o random-4k.l3.zst random-4k.raw
for l in 3 19; do z -$l -o zeros-20k.l$l.zst zeros-20k.raw; done
for l in 1 19; do z -$l -o pattern-20k.l$l.zst pattern-20k.raw; done
for l in 3 19; do z -$l -o mixed-60k.l$l.zst mixed-60k.raw; done
sha256sum *.raw *.zst > SHA256SUMS
ls -l *.zst
