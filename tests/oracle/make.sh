#!/bin/sh
# Deterministic qcow2 fixture builder. Read-only oracle use of qemu-img; writes only under $OUT.
set -eu
OUT="$1"; mkdir -p "$OUT"; cd "$OUT"
rm -f *.qcow2 *.raw *.data *.json *.txt
Q=qemu-img
$Q --version | head -1 > version.txt
# base raw with a little data
dd if=/dev/zero of=base.raw bs=1k count=256 2>/dev/null
printf 'HELLO-QCOW2' | dd of=base.raw bs=1 seek=0 conv=notrunc 2>/dev/null
printf 'TAIL' | dd of=base.raw bs=1 seek=200000 conv=notrunc 2>/dev/null
$Q convert -f raw -O qcow2 -o compat=0.10 base.raw v2.qcow2
$Q convert -f raw -O qcow2 -o compat=1.1 base.raw v3.qcow2
$Q convert -f raw -O qcow2 -o compat=1.1,cluster_size=4096 base.raw v3-4k.qcow2
$Q create -f qcow2 -o compat=1.1 empty.qcow2 1M
$Q create -f qcow2 -o compat=1.1,backing_file=v3.qcow2,backing_fmt=qcow2 overlay.qcow2
$Q convert -c -f raw -O qcow2 -o compat=1.1 base.raw compressed.qcow2
$Q create -f qcow2 -o compat=1.1,preallocation=metadata prealloc.qcow2 1M
# zero cluster: write data into clusters 0 and 2, then write zeroes over them with unmap off, so the L2 entries
# carry the zero flag and stay allocated (v3 only); cluster 1 stays unallocated.
$Q create -f qcow2 -o compat=1.1 zero.qcow2 1M
qemu-io -f qcow2 -c 'write -P 0xab 0 64k' -c 'write -P 0xcd 128k 64k' -c 'write -z 0 64k' -c 'write -z 128k 64k' zero.qcow2 >/dev/null
# corrupt refcount: flip a byte in the refcount table of a copy (offset from header field)
cp v3.qcow2 corrupt-refcount.qcow2
RT=$(od -An -t u1 -j 48 -N 8 v3.qcow2 | awk '{print ($1*72057594037927936)+($2*281474976710656)+($3*1099511627776)+($4*4294967296)+($5*16777216)+($6*65536)+($7*256)+$8}')
printf '\377' | dd of=corrupt-refcount.qcow2 bs=1 seek=$RT conv=notrunc 2>/dev/null
# extended L2 entries (incompatible bit 4, subclusters of cluster_size/32): a mix of allocated, zero and unallocated
# subclusters in one cluster (extl2-16k), whole-cluster allocated and zero clusters, and a 32k-cluster image. The
# `.raw` next to each is `qemu-img convert -O raw`, the bytes `Image::read_at` must return.
$Q create -f qcow2 -o extended_l2=on,cluster_size=16384 extl2-16k.qcow2 128k
qemu-io -f qcow2 -c 'write -P 0xab 512 1k' -c 'write -P 0xcd 20k 512' -c 'write -P 0x11 32k 16k' -c 'write -z 32k 1k' -c 'write -z 5k 512' -c 'write -z 48k 16k' -c 'write -P 0x22 64k 16k' -c 'write -P 0x33 96k 512' extl2-16k.qcow2 >/dev/null
$Q create -f qcow2 -o extended_l2=on,cluster_size=32768 extl2-32k.qcow2 128k
qemu-io -f qcow2 -c 'write -P 0xab 2k 2k' -c 'write -P 0xcd 66k 3k' -c 'write -z 3k 1k' extl2-32k.qcow2 >/dev/null
for f in extl2-16k extl2-32k; do
  $Q convert -f qcow2 -O raw "$f.qcow2" "$f.raw"
done
# compressed clusters (`convert -c`, deflate, the default compression type; `qemuspecs:qcow2@v11.1.4§11`): `comp.raw` is
# deterministic and mixes a zero cluster, repeated text, hex digests and numbers, and its length is not a cluster
# multiple. One image per descriptor shape: 512-byte clusters (the sector count is one bit wide), 4 KiB clusters, and
# 16 KiB clusters with extended L2 entries. The `.raw` next to each is `qemu-img convert -O raw`, the bytes
# `Image::read_at` must return; the `.check.json` is `qemu-img check --output=json`.
{ head -c 4096 /dev/zero; yes 'compressed cluster of qcow2' | head -c 20000
  i=0; while [ $i -lt 400 ]; do echo $i | sha256sum; i=$((i+1)); done; seq 1 4000; } > comp.raw
$Q convert -c -f raw -O qcow2 -o compat=1.1,cluster_size=512 comp.raw comp-512.qcow2
$Q convert -c -f raw -O qcow2 -o compat=1.1,cluster_size=4096 comp.raw comp-4k.qcow2
$Q convert -c -f raw -O qcow2 -o extended_l2=on,cluster_size=16384 comp.raw comp-extl2-16k.qcow2
for f in comp-512 comp-4k comp-extl2-16k; do
  $Q convert -f qcow2 -O raw "$f.qcow2" "$f.raw"
  $Q check --output=json -U "$f.qcow2" > "$f.check.json" 2>"$f.check.err" || true
done
rm -f comp.raw
# compressed clusters with compression_type=zstd (`convert -c -o compression_type=zstd`; `qemuspecs:qcow2@v11.1.4§2`
# and `§11`): `zimg.raw` is deterministic and mixes zeros, repeated text, hex digests, numbers and 6000 bytes of
# incompressible data (python's seeded Random), and its length is not a cluster multiple. One image per descriptor shape,
# as for the deflate images above. `.raw` is `qemu-img convert -O raw`, `.check.json` is `qemu-img check --output=json`.
{ head -c 4096 /dev/zero; yes 'zstd compressed cluster of qcow2' | head -c 20000
  python3 -c 'import random,sys; sys.stdout.buffer.write(random.Random(7).randbytes(6000))'
  i=0; while [ $i -lt 400 ]; do echo $i | sha256sum; i=$((i+1)); done; seq 1 4000; head -c 3000 /dev/zero; } > zimg.raw
$Q convert -c -f raw -O qcow2 -o compat=1.1,cluster_size=512,compression_type=zstd zimg.raw zstdimg-512.qcow2
$Q convert -c -f raw -O qcow2 -o compat=1.1,cluster_size=4096,compression_type=zstd zimg.raw zstdimg-4k.qcow2
$Q convert -c -f raw -O qcow2 -o compat=1.1,cluster_size=65536,compression_type=zstd zimg.raw zstdimg-64k.qcow2
$Q convert -c -f raw -O qcow2 -o extended_l2=on,cluster_size=16384,compression_type=zstd zimg.raw zstdimg-extl2-16k.qcow2
for f in zstdimg-512 zstdimg-4k zstdimg-64k zstdimg-extl2-16k; do
  $Q convert -f qcow2 -O raw "$f.qcow2" "$f.raw"
  $Q check --output=json -U "$f.qcow2" > "$f.check.json" 2>"$f.check.err" || true
done
rm -f zimg.raw
for f in v2 v3 v3-4k empty overlay compressed prealloc zero corrupt-refcount extl2-16k extl2-32k; do
  $Q info --output=json -U "$f.qcow2" > "$f.info.json" 2>"$f.info.err" || true
  $Q check --output=json -U "$f.qcow2" > "$f.check.json" 2>"$f.check.err" || true
  $Q map --output=json -U "$f.qcow2" > "$f.map.json" 2>"$f.map.err" || true
done
# snapshots: 0, 1 and 3 snapshots and one with a long name, 512-byte clusters so the files stay small. The dates are
# the moment of creation, so a regenerated fixture has other bytes (and another SHA256SUMS line) than the recorded one.
for n in snap-0 snap-1 snap-3 snap-long; do $Q create -f qcow2 -o compat=1.1,cluster_size=512 $n.qcow2 64k >/dev/null; done
$Q snapshot -c one snap-1.qcow2
for n in alpha beta-2 gamma; do $Q snapshot -c $n snap-3.qcow2; done
$Q snapshot -c "long-snapshot-name-$(printf '%0200d' 7)" snap-long.qcow2
for f in snap-0 snap-1 snap-3 snap-long; do $Q info --output=json $f.qcow2 > $f.info.json; done
# external data files (incompatible bit 2, `qemuspecs:qcow2@v11.1.4§1`): 4 KiB clusters, 64 KiB guest, data in guest clusters
# 0, 1 (partly zeroed with `write -z`), 5 and 15. `df-on` has the raw external data bit (every cluster is allocated and
# the data file is a standalone raw image), `df-off` does not (zero clusters are flagged in the L2 table, unwritten clusters
# are unallocated). `.data` is the external data file as qemu left it, `.raw` is `qemu-img convert -O raw` of the qcow2,
# the bytes `Image::open_with_data_file` must return. The name stored in the image is relative (`df-on.data`).
for m in on off; do
  $Q create -f qcow2 -o data_file=df-$m.data,data_file_raw=$m,cluster_size=4096 df-$m.qcow2 64k >/dev/null
  qemu-io -f qcow2 -c 'write -P 0xab 0 8k' -c 'write -z 4k 2k' -c 'write -P 0xcd 20k 4k' -c 'write -P 0xee 60k 4k' df-$m.qcow2 >/dev/null
  $Q convert -f qcow2 -O raw df-$m.qcow2 df-$m.raw
  $Q check --output=json -U df-$m.qcow2 > df-$m.check.json 2>df-$m.check.err || true
done
sha256sum *.qcow2 *.raw *.data > SHA256SUMS
ls -l *.qcow2
