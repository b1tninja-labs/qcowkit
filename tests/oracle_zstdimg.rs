//! Whole qcow2 images with `compression_type=zstd` (`qcow2.compressed-zstd`; `qemuspecs:qcow2@v11.1.4§2` for the
//! compression type and its incompatible bit, `§11` for the compressed descriptor) against `qemu-img` 11.1.4.
//!
//! Two parts. The recorded part runs everywhere: `tests/oracle/recorded/zstdimg-*.qcow2` were made by `make.sh` with
//! `qemu-img convert -c -o compression_type=zstd`, `zstdimg-*.raw` from `qemu-img convert -O raw` and
//! `zstdimg-*.check.json` from `qemu-img check --output=json`. The live part drives `qemu-img` (on `PATH`, else
//! inside the WSL distro `archlinux`) over cluster sizes 512 B to 2 MiB and data of every kind; when `qemu-img` is
//! absent, or was built without zstd, each live test prints `SKIPPED: <reason>` and returns without asserting. Scratch
//! files go under the system temp directory and are removed.

#![allow(clippy::cast_possible_truncation)]

use qcowkit::check::check;
use qcowkit::{ClusterKind, Image, SubclusterKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

/// `compression_type` 1 is zstd, and the incompatible feature bit 3 says the field is present (`§2`).
const COMPRESSION_TYPE_BIT: u64 = 1 << 3;
const EXTENDED_L2_BIT: u64 = 1 << 4;

/// (name, image, what `qemu-img convert -O raw` made of it, `qemu-img check --output=json`)
const IMAGES: [(&str, &[u8], &[u8], &str); 4] = [
    (
        "zstdimg-512",
        include_bytes!("oracle/recorded/zstdimg-512.qcow2"),
        include_bytes!("oracle/recorded/zstdimg-512.raw"),
        include_str!("oracle/recorded/zstdimg-512.check.json"),
    ),
    (
        "zstdimg-4k",
        include_bytes!("oracle/recorded/zstdimg-4k.qcow2"),
        include_bytes!("oracle/recorded/zstdimg-4k.raw"),
        include_str!("oracle/recorded/zstdimg-4k.check.json"),
    ),
    (
        "zstdimg-64k",
        include_bytes!("oracle/recorded/zstdimg-64k.qcow2"),
        include_bytes!("oracle/recorded/zstdimg-64k.raw"),
        include_str!("oracle/recorded/zstdimg-64k.check.json"),
    ),
    (
        "zstdimg-extl2-16k",
        include_bytes!("oracle/recorded/zstdimg-extl2-16k.qcow2"),
        include_bytes!("oracle/recorded/zstdimg-extl2-16k.raw"),
        include_str!("oracle/recorded/zstdimg-extl2-16k.check.json"),
    ),
];

/// Whole-image read in one call, then again in odd-sized pieces; both must agree.
fn read_all(img: &Image<&[u8]>, what: &str) -> Vec<u8> {
    let size = usize::try_from(img.header().size).unwrap();
    let mut whole = vec![0xeeu8; size];
    img.read_at(0, &mut whole)
        .unwrap_or_else(|e| panic!("{what}: read: {e}"));
    let mut pieces = vec![0xeeu8; size];
    let (mut pos, mut step) = (0, 1);
    while pos < size {
        let n = step.min(size - pos);
        img.read_at(pos as u64, &mut pieces[pos..pos + n]).unwrap();
        pos += n;
        step = (step * 7 + 3) % 3000 + 1;
    }
    assert!(whole == pieces, "{what}: chunked reads differ");
    whole
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    if a.len() != b.len() {
        return Some(a.len().min(b.len()));
    }
    a.iter().zip(b).position(|(x, y)| x != y)
}

/// The scalar value of `key` among the top-level keys of a flat JSON object (`qemu-img check`'s output).
fn top_level(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let at = json.find(&pat)?;
    let rest = json[at + pat.len()..].trim_start();
    let end = rest.find(['\n', ',', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

/// How many guest clusters (of the image's cluster size) are compressed, by our tables.
fn count_compressed(img: &Image<&[u8]>) -> u64 {
    let cs = img.header().cluster_size();
    let mut n = 0;
    let mut at = 0;
    while at < img.header().size {
        let compressed = if img.header().has_extended_l2() {
            matches!(
                img.map_subcluster(at),
                Ok(SubclusterKind::Compressed { .. })
            )
        } else {
            matches!(img.map_cluster(at), Ok(ClusterKind::Compressed { .. }))
        };
        n += u64::from(compressed);
        at += cs;
    }
    n
}

#[test]
fn recorded_zstd_images_read_as_qemu_img_does() {
    for (name, image, raw, _) in IMAGES {
        let img = Image::open(image).unwrap_or_else(|e| panic!("{name}: open: {e}"));
        // The header fields that make it a zstd image.
        assert_eq!(img.header().version, 3, "{name}");
        assert_eq!(img.header().compression_type, 1, "{name}");
        assert!(
            img.header().incompatible_features & COMPRESSION_TYPE_BIT != 0,
            "{name}: incompatible bit 3"
        );
        assert_eq!(
            img.header().incompatible_features & EXTENDED_L2_BIT != 0,
            name.contains("extl2"),
            "{name}"
        );
        assert_eq!(img.header().size, raw.len() as u64, "{name}");
        let got = read_all(&img, name);
        assert!(
            first_diff(&got, raw).is_none(),
            "{name}: differs from qemu-img convert at byte {:?}",
            first_diff(&got, raw)
        );
        assert!(count_compressed(&img) >= 2, "{name}");
    }
}

#[test]
fn recorded_zstd_images_check_clean_with_qemus_count() {
    for (name, image, _, json) in IMAGES {
        let img = Image::open(image).unwrap();
        let ours = check(image).unwrap_or_else(|e| panic!("{name}: check: {e}"));
        assert!(ours.is_clean(), "{name}: {ours:?}");
        assert_eq!(top_level(json, "check-errors"), Some(0), "{name}");
        assert_eq!(
            Some(ours.compressed_clusters),
            top_level(json, "compressed-clusters"),
            "{name}"
        );
        assert_eq!(ours.compressed_clusters, count_compressed(&img), "{name}");
    }
}

#[test]
fn a_zstd_frame_is_not_read_as_deflate() {
    // The compression type alone decides the decoder: a zstd image whose header says deflate must fail to read
    // rather than yield bytes.
    let (name, image, raw, _) = IMAGES[1];
    // (`Image::open` refuses the incompatible bit with a zero type, so the header is replaced after opening.)
    let opened = Image::open(image).unwrap();
    let h = qcowkit::Header {
        compression_type: 0,
        ..*opened.header()
    };
    let img = Image::from_parts(image, h);
    assert_eq!(img.header().compression_type, 0, "{name}");
    let mut buf = vec![0u8; raw.len()];
    assert!(
        img.read_at(0, &mut buf).is_err(),
        "a zstd frame read as deflate returned bytes"
    );
}

#[test]
fn recorded_zstd_descriptors_span_what_the_spec_says() {
    // `§11`: the data starts at the offset (bits 0 to x-1) and runs to the end of the last of the counted sectors, the
    // count being bits x to 61 plus one, from the sector that holds the offset. Computed here from the raw L2 entry,
    // not by the library, and compared with what `map_cluster` reports (images without extended L2 only).
    for (name, image, _, _) in &IMAGES[..3] {
        let img = Image::open(*image).unwrap();
        let h = img.header();
        let x = 62 - (h.cluster_bits - 8);
        let mut seen = 0;
        for g in 0..h.size.div_ceil(h.cluster_size()) {
            let entry = get64(image, l2_at(image, g));
            if entry & (1 << 62) == 0 {
                continue;
            }
            let host = entry & ((1u64 << x) - 1);
            let extra = (entry >> x) & ((1 << (62 - x)) - 1);
            let size = (extra + 1) * 512 - host % 512;
            assert_eq!(
                img.map_cluster(g * h.cluster_size()),
                Ok(ClusterKind::Compressed {
                    host_offset: host,
                    size
                }),
                "{name}: guest cluster {g}"
            );
            seen += 1;
        }
        assert!(seen >= 2, "{name}");
    }
}

mod harness {
    use super::{Command, Output, Path, PathBuf, WSL_DISTRO, fs};

    pub struct Tool {
        prefix: Vec<String>,
        wsl: bool,
    }

    impl Tool {
        pub fn locate(program: &str) -> Option<Self> {
            let direct = Self {
                prefix: vec![program.to_string()],
                wsl: false,
            };
            if direct.probe() {
                return Some(direct);
            }
            let wsl = Self {
                prefix: ["wsl.exe", "-d", WSL_DISTRO, "-e", program]
                    .map(String::from)
                    .to_vec(),
                wsl: true,
            };
            wsl.probe().then_some(wsl)
        }

        fn probe(&self) -> bool {
            self.output(&["--version"])
                .is_some_and(|o| o.status.success())
        }

        pub fn output(&self, args: &[&str]) -> Option<Output> {
            Command::new(&self.prefix[0])
                .args(&self.prefix[1..])
                .args(args)
                .output()
                .ok()
        }

        /// A path as the tool sees it (`D:\x` is `/mnt/d/x` inside WSL).
        pub fn path(&self, p: &Path) -> String {
            let s = p.to_str().expect("temp path is UTF-8");
            if !self.wsl {
                return s.to_string();
            }
            let s = s.replace('\\', "/");
            let b = s.as_bytes();
            assert!(
                b.len() > 2 && b[1] == b':' && b[2] == b'/',
                "not a drive path: {s}"
            );
            format!("/mnt/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
        }

        pub fn run(&self, args: &[&str]) -> String {
            let o = self
                .output(args)
                .unwrap_or_else(|| panic!("could not start {:?}", self.prefix));
            assert!(
                o.status.success(),
                "{:?} {args:?} failed: {}\nstdout: {}\nstderr: {}",
                self.prefix,
                o.status,
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).into_owned()
        }
    }

    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("qcowkit-zstdimg-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }

        pub fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

use harness::{Scratch, Tool};

/// `qemu-img`, if it is there and can make zstd images; else prints `SKIPPED` and gives `None`.
fn zstd_qemu_or_skip(test: &str) -> Option<Tool> {
    let Some(qemu) = Tool::locate("qemu-img") else {
        eprintln!(
            "SKIPPED: {test}: `qemu-img` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
        return None;
    };
    let dir = Scratch::new("probe");
    let file = dir.file("probe.qcow2");
    let made = qemu.output(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        "compression_type=zstd",
        &qemu.path(&file),
        "1M",
    ]);
    if made.is_some_and(|o| o.status.success()) {
        Some(qemu)
    } else {
        eprintln!("SKIPPED: {test}: this qemu-img has no zstd; nothing was checked");
        None
    }
}

/// xorshift64*, deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// `len` bytes of one cluster-sized kind of data, picked by `kind`: zeros, a run, text-like, skewed random, uniform
/// random (qemu leaves the cluster uncompressed), a counter.
fn fill(rng: &mut Rng, kind: u64, len: usize, out: &mut Vec<u8>) {
    match kind % 6 {
        0 => out.resize(out.len() + len, 0),
        1 => out.resize(out.len() + len, (rng.next() | 1) as u8),
        2 => {
            let word = b"the quick brown fox jumps over the lazy dog ";
            out.extend((0..len).map(|i| word[i % word.len()]));
        }
        3 => out.extend((0..len).map(|_| b"aaaabbbccd"[(rng.next() % 10) as usize])),
        4 => out.extend((0..len).map(|_| rng.next() as u8)),
        _ => out.extend((0..len).map(|i| (i / 3) as u8)),
    }
}

/// A source of `clusters` clusters and a bit, each of a kind picked from the seed. The first six clusters are one of
/// each kind, so every kind appears at every size.
fn source(cluster_size: usize, clusters: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed | 1);
    let mut v = Vec::new();
    for i in 0..clusters {
        let kind = if i < 6 { i as u64 } else { rng.next() >> 7 };
        fill(&mut rng, kind, cluster_size, &mut v);
    }
    fill(&mut rng, 2, cluster_size / 2 + 1, &mut v);
    v
}

/// `qemu-img convert -c` of `data` with `opts`, `qemu-img convert -O raw` of the result, and the image's bytes.
fn live_case(qemu: &Tool, dir: &Scratch, tag: &str, data: &[u8], opts: &str) -> (Vec<u8>, Vec<u8>) {
    let src = dir.file(&format!("{tag}.src"));
    fs::write(&src, data).unwrap();
    let file = dir.file(&format!("{tag}.qcow2"));
    qemu.run(&[
        "convert",
        "-c",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-o",
        opts,
        &qemu.path(&src),
        &qemu.path(&file),
    ]);
    let raw = dir.file(&format!("{tag}.raw"));
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(&file),
        &qemu.path(&raw),
    ]);
    let image = fs::read(&file).unwrap();
    let expect = fs::read(&raw).unwrap();
    let _ = fs::remove_file(&src);
    (image, expect)
}

#[test]
fn live_zstd_images_read_as_qemu_img_does() {
    let Some(qemu) = zstd_qemu_or_skip("live_zstd_images_read_as_qemu_img_does") else {
        return;
    };
    let dir = Scratch::new("live");
    let mut total_compressed = 0;
    // The cluster sizes the task names, 512 B to the 2 MiB cap; `qemu-img` is slow through WSL, so the larger the
    // cluster the fewer clusters. Extended L2 starts at 16 KiB here as in `oracle_compressed.rs`.
    for (bits, clusters, extended) in [
        (9u32, 24usize, false),
        (12, 24, false),
        (16, 8, false),
        (21, 6, false),
        (14, 12, true),
        (16, 8, true),
    ] {
        let cs = 1usize << bits;
        let tag = format!("b{bits}-x{}", u8::from(extended));
        let data = source(cs, clusters, 1);
        let mut opts = format!("compat=1.1,cluster_size={cs},compression_type=zstd");
        if extended {
            opts.push_str(",extended_l2=on");
        }
        let (image, expect) = live_case(&qemu, &dir, &tag, &data, &opts);
        let img = Image::open(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: open: {e}"));
        assert_eq!(img.header().compression_type, 1, "{tag}");
        assert!(
            img.header().incompatible_features & COMPRESSION_TYPE_BIT != 0,
            "{tag}"
        );
        let got = read_all(&img, &tag);
        assert!(
            first_diff(&got, &expect).is_none(),
            "{tag}: differs from qemu-img convert at byte {:?}",
            first_diff(&got, &expect)
        );
        // The data written is the data read (qemu pads the last cluster with zeros).
        assert!(got.starts_with(&data), "{tag}: not the source bytes");
        let compressed = count_compressed(&img);
        // Zero, run, text, skewed and counter clusters compress; the uniform random one stays a standard cluster.
        assert!(compressed >= 4, "{tag}: {compressed}");
        // `check` does not walk Extended L2 Entries (it reads 8-byte entries; see its module documentation), and a mix
        // of standard and compressed clusters would be misread there.
        if !extended {
            let report = check(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: {e}"));
            assert!(report.is_clean(), "{tag}: {report:?}");
            assert_eq!(report.compressed_clusters, compressed, "{tag}");
        }
        total_compressed += compressed;
    }
    assert!(total_compressed > 30, "{total_compressed}");
}

#[test]
fn live_zstd_check_counts_as_qemu_does() {
    let Some(qemu) = zstd_qemu_or_skip("live_zstd_check_counts_as_qemu_does") else {
        return;
    };
    let dir = Scratch::new("livecheck");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        let data = source(cs, 40, 5);
        let tag = format!("b{bits}");
        let (image, _) = live_case(
            &qemu,
            &dir,
            &tag,
            &data,
            &format!("cluster_size={cs},compression_type=zstd"),
        );
        let file = dir.file(&format!("{tag}.qcow2"));
        let json = qemu.run(&["check", "--output=json", &qemu.path(&file)]);
        let ours = check(image.as_slice()).unwrap();
        assert!(ours.is_clean(), "{bits}: {ours:?}");
        assert_eq!(top_level(&json, "check-errors"), Some(0), "{bits}");
        assert_eq!(
            Some(ours.compressed_clusters),
            top_level(&json, "compressed-clusters"),
            "{bits}"
        );
    }
}

fn get64(img: &[u8], at: u64) -> u64 {
    u64::from_be_bytes(img[at as usize..at as usize + 8].try_into().unwrap())
}

fn put64(img: &mut [u8], at: u64, v: u64) {
    img[at as usize..at as usize + 8].copy_from_slice(&v.to_be_bytes());
}

/// The offset of the L2 entry of guest cluster `g` of an image without extended L2 entries.
fn l2_at(img: &[u8], g: u64) -> u64 {
    let h = qcowkit::Header::parse(img).unwrap();
    let per = h.cluster_size() / 8;
    let l1 = get64(img, h.l1_table_offset + 8 * (g / per));
    (l1 & 0x00ff_ffff_ffff_fe00) + 8 * (g % per)
}

fn set_refcount(img: &mut [u8], n: u64, v: u16) {
    let h = qcowkit::Header::parse(img).unwrap();
    let per = h.cluster_size() * 8 / 16;
    let block = get64(img, h.refcount_table_offset + 8 * (n / per));
    let at = (block + 2 * (n % per)) as usize;
    img[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

/// Our (corruptions, leaks) and qemu's for a hand-damaged copy of a zstd image.
fn compare_damage(qemu: &Tool, dir: &Scratch, name: &str, img: &[u8]) -> ((u64, u64), (u64, u64)) {
    let file = dir.file(&format!("{name}.qcow2"));
    fs::write(&file, img).unwrap();
    let o = qemu
        .output(&["check", "--output=json", &qemu.path(&file)])
        .expect("qemu-img runs");
    let json = String::from_utf8_lossy(&o.stdout).into_owned();
    let theirs = (
        top_level(&json, "corruptions").unwrap_or(0),
        top_level(&json, "leaks").unwrap_or(0),
    );
    let ours = check(img).unwrap_or_else(|e| panic!("{name}: {e}"));
    eprintln!("{name}: ours {ours:?}\n    qemu {json}");
    ((ours.corruptions, ours.leaks), theirs)
}

#[test]
fn damaged_zstd_images_are_judged_as_qemu_judges_them() {
    let Some(qemu) = zstd_qemu_or_skip("damaged_zstd_images_are_judged_as_qemu_judges_them") else {
        return;
    };
    let dir = Scratch::new("damage");
    let base = IMAGES[1].1;
    let h = qcowkit::Header::parse(base).unwrap();
    let cb = h.cluster_bits;
    let x = 62 - (cb - 8);
    // The third compressed guest cluster.
    let g = (0..h.size / h.cluster_size())
        .filter(|&g| {
            matches!(
                Image::open(base).unwrap().map_cluster(g * h.cluster_size()),
                Ok(ClusterKind::Compressed { .. })
            )
        })
        .nth(2)
        .expect("three compressed clusters");
    let entry_at = l2_at(base, g);
    let entry = get64(base, entry_at);
    assert!(entry & (1 << 62) != 0);
    let host = entry & ((1u64 << x) - 1);
    let first = host >> cb;

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut img = base.to_vec();
    set_refcount(&mut img, first, 0);
    cases.push(("refcount-of-its-first-cluster-zeroed", img));
    let mut img = base.to_vec();
    set_refcount(&mut img, first, 2);
    cases.push(("refcount-of-its-first-cluster-raised", img));
    let mut img = base.to_vec();
    put64(&mut img, entry_at, entry | (1 << 63));
    cases.push(("copied-bit-on-a-compressed-entry", img));
    // The same data, but a sector count that runs into clusters nothing else uses (or the end of the file).
    let mut img = base.to_vec();
    put64(&mut img, entry_at, entry | (15 << x));
    cases.push(("sector-count-raised-to-15", img));
    // An entry reaching into the header cluster.
    let mut img = base.to_vec();
    put64(&mut img, entry_at, (1 << 62) | 0x64);
    cases.push(("offset-in-the-header-cluster", img));
    // Two entries naming the same data.
    let mut img = base.to_vec();
    let other = l2_at(base, g + 2);
    put64(&mut img, other, entry);
    cases.push(("two-entries-one-compressed-data", img));
    let mut mismatches = Vec::new();
    for (name, img) in &cases {
        let (ours, theirs) = compare_damage(&qemu, &dir, name, img);
        if ours != theirs {
            mismatches.push(format!("{name}: ours {ours:?} qemu {theirs:?}"));
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
