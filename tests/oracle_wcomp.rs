//! `oracle.qemu-img` for `qcow2.write-compressed`: images written with [`Options::compress`] against `qemu-img` 11.1.4.
//!
//! The binary is looked for on `PATH` first and then inside the WSL distro `archlinux`; when it is absent each test prints
//! `SKIPPED: <reason>` and returns without asserting (a skip is not a pass). Scratch files live under the system temp
//! directory and are removed. What is asserted: `qemu-img check` finds no error, corruption or leak (so the refcounts of
//! the host clusters that compressed spans share are what qemu computes), and `qemu-img convert -O raw` gives back the
//! source (so qemu inflates our DEFLATE streams).

#![allow(clippy::cast_possible_truncation)]

use qcowkit::{Backing, ClusterKind, Image, Options, ZeroClusters, convert_with};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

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
                std::env::temp_dir().join(format!("qcowkit-wcomp-{}-{name}", std::process::id()));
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

fn qemu_or_skip(test: &str) -> Option<Tool> {
    let t = Tool::locate("qemu-img");
    if t.is_none() {
        eprintln!(
            "SKIPPED: {test}: `qemu-img` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
    }
    t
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

/// `clusters` clusters of every kind in turn (text, runs, skewed bytes, a counter, noise, zeros, sparse) and a tail.
fn source(cs: usize, clusters: usize, tail: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed | 1);
    let text = b"the quick brown fox jumps over the lazy dog ";
    let mut v = Vec::new();
    for i in 0..clusters {
        match (i as u64 + (rng.next() >> 61)) % 7 {
            0 => v.extend((0..cs).map(|k| text[k % text.len()])),
            1 => v.extend(std::iter::repeat_n((rng.next() | 1) as u8, cs)),
            2 => v.extend((0..cs).map(|_| b"aaaabbbccd"[(rng.next() % 10) as usize])),
            3 => v.extend((0..cs).map(|k| (k / 3) as u8)),
            4 => v.extend((0..cs).map(|_| rng.next() as u8)),
            5 => v.resize(v.len() + cs, 0),
            _ => v.extend((0..cs).map(|k| if k % 61 == 0 { rng.next() as u8 } else { 0 })),
        }
    }
    v.extend((0..tail).map(|k| text[k % text.len()]));
    v
}

/// A growable in-memory sink.
struct Mem<'a>(&'a mut Vec<u8>);

impl qcowkit::ByteSink for Mem<'_> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), qcowkit::Error> {
        let at = usize::try_from(offset).map_err(|_| qcowkit::Error::Source)?;
        if self.0.len() < at + data.len() {
            self.0.resize(at + data.len(), 0);
        }
        self.0[at..at + data.len()].copy_from_slice(data);
        Ok(())
    }
}

fn build(raw: &[u8], opts: &Options<'_>, tag: &str) -> Vec<u8> {
    let mut out = Vec::new();
    convert_with(raw, opts, &mut Mem(&mut out)).unwrap_or_else(|e| panic!("{tag}: {e}"));
    out
}

/// Write our image of `raw`, have qemu check it and convert it back; returns how many clusters are compressed.
fn round(qemu: &Tool, dir: &Scratch, tag: &str, raw: &[u8], opts: &Options<'_>) -> u64 {
    let out = build(raw, opts, tag);
    let file = dir.file(&format!("{tag}.qcow2"));
    fs::write(&file, &out).unwrap();
    let o = qemu
        .output(&["check", "--output=json", &qemu.path(&file)])
        .expect("start qemu-img check");
    let json = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        o.status.success(),
        "{tag}: check failed: {}\n{json}\n{}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    for key in ["check-errors", "corruptions", "leaks"] {
        let pat = format!("\"{key}\":");
        if let Some(at) = json.find(&pat) {
            let rest = json[at + pat.len()..].trim_start();
            let end = rest.find(['\n', ',', '}']).unwrap_or(rest.len());
            assert_eq!(rest[..end].trim(), "0", "{tag}: {key}\n{json}");
        }
    }
    let back = dir.file(&format!("{tag}.raw"));
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(&file),
        &qemu.path(&back),
    ]);
    let got = fs::read(&back).unwrap();
    let mut want = raw.to_vec();
    want.resize(raw.len().next_multiple_of(512), 0);
    let diff = got.iter().zip(&want).position(|(a, b)| a != b);
    assert!(
        got.len() == want.len() && diff.is_none(),
        "{tag}: qemu reads something else (len {} vs {}, first difference {diff:?})",
        got.len(),
        want.len()
    );
    let _ = fs::remove_file(&file);
    let _ = fs::remove_file(&back);
    let img = Image::open(&out[..]).unwrap();
    let cs = img.header().cluster_size();
    (0..img.header().size.div_ceil(cs))
        .filter(|&i| matches!(img.map_cluster(i * cs), Ok(ClusterKind::Compressed { .. })))
        .count() as u64
}

#[test]
fn compressed_images_are_accepted_by_qemu_img_and_read_back_as_the_source() {
    let Some(qemu) =
        qemu_or_skip("compressed_images_are_accepted_by_qemu_img_and_read_back_as_the_source")
    else {
        return;
    };
    let dir = Scratch::new("basic");
    // 512 byte clusters never hold a compressed span (it would not be smaller); 2 MiB is the cap on the cluster size.
    for (bits, clusters) in [
        (9u32, 60usize),
        (10, 60),
        (12, 70),
        (13, 40),
        (16, 30),
        (18, 12),
        (21, 5),
    ] {
        let cs = 1usize << bits;
        for tail in [0, 1, cs / 2 + 7] {
            let raw = source(cs, clusters, tail, u64::from(bits) * 31 + tail as u64);
            let opts = Options {
                compress: true,
                ..Options::new(bits)
            };
            let n = round(&qemu, &dir, &format!("b{bits}-t{tail}"), &raw, &opts);
            if bits >= 10 {
                assert!(n >= 3, "bits {bits}: only {n} compressed clusters");
            } else {
                assert_eq!(n, 0, "bits {bits}");
            }
        }
    }
}

#[test]
fn compressed_images_with_every_refcount_width_are_accepted_by_qemu_img() {
    let Some(qemu) =
        qemu_or_skip("compressed_images_with_every_refcount_width_are_accepted_by_qemu_img")
    else {
        return;
    };
    let dir = Scratch::new("widths");
    for bits in [12u32, 16] {
        let cs = 1usize << bits;
        // Many one-sector spans, so a host cluster is shared by far more spans than a narrow refcount can count.
        let mut raw: Vec<u8> = (0..300usize)
            .flat_map(|i| std::iter::repeat_n((i % 250 + 1) as u8, cs))
            .collect();
        raw.extend(source(cs, 20, 5, 77));
        for order in 1..=6u32 {
            let opts = Options {
                refcount_order: order,
                compress: true,
                ..Options::new(bits)
            };
            let n = round(&qemu, &dir, &format!("w{bits}-{order}"), &raw, &opts);
            assert!(n >= 300, "bits {bits} order {order}: {n}");
        }
    }
}

#[test]
fn compressed_images_with_zero_clusters_and_a_backing_name_are_accepted_by_qemu_img() {
    let Some(qemu) = qemu_or_skip(
        "compressed_images_with_zero_clusters_and_a_backing_name_are_accepted_by_qemu_img",
    ) else {
        return;
    };
    let dir = Scratch::new("zeros");
    let cs = 4096usize;
    let raw = source(cs, 50, 100, 5);
    let flag = Options {
        zero_clusters: ZeroClusters::Flag,
        compress: true,
        ..Options::new(12)
    };
    assert!(round(&qemu, &dir, "flag", &raw, &flag) >= 5);
    // A backing file full of 0xEE: every cluster of the source is written (the zero ones flagged), so none of it may
    // show through, and the compressed clusters sit next to the flagged ones. The name resolves next to the image.
    fs::write(
        dir.file("base.raw"),
        vec![0xEEu8; raw.len().next_multiple_of(512)],
    )
    .unwrap();
    let backed = Options {
        backing: Some(Backing {
            name: b"base.raw",
            format: Some(b"raw"),
        }),
        compress: true,
        ..Options::new(12)
    };
    assert!(round(&qemu, &dir, "backed", &raw, &backed) >= 5);
}
