//! Extended L2 entries (subclusters, `qemuspecs:qcow2@v11.1.4§12`) against `qemu-img` 11.1.4.
//!
//! Two parts. The recorded part runs everywhere: `tests/oracle/recorded/extl2-*.qcow2` were made by `make.sh`, with
//! `extl2-*.raw` from `qemu-img convert -O raw` and `extl2-*.map.json` from `qemu-img map --output=json`. The live
//! part drives `qemu-img` and `qemu-io` (on `PATH`, else inside the WSL distro `archlinux`) over a range of cluster
//! sizes and write patterns; when they are absent each live test prints `SKIPPED: <reason>` and returns without
//! asserting. Scratch files go under the system temp directory and are removed.

use qcowkit::{ClusterKind, Error, Image, SubclusterKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

const IMAGES: [(&str, &[u8], &[u8], &str); 2] = [
    (
        "extl2-16k",
        include_bytes!("oracle/recorded/extl2-16k.qcow2"),
        include_bytes!("oracle/recorded/extl2-16k.raw"),
        include_str!("oracle/recorded/extl2-16k.map.json"),
    ),
    (
        "extl2-32k",
        include_bytes!("oracle/recorded/extl2-32k.qcow2"),
        include_bytes!("oracle/recorded/extl2-32k.raw"),
        include_str!("oracle/recorded/extl2-32k.map.json"),
    ),
];

/// One run of `qemu-img map --output=json`: guest range and what qemu says about it.
struct Run {
    start: u64,
    length: u64,
    present: bool,
    zero: bool,
    data: bool,
    offset: Option<u64>,
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\": ");
    let at = line.find(&pat)? + pat.len();
    let rest = &line[at..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

/// The runs of a `qemu-img map --output=json` listing (one object per line, as qemu prints it).
fn runs(json: &str) -> Vec<Run> {
    json.lines()
        .filter(|l| l.contains("\"start\""))
        .map(|l| {
            let num = |k| field(l, k).and_then(|v| v.parse::<u64>().ok());
            let flag = |k| field(l, k) == Some("true");
            Run {
                start: num("start").unwrap(),
                length: num("length").unwrap(),
                present: flag("present"),
                zero: flag("zero"),
                data: flag("data"),
                offset: num("offset"),
            }
        })
        .collect()
}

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

/// Every subcluster of the image must have the kind qemu's map reports (and the same host offset for data).
fn check_map(img: &Image<&[u8]>, map: &[Run], what: &str) {
    let sub = img.header().subcluster_size();
    for r in map {
        let mut at = r.start;
        while at < r.start + r.length {
            let got = img
                .map_subcluster(at)
                .unwrap_or_else(|e| panic!("{what}: map_subcluster({at}): {e}"));
            let want_offset = r.offset.map(|o| o + (at - r.start));
            match got {
                SubclusterKind::Standard { host_offset } => {
                    assert!(
                        r.present && r.data && !r.zero,
                        "{what}: {at}: we say data, qemu says present={} data={} zero={}",
                        r.present,
                        r.data,
                        r.zero
                    );
                    assert_eq!(Some(host_offset), want_offset, "{what}: {at}: host offset");
                }
                SubclusterKind::Zero => {
                    assert!(
                        r.present && r.zero && !r.data,
                        "{what}: {at}: we say zero, qemu says present={} data={} zero={}",
                        r.present,
                        r.data,
                        r.zero
                    );
                }
                SubclusterKind::Compressed { .. } => {
                    panic!("{what}: {at}: these images have no compressed clusters")
                }
                SubclusterKind::Unallocated => {
                    assert!(
                        !r.present && r.zero && !r.data,
                        "{what}: {at}: we say unallocated, qemu says present={} data={} zero={}",
                        r.present,
                        r.data,
                        r.zero
                    );
                }
            }
            at += sub;
        }
    }
}

#[test]
fn recorded_extended_l2_images_read_as_qemu_img_did() {
    for (name, qcow2, raw, map) in IMAGES {
        let img = Image::open(qcow2).unwrap_or_else(|e| panic!("{name}: open: {e}"));
        assert!(img.header().has_extended_l2(), "{name}");
        assert_eq!(
            img.header().subcluster_size() * 32,
            img.header().cluster_size()
        );
        assert_eq!(img.header().size, raw.len() as u64, "{name}: size");
        let got = read_all(&img, name);
        assert!(
            first_diff(&got, raw).is_none(),
            "{name}: differs from qemu-img convert at byte {:?}",
            first_diff(&got, raw)
        );
        check_map(&img, &runs(map), name);
    }
}

#[test]
fn recorded_images_cover_every_subcluster_state() {
    // The fixtures are only worth anything if they contain what they were made to contain.
    let (mut standard, mut zero, mut unalloc, mut whole_zero, mut mixed) = (0, 0, 0, 0, 0);
    for (name, qcow2, _, _) in IMAGES {
        let img = Image::open(qcow2).unwrap();
        let cs = img.header().cluster_size();
        let sub = img.header().subcluster_size();
        let mut at = 0;
        while at < img.header().size {
            match img.map_cluster(at) {
                Ok(ClusterKind::Zero) => whole_zero += 1,
                Err(Error::Unsupported(_)) => mixed += 1,
                Ok(_) => {}
                Err(e) => panic!("{name}: {e}"),
            }
            let mut s = at;
            while s < at + cs {
                match img.map_subcluster(s).unwrap() {
                    SubclusterKind::Standard { .. } => standard += 1,
                    SubclusterKind::Zero => zero += 1,
                    SubclusterKind::Unallocated => unalloc += 1,
                    SubclusterKind::Compressed { .. } => panic!("{name}: unexpected compressed"),
                }
                s += sub;
            }
            at += cs;
        }
    }
    assert!(standard > 0 && zero > 0 && unalloc > 0 && whole_zero > 0 && mixed > 0);
}

#[test]
fn recorded_image_cluster_kind_matches_when_uniform() {
    // map_cluster on a 16 KiB-cluster image: cluster 3 (48k..64k) was `write -z` over unallocated, so all 32
    // subclusters have the zero bit; cluster 4 (64k) is fully written; cluster 0 mixes states.
    let img = Image::open(IMAGES[0].1).unwrap();
    assert_eq!(img.map_cluster(48 * 1024), Ok(ClusterKind::Zero));
    assert!(matches!(
        img.map_cluster(64 * 1024),
        Ok(ClusterKind::Standard { .. })
    ));
    assert!(matches!(img.map_cluster(0), Err(Error::Unsupported(_))));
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

        fn output(&self, args: &[&str]) -> Option<Output> {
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
                std::env::temp_dir().join(format!("qcowkit-extl2-{}-{name}", std::process::id()));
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

fn tools_or_skip(test: &str) -> Option<(Tool, Tool)> {
    let img = Tool::locate("qemu-img");
    let io = Tool::locate("qemu-io");
    if img.is_none() || io.is_none() {
        eprintln!(
            "SKIPPED: {test}: `qemu-img` and `qemu-io` are neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
    }
    img.zip(io)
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

/// Build an extended-L2 image with `cluster_size` through `qemu-io` writes at sub-sector-multiple offsets, then
/// compare our reads and our map with qemu's.
fn live_case(qemu: &Tool, io: &Tool, dir: &Scratch, cluster_size: u64, seed: u64) {
    let tag = format!("c{cluster_size}-s{seed}");
    let file = dir.file(&format!("{tag}.qcow2"));
    let size = cluster_size * 12;
    let sub = cluster_size / 32;
    qemu.run(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        &format!("extended_l2=on,cluster_size={cluster_size}"),
        &qemu.path(&file),
        &size.to_string(),
    ]);
    let mut rng = Rng(seed | 1);
    let mut cmds: Vec<String> = Vec::new();
    for i in 0..24 {
        // Offsets and lengths in whole 512-byte sectors, so subcluster-partial and subcluster-aligned writes both occur.
        let off = (rng.next() % (size / 512 - 1)) * 512;
        let max = (size - off).min(cluster_size * 2);
        let len = ((rng.next() % (max / 512)) + 1) * 512;
        // Aligned runs of whole subclusters are the ones that set zero bits in the L2 entry.
        let (off, len) = if i % 3 == 0 {
            let o = off / sub * sub;
            (o, ((len / sub).max(1) * sub).min(size - o))
        } else {
            (off, len)
        };
        if i % 4 == 1 {
            cmds.push(format!("write -z {off} {len}"));
        } else {
            cmds.push(format!("write -P {} {off} {len}", 1 + i));
        }
    }
    let mut args: Vec<String> = Vec::new();
    for c in &cmds {
        args.push("-c".into());
        args.push(c.clone());
    }
    args.extend(["-f".into(), "qcow2".into()]);
    args.push(qemu.path(&file));
    let cli: Vec<&str> = args.iter().map(String::as_str).collect();
    io.run(&cli);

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
    let expect = fs::read(&raw).unwrap();
    let image = fs::read(&file).unwrap();
    let img = Image::open(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: open: {e}"));
    assert!(img.header().has_extended_l2(), "{tag}");
    let got = read_all(&img, &tag);
    assert!(
        first_diff(&got, &expect).is_none(),
        "{tag}: differs from qemu-img convert at byte {:?}; commands: {cmds:?}",
        first_diff(&got, &expect)
    );
    let map = qemu.run(&["map", "--output=json", "-U", &qemu.path(&file)]);
    check_map(&img, &runs(&map), &tag);
}

#[test]
fn live_extended_l2_images_read_as_qemu_img_does() {
    let Some((qemu, io)) = tools_or_skip("live_extended_l2_images_read_as_qemu_img_does") else {
        return;
    };
    let dir = Scratch::new("live");
    for cluster_size in [16384u64, 65536, 131_072, 2 << 20] {
        for seed in [1u64, 4242] {
            live_case(&qemu, &io, &dir, cluster_size, seed);
        }
    }
}
