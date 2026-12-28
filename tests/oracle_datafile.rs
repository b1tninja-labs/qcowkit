//! External data files (`qemuspecs:qcow2@v11.1.4§1`, incompatible bit 2 and autoclear bit 1) against `qemu-img`
//! 11.1.4: `Image::open_with_data_file` must return the bytes `qemu-img convert -O raw` does.
//!
//! Two parts. The recorded part runs everywhere: `tests/oracle/recorded/df-*.qcow2` were made by `make.sh` (`df-on` with
//! the raw external data bit, `df-off` without), each with its data file `df-*.data`, the `df-*.raw` that
//! `qemu-img convert -O raw` made of it and `df-*.check.json`. The live part drives `qemu-img` and `qemu-io` (on `PATH`,
//! else inside the WSL distro `archlinux`) over cluster sizes and write patterns; when they are absent each live test
//! prints `SKIPPED: <reason>` and returns without asserting. Scratch files go under the system temp directory and are
//! removed.

use qcowkit::check::check;
use qcowkit::ext::external_data_file_name;
use qcowkit::{Error, Header, Image};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

/// (name, metadata qcow2, data file, `convert -O raw`, `check --output=json`, raw external data bit)
type Recorded = (
    &'static str,
    &'static [u8],
    &'static [u8],
    &'static [u8],
    &'static str,
    bool,
);

const IMAGES: [Recorded; 2] = [
    (
        "df-on",
        include_bytes!("oracle/recorded/df-on.qcow2"),
        include_bytes!("oracle/recorded/df-on.data"),
        include_bytes!("oracle/recorded/df-on.raw"),
        include_str!("oracle/recorded/df-on.check.json"),
        true,
    ),
    (
        "df-off",
        include_bytes!("oracle/recorded/df-off.qcow2"),
        include_bytes!("oracle/recorded/df-off.data"),
        include_bytes!("oracle/recorded/df-off.raw"),
        include_str!("oracle/recorded/df-off.check.json"),
        false,
    ),
];

fn field(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\": ");
    let at = json.find(&pat)? + pat.len();
    let rest = &json[at..];
    let end = rest.find([',', '\n', '}']).unwrap_or(rest.len());
    rest[..end].trim().parse().ok()
}

fn read_all<S: qcowkit::ByteSource, D: qcowkit::ByteSource>(
    img: &Image<S, D>,
    what: &str,
) -> Vec<u8> {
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

#[test]
fn recorded_images_read_like_qemu_img_convert() {
    for (name, qcow2, data, raw, _, raw_bit) in IMAGES {
        let img = Image::open_with_data_file(qcow2, data).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(img.header().has_external_data_file(), "{name}");
        assert_eq!(img.header().has_raw_external_data(), raw_bit, "{name}");
        let got = read_all(&img, name);
        assert_eq!(first_diff(&got, raw), None, "{name}");
        // The stored name is the one `make.sh` gave qemu-img.
        let h = Header::parse(qcow2).unwrap();
        let want = format!("{name}.data");
        assert_eq!(
            external_data_file_name(qcow2, &h).unwrap().as_deref(),
            Some(want.as_bytes()),
            "{name}"
        );
    }
}

#[test]
fn recorded_images_are_refused_by_open_and_name_the_data_file() {
    for (name, qcow2, ..) in IMAGES {
        match Image::open(qcow2) {
            Err(Error::Unsupported(what)) => assert!(what.contains("external data file"), "{name}"),
            other => panic!("{name}: {:?}", other.map(|_| ())),
        }
    }
}

#[test]
fn recorded_images_check_like_qemu_img() {
    for (name, qcow2, _, _, json, _) in IMAGES {
        let ours = check(qcow2).unwrap();
        assert!(ours.is_clean(), "{name}: {ours:?}");
        assert_eq!(field(json, "check-errors"), Some(0), "{name}");
        // qemu's `allocated-clusters` counts the guest clusters the L2 tables map: our data clusters.
        assert_eq!(
            field(json, "allocated-clusters"),
            Some(ours.data_clusters),
            "{name}"
        );
    }
}

#[test]
fn a_data_file_that_differs_reads_differently() {
    // The bytes come from the data source, not from anywhere in the metadata file.
    let (_, qcow2, data, raw, ..) = IMAGES[0];
    let mut other = data.to_vec();
    other[20 * 1024] ^= 0xff;
    let img = Image::open_with_data_file(qcow2, &other[..]).unwrap();
    let got = read_all(&img, "flipped");
    assert_eq!(first_diff(&got, raw), Some(20 * 1024));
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
            let dir = std::env::temp_dir()
                .join(format!("qcowkit-datafile-{}-{name}", std::process::id()));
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

/// Build a data file image with `cluster_size`, `raw_bit` and a seeded run of `qemu-io` writes, then compare our reads
/// and our check with qemu's.
fn live_case(qemu: &Tool, io: &Tool, dir: &Scratch, cluster_size: u64, raw_bit: bool, seed: u64) {
    let tag = format!(
        "c{cluster_size}-{}-s{seed}",
        if raw_bit { "on" } else { "off" }
    );
    let file = dir.file(&format!("{tag}.qcow2"));
    let data = dir.file(&format!("{tag}.data"));
    let size = cluster_size * 40;
    qemu.run(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        &format!(
            "data_file={},data_file_raw={},cluster_size={cluster_size}",
            qemu.path(&data),
            if raw_bit { "on" } else { "off" }
        ),
        &qemu.path(&file),
        &size.to_string(),
    ]);
    let mut rng = Rng(seed | 1);
    let mut args: Vec<String> = Vec::new();
    let mut cmds: Vec<String> = Vec::new();
    for i in 0..20 {
        let off = (rng.next() % (size / 512 - 1)) * 512;
        let max = (size - off).min(cluster_size * 3);
        let len = ((rng.next() % (max / 512)) + 1) * 512;
        cmds.push(if i % 4 == 1 {
            format!("write -z {off} {len}")
        } else {
            format!("write -P {} {off} {len}", 1 + i)
        });
    }
    // One whole aligned cluster of zeros and one of data, so zero-flagged and fully mapped clusters both occur.
    cmds.push(format!("write -z {} {cluster_size}", cluster_size * 7));
    cmds.push(format!("write -P 0x5a {} {cluster_size}", cluster_size * 9));
    for c in &cmds {
        args.push("-c".into());
        args.push(c.clone());
    }
    args.extend(["-f".into(), "qcow2".into(), qemu.path(&file)]);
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
    let meta = fs::read(&file).unwrap();
    let data_bytes = fs::read(&data).unwrap();
    let img = Image::open_with_data_file(meta.as_slice(), data_bytes.as_slice())
        .unwrap_or_else(|e| panic!("{tag}: open: {e}"));
    assert_eq!(img.header().has_raw_external_data(), raw_bit, "{tag}");
    let got = read_all(&img, &tag);
    assert!(
        first_diff(&got, &expect).is_none(),
        "{tag}: differs from qemu-img convert at byte {:?}; commands: {cmds:?}",
        first_diff(&got, &expect)
    );
    let json = qemu.run(&["check", "--output=json", "-U", &qemu.path(&file)]);
    let ours = check(meta.as_slice()).unwrap();
    assert!(ours.is_clean(), "{tag}: {ours:?}");
    assert_eq!(field(&json, "check-errors"), Some(0), "{tag}");
    // qemu counts a zero cluster that keeps its offset as allocated; we count only those that read data.
    let theirs = field(&json, "allocated-clusters").unwrap();
    assert!(
        ours.data_clusters <= theirs,
        "{tag}: ours {ours:?} qemu {json}"
    );
}

#[test]
fn live_data_file_images_read_as_qemu_img_does() {
    let Some((qemu, io)) = tools_or_skip("live_data_file_images_read_as_qemu_img_does") else {
        return;
    };
    let dir = Scratch::new("live");
    for cluster_size in [512u64, 4096, 65536] {
        for raw_bit in [false, true] {
            for seed in [1u64, 4242] {
                live_case(&qemu, &io, &dir, cluster_size, raw_bit, seed);
            }
        }
    }
}

#[test]
fn live_unallocated_and_zero_clusters_read_zeros_with_the_raw_bit_too() {
    let Some((qemu, io)) =
        tools_or_skip("live_unallocated_and_zero_clusters_read_zeros_with_the_raw_bit_too")
    else {
        return;
    };
    // `qemu-img` consults the L2 table even with the raw bit: an entry cleared by hand reads zeros, whatever the data
    // file holds there. That is why `Image::read_at` follows L2 in both modes.
    let dir = Scratch::new("raw-l2");
    let file = dir.file("r.qcow2");
    let data = dir.file("r.data");
    qemu.run(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        &format!(
            "data_file={},data_file_raw=on,cluster_size=4096",
            qemu.path(&data)
        ),
        &qemu.path(&file),
        "64k",
    ]);
    io.run(&[
        "-c",
        "write -P 0x77 0 64k",
        "-f",
        "qcow2",
        &qemu.path(&file),
    ]);
    let mut meta = fs::read(&file).unwrap();
    let h = Header::parse(meta.as_slice()).unwrap();
    let l1 = usize::try_from(h.l1_table_offset).unwrap();
    let l2 = usize::try_from(
        u64::from_be_bytes(meta[l1..l1 + 8].try_into().unwrap()) & 0x00ff_ffff_ffff_fe00,
    )
    .unwrap();
    // Clear the L2 entries of guest clusters 3 (empty) and 4 (zero flag).
    meta[l2 + 24..l2 + 32].fill(0);
    meta[l2 + 32..l2 + 40].copy_from_slice(&((4u64 << 12) | (1 << 63) | 1).to_be_bytes());
    fs::write(&file, &meta).unwrap();
    let raw = dir.file("r.raw");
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
    let data_bytes = fs::read(&data).unwrap();
    assert!(
        data_bytes[3 * 4096..5 * 4096].iter().all(|&b| b == 0x77),
        "the data file keeps its bytes"
    );
    let img = Image::open_with_data_file(meta.as_slice(), data_bytes.as_slice()).unwrap();
    assert!(img.header().has_raw_external_data());
    let got = read_all(&img, "raw-l2");
    assert_eq!(first_diff(&got, &expect), None);
    assert!(got[3 * 4096..5 * 4096].iter().all(|&b| b == 0));
    assert!(got[2 * 4096..3 * 4096].iter().all(|&b| b == 0x77));
}
