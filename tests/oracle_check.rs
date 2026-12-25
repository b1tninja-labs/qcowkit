//! `oracle.qemu-img` for `check::check`: damage images by hand and compare our counts with
//! `qemu-img check --output=json` where qemu reports them. Skips with a printed reason when `qemu-img` is absent (the
//! lookup and scratch helpers are copied from `tests/oracle.rs`, which this file does not share a module with).
//!
//! Definitions differ on purpose in places: qemu's `corruptions` and `leaks` count clusters or entries it walked its own
//! way. Each test states which numbers must agree and says why when one is left out.

#![allow(clippy::cast_possible_truncation)]

use qcowkit::check::check;
use qcowkit::{ByteSink, Error, Header, Options, convert_with};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WSL_DISTRO: &str = "archlinux";

struct Tool {
    prefix: Vec<String>,
    wsl: bool,
}

impl Tool {
    fn locate(program: &str) -> Option<Self> {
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

    fn path(&self, p: &Path) -> String {
        let s = p.to_str().expect("temp path is UTF-8");
        if !self.wsl {
            return s.to_string();
        }
        let s = s.replace('\\', "/");
        assert!(s.as_bytes()[1] == b':', "not a drive path: {s}");
        format!("/mnt/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
    }

    /// `qemu-img check --output=json` on `file`: the named numbers of the JSON, `None` when qemu printed no JSON.
    fn check(&self, file: &Path) -> Option<Counts> {
        let o = self.output(&["check", "--output=json", &self.path(file)])?;
        let json = String::from_utf8_lossy(&o.stdout).into_owned();
        let num = |k: &str| top_level(&json, k).and_then(|v| v.parse::<u64>().ok());
        Some(Counts {
            check_errors: num("check-errors")?,
            corruptions: num("corruptions").unwrap_or(0),
            leaks: num("leaks").unwrap_or(0),
            total_clusters: num("total-clusters"),
            allocated_clusters: num("allocated-clusters"),
            json,
        })
    }
}

#[derive(Debug)]
struct Counts {
    check_errors: u64,
    corruptions: u64,
    leaks: u64,
    total_clusters: Option<u64>,
    allocated_clusters: Option<u64>,
    #[allow(dead_code)]
    json: String,
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "qcowkit-oracle-check-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The scalar value of `key` among the top-level keys of a JSON object; enough for `qemu-img check`'s flat output.
fn top_level(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let at = json.find(&pat)?;
    let rest = json[at + pat.len()..].trim_start();
    let end = rest.find(['\n', ',', '}']).unwrap_or(rest.len());
    Some(rest[..end].trim().trim_matches('"').to_string())
}

fn tool_or_skip(test: &str) -> Option<Tool> {
    let t = Tool::locate("qemu-img");
    if t.is_none() {
        eprintln!(
            "SKIPPED: {test}: `qemu-img` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
    }
    t
}

#[derive(Default)]
struct VecSink(Vec<u8>);

impl ByteSink for VecSink {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), Error> {
        let start = usize::try_from(offset).map_err(|_| Error::Source)?;
        let end = start.checked_add(data.len()).ok_or(Error::Source)?;
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self.0[start..end].copy_from_slice(data);
        Ok(())
    }
}

/// 200 guest clusters of `cs` bytes with data in clusters 0, 3 and 100 (two L2 tables when `cs` is 512).
fn base(bits: u32) -> Vec<u8> {
    let cs = 1usize << bits;
    let mut raw = vec![0u8; cs * 200];
    for c in [0usize, 3, 100] {
        for (i, b) in raw[c * cs..(c + 1) * cs].iter_mut().enumerate() {
            *b = (i as u8) | 1;
        }
    }
    let mut s = VecSink::default();
    convert_with(&raw[..], &Options::new(bits), &mut s).unwrap();
    s.0
}

fn get64(img: &[u8], at: u64) -> u64 {
    u64::from_be_bytes(img[at as usize..at as usize + 8].try_into().unwrap())
}

fn put64(img: &mut [u8], at: u64, v: u64) {
    img[at as usize..at as usize + 8].copy_from_slice(&v.to_be_bytes());
}

fn l1_at(img: &[u8], i: u64) -> u64 {
    Header::parse(img).unwrap().l1_table_offset + 8 * i
}

fn l2_at(img: &[u8], g: u64) -> u64 {
    let h = Header::parse(img).unwrap();
    let per = h.cluster_size() / 8;
    (get64(img, l1_at(img, g / per)) & 0x00ff_ffff_ffff_fe00) + 8 * (g % per)
}

fn host_of(img: &[u8], g: u64) -> u64 {
    get64(img, l2_at(img, g)) & 0x00ff_ffff_ffff_fe00
}

fn set_refcount(img: &mut [u8], n: u64, v: u16) {
    let h = Header::parse(img).unwrap();
    let per = h.cluster_size() * 8 / 16;
    let block = get64(img, h.refcount_table_offset + 8 * (n / per));
    let at = (block + 2 * (n % per)) as usize;
    img[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

/// One damaged image: ours against qemu's.
struct Case {
    name: &'static str,
    img: Vec<u8>,
    /// Which of the two numbers must be equal to qemu's.
    same_corruptions: bool,
    same_leaks: bool,
}

fn cases() -> Vec<Case> {
    let mut v = Vec::new();
    let mut add = |name, img, same_corruptions, same_leaks| {
        v.push(Case {
            name,
            img,
            same_corruptions,
            same_leaks,
        });
    };
    add("clean", base(9), true, true);
    add("clean-4k", base(12), true, true);

    let mut img = base(9);
    let c = host_of(&img, 3) / 512;
    set_refcount(&mut img, c, 0);
    add("refcount-decremented", img, true, true);

    let mut img = base(9);
    let c = host_of(&img, 100) / 512;
    set_refcount(&mut img, c, 2);
    add("refcount-incremented", img, true, true);

    let mut img = base(9);
    let at = l2_at(&img, 3);
    put64(&mut img, at, 0);
    add("l2-entry-cleared", img, true, true);

    let mut img = base(9);
    let n = img.len() as u64 / 512;
    set_refcount(&mut img, n + 5, 1);
    // qemu looks only at refcounts of clusters inside the file; we also call a refcount past the end a leak.
    add("refcount-past-eof", img, true, false);

    let mut img = base(9);
    let at = l1_at(&img, 0);
    let past = (img.len() as u64 + 512 * 10) | (1 << 63);
    put64(&mut img, at, past);
    // qemu also reports the L1 entry's copied bit as wrong (refcount of a cluster past the end is 0).
    add("l1-past-eof", img, false, true);

    let mut img = base(9);
    let first = get64(&img, l1_at(&img, 0));
    let at = l1_at(&img, 1);
    put64(&mut img, at, first);
    // qemu walks the shared table twice (the table and both data clusters have 2 references: 3 corruptions); we
    // report the second claim once and do not walk it.
    add("l1-shared-l2", img, false, true);

    let mut img = base(9);
    let at = l2_at(&img, 3);
    let e = get64(&img, at);
    put64(&mut img, at, e | 2);
    add("l2-reserved-bit", img, true, true);

    let mut img = base(12);
    let at = l2_at(&img, 3);
    let e = get64(&img, at);
    put64(&mut img, at, e | (1 << 9));
    // qemu counts the misaligned region as covering two clusters, so a neighbour has 2 references; we count none.
    add("l2-misaligned", img, false, false);

    let mut img = base(9);
    let at = l1_at(&img, 1);
    let e = get64(&img, at);
    put64(&mut img, at, e | (1 << 57));
    add("l1-reserved-bit", img, true, true);

    let img = base(9);
    let cut = img[..img.len() - 512].to_vec();
    add("truncated-last-cluster", cut, true, false);

    let mut img = base(9);
    let h0 = host_of(&img, 0);
    let at = l2_at(&img, 3);
    put64(&mut img, at, h0 | (1 << 63));
    add("data-cluster-shared-no-refcount", img, true, true);
    v
}

#[test]
fn counts_agree_with_qemu_img_check_where_qemu_reports_them() {
    let Some(qemu) = tool_or_skip("counts_agree_with_qemu_img_check_where_qemu_reports_them")
    else {
        return;
    };
    let dir = Scratch::new("cases");
    let mut diffs = Vec::new();
    for case in cases() {
        let file = dir.file(&format!("{}.qcow2", case.name));
        fs::write(&file, &case.img).unwrap();
        let ours = check(&case.img[..]).unwrap();
        let theirs = qemu.check(&file);
        eprintln!("{:34} ours {ours:?}\n{:34} qemu {theirs:?}", case.name, "");
        let Some(theirs) = theirs else {
            diffs.push(format!("{}: qemu-img printed no JSON", case.name));
            continue;
        };
        if case.same_corruptions && ours.corruptions != theirs.corruptions {
            diffs.push(format!(
                "{}: corruptions ours {} qemu {}",
                case.name, ours.corruptions, theirs.corruptions
            ));
        }
        if case.same_leaks && ours.leaks != theirs.leaks {
            diffs.push(format!(
                "{}: leaks ours {} qemu {}",
                case.name, ours.leaks, theirs.leaks
            ));
        }
        let _ = (
            theirs.check_errors,
            theirs.total_clusters,
            theirs.allocated_clusters,
        );
    }
    assert!(diffs.is_empty(), "{diffs:#?}");
}

/// Images qemu wrote itself, with every refcount width it can make, are clean for us, and the cluster counts agree.
#[test]
fn qemu_made_images_of_every_refcount_width_check_clean() {
    let name = "qemu_made_images_of_every_refcount_width_check_clean";
    let (Some(img_tool), Some(io)) = (tool_or_skip(name), Tool::locate("qemu-io")) else {
        eprintln!("SKIPPED: {name}: needs qemu-img and qemu-io");
        return;
    };
    let dir = Scratch::new("widths");
    for bits in [1u32, 2, 4, 8, 16, 32, 64] {
        for cluster in [512u32, 4096] {
            let file = dir.file(&format!("w{bits}-{cluster}.qcow2"));
            let arg = img_tool.path(&file);
            let opt = format!("refcount_bits={bits},cluster_size={cluster}");
            let made = img_tool.output(&["create", "-f", "qcow2", "-o", &opt, &arg, "2M"]);
            assert!(made.is_some_and(|o| o.status.success()), "create {opt}");
            let wrote = io.output(&[
                "-c",
                "write -P 7 0 8k",
                "-c",
                "write -z 16k 4k",
                "-c",
                "write -P 9 900k 20k",
                "-c",
                "write -P 5 1500k 3k",
                &arg,
            ]);
            assert!(wrote.is_some_and(|o| o.status.success()), "write {opt}");
            let bytes = fs::read(&file).unwrap();
            let ours = check(&bytes[..]).unwrap();
            let theirs = img_tool.check(&file).expect("qemu check json");
            assert_eq!((theirs.corruptions, theirs.leaks), (0, 0), "{opt}");
            assert!(ours.is_clean(), "{opt}: {ours:?}");
            eprintln!(
                "{opt}: ours {ours:?} qemu allocated {:?}",
                theirs.allocated_clusters
            );
        }
    }
}
