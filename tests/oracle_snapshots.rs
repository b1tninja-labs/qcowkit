//! `oracle.qemu-img` for the snapshot table (`qemuspecs:qcow2@v11.1.4§13`): `snapshots::list` against the
//! `snapshots` array of `qemu-img info --output=json`.
//!
//! Two kinds of test. The recorded ones read the images in `tests/oracle/recorded` (made by `make.sh` with qemu-img
//! 11.1.4) and the JSON recorded beside them, so they need no qemu and always run. The live ones create images with
//! `qemu-img snapshot -c` in a scratch directory and are skipped, loudly, when `qemu-img` is neither on `PATH` nor in
//! the WSL distro `archlinux`; a skip is not a pass. The helpers are a minimal copy of those in `tests/oracle.rs`.

use qcowkit::snapshots::{Snapshot, list};
use qcowkit::{ByteSource, Header};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const WSL_DISTRO: &str = "archlinux";

/// How to start `qemu-img`: directly, or through `wsl.exe -d <distro> -e`.
struct Tool {
    prefix: Vec<String>,
    wsl: bool,
}

impl Tool {
    fn locate() -> Option<Self> {
        let direct = Self {
            prefix: vec!["qemu-img".to_string()],
            wsl: false,
        };
        if direct.ok(&["--version"]) {
            return Some(direct);
        }
        let wsl = Self {
            prefix: ["wsl.exe", "-d", WSL_DISTRO, "-e", "qemu-img"]
                .map(String::from)
                .to_vec(),
            wsl: true,
        };
        wsl.ok(&["--version"]).then_some(wsl)
    }

    fn ok(&self, args: &[&str]) -> bool {
        Command::new(&self.prefix[0])
            .args(&self.prefix[1..])
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// A path as the tool sees it (`D:\x` is `/mnt/d/x` inside WSL).
    fn path(&self, p: &Path) -> String {
        let s = p.to_str().expect("temp path is UTF-8");
        if !self.wsl {
            return s.to_string();
        }
        let s = s.replace('\\', "/");
        assert!(s.as_bytes()[1] == b':', "not a drive path: {s}");
        format!("/mnt/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
    }

    fn run(&self, args: &[&str]) -> String {
        let o = Command::new(&self.prefix[0])
            .args(&self.prefix[1..])
            .args(args)
            .output()
            .expect("start qemu-img");
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
}

/// A scratch directory under the temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qcowkit-snap-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What `qemu-img info --output=json` says about one snapshot.
#[derive(Debug)]
struct Expected {
    id: String,
    name: String,
    date_sec: u32,
    date_nsec: u32,
    vm_clock_nsec: u64,
    vm_state_size: u64,
    icount: u64,
}

/// The value after `"key":` inside `obj` (a flat JSON object), strings unquoted.
fn value(obj: &str, key: &str) -> String {
    let pat = format!("\"{key}\":");
    let at = obj
        .find(&pat)
        .unwrap_or_else(|| panic!("no {key} in {obj}"))
        + pat.len();
    let rest = &obj[at..];
    let end = rest.find([',', '\n', '}']).unwrap_or(rest.len());
    rest[..end].trim().trim_matches('"').to_string()
}

/// The entries of the top-level `snapshots` array (none when the key is absent, as for an image with no snapshots).
fn expected(json: &str) -> Vec<Expected> {
    let Some(at) = json.find("\"snapshots\": [") else {
        return Vec::new();
    };
    let arr = &json[at..];
    let arr = &arr[..arr.find(']').expect("array end")];
    arr.split('{')
        .skip(1)
        .map(|o| {
            let o = o.split('}').next().unwrap();
            let sec: u64 = value(o, "vm-clock-sec").parse().unwrap();
            let nsec: u64 = value(o, "vm-clock-nsec").parse().unwrap();
            Expected {
                id: value(o, "id"),
                name: value(o, "name"),
                date_sec: value(o, "date-sec").parse().unwrap(),
                date_nsec: value(o, "date-nsec").parse().unwrap(),
                vm_clock_nsec: sec * 1_000_000_000 + nsec,
                vm_state_size: value(o, "vm-state-size").parse().unwrap(),
                icount: u64::from_ne_bytes(
                    value(o, "icount").parse::<i64>().unwrap().to_ne_bytes(),
                ),
            }
        })
        .collect()
}

/// The header of `image` with the snapshot fields filled in from the file: `Header::parse` refuses an image that has
/// snapshots, so it parses a copy with the two fields (bytes 60-71, `§1`) zeroed and puts them back.
fn header_of(image: &[u8]) -> Header {
    let mut copy = image.to_vec();
    copy[60..72].fill(0);
    let mut h = Header::parse(copy.as_slice()).expect("header of a qemu image");
    h.nb_snapshots = u32::from_be_bytes(image[60..64].try_into().unwrap());
    h.snapshots_offset = u64::from_be_bytes(image[64..72].try_into().unwrap());
    h
}

fn check(image: &[u8], json: &str, what: &str) -> Vec<Snapshot> {
    let want = expected(json);
    let h = header_of(image);
    assert_eq!(h.nb_snapshots as usize, want.len(), "{what}: count");
    let got = list(image, &h).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(got.len(), want.len(), "{what}");
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g.id, w.id.as_bytes(), "{what}: id");
        assert_eq!(g.name, w.name.as_bytes(), "{what}: name");
        assert_eq!(g.date_sec, w.date_sec, "{what}: date-sec");
        assert_eq!(g.date_nsec, w.date_nsec, "{what}: date-nsec");
        assert_eq!(g.vm_clock_nsec, w.vm_clock_nsec, "{what}: vm clock");
        assert_eq!(g.vm_state_size, w.vm_state_size, "{what}: vm state size");
        if let Some(i) = g.icount {
            assert_eq!(i, w.icount, "{what}: icount");
        }
        // Structure the JSON does not carry, but the spec fixes.
        assert_eq!(
            g.l1_table_offset % h.cluster_size(),
            0,
            "{what}: l1 aligned"
        );
        assert_eq!(
            g.disk_size,
            Some(h.size),
            "{what}: disk size is the virtual size"
        );
    }
    got
}

fn recorded(name: &str) -> (Vec<u8>, String) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oracle/recorded");
    let img = fs::read(dir.join(format!("{name}.qcow2"))).expect("recorded image");
    let json = fs::read_to_string(dir.join(format!("{name}.info.json"))).expect("recorded json");
    (img, json)
}

#[test]
fn recorded_zero_one_three_and_long_name() {
    for (name, count) in [
        ("snap-0", 0),
        ("snap-1", 1),
        ("snap-3", 3),
        ("snap-long", 1),
    ] {
        let (img, json) = recorded(name);
        let got = check(&img, &json, name);
        assert_eq!(got.len(), count, "{name}");
    }
    let (img, json) = recorded("snap-3");
    let got = check(&img, &json, "snap-3");
    let names: Vec<&[u8]> = got.iter().map(|s| s.name.as_slice()).collect();
    assert_eq!(names, [&b"alpha"[..], b"beta-2", b"gamma"]);
    let (img, json) = recorded("snap-long");
    let got = check(&img, &json, "snap-long");
    assert!(
        got[0].name.len() > 200,
        "long name is {} bytes",
        got[0].name.len()
    );
}

#[test]
fn recorded_table_survives_a_bit_flip_sweep() {
    // Every single-bit flip in the bytes of the three-snapshot table: an error or a list, never a panic.
    let (img, _) = recorded("snap-3");
    let h = header_of(&img);
    let start = usize::try_from(h.snapshots_offset).unwrap();
    for byte in start..img.len().min(start + 512) {
        for bit in 0..8 {
            let mut m = img.clone();
            m[byte] ^= 1 << bit;
            let _ = list(m.as_slice(), &h);
        }
    }
}

#[test]
fn live_qemu_snapshots_are_listed_as_qemu_reports_them() {
    let Some(qemu) = Tool::locate() else {
        eprintln!(
            "SKIPPED: live_qemu_snapshots_are_listed_as_qemu_reports_them: `qemu-img` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
        return;
    };
    let dir = Scratch::new("live");
    // Version 3 with 64 KiB clusters, version 2 (no extra data beyond what qemu writes), and a name of 255 bytes.
    for (file, compat, names) in [
        ("v3.qcow2", "1.1", vec!["first", "second"]),
        ("v2.qcow2", "0.10", vec!["a", "b", "c"]),
        ("long.qcow2", "1.1", vec![&"x".repeat(255)[..]]),
    ] {
        let path = dir.0.join(file);
        let p = qemu.path(&path);
        qemu.run(&[
            "create",
            "-f",
            "qcow2",
            "-o",
            &format!("compat={compat}"),
            &p,
            "1M",
        ]);
        for n in &names {
            qemu.run(&["snapshot", "-c", n, &p]);
        }
        let json = qemu.run(&["info", "--output=json", &p]);
        let img = fs::read(&path).unwrap();
        let got = check(&img, &json, file);
        assert_eq!(got.len(), names.len(), "{file}");
    }
}

#[test]
fn a_source_trait_object_works() {
    // `list` takes `?Sized` sources: a `&dyn ByteSource` is accepted.
    let (img, json) = recorded("snap-1");
    let h = header_of(&img);
    let src: &dyn ByteSource = &img.as_slice();
    assert_eq!(list(src, &h).unwrap().len(), expected(&json).len());
}
