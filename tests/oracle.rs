//! `oracle.qemu-img`: qcowkit against `qemu-img` where it is installed.
//!
//! The binary is looked for on `PATH` first (Linux CI) and then inside the WSL distro `archlinux` (the owner's
//! Windows machine). When it is absent every oracle test prints `SKIPPED: <reason>` to stderr and returns without
//! asserting; a skip is not a pass and no assertion is faked. `qemu-img` is only ever run on files under a scratch
//! directory below the system temp directory, which each test deletes.

use qcowkit::{Backing, ClusterKind, Error, Image, Options, ZeroClusters, convert, convert_with};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The WSL distribution that carries the oracle on the owner's machine.
const WSL_DISTRO: &str = "archlinux";

mod harness {
    //! Locating and running qemu tools, a scratch directory, and a minimal JSON reader.

    use super::{Command, Output, Path, PathBuf, WSL_DISTRO, fs};

    /// How to start one qemu tool: directly, or through `wsl.exe -d <distro> -e`.
    pub struct Tool {
        prefix: Vec<String>,
        wsl: bool,
    }

    impl Tool {
        /// Find `program` on `PATH`, else inside WSL; `None` when neither can run it.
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

        /// Whether the tool starts and exits 0 for `--version`.
        fn probe(&self) -> bool {
            self.output(&["--version"])
                .is_some_and(|o| o.status.success())
        }

        /// Run the tool; `None` when the command could not even be started.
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

        /// Run and require success; the failure message carries the whole command and both streams.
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

    /// A scratch directory under the temp dir, removed on drop.
    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("qcowkit-oracle-{}-{name}", std::process::id()));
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

    /// The scalar value of `key` among the top-level keys of a JSON object (nested objects are skipped), strings
    /// unquoted. Enough for the flat keys `qemu-img check` and `info` print; not a general parser.
    pub fn top_level(json: &str, key: &str) -> Option<String> {
        let b = json.as_bytes();
        let mut depth = 0usize;
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth = depth.saturating_sub(1),
                b'"' => {
                    let start = i + 1;
                    i = start;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    let name = &json[start..i.min(b.len())];
                    let mut j = i + 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if depth == 1 && name == key && b.get(j) == Some(&b':') {
                        j += 1;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        let end = json[j..]
                            .find(['\n', ',', '}'])
                            .map_or(json.len(), |e| j + e);
                        return Some(json[j..end].trim().trim_matches('"').to_string());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }
}

use harness::{Scratch, Tool, top_level};

/// Locate `program` or print the skip line and return `None`.
fn tool_or_skip(test: &str, program: &str) -> Option<Tool> {
    let t = Tool::locate(program);
    if t.is_none() {
        eprintln!(
            "SKIPPED: {test}: `{program}` is neither on PATH nor in WSL distro `{WSL_DISTRO}`; nothing was checked"
        );
    }
    t
}

/// Deterministic, never-zero bytes (xorshift64*).
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            ((x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8) | 1
        })
        .collect()
}

/// A sink that grows a `Vec`.
#[derive(Default)]
struct VecSink(Vec<u8>);

impl qcowkit::ByteSink for VecSink {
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

/// The raw images the writer is checked with, for clusters of `cs` bytes.
fn raw_images(cs: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mut sparse = vec![0u8; cs * 8 + cs / 2];
    for c in [0usize, 3, 8] {
        let end = ((c + 1) * cs).min(sparse.len());
        sparse[c * cs..end].copy_from_slice(&bytes(c as u64 + 7, end - c * cs));
    }
    // One lone nonzero byte in an otherwise zero cluster, and one in the very last byte.
    sparse[5 * cs + 1] = 0x5a;
    let last = sparse.len() - 1;
    sparse[last] = 0xa5;
    let mut big = bytes(99, 300 * 1024 + 123);
    big[64 * 1024..160 * 1024].fill(0);
    vec![
        ("empty", Vec::new()),
        ("one-byte", vec![0x42]),
        ("one-cluster", bytes(1, cs)),
        ("cluster-plus-one", bytes(2, cs + 1)),
        ("sparse", sparse),
        ("all-data", bytes(3, cs * 4)),
        ("all-zero", vec![0u8; cs * 3]),
        ("few-hundred-kib", big),
    ]
}

fn nonzero_clusters(raw: &[u8], cs: usize) -> usize {
    raw.chunks(cs).filter(|c| c.iter().any(|&b| b != 0)).count()
}

/// qemu keeps the virtual size in 512-byte sectors, so the writer rounds the size it stores up to a whole sector (as
/// `qemu-img convert` does): this is the virtual size `qemu-img` reports for a source of `n` bytes.
fn qemu_visible_len(n: usize) -> usize {
    n.div_ceil(512) * 512
}

/// `raw` zero padded to the virtual size qemu reports.
fn padded(raw: &[u8]) -> Vec<u8> {
    let mut v = raw.to_vec();
    v.resize(qemu_visible_len(raw.len()), 0);
    v
}

/// Our qcow2 for `raw` with clusters of `1 << bits`, written to `path`.
fn write_ours(raw: &[u8], bits: u32, path: &Path) {
    let mut sink = VecSink::default();
    convert(raw, bits, &mut sink).expect("convert");
    fs::write(path, &sink.0).expect("write image");
}

#[test]
fn qcow2_is_accepted_by_qemu_img_check() {
    let Some(qemu) = tool_or_skip("qcow2_is_accepted_by_qemu_img_check", "qemu-img") else {
        return;
    };
    let dir = Scratch::new("check");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        for (name, raw) in raw_images(cs) {
            let file = dir.file(&format!("{name}-{bits}.qcow2"));
            write_ours(&raw, bits, &file);
            let arg = qemu.path(&file);
            let what = format!("{name} cluster_bits={bits} ({arg})");

            // check: the exit status and the JSON must both say clean.
            let o = qemu
                .output(&["check", "--output=json", &arg])
                .expect("start qemu-img check");
            let json = String::from_utf8_lossy(&o.stdout).into_owned();
            assert!(
                o.status.success(),
                "qemu-img check failed for {what}: {}\n{json}\n{}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            );
            assert_eq!(
                top_level(&json, "check-errors").as_deref(),
                Some("0"),
                "{what}\n{json}"
            );
            for key in ["corruptions", "leaks"] {
                assert!(
                    matches!(top_level(&json, key).as_deref(), None | Some("0")),
                    "{key} reported for {what}\n{json}"
                );
            }
            assert_eq!(
                top_level(&json, "format").as_deref(),
                Some("qcow2"),
                "{what}"
            );
            // qemu omits the key when the count is zero.
            assert_eq!(
                top_level(&json, "allocated-clusters").unwrap_or_else(|| "0".into()),
                nonzero_clusters(&raw, cs).to_string(),
                "allocated-clusters for {what}\n{json}"
            );

            // info: format, virtual size and cluster size.
            let info = qemu.run(&["info", "--output=json", &arg]);
            assert_eq!(
                top_level(&info, "format").as_deref(),
                Some("qcow2"),
                "{what}\n{info}"
            );
            assert_eq!(
                top_level(&info, "virtual-size"),
                Some(qemu_visible_len(raw.len()).to_string()),
                "virtual-size for {what}\n{info}"
            );
            assert_eq!(
                top_level(&info, "cluster-size"),
                Some(cs.to_string()),
                "cluster-size for {what}\n{info}"
            );
        }
    }
}

#[test]
fn qcow2_round_trips_through_qemu_img_convert() {
    let Some(qemu) = tool_or_skip("qcow2_round_trips_through_qemu_img_convert", "qemu-img") else {
        return;
    };
    let dir = Scratch::new("roundtrip");
    let mut failures = Vec::new();
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        for (name, raw) in raw_images(cs) {
            let file = dir.file(&format!("{name}-{bits}.qcow2"));
            let back = dir.file(&format!("{name}-{bits}.raw"));
            write_ours(&raw, bits, &file);
            qemu.run(&[
                "convert",
                "-f",
                "qcow2",
                "-O",
                "raw",
                &qemu.path(&file),
                &qemu.path(&back),
            ]);
            let got = fs::read(&back).expect("read converted raw");
            let expected = padded(&raw);
            let raw = &expected[..];
            if got.len() != raw.len() {
                let info = qemu.run(&["info", "--output=json", &qemu.path(&file)]);
                failures.push(format!(
                    "{name} cluster_bits={bits}: qemu-img convert wrote {} bytes for a {}-byte source (info virtual-size {:?})",
                    got.len(),
                    raw.len(),
                    top_level(&info, "virtual-size")
                ));
            } else if let Some(at) = got.iter().zip(raw).position(|(a, b)| a != b) {
                failures.push(format!(
                    "{name} cluster_bits={bits}: qemu-img convert differs from the source at byte {at}: qemu {:#04x}, source {:#04x}",
                    got[at], raw[at]
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn unaligned_virtual_size_survives_qemu_convert() {
    let Some(qemu) = tool_or_skip("unaligned_virtual_size_survives_qemu_convert", "qemu-img")
    else {
        return;
    };
    let dir = Scratch::new("unaligned");
    let raw = bytes(5, 513);
    let file = dir.file("u.qcow2");
    let back = dir.file("u.raw");
    write_ours(&raw, 9, &file);
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(&file),
        &qemu.path(&back),
    ]);
    // The writer rounds the size up to a whole sector, as qemu-img convert does for a raw source.
    assert_eq!(
        fs::read(&back).unwrap(),
        padded(&raw),
        "513-byte source, cluster_bits=9"
    );
}

#[test]
fn skips_when_qemu_img_is_absent() {
    // A binary that exists nowhere: neither on PATH nor in WSL. Locating it must report absence, not panic.
    let missing = "qcowkit-no-such-qemu-img-binary";
    assert!(Tool::locate(missing).is_none());
    assert!(tool_or_skip("skips_when_qemu_img_is_absent", missing).is_none());
    // The JSON reader the oracle relies on, on the shape `qemu-img info` prints: a nested `virtual-size` must not
    // shadow the top-level one.
    let json = r#"{ "children": [ { "info": { "virtual-size": 7 } } ], "virtual-size": 262144, "format": "qcow2" }"#;
    assert_eq!(top_level(json, "virtual-size").as_deref(), Some("262144"));
    assert_eq!(top_level(json, "format").as_deref(), Some("qcow2"));
    assert_eq!(top_level(json, "leaks"), None);
}

/// Our qcow2 for `raw` written with `opts` to `path`.
fn write_with(raw: &[u8], opts: &Options<'_>, path: &Path) {
    let mut sink = VecSink::default();
    convert_with(raw, opts, &mut sink).expect("convert_with");
    fs::write(path, &sink.0).expect("write image");
}

/// `qemu-img check` must exit 0 and report no errors, corruptions or leaks.
fn assert_clean(qemu: &Tool, file: &Path, what: &str) {
    let o = qemu
        .output(&["check", "--output=json", &qemu.path(file)])
        .expect("start qemu-img check");
    let json = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        o.status.success(),
        "check failed for {what}: {}\n{json}\n{}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        top_level(&json, "check-errors").as_deref(),
        Some("0"),
        "{what}\n{json}"
    );
    for key in ["corruptions", "leaks"] {
        assert!(
            matches!(top_level(&json, key).as_deref(), None | Some("0")),
            "{key} for {what}\n{json}"
        );
    }
}

/// `qemu-img convert -O raw` of `file` (backing file resolved by qemu), read back.
fn qemu_raw(qemu: &Tool, dir: &Scratch, file: &Path, name: &str) -> Vec<u8> {
    let out = dir.file(name);
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(file),
        &qemu.path(&out),
    ]);
    fs::read(&out).expect("read converted raw")
}

/// A source with data, zero clusters between and at the end, and an unaligned length.
fn zeroish(cs: usize) -> Vec<u8> {
    let mut v = bytes(11, cs * 6 + 100);
    v[cs..2 * cs].fill(0);
    v[3 * cs..5 * cs].fill(0);
    let len = v.len();
    v[len - 100..].fill(0);
    v
}

#[test]
fn every_refcount_width_is_accepted_by_qemu_img() {
    let Some(qemu) = tool_or_skip("every_refcount_width_is_accepted_by_qemu_img", "qemu-img")
    else {
        return;
    };
    let dir = Scratch::new("refcount");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        for order in 0..=6u32 {
            for (name, raw) in raw_images(cs) {
                let what = format!("{name} cluster_bits={bits} refcount_order={order}");
                let file = dir.file(&format!("{name}-{bits}-{order}.qcow2"));
                write_with(
                    &raw,
                    &Options {
                        refcount_order: order,
                        ..Options::new(bits)
                    },
                    &file,
                );
                assert_clean(&qemu, &file, &what);
                let info = qemu.run(&["info", "--output=json", &qemu.path(&file)]);
                assert!(
                    info.contains(&format!("\"refcount-bits\": {}", 1u32 << order)),
                    "{what}\n{info}"
                );
                assert_eq!(
                    qemu_raw(&qemu, &dir, &file, "r.raw"),
                    padded(&raw),
                    "{what}"
                );
            }
        }
    }
}

#[test]
fn explicit_zero_clusters_are_recorded_and_read_as_zero_by_qemu() {
    let Some(qemu) = tool_or_skip(
        "explicit_zero_clusters_are_recorded_and_read_as_zero_by_qemu",
        "qemu-img",
    ) else {
        return;
    };
    let dir = Scratch::new("zeroflag");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        let raw = zeroish(cs);
        let file = dir.file(&format!("z-{bits}.qcow2"));
        let opts = Options {
            zero_clusters: ZeroClusters::Flag,
            ..Options::new(bits)
        };
        write_with(&raw, &opts, &file);
        assert_clean(&qemu, &file, &format!("flagged zeros cluster_bits={bits}"));
        assert_eq!(
            qemu_raw(&qemu, &dir, &file, "z.raw"),
            padded(&raw),
            "cluster_bits={bits}"
        );
        // qemu must see the zero clusters as zero (not merely unallocated): map reports them with zero:true.
        let map = qemu.run(&["map", "--output=json", &qemu.path(&file)]);
        assert!(
            map.contains("\"zero\": true"),
            "no zero extent in map for cluster_bits={bits}\n{map}"
        );
        // Omitting them records nothing, so the same source maps fewer zero extents or none at all.
        let plain = dir.file(&format!("p-{bits}.qcow2"));
        write_with(&raw, &Options::new(bits), &plain);
        let map_plain = qemu.run(&["map", "--output=json", &qemu.path(&plain)]);
        assert_ne!(
            map, map_plain,
            "the Flag option changed nothing for cluster_bits={bits}"
        );
        // Our own reader agrees with qemu about the flagged image.
        let mut sink = VecSink::default();
        convert_with(&raw[..], &opts, &mut sink).unwrap();
        let img = Image::open(&sink.0[..]).expect("open");
        let first_zero = img.map_cluster(cs as u64).expect("map");
        assert_eq!(first_zero, ClusterKind::Zero, "cluster_bits={bits}");
    }
}

#[test]
fn a_backing_file_is_recorded_and_zero_clusters_do_not_show_it_through() {
    let Some(qemu) = tool_or_skip(
        "a_backing_file_is_recorded_and_zero_clusters_do_not_show_it_through",
        "qemu-img",
    ) else {
        return;
    };
    let dir = Scratch::new("backing");
    for bits in [9u32, 12, 16] {
        let cs = 1usize << bits;
        let raw = zeroish(cs);
        // A base whose every byte is nonzero: anything read through from it is visible.
        fs::write(dir.file("base.img"), vec![0xeeu8; padded(&raw).len()]).expect("write base");
        for format in [Some(&b"raw"[..]), None] {
            let file = dir.file(&format!("o-{bits}.qcow2"));
            let opts = Options {
                backing: Some(Backing {
                    name: b"base.img",
                    format,
                }),
                ..Options::new(bits)
            };
            write_with(&raw, &opts, &file);
            let what = format!("cluster_bits={bits} format={format:?}");
            assert_clean(&qemu, &file, &what);
            let info = qemu.run(&["info", "--output=json", &qemu.path(&file)]);
            assert_eq!(
                top_level(&info, "backing-filename").as_deref(),
                Some("base.img"),
                "{what}\n{info}"
            );
            if format.is_some() {
                assert_eq!(
                    top_level(&info, "backing-filename-format").as_deref(),
                    Some("raw"),
                    "{what}\n{info}"
                );
            }
            // Zero clusters of the source stay zero: the backing file's 0xee must not show through.
            assert_eq!(
                qemu_raw(&qemu, &dir, &file, "b.raw"),
                padded(&raw),
                "{what}"
            );
        }
    }
}

/// A raw source with data, zero runs, and a lone byte, `len` bytes long.
fn read_source(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[..1000].copy_from_slice(&bytes(11, 1000));
    v[70_000..70_100].copy_from_slice(&bytes(12, 100));
    v[131_071] = 0x77;
    v[200_000..200_004].copy_from_slice(b"TAIL");
    let last = len - 1;
    v[last] = 0x99;
    v
}

/// Read the whole virtual disk through the reader, in one call and again in odd-sized pieces, and require both agree.
fn read_all(img: &Image<&[u8]>, what: &str) -> Result<Vec<u8>, Error> {
    let size = usize::try_from(img.header().size).unwrap();
    let mut whole = vec![0u8; size];
    img.read_at(0, &mut whole)?;
    let mut pieces = vec![0u8; size];
    let mut pos = 0;
    let mut step = 1;
    while pos < size {
        let n = step.min(size - pos);
        img.read_at(pos as u64, &mut pieces[pos..pos + n])?;
        pos += n;
        step = (step * 3 + 1) % 5000 + 1;
    }
    assert!(
        whole == pieces,
        "{what}: chunked reads differ from one read"
    );
    Ok(whole)
}

fn first_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    if a.len() != b.len() {
        return Some(a.len().min(b.len()));
    }
    a.iter().zip(b).position(|(x, y)| x != y)
}

/// Compare our reader on `file` with `qemu-img convert -O raw` of the same file; returns the bytes read.
fn compare_with_qemu(qemu: &Tool, dir: &Scratch, file: &Path, tag: &str) -> Vec<u8> {
    let raw_out = dir.file(&format!("{tag}.out.raw"));
    qemu.run(&[
        "convert",
        "-f",
        "qcow2",
        "-O",
        "raw",
        &qemu.path(file),
        &qemu.path(&raw_out),
    ]);
    let expect = fs::read(&raw_out).expect("read qemu raw");
    let image = fs::read(file).expect("read image");
    let img = Image::open(image.as_slice()).unwrap_or_else(|e| panic!("{tag}: open: {e}"));
    let got = read_all(&img, tag).unwrap_or_else(|e| panic!("{tag}: read: {e}"));
    if let Some(at) = first_diff(&got, &expect) {
        panic!(
            "{tag}: qcowkit differs from `qemu-img convert -O raw` at byte {at} (lengths {} vs {})",
            got.len(),
            expect.len()
        );
    }
    got
}

#[test]
fn qemu_made_images_read_through_image() {
    let Some(qemu) = tool_or_skip("qemu_made_images_read_through_image", "qemu-img") else {
        return;
    };
    let dir = Scratch::new("read");
    let src = read_source(256 * 1024);
    let src_path = dir.file("src.raw");
    fs::write(&src_path, &src).unwrap();
    for compat in ["0.10", "1.1"] {
        for cs in [512u32, 4096, 65536] {
            let tag = format!("convert-compat{compat}-cs{cs}");
            let file = dir.file(&format!("{tag}.qcow2"));
            qemu.run(&[
                "convert",
                "-f",
                "raw",
                "-O",
                "qcow2",
                "-o",
                &format!("compat={compat},cluster_size={cs}"),
                &qemu.path(&src_path),
                &qemu.path(&file),
            ]);
            let got = compare_with_qemu(&qemu, &dir, &file, &tag);
            // The oracle's own output also has to be the source we started from.
            assert!(got == src, "{tag}: {:?}", first_diff(&got, &src));
            let img = Image::open(fs::read(&file).unwrap().as_slice())
                .unwrap()
                .header()
                .version;
            assert_eq!(img, if compat == "0.10" { 2 } else { 3 }, "{tag}");
        }
    }
}

#[test]
fn qemu_zero_flag_and_unallocated_clusters_read_as_qemu_does() {
    let Some(qemu) = tool_or_skip(
        "qemu_zero_flag_and_unallocated_clusters_read_as_qemu_does",
        "qemu-img",
    ) else {
        return;
    };
    let Some(qio) = tool_or_skip(
        "qemu_zero_flag_and_unallocated_clusters_read_as_qemu_does",
        "qemu-io",
    ) else {
        return;
    };
    let dir = Scratch::new("zero");
    for compat in ["0.10", "1.1"] {
        for cs in [512u32, 4096, 65536] {
            let tag = format!("zero-compat{compat}-cs{cs}");
            let file = dir.file(&format!("{tag}.qcow2"));
            let arg = qemu.path(&file);
            qemu.run(&[
                "create",
                "-f",
                "qcow2",
                "-o",
                &format!("compat={compat},cluster_size={cs}"),
                &arg,
                "1M",
            ]);
            // Data over clusters at 0 and 128k, then explicit zeroes over them; 64k..128k is never touched.
            qio.run(&[
                "-f",
                "qcow2",
                "-c",
                "write -P 0xab 0 64k",
                "-c",
                "write -P 0xcd 128k 64k",
                "-c",
                "write -P 0xee 300000 3000",
                "-c",
                "write -z 0 64k",
                "-c",
                "write -z 128k 64k",
                &arg,
            ]);
            let got = compare_with_qemu(&qemu, &dir, &file, &tag);
            assert!(
                got[..64 * 1024].iter().all(|&b| b == 0),
                "{tag}: zeroed range"
            );
            assert!(
                got[300_000..303_000].iter().all(|&b| b == 0xee),
                "{tag}: data range"
            );

            let image = fs::read(&file).unwrap();
            let img = Image::open(image.as_slice()).unwrap();
            let kind0 = img.map_cluster(0).unwrap();
            let kind_untouched = img.map_cluster(100 * 1024).unwrap();
            let kind_data = img.map_cluster(300_000).unwrap();
            assert_eq!(kind_untouched, ClusterKind::Unallocated, "{tag}");
            assert!(
                matches!(kind_data, ClusterKind::Standard { .. }),
                "{tag}: {kind_data:?}"
            );
            if compat == "1.1" {
                assert_eq!(
                    kind0,
                    ClusterKind::Zero,
                    "{tag}: write -z leaves the zero flag set"
                );
            } else {
                // Version 2 has no zero flag: qemu writes zeros or unmaps.
                assert_ne!(kind0, ClusterKind::Zero, "{tag}");
            }
        }
    }
}

#[test]
fn qemu_compressed_images_are_refused_cleanly() {
    let Some(qemu) = tool_or_skip("qemu_compressed_images_are_refused_cleanly", "qemu-img") else {
        return;
    };
    let dir = Scratch::new("compressed");
    let src = read_source(256 * 1024);
    let src_path = dir.file("src.raw");
    fs::write(&src_path, &src).unwrap();
    for compat in ["0.10", "1.1"] {
        let file = dir.file(&format!("c-{compat}.qcow2"));
        qemu.run(&[
            "convert",
            "-c",
            "-f",
            "raw",
            "-O",
            "qcow2",
            "-o",
            &format!("compat={compat}"),
            &qemu.path(&src_path),
            &qemu.path(&file),
        ]);
        let image = fs::read(&file).unwrap();
        let img = Image::open(image.as_slice())
            .unwrap_or_else(|e| panic!("compat {compat}: open: {e:?}"));
        // Cluster 0 holds data, so it is a compressed cluster: refused, never decoded wrongly.
        assert!(
            matches!(img.map_cluster(0), Err(Error::Unsupported(_))),
            "compat {compat}: {:?}",
            img.map_cluster(0)
        );
        let mut buf = vec![0u8; 1000];
        assert!(
            matches!(img.read_at(0, &mut buf), Err(Error::Unsupported(_))),
            "compat {compat}: read_at over a compressed cluster"
        );
        assert!(
            matches!(read_all(&img, "compressed"), Err(Error::Unsupported(_))),
            "compat {compat}: whole-disk read"
        );
        // Clusters qemu left unallocated still read as zeros next to the refused ones.
        let mut hole = vec![0xffu8; 100];
        img.read_at(150_000, &mut hole).expect("hole reads");
        assert!(hole.iter().all(|&b| b == 0), "compat {compat}: hole");
    }
}

#[test]
fn qemu_images_with_features_we_refuse_give_a_named_error() {
    let Some(qemu) = tool_or_skip(
        "qemu_images_with_features_we_refuse_give_a_named_error",
        "qemu-img",
    ) else {
        return;
    };
    let dir = Scratch::new("features");
    let file = dir.file("extl2.qcow2");
    qemu.run(&[
        "create",
        "-f",
        "qcow2",
        "-o",
        "extended_l2=on,cluster_size=16384",
        &qemu.path(&file),
        "1M",
    ]);
    let image = fs::read(&file).unwrap();
    let r = Image::open(image.as_slice());
    assert!(
        matches!(r, Err(Error::Unsupported(_))),
        "extended L2: expected Unsupported, got {:?}",
        r.map(|_| ())
    );

    // Newer-but-supported options must still read: lazy refcounts and 64-bit refcounts change only the refcounts.
    let src = read_source(256 * 1024);
    let src_path = dir.file("src.raw");
    fs::write(&src_path, &src).unwrap();
    let other = dir.file("lazy64.qcow2");
    qemu.run(&[
        "convert",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-o",
        "lazy_refcounts=on,refcount_bits=64",
        &qemu.path(&src_path),
        &qemu.path(&other),
    ]);
    let got = compare_with_qemu(&qemu, &dir, &other, "lazy64");
    assert!(got == src, "lazy64: {:?}", first_diff(&got, &src));
}
