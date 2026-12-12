//! The compile-and-score side of the residual pipeline: tools/w8_score.py (compile_one, undecorate, score, Orig,
//! main), tools/w8_diff.py (ours_bytes, dis, canon_ins, main), corpus.py's Image / Corpus / unpack / pack, and
//! lbench.py's CI scorer (obj_function, score, ci_verify, asm_body, pick_symbol). lbench's command line is lbench.rs.
//!
//!   c2scope w8_score [VA..] [--dir DIR] [--flags FLAGS] [--jobs N] [--json OUT] [--budget S] [--start N]
//!   c2scope w8_diff VA
//!
//! Spore's paths (work/SporeApp.analysis.bin, ../spore-decomp/tools/ci/fingerprints.jsonl) follow the repository
//! root; C2SCOPE_W8_ROOT replaces that root (a test seam only: the parity tests run on a temporary tree).
//! Kept Python bugs: Orig reads the base relocation table as flat (rva, type) pairs (w8_emit's 2026-12-04 fix was
//! not carried over: no fixup found in a real table); a function missing from the fingerprints makes score format
//! `%d` with None (TypeError).

use crate::unit::{jget, jstr, unpack, int16};
use crate::{py_repr, re};
use lift2il::py::raise;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use trace::pyjson::J;

// ------------------------------------------------------------------------------------------------------ paths

/// ROOT (the repository; C2SCOPE_W8_ROOT in the parity tests).
pub fn root() -> PathBuf {
    std::env::var_os("C2SCOPE_W8_ROOT").map(PathBuf::from).unwrap_or_else(|| c2core::repo_root().unwrap_or_default())
}
pub fn spore() -> PathBuf {
    std::env::var_os("C2SCOPE_W8_SPORE").map(PathBuf::from).unwrap_or_else(|| root().join("..").join("spore-decomp"))
}
pub fn image() -> String {
    std::env::var("C2SCOPE_W8_IMAGE").unwrap_or_else(|_| root().join("work").join("SporeApp.analysis.bin").to_string_lossy().into_owned())
}
pub fn fingerprints() -> String {
    spore().join("tools").join("ci").join("fingerprints.jsonl").to_string_lossy().into_owned()
}
pub const DEF_FLAGS: &str = "/O2 /MD /Gy /TP /EHsc";

pub fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

// ------------------------------------------------------------------------------------------------------ md5

/// hashlib.md5(data).hexdigest()
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
    let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32).collect();
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_le_bytes());
    for ch in msg.chunks(64) {
        let m: Vec<u32> = ch.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    [a0, b0, c0, d0].iter().flat_map(|x| x.to_le_bytes()).map(|b| format!("{:02x}", b)).collect()
}

// ------------------------------------------------------------------------------------------------------ PE (pefile)

/// pefile's view of a PE for get_data(rva, length): sections with their adjusted addresses and pefile's
/// contains_rva extent.
pub struct PeFile {
    pub data: Vec<u8>,
    pub base: i64,
    header_len: usize,
    /// (VirtualAddress_adj, extent, PointerToRawData_adj, PointerToRawData, SizeOfRawData, VirtualAddress, Misc_VirtualSize)
    secs: Vec<(i64, i64, i64, i64, i64, i64, i64)>,
    dirs: Vec<(u32, u32)>,
}

impl PeFile {
    pub fn load(path: &str) -> PeFile {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.raw_os_error() == Some(3) => raise("FileNotFoundError", format!("[WinError 3] The system cannot find the path specified: {}", py_repr(path))),
            Err(_) => raise("FileNotFoundError", format!("[WinError 2] The system cannot find the file specified: {}", py_repr(path))),
        };
        let u16_ = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as i64).unwrap_or(0);
        let u32_ = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as i64).unwrap_or(0);
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            raise("pefile.PEFormatError", "'DOS Header magic not found.'");
        }
        let pe = u32_(0x3c) as usize;
        if data.get(pe..pe + 4) != Some(b"PE\0\0") {
            raise("pefile.PEFormatError", "'Invalid NT Headers signature.'");
        }
        let nsec = u16_(pe + 6) as usize;
        let optsz = u16_(pe + 20) as usize;
        let opt = pe + 24;
        let pe64 = u16_(opt) == 0x20b;
        let base = if pe64 { c2core::pe::u64_le(&data, opt + 24) as i64 } else { u32_(opt + 28) };
        let (salign, falign) = (u32_(opt + 32), u32_(opt + 36));
        let header_len = (u32_(opt + 60) as usize).min(data.len());
        let dd = opt + if pe64 { 112 } else { 96 };
        let dirs = (0..16).map(|n| {
            let o = dd + 8 * n;
            if o + 8 <= opt + optsz { (u32_(o) as u32, u32_(o + 4) as u32) } else { (0, 0) }
        }).collect();
        let adj_ptr = |v: i64| if falign < 0x200 { v } else { (v / 0x200) * 0x200 };
        let adj_va = |v: i64| {
            let sa = if salign < 0x1000 { falign } else { salign };
            if sa != 0 && v % sa != 0 { sa * (v / sa) } else { v }
        };
        let so = opt + optsz;
        let mut raw = vec![];
        for k in 0..nsec {
            let h = so + 40 * k;
            if h + 40 > data.len() {
                break;
            }
            raw.push((u32_(h + 12), u32_(h + 8), u32_(h + 16), u32_(h + 20)));
        }
        let mut secs = vec![];
        for (i, &(va, vs, rs, rp)) in raw.iter().enumerate() {
            let mut ptr = adj_ptr(rp);
            if salign < 0x1000 && rp == va {
                ptr = va;
            }
            let vadj = adj_va(va);
            let mut size = if (data.len() as i64) - ptr < rs { vs } else { rs.max(vs) };
            if let Some(&(nva, _, _, _)) = raw.get(i + 1) {
                if nva > va && vadj + size > nva {
                    size = nva - vadj;
                }
            }
            secs.push((vadj, size, ptr, rp, rs, va, vs));
        }
        PeFile { data, base, header_len, secs, dirs }
    }

    pub fn dir(&self, n: usize) -> (u32, u32) {
        self.dirs.get(n).copied().unwrap_or((0, 0))
    }

    /// The sections' (VirtualAddress, max(Misc_VirtualSize, SizeOfRawData)).
    pub fn extents(&self) -> Vec<(i64, i64)> {
        self.secs.iter().map(|s| (s.5, s.6.max(s.4))).collect()
    }

    /// pe.get_data(rva, length)
    pub fn get_data(&self, rva: i64, length: usize) -> Vec<u8> {
        let sl = |a: i64, b: i64| -> Vec<u8> {
            let n = self.data.len() as i64;
            let (a, b) = (a.clamp(0, n), b.clamp(0, n));
            if a < b { self.data[a as usize..b as usize].to_vec() } else { vec![] }
        };
        match self.secs.iter().find(|s| s.0 <= rva && rva < s.0 + s.1) {
            Some(s) => {
                let off = rva - s.0 + s.2;
                let end = (off + length as i64).min(s.3 + s.4);
                sl(off, end)
            }
            None => {
                if rva < self.header_len as i64 {
                    let h = (self.header_len as i64).min(rva + length as i64);
                    return sl(rva, h);
                }
                if rva < self.data.len() as i64 {
                    return sl(rva, rva + length as i64);
                }
                raise("pefile.PEFormatError", "'data at RVA can\\'t be fetched. Corrupt header?'")
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------------ corpus

/// corpus.unpack(runs) / pack(mask)
pub fn pack(mask: &BTreeSet<i64>) -> J {
    let mut out: Vec<(i64, i64)> = vec![];
    for &i in mask {
        match out.last_mut() {
            Some(l) if l.0 + l.1 == i => l.1 += 1,
            _ => out.push((i, 1)),
        }
    }
    J::List(out.into_iter().map(|(a, b)| J::List(vec![J::Int(a), J::Int(b)])).collect())
}

/// corpus.Image: a PE's bytes by VA, its .reloc fixups (RVAs) and the image's address range.
pub struct CImage {
    pub pe: PeFile,
    pub base: i64,
    pub relocs: Vec<i64>,
    pub lo: i64,
    pub hi: i64,
}

impl CImage {
    pub fn new(path: &str) -> CImage {
        let pe = PeFile::load(path);
        let base = pe.base;
        let mut relocs = vec![];
        let (rva, size) = pe.dir(5);
        if rva != 0 && size != 0 {
            let raw = pe.get_data(rva as i64, size as usize);
            let mut k = 0usize;
            while k + 8 <= raw.len() {
                let page = u32::from_le_bytes(raw[k..k + 4].try_into().unwrap()) as i64;
                let blk = u32::from_le_bytes(raw[k + 4..k + 8].try_into().unwrap()) as usize;
                if blk < 8 {
                    break;
                }
                let mut j = k + 8;
                while j < k + blk {
                    if j + 2 > raw.len() {
                        raise("struct.error", format!("unpack_from requires a buffer of at least {} bytes for unpacking 2 bytes at offset {} (actual buffer size is {})", j + 2, j, raw.len()));
                    }
                    let e = u16::from_le_bytes([raw[j], raw[j + 1]]) as i64;
                    if e >> 12 == 3 {
                        relocs.push(page + (e & 0xFFF));
                    }
                    j += 2;
                }
                k += blk;
            }
            relocs.sort();
        }
        let hi = pe.extents().iter().map(|(v, s)| v + s).max().unwrap_or_else(|| raise("ValueError", "max() arg is an empty sequence"));
        CImage { base, relocs, lo: base, hi: base + hi, pe }
    }

    pub fn bytes_at(&self, va: i64, n: usize) -> Vec<u8> {
        self.pe.get_data(va - self.base, n)
    }

    /// fixups(va, size): retail's .reloc fixups inside the function (offsets)
    pub fn fixups(&self, va: i64, size: i64) -> Vec<i64> {
        let rva = va - self.base;
        let mut i = self.relocs.partition_point(|&r| r < rva);
        let mut out = vec![];
        while i < self.relocs.len() && self.relocs[i] + 4 <= rva + size {
            out.push(self.relocs[i] - rva);
            i += 1;
        }
        out
    }
}

/// corpus.Corpus(path): the header and rows (each row's c2 and flags defaulted from the header).
pub struct Corpus {
    pub path: String,
    pub name: String,
    pub head: J,
    pub rows: Vec<J>,
    img: std::sync::OnceLock<CImage>,
}

pub fn corpus_outdir() -> PathBuf {
    root().join("work").join("corpus")
}

impl Corpus {
    pub fn new(path: &str) -> Corpus {
        let mut path = path.to_string();
        let alt = corpus_outdir().join(format!("{}.jsonl", path));
        if !Path::new(&path).exists() && alt.exists() {
            path = s(&alt);
        }
        let text = crate::read_text(&path).unwrap_or_else(|_| crate::no_file(&path));
        let mut lines = text.split_inclusive('\n');
        let head = crate::json_loads(lines.next().unwrap_or(""));
        let mut rows = vec![];
        for l in lines {
            if l.trim().is_empty() {
                continue;
            }
            let mut r = crate::json_loads(l);
            for k in ["c2", "flags"] {
                if !r.has(k) {
                    r.set(k, jget(&head, k).clone());
                }
            }
            rows.push(r);
        }
        let name = jstr(jget(&head, "corpus"));
        Corpus { path, name, head, rows, img: std::sync::OnceLock::new() }
    }

    pub fn image(&self) -> &CImage {
        self.img.get_or_init(|| CImage::new(&jstr(jget(&self.head, "image"))))
    }

    /// select(status, max_size, min_size)
    pub fn select(&self, status: Option<&[String]>, max_size: Option<i64>, min_size: Option<i64>) -> Vec<J> {
        self.rows.iter().filter(|r| {
            if let Some(st) = status.filter(|s| !s.is_empty()) {
                if !st.contains(&jstr(jget(r, "status"))) {
                    return false;
                }
            }
            let size = jget(r, "size").as_i64().unwrap_or(0);
            if max_size.is_some_and(|m| m != 0 && size > m) || min_size.is_some_and(|m| m != 0 && size < m) {
                return false;
            }
            true
        }).cloned().collect()
    }
}

// ------------------------------------------------------------------------------------------------------ msvc / compile

/// msvc.check_build(want): the toolchain is chosen per compile from C2_BUILD (Python: at import, one build per process,
/// so `want` None never fails there either); `want` (a row's c2) must name the build C2_BUILD names now.
pub fn check_build(want: Option<&str>) {
    if std::env::var_os("VS8_ROOT").is_some_and(|v| !v.is_empty()) {
        return;
    }
    let Some(w) = want else { return };
    let now = c2core::build_name(std::env::var("C2_BUILD").unwrap_or_default().trim());
    let w = c2core::build_name(w);
    if w != now {
        raise("RuntimeError", format!("this process compiles with cl {} (C2_BUILD at import); the row needs {}: run it in a process with C2_BUILD={}", now, w, w));
    }
}

/// msvc.run("cl", args, capture=True, timeout)
pub fn msvc_cl(args: &[String], timeout: Option<f64>) -> (i32, String) {
    let b = c2core::Build::select(None);
    let tc = c2core::msvc::tc(&b);
    c2core::msvc::run_in(&tc, "cl", args, &[], timeout)
}

fn c2dll_sha() -> String {
    let b = c2core::Build::select(None);
    let tc = c2core::msvc::tc(&b);
    trace::ccache::file_sha(&c2core::c2build::tcpath(&tc, &["VC/Bin/c2.dll"]))
}

/// w8_score.compile_one((src, flags, tag)) -> (obj or None, cl's output)
pub fn compile_one(src: &str, flags: &str, tag: &str) -> (Option<String>, String) {
    check_build(None);
    let obj = root().join("work").join("scratch").join("w8_obj").join(format!("{}.obj", tag));
    let _ = std::fs::create_dir_all(obj.parent().unwrap());
    if obj.exists() {
        let _ = std::fs::remove_file(&obj);
    }
    if !Path::new(src).is_file() {
        // ccache.key reads the source (Python raises there)
        raise("FileNotFoundError", format!("[WinError 2] The system cannot find the file specified: {}", py_repr(src)));
    }
    let mut cl: Vec<String> = vec!["/nologo".into(), "/c".into()];
    cl.extend(crate::py_split(flags, None));
    cl.push(format!("/Fo{}", s(&obj)));
    cl.push(trace::ccache::abspath(src));
    let sha = c2dll_sha();
    let k = trace::ccache::key(src, &cl, &[trace::ccache::Extra::S(&sha), trace::ccache::Extra::S("w8")]);
    let (rc, text);
    if let Some(hit) = trace::ccache::get(&k) {
        let _ = std::fs::copy(hit.join("obj"), &obj);
        let m = trace::ccache::meta(&hit).unwrap_or_else(J::obj);
        rc = m.get("rc").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        text = m.get("out").map(jstr).unwrap_or_default();
    } else {
        let t: f64 = std::env::var("W8_CL_TIMEOUT").ok().and_then(|x| x.trim().parse().ok()).unwrap_or(300.0);
        let (r, o) = msvc_cl(&cl, Some(t));
        rc = r;
        text = o;
        if rc == 0 && obj.exists() {
            let mut info = J::obj();
            info.set("rc", J::Int(rc as i64));
            info.set("out", J::Str(text.clone()));
            trace::ccache::put(&k, &[("obj", obj.as_path())], &info);
        }
    }
    ((rc == 0 && obj.exists()).then(|| s(&obj)), text)
}

/// Run f over items on `jobs` threads; results in the items' order (ThreadPoolExecutor.map).
pub fn pool_map<T: Sync, R: Send>(jobs: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let n = items.len();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Vec<std::sync::Mutex<Option<R>>> = (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    let err: std::sync::Mutex<Option<Box<dyn std::any::Any + Send>>> = std::sync::Mutex::new(None);
    std::thread::scope(|sc| {
        for _ in 0..jobs.max(1).min(n.max(1)) {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= n || err.lock().unwrap().is_some() {
                    break;
                }
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&items[i]))) {
                    Ok(r) => *out[i].lock().unwrap() = Some(r),
                    Err(e) => {
                        *err.lock().unwrap() = Some(e);
                        break;
                    }
                }
            });
        }
    });
    if let Some(e) = err.into_inner().unwrap() {
        std::panic::resume_unwind(e);
    }
    out.into_iter().map(|m| m.into_inner().unwrap().unwrap()).collect()
}

// ------------------------------------------------------------------------------------------------------ COFF

pub type Syms = Vec<(String, c2core::pe::CoffSym)>;

pub fn parse_coff(obj: &str) -> (Vec<c2core::pe::CoffSection>, Syms) {
    match c2core::pe::parse_coff(Path::new(obj), true) {
        Ok((s, y, _)) => (s, y),
        Err(_) if !Path::new(obj).exists() => crate::no_file(obj),
        Err(e) => raise("struct.error", e),
    }
}

/// coff.REL_SIZES
pub fn rel_size(t: u16) -> i64 {
    match t {
        0x0A => 2,
        _ => 4,
    }
}

/// w8_score.undecorate(nm)
pub fn undecorate(nm: &str) -> String {
    if let Some(m) = re!(r"^\?(?:\?[01])?(FUN_[0-9a-f]{8})@(?:D_[0-9a-f]{8}@)?@").captures(nm) {
        return m[1].to_string();
    }
    let n = nm.strip_prefix('@').or_else(|| nm.strip_prefix('_')).unwrap_or(nm);
    re!(r"@\d+$").replace(n, "").into_owned()
}

/// The function's bytes after its symbol: up to the next symbol of its section (int3 padding cut) when the symbol
/// has no size.
fn sized_bytes(secs: &[c2core::pe::CoffSection], syms: &Syms, si: usize, off: u32, msz: u32) -> Vec<u8> {
    let data = &secs[si].data;
    if msz != 0 {
        return data[(off as usize).min(data.len())..((off + msz) as usize).min(data.len())].to_vec();
    }
    let mut starts: Vec<u32> = syms.iter().filter(|(_, (s_, o, _))| *s_ == si && *o > off).map(|(_, (_, o, _))| *o).collect();
    starts.sort();
    let end = starts.first().map(|&e| e as usize).unwrap_or(data.len());
    let mut mine = data[(off as usize).min(data.len())..end.min(data.len())].to_vec();
    if !starts.is_empty() {
        while mine.last() == Some(&0xcc) {
            mine.pop();
        }
    }
    mine
}

// ------------------------------------------------------------------------------------------------------ w8_score

/// w8_score.Orig: the spore image's bytes and the relocation mask (flat-pair reading, kept).
pub struct Orig {
    pe: PeFile,
    relocs: Vec<i64>,
}

impl Orig {
    pub fn new() -> Orig {
        let pe = PeFile::load(&image());
        let mut relocs = vec![];
        let (va, size) = pe.dir(5);
        if va != 0 && size != 0 {
            let raw = pe.get_data(va as i64, size as usize);
            let mut k = 0usize;
            while (k as i64) < raw.len() as i64 - 8 {
                let rva = u32::from_le_bytes(raw[k..k + 4].try_into().unwrap()) as i64;
                let typ = u32::from_le_bytes(raw[k + 4..k + 8].try_into().unwrap());
                if typ == 3 {
                    relocs.push(rva);
                }
                k += 8;
            }
            relocs.sort();
        }
        Orig { pe, relocs }
    }

    pub fn bytes_and_mask(&self, va: i64, n: usize) -> (Vec<u8>, HashSet<i64>) {
        let rva = va - self.pe.base;
        let data = self.pe.get_data(rva, n);
        let mut mask = HashSet::new();
        let mut i = self.relocs.partition_point(|&r| r < rva - 3);
        while i < self.relocs.len() && self.relocs[i] < rva + n as i64 {
            for k in 0..4 {
                let j = self.relocs[i] + k - rva;
                if 0 <= j && j < n as i64 {
                    mask.insert(j);
                }
            }
            i += 1;
        }
        (data, mask)
    }
}

impl Default for Orig {
    fn default() -> Self {
        Self::new()
    }
}

/// w8_score.score(obj, va, size, orig, fixups) -> (status, diff)
pub fn w8_score(obj: &str, va: i64, size: Option<i64>, orig: &Orig, fixups: &[i64]) -> (&'static str, J) {
    let (secs, syms) = parse_coff(obj);
    let name = format!("FUN_{:08x}", va);
    let Some((_, (si, off, msz))) = syms.iter().find(|(nm, _)| undecorate(nm) == name).cloned() else {
        return ("NO-SYMBOL", J::Null);
    };
    let sec = &secs[si];
    // Python narrows syms to this one symbol first: without a size the bytes run to the section's end (no int3 cut)
    let mine = sized_bytes(&secs, &vec![(name.clone(), (si, off, msz))], si, off, msz);
    let (theirs, rmask) = orig.bytes_and_mask(va, mine.len());
    if theirs.len() < mine.len() {
        return ("NO-RETAIL", J::Int(mine.len() as i64));
    }
    let mut mine_rels = HashSet::new();
    for &(v, _s, t) in &sec.relocs {
        for k in 0..rel_size(t) {
            let p = v as i64 + k;
            if off as i64 <= p && p < off as i64 + mine.len() as i64 {
                mine_rels.insert(p - off as i64);
            }
        }
    }
    let diffs = (0..mine.len()).filter(|&i| !rmask.contains(&(i as i64)) && !mine_rels.contains(&(i as i64)) && theirs[i] != mine[i]).count();
    let Some(size) = size else {
        raise("TypeError", "%d format: a real number is required, not NoneType")
    };
    let bare = fixups.iter().any(|o| !mine_rels.contains(o));
    if diffs == 0 && mine.len() as i64 == size && !bare {
        return ("MATCH", J::Int(0));
    }
    ("DIFF", J::Int(diffs as i64))
}

fn score_parser() -> crate::argp::Parser {
    use crate::argp::*;
    let usage = "usage: w8_score.py [-h] [--dir DIR] [--flags FLAGS] [--jobs JOBS]\n                   [--json JSON] [--budget BUDGET] [--start START]\n                   [vas ...]\n";
    Parser {
        prog: "w8_score.py",
        usage: usage.into(),
        help: format!("{}
positional arguments:
  vas

options:
  -h, --help       show this help message and exit
  --dir DIR
  --flags FLAGS
  --jobs JOBS
  --json JSON
  --budget BUDGET  wall-clock seconds before a clean stop; results written so
                   far are kept
  --start START    resume at the Nth source in the sorted list
", usage),
        args: vec![pos_many("vas"), opt(&["--dir"], "dir"), opt(&["--flags"], "flags").dflt(DEF_FLAGS), opt(&["--jobs"], "jobs").int(Some(6)),
                   opt(&["--json"], "json"), opt(&["--budget"], "budget").int(Some(540)), opt(&["--start"], "start").int(Some(0))],
    }
}

fn py_slice_from<T: Clone>(v: &[T], start: i64) -> Vec<T> {
    let n = v.len() as i64;
    let s = if start < 0 { (n + start).max(0) } else { start.min(n) };
    v[s as usize..].to_vec()
}

/// Counter.most_common(): by count, ties in first-insertion order.
pub fn most_common(c: &[(String, i64)]) -> Vec<(String, i64)> {
    let mut v = c.to_vec();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v
}
pub fn count_into(c: &mut Vec<(String, i64)>, k: &str) {
    match c.iter_mut().find(|x| x.0 == k) {
        Some(x) => x.1 += 1,
        None => c.push((k.to_string(), 1)),
    }
}
/// dict(Counter) as Python prints it
pub fn dict_repr(c: &[(String, i64)]) -> String {
    format!("{{{}}}", c.iter().map(|(k, v)| format!("{}: {}", py_repr(k), v)).collect::<Vec<_>>().join(", "))
}

fn score_main(argv: Vec<String>) -> i32 {
    let a = score_parser().parse(&argv);
    let mut fps: HashMap<String, i64> = HashMap::new();
    let mut fixups: HashMap<String, Vec<i64>> = HashMap::new();
    for line in crate::w8_emit::open_lines(&fingerprints()) {
        let j = crate::json_loads(&line);
        let va = jstr(jget(&j, "va"));
        fps.insert(va.clone(), jget(&j, "size").as_i64().unwrap_or(0));
        fixups.insert(va, j.get("fixups").map(|f| f.list().iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default());
    }
    let dir = a.get("dir").map(String::from).unwrap_or_else(|| s(&root().join("work").join("scratch").join("w8_emit")));
    let mut srcs: Vec<String> = match std::fs::read_dir(&dir) {
        Ok(d) => d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
        Err(_) => raise("FileNotFoundError", format!("[WinError 3] The system cannot find the path specified: {}", py_repr(&dir))),
    };
    srcs.sort();
    let want = a.list("vas");
    let mut vas: Vec<(String, String)> = vec![];
    for f in &srcs {
        let Some(va_s) = f.strip_suffix(".cpp") else { continue };
        if !want.is_empty() && !want.contains(&va_s.to_string()) {
            continue;
        }
        vas.push((s(&Path::new(&dir).join(f)), va_s.to_string()));
    }
    let t0 = std::time::Instant::now();
    let orig = Orig::new();
    let vas = py_slice_from(&vas, a.int("start"));
    let flags = a.get("flags").unwrap().to_string();
    let tasks: Vec<(String, String, String)> = vas.iter().map(|(sp, _)| (sp.clone(), flags.clone(), md5_hex(format!("{}{}", sp, flags).as_bytes())[..12].to_string())).collect();
    let built = pool_map(a.int("jobs").max(1) as usize, &tasks, |t| compile_one(&t.0, &t.1, &t.2));
    let _ = t0.elapsed().as_secs_f64() > a.int("budget") as f64;   // `stopped`: every result is collected first, so it never cuts
    let json = a.get("json").map(String::from).unwrap_or_else(|| s(&root().join("work/scratch/w8_results.jsonl")));
    let mut res: Vec<(String, i64)> = vec![];
    let mut jf = String::new();   // written after every row (Python: the open file, flushed when an error ends main)
    let open_ok = std::fs::write(&json, "").is_ok();
    if !open_ok {
        crate::no_file(&json);
    }
    for ((src, va_s), (obj, text)) in vas.iter().zip(&built) {
        let _ = src;
        let va = int16(va_s);
        let size = fps.get(va_s).copied();
        let (status, diff, err);
        match obj {
            None => {
                let t = crate::py_strip(text);
                let msg: Vec<&str> = if t.is_empty() { vec![] } else { t.lines().collect() };
                err = msg.iter().find(|l| l.contains(" error ")).map(|s| s.to_string()).unwrap_or_else(|| msg.first().map(|s| s.to_string()).unwrap_or_else(|| "cl failed".into()));
                status = "CL-ERROR";
                diff = J::Null;
            }
            Some(o) => {
                let r = w8_score(o, va, size, &orig, fixups.get(va_s).map(|v| v.as_slice()).unwrap_or(&[]));
                status = r.0;
                diff = r.1;
                err = String::new();
            }
        }
        count_into(&mut res, status);
        let mut row = J::obj();
        row.set("va", J::Str(va_s.clone()));
        row.set("status", J::Str(status.into()));
        row.set("diff", diff.clone());
        jf.push_str(&trace::pyjson::dumps(&row, None));
        jf.push('\n');
        crate::write_text(&json, &jf).unwrap_or_else(|_| crate::no_file(&json));
        if status != "MATCH" {
            println!("{:<9} {:<9} {}", status, va_s, if status == "CL-ERROR" { err } else { format!("diff {}", if diff == J::Null { "None".into() } else { diff.py_str() }) });
        }
    }
    println!("\n {} of {}", dict_repr(&res), vas.len());
    let mut hist: Vec<(String, i64)> = vec![];
    for (obj, text) in &built {
        if obj.is_none() {
            for l in text.lines() {
                if let Some(m) = re!(r"error C\d+: (.*)").find(l) {
                    count_into(&mut hist, &m.as_str().chars().take(80).collect::<String>());
                    break;
                }
            }
        }
    }
    for (k, v) in most_common(&hist).into_iter().take(10) {
        println!("  {:4}  {}", v, k);
    }
    0
}

/// `c2scope w8_score ..` = tools/w8_score.py
pub fn run_score(argv: Vec<String>) -> i32 {
    match lift2il::py::catch(|| score_main(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "w8_score"),
    }
}

// ------------------------------------------------------------------------------------------------------ w8_diff

thread_local! {
    /// w8_diff.SIZE_HINT: va -> the retail size
    pub static SIZE_HINT: std::cell::RefCell<HashMap<i64, i64>> = std::cell::RefCell::new(HashMap::new());
}
fn size_hint(va: i64) -> Option<i64> {
    SIZE_HINT.with(|h| h.borrow().get(&va).copied())
}

/// w8_diff.ours_bytes(obj, va) -> (mine, relocation offsets)
pub fn ours_bytes(obj: &str, va: i64) -> (Vec<u8>, Vec<i64>) {
    let (secs, syms) = parse_coff(obj);
    let name = format!("FUN_{:08x}", va);
    for (nm, (si, off, msz)) in &syms {
        if undecorate(nm) != name {
            continue;
        }
        let (si, off) = (*si, *off as i64);
        let mut msz = *msz as i64;
        let sec = &secs[si];
        if msz != 0 && syms.iter().any(|(n, _)| *n == format!("__ehhandler${}", nm)) {
            let cut: Vec<i64> = syms.iter().filter(|(n2, (s2, o, _))| *s2 == si && re!(r"^\$L\d+$").is_match(n2)
                && off < *o as i64 && (*o as i64) < off + msz).map(|(_, (_, o, _))| *o as i64).collect();
            if !cut.is_empty() {
                let body = cut.iter().min().unwrap() - off;
                let hint = size_hint(va);
                msz = match hint { Some(h) if h != 0 && h > body => msz.min(h), _ => body };
            }
        }
        let data = &sec.data;
        let mut mine;
        if msz != 0 {
            mine = data[(off as usize).min(data.len())..((off + msz) as usize).min(data.len())].to_vec();
        } else {
            let hint = size_hint(va).filter(|&h| h != 0);
            let mut starts: Vec<i64> = syms.iter().filter(|(n2, (s_, o, _))| *s_ == si && (*o as i64) > off
                && !(hint.is_some() && n2.starts_with(&format!("__catch${}", nm)) && (*o as i64) < off + hint.unwrap()))
                .map(|(_, (_, o, _))| *o as i64).collect();
            starts.sort();
            let end = starts.first().map(|&e| e as usize).unwrap_or(data.len());
            mine = data[(off as usize).min(data.len())..end.min(data.len()).max((off as usize).min(data.len()))].to_vec();
            while mine.last() == Some(&0xcc) {
                mine.pop();
            }
            if let Some(h) = hint {
                if mine.len() as i64 > h && syms.iter().any(|(n2, _)| n2.starts_with(&format!("__catch${}", nm))) {
                    mine.truncate(h as usize);
                }
            }
        }
        let rel: BTreeSet<i64> = sec.relocs.iter().map(|&(v, _, _)| v as i64 - off).filter(|&d| d >= 0 && d < mine.len() as i64).collect();
        return (mine, rel.into_iter().collect());
    }
    raise("RuntimeError", format!("no symbol FUN_{:08x} in {}", va, obj))
}

/// w8_diff.dis(data, va) (x86-32, detail on)
pub fn dis(data: &[u8], va: i64) -> Vec<metrics::diffclass::Ins> {
    metrics::diffclass::dis(data, va as u64)
}

/// w8_diff.canon_ins: mnemonic + operand kinds (registers erased)
pub fn canon_ins(i: &metrics::diffclass::Ins) -> String {
    let mut out = vec![i.mnemonic.clone()];
    for op in &i.ops {
        out.push(match op.ty {
            metrics::diffclass::OP_REG => "r".into(),
            metrics::diffclass::OP_IMM => format!("i{}", op.size),
            metrics::diffclass::OP_MEM => format!("m{}", op.size),
            _ => "?".into(),
        });
    }
    out.join(" ")
}

fn fp_of(va_s: &str) -> Option<J> {
    for line in crate::w8_emit::open_lines(&s(&root().join("..").join("spore-decomp").join("tools").join("ci").join("fingerprints.jsonl"))) {
        let j = crate::json_loads(&line);
        if jstr(jget(&j, "va")) == va_s {
            return Some(j);
        }
    }
    None
}

fn diff_main(argv: Vec<String>) -> i32 {
    let va_s = argv.first().cloned().unwrap_or_else(|| raise("IndexError", "list index out of range"));
    let va = int16(&va_s);
    let fp = fp_of(&va_s).unwrap_or_else(|| raise("TypeError", "'NoneType' object is not subscriptable"));
    let size = jget(&fp, "size").clone();
    let mut mask = HashSet::new();
    for r in jget(&fp, "mask").list() {
        let (s0, n) = (r.list()[0].as_i64().unwrap_or(0), r.list()[1].as_i64().unwrap_or(0));
        for k in 0..n.max(0) {
            mask.insert(s0 + k);
        }
    }
    let src = root().join("work/scratch/w8_emit").join(format!("{}.cpp", va_s));
    let obj = root().join("work/scratch/w8_diff").join(format!("{}.obj", va_s));
    let _ = std::fs::create_dir_all(obj.parent().unwrap());
    if !obj.exists() {
        let mut cl: Vec<String> = vec!["/nologo".into(), "/c".into()];
        cl.extend(DEF_FLAGS.split(' ').map(String::from));
        cl.push(format!("/Fo{}", s(&obj)));
        cl.push(trace::ccache::abspath(&s(&src)));
        let (rc, out) = msvc_cl(&cl, None);
        if rc != 0 {
            raise("AssertionError", out);
        }
    }
    let (secs, syms) = parse_coff(&s(&obj));
    let name = format!("FUN_{}", va_s);
    let Some((_, (si, off, msz))) = syms.iter().find(|(nm, _)| undecorate(nm) == name).cloned() else {
        println!("symbol not found");
        return 0;
    };
    let mine = sized_bytes(&secs, &syms, si, off, msz);
    let orig = Orig::new();
    let (theirs, rmask) = orig.bytes_and_mask(va, mine.len());
    let cmp_mask: HashSet<i64> = mask.union(&rmask).copied().collect();
    let md = c2core::capstone::Disassembler::new(false).unwrap_or_else(|e| c2core::die(&e));
    let first = |b: &[u8], at: usize| -> Option<c2core::capstone::CsFullInsn> {
        let e = (at + 16).min(b.len());
        if at >= b.len() { None } else { md.disasm_count(&b[at..e], at as u64, 1).into_iter().next() }
    };
    println!("== {} retail {} bytes, mine {}, diff-bits from jsonl", va_s, size.py_str(), mine.len());
    let mut a = 0usize;
    while a < mine.len().max(theirs.len()) {
        let i_m = first(&mine, a);
        let i_r = if !theirs.is_empty() && a < theirs.len() { first(&theirs, a) } else { None };
        let sl = |b: &[u8], n: usize| b[a.min(b.len())..(a + n).min(b.len())].to_vec();
        let mb = sl(&mine, i_m.as_ref().map(|i| i.size as usize).unwrap_or(0));
        let rb = sl(&theirs, i_r.as_ref().map(|i| i.size as usize).unwrap_or(0));
        let masked_b = (0..mb.len()).any(|k| cmp_mask.contains(&((a + k) as i64))) || (0..rb.len()).any(|k| cmp_mask.contains(&((a + k) as i64)));
        let l = format!("{:<6} {:<30}", format!("+{:04x}", a), match &i_m { Some(i) => format!("{} {}", i.mnemonic, i.op_str), None => "(end)".into() });
        let r = match &i_r { Some(i) => format!("{:<30}", format!("{} {}", i.mnemonic, i.op_str)), None => "(end)".into() };
        let tag = if mb != rb { if masked_b { "[masked]" } else { "<<<" } } else { "" };
        println!("  {} | {}  {}", l, r, tag);
        if mb != rb && !masked_b {
            let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(" ");
            println!("         mine {}", hx(&mb));
            println!("         retl {}", hx(&rb));
        }
        let step = [i_m.as_ref().map(|i| i.size as usize).unwrap_or(1), i_r.as_ref().map(|i| i.size as usize).unwrap_or(1), 1].into_iter().max().unwrap();
        a += step;
    }
    0
}

/// `c2scope w8_diff VA` = tools/w8_diff.py
pub fn run_diff(argv: Vec<String>) -> i32 {
    match lift2il::py::catch(|| diff_main(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "w8_diff"),
    }
}

// ------------------------------------------------------------------------------------------------------ lbench's scorer

/// lbench.obj_function(obj, sym) -> (mine, rels, secrel, (off, section length)); Err = RuntimeError(sym)
pub fn obj_function(obj: &str, sym: &str) -> Result<(Vec<u8>, Vec<i64>, Vec<i64>, (i64, i64)), String> {
    let (secs, syms) = parse_coff(obj);
    let mut sym = sym.to_string();
    if !syms.iter().any(|(n, _)| *n == sym) {
        let c: Vec<&String> = syms.iter().map(|(n, _)| n).filter(|n| n.contains(sym.as_str())
            && !["__ehhandler", "__unwindfunclet", "__catch", "__tryend", "$"].iter().any(|p| n.starts_with(p))).collect();
        if c.len() != 1 {
            return Err(sym);
        }
        sym = c[0].clone();
    }
    let (si, off, msz) = syms.iter().find(|(n, _)| *n == sym).unwrap().1;
    let sec = &secs[si];
    let mut mine;
    if msz != 0 {
        mine = sec.data[(off as usize).min(sec.data.len())..((off + msz) as usize).min(sec.data.len())].to_vec();
    } else {
        let mut starts: Vec<u32> = syms.iter().filter(|(_, (s_, o, _))| *s_ == si && *o > off).map(|(_, (_, o, _))| *o).collect();
        starts.sort();
        let end = starts.first().map(|&e| e as usize).unwrap_or(sec.data.len());
        mine = sec.data[(off as usize).min(sec.data.len())..end.min(sec.data.len()).max((off as usize).min(sec.data.len()))].to_vec();
        while mine.last() == Some(&0xcc) {
            mine.pop();
        }
    }
    let off = off as i64;
    let within = |v: u32| off <= v as i64 && (v as i64) < off + mine.len() as i64;
    let rel: BTreeSet<i64> = sec.relocs.iter().filter(|&&(v, _, t)| within(v) && t != 10 && t != 11).map(|&(v, _, _)| v as i64 - off).collect();
    let secrel: BTreeSet<i64> = sec.relocs.iter().filter(|&&(v, _, t)| within(v) && (t == 10 || t == 11)).map(|&(v, _, _)| v as i64 - off).collect();
    Ok((mine, rel.into_iter().collect(), secrel.into_iter().collect(), (off, sec.data.len() as i64)))
}

/// Python round(x, n) for a float (the decimal value of x, ties to even), as a float.
pub fn py_round(x: f64, n: usize) -> f64 {
    format!("{:.*}", n, x).parse().unwrap_or(x)
}

fn i32_le(b: &[u8]) -> i64 {
    i32::from_le_bytes(b.try_into().unwrap()) as i64
}

/// The kinds dict of diffclass.classify in Python's order under PYTHONHASHSEED=0: Counter.update over each pair's
/// set, and such a set iterates reg / other (slot 1, never together), imm (slot 2), stack (slot 7).
fn kinds_json(theirs: &[u8], mine: &[u8], va: i64, mask: &HashSet<i64>, kinds: &std::collections::BTreeMap<&'static str, usize>) -> J {
    let rank = |k: &str| match k { "reg" | "other" => 0, "imm" => 1, _ => 2 };
    let mut seen: Vec<&'static str> = vec![];
    for (x, y) in dis(theirs, va).iter().zip(&dis(mine, va)) {
        let mut ks: Vec<&'static str> = metrics::diffclass::pair_kinds(x, y, va as u64, mask).into_iter().collect();
        ks.sort_by_key(|k| rank(k));
        for k in ks {
            if !seen.contains(&k) {
                seen.push(k);
            }
        }
    }
    let mut o = J::obj();
    for x in seen {
        o.set(x, J::Int(kinds[x] as i64));
    }
    o
}

/// lbench.score(obj, row, img, sym)
pub fn lbench_score(obj: &str, row: &J, img: &CImage, sym: Option<&str>) -> J {
    let va = int16(&jstr(jget(row, "va")));
    let size = jget(row, "size").as_i64().unwrap_or(0);
    SIZE_HINT.with(|h| h.borrow_mut().insert(va, size));
    let got = match sym {
        Some(sy) => obj_function(obj, sy).map(|(m, r, s_, sp)| (m, r, s_, Some(sp))),
        None => match lift2il::py::catch(|| ours_bytes(obj, va)) {
            Ok((m, r)) => Ok((m, r, vec![], None)),
            Err(e) if e.kind == "RuntimeError" => Err(e.msg),
            Err(e) => std::panic::panic_any(e),
        },
    };
    let Ok((mine, rels, secrel, span)) = got else {
        let mut o = J::obj();
        o.set("status", J::Str("NO-SYMBOL".into()));
        return o;
    };
    let mut mine = mine;
    while mine.last() == Some(&0xcc) {
        mine.pop();
    }
    let theirs = img.bytes_at(va, size.max(0) as usize);
    let mut mask: HashSet<i64> = unpack(jget(row, "mask"));
    for o in &secrel {
        for k in 0..4 {
            mask.insert(o + k);
        }
    }
    let n = mine.len().min(size.max(0) as usize);
    let at = |v: &[u8], i: usize| -> u8 { *v.get(i).unwrap_or_else(|| raise("IndexError", "index out of range")) };
    let mut bdiff = (0..n).filter(|&i| !mask.contains(&(i as i64)) && at(&theirs, i) != mine[i]).count();
    if img.relocs.is_empty() {
        for &r in &rels {
            if r + 4 <= size {
                let v = theirs.get(r as usize..r as usize + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as i64);
                let v = v.unwrap_or_else(|| int_from_short(&theirs, r));
                if img.lo <= v && v < img.hi {
                    for k in 0..4 {
                        mask.insert(r + k);
                    }
                }
            }
        }
        bdiff = (0..n).filter(|&i| !mask.contains(&(i as i64)) && at(&theirs, i) != mine[i]).count();
    }
    let relmask: BTreeSet<i64> = rels.iter().flat_map(|r| (0..4).map(move |k| r + k)).collect();
    let stray: Vec<i64> = relmask.iter().filter(|&&r| r < mine.len() as i64 && !mask.contains(&r)).copied().collect();
    let rs: HashSet<i64> = rels.iter().copied().collect();
    let mut bare: Vec<i64> = row.get("fixups").map(|f| f.list().iter().filter_map(|x| x.as_i64()).filter(|o| !rs.contains(o)).collect()).unwrap_or_default();
    let rd = dis(&theirs, va);
    for i in &rd {
        let b = &i.bytes;
        if b.len() >= 5 && (b[0] == 0xe8 || b[0] == 0xe9 || (b[0] == 0x0f && (0x80..=0x8f).contains(&b[1]) && b.len() == 6)) {
            let t = (i.address as i64 + b.len() as i64 + i32_le(&b[b.len() - 4..])) & 0xffff_ffff;
            let o = i.address as i64 - va + b.len() as i64 - 4;
            if !(va < t && t < va + size) && img.lo <= t && t < img.hi && mask.contains(&o) {
                let own = span.is_some_and(|sp| o + 4 <= mine.len() as i64 && {
                    let x = sp.0 + o + 4 + i32_le(&mine[o as usize..o as usize + 4]);
                    0 <= x && x < sp.1
                });
                if o < mine.len() as i64 && !rs.contains(&o) && !own {
                    bare.push(o);
                }
            }
        }
    }
    let rk: Vec<String> = rd.iter().map(canon_ins).collect();
    let ok_: Vec<String> = dis(&mine, va).iter().map(canon_ins).collect();
    let (ia, ib) = metrics::intern(&rk, &ok_);
    let same: usize = metrics::matching_blocks(&ia, &ib).iter().map(|x| x.2).sum();
    let st = if mine.len() as i64 == size && bdiff == 0 && stray.is_empty() && bare.is_empty() { "MATCH" } else { "DIFF" };
    let (cls, det): (&str, J) = if st == "MATCH" {
        ("match", J::obj())
    } else if mine.len() as i64 == size && bdiff == 0 {
        ("naming", J::obj())
    } else {
        let (c, d) = metrics::diffclass::classify(&theirs, &mine, va as u64, &mask);
        let dj = match d {
            metrics::diffclass::Detail::None => J::obj(),
            metrics::diffclass::Detail::Kinds(k) => kinds_json(&theirs, &mine, va, &mask, &k),
            metrics::diffclass::Detail::Diff { missing, extra, ops } => {
                let mut o = J::obj();
                o.set("missing", J::Int(missing as i64));
                o.set("extra", J::Int(extra as i64));
                o.set("ops", J::List(ops.into_iter().map(J::Str).collect()));
                o
            }
        };
        (c, dj)
    };
    let det = if st != "MATCH" && cls != "match" && cls != "naming" { det } else { J::obj() };
    let nbr = rd.iter().filter(|i| i.mnemonic.starts_with('j') && i.mnemonic != "jmp").count();
    let mut o = J::obj();
    o.set("status", J::Str(st.into()));
    o.set("cls", J::Str(cls.into()));
    o.set("det", det);
    o.set("bdiff", J::Int(bdiff as i64));
    o.set("osz", J::Int(mine.len() as i64));
    o.set("ins", J::Float(py_round(100.0 * same as f64 / rk.len().max(1) as f64, 1)));
    o.set("rins", J::Int(rk.len() as i64));
    o.set("rbr", J::Int(nbr as i64));
    o.set("stray", J::Int(stray.len() as i64));
    o.set("bare", J::Int(bare.len() as i64));
    o
}

/// int.from_bytes of a short slice (fewer than 4 bytes at the end of the original's bytes)
fn int_from_short(b: &[u8], r: i64) -> i64 {
    let s = &b[(r as usize).min(b.len())..];
    s.iter().rev().fold(0i64, |acc, &x| (acc << 8) | x as i64)
}

/// lbench.ci_verify(src, flags, row, img, sym, tag)
pub fn ci_verify(src: &str, flags: &str, row: &J, img: &CImage, sym: Option<&str>, tag: Option<&str>) -> J {
    check_build(Some(&jstr(jget(row, "c2"))));
    let tag = tag.map(String::from).unwrap_or_else(|| {
        let mut b = std::fs::read(src).unwrap_or_else(|_| crate::no_file(src));
        b.extend_from_slice(flags.as_bytes());
        format!("ci_{}_{}", jstr(jget(row, "va")), &md5_hex(&b)[..10])
    });
    let (obj, log) = compile_one(src, flags, &tag);
    let Some(obj) = obj else {
        let mut o = J::obj();
        o.set("status", J::Str("CL-ERROR".into()));
        let ch: Vec<char> = log.chars().collect();
        o.set("err", J::Str(ch[ch.len().saturating_sub(300)..].iter().collect()));
        return o;
    };
    lbench_score(&obj, row, img, sym)
}

/// lbench.asm_body(src, va, sym): is the function's source inline assembly?
pub fn asm_body(src: &str, va: &str, sym: Option<&str>) -> bool {
    let Ok(text) = crate::read_text(src) else { return false };
    let asm = |t: &str| re!(r"\b(?:__asm|_asm|_emit)\b|__declspec\s*\(\s*naked\s*\)").is_match(t);
    let marker = re!(r"(?i)//\s*@\w*\s+0x[0-9a-f]+");
    let vs = va.trim_start_matches('0');
    let mut m = regex::Regex::new(&format!(r"(?i)//\s*@\w*\s+0x0*{}\b", regex::escape(vs))).ok().and_then(|r| r.find(&text).map(|x| (x.start(), x.end())));
    if m.is_none() {
        if let Some(sy) = sym {
            let nm = re!(r"^[?_@]+").replace(sy, "").split('@').next().unwrap_or("").to_string();
            if !nm.is_empty() {
                m = regex::Regex::new(&format!(r"\b{}\s*\(", regex::escape(&nm))).ok().and_then(|r| r.find(&text).map(|x| (x.start(), x.end())));
            }
        }
    }
    let Some((ms, me)) = m else {
        let first = marker.find(&text);
        return asm(&text[..first.map(|f| f.start()).unwrap_or(text.len())]);
    };
    let nxt = marker.find(&text[me..]);
    asm(&text[ms..me + nxt.map(|n| n.start()).unwrap_or(text.len() - me)])
}

/// lbench.pick_symbol(obj, r, img, found) -> (sym, how)
pub fn pick_symbol(obj: &str, r: &J, img: &CImage, found: &J) -> (Option<String>, Option<String>) {
    let (syms, how): (Vec<String>, Option<String>) = match found {
        J::Obj(_) => (found.get("syms").map(|x| x.list().iter().map(jstr).collect()).unwrap_or_default(),
                      found.get("how").filter(|h| !matches!(h, J::Null)).map(jstr)),
        J::List(l) => (l.iter().map(jstr).collect(), None),
        J::Null => return (None, None),
        other => return (Some(jstr(other)), None),
    };
    if syms.len() <= 1 {
        return (syms.first().cloned(), how);
    }
    let va = int16(&jstr(jget(r, "va")));
    let size = jget(r, "size").as_i64().unwrap_or(0);
    let theirs = img.bytes_at(va, size as usize);
    let mask = unpack(jget(r, "mask"));
    let mut best: Option<(i64, String)> = None;
    for s_ in &syms {
        let Ok((mine, rels, _, _)) = obj_function(obj, s_) else { continue };
        let mut mine = mine;
        while mine.last() == Some(&0xcc) {
            mine.pop();
        }
        let rm: HashSet<i64> = rels.iter().flat_map(|o| (0..4).map(move |k| o + k)).collect();
        let n = mine.len().min(size as usize);
        let mut d = (0..n).filter(|&i| !mask.contains(&(i as i64)) && !rm.contains(&(i as i64))
            && *theirs.get(i).unwrap_or_else(|| raise("IndexError", "index out of range")) != mine[i]).count() as i64;
        d += (mine.len() as i64 - size).abs();
        if best.as_ref().is_none_or(|b| d < b.0) {
            best = Some((d, s_.clone()));
        }
    }
    (best.map(|b| b.1), how.map(|h| format!("{} of {}", h, syms.len())))
}
