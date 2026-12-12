//! tools/c2port.py: carry c2.dll function and data names from a build that has a PDB to one that has none
//! (docs/c2/port-1310.md).
//!
//!   c2scope c2port names <c2.dll> <c2.pdb> <out.csv>
//!   c2scope c2port match <ref c2.dll> <ref names.csv> <target c2.dll> <out.csv>
//!   c2scope c2port table <target c2.dll> <match.csv> <tools/c2builds/BUILD.json> [--index FILE]
//!
//! The usage text is c2port.py's own docstring (read from the .py at build time). Python's set iteration order over
//! ints decides which function is explored first and which data votes tie first, so the sets are CPython's
//! (`IntSet`: setobject.c's table, probes, resizes and merges; hash(i) = i). `names` runs llvm-pdbutil as Python does
//! (LLVM_PDBUTIL, else `llvm-pdbutil` on PATH).

use crate::corpus::{csv_dicts, dirname};
use crate::unit::jstr;
use lift2il::py::{catch, raise};
use std::collections::{BTreeMap, HashMap, HashSet};
use trace::pyjson::{dumps, J};

const DOC_SRC: &str = include_str!("../../../../c2port.py");

fn doc() -> &'static str {
    let s = DOC_SRC.find("\"\"\"").map(|i| i + 3).unwrap_or(0);
    let e = DOC_SRC[s..].find("\"\"\"").map(|i| s + i).unwrap_or(s);
    &DOC_SRC[s..e]
}

// ------------------------------------------------------------------------------------------------------ CPython int set

const LINEAR_PROBES: usize = 9;

/// A CPython 3.12 set of ints (no deletions): setobject.c's insertion, resize and merge, so that its iteration
/// order is Python's.
#[derive(Clone)]
pub struct IntSet {
    t: Vec<Option<i64>>,
    used: usize,
}

fn h(k: i64) -> u64 {
    (if k == -1 { -2 } else { k }) as u64
}

impl IntSet {
    pub fn new() -> IntSet {
        IntSet { t: vec![None; 8], used: 0 }
    }
    fn mask(&self) -> usize {
        self.t.len() - 1
    }
    fn insert_clean(t: &mut [Option<i64>], k: i64) {
        let mask = t.len() - 1;
        let mut perturb = h(k);
        let mut i = (perturb as usize) & mask;
        loop {
            if t[i].is_none() {
                t[i] = Some(k);
                return;
            }
            if i + LINEAR_PROBES <= mask {
                for j in 1..=LINEAR_PROBES {
                    if t[i + j].is_none() {
                        t[i + j] = Some(k);
                        return;
                    }
                }
            }
            perturb >>= 5;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }
    fn resize(&mut self, minused: usize) {
        let mut n = 8;
        while n <= minused {
            n <<= 1;
        }
        let old = std::mem::replace(&mut self.t, vec![None; n]);
        for k in old.into_iter().flatten() {
            Self::insert_clean(&mut self.t, k);
        }
    }
    pub fn add(&mut self, k: i64) {
        let mask = self.mask();
        let mut perturb = h(k);
        let mut i = (perturb as usize) & mask;
        loop {
            let probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            for j in 0..=probes {
                match self.t[i + j] {
                    None => {
                        self.t[i + j] = Some(k);
                        self.used += 1;
                        if self.used * 5 < mask * 3 {
                            return;
                        }
                        let u = self.used;
                        self.resize(if u > 50000 { u * 2 } else { u * 4 });
                        return;
                    }
                    Some(x) if x == k => return,
                    _ => {}
                }
            }
            perturb >>= 5;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }
    pub fn contains(&self, k: i64) -> bool {
        let mask = self.mask();
        let mut perturb = h(k);
        let mut i = (perturb as usize) & mask;
        loop {
            let probes = if i + LINEAR_PROBES <= mask { LINEAR_PROBES } else { 0 };
            for j in 0..=probes {
                match self.t[i + j] {
                    None => return false,
                    Some(x) if x == k => return true,
                    _ => {}
                }
            }
            perturb >>= 5;
            i = (i.wrapping_mul(5).wrapping_add(1).wrapping_add(perturb as usize)) & mask;
        }
    }
    /// set(list)
    pub fn from_list(v: &[i64]) -> IntSet {
        let mut s = IntSet::new();
        for &k in v {
            s.add(k);
        }
        s
    }
    /// set(d) of a dict's keys: one presize, then each key
    pub fn from_dict_keys(v: &[i64]) -> IntSet {
        let mut s = IntSet::new();
        if v.len() * 5 >= s.mask() * 3 {
            s.resize(v.len() * 2);
        }
        for &k in v {
            s.add(k);
        }
        s
    }
    /// set_merge(self, other)
    pub fn merge(&mut self, o: &IntSet) {
        if o.used == 0 {
            return;
        }
        if (self.used + o.used) * 5 >= self.mask() * 3 {
            self.resize((self.used + o.used) * 2);
        }
        if self.used == 0 && self.mask() == o.mask() {
            self.t = o.t.clone();
            self.used = o.used;
            return;
        }
        if self.used == 0 {
            for k in o.t.iter().flatten() {
                Self::insert_clean(&mut self.t, *k);
            }
            self.used = o.used;
            return;
        }
        for k in o.t.iter().flatten() {
            self.add(*k);
        }
    }
    /// a | b
    pub fn or(a: &IntSet, b: &IntSet) -> IntSet {
        let mut r = IntSet::new();
        r.merge(a);
        r.merge(b);
        r
    }
    pub fn order(&self) -> Vec<i64> {
        self.t.iter().flatten().copied().collect()
    }
    pub fn len(&self) -> usize {
        self.used
    }
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }
}

impl Default for IntSet {
    fn default() -> Self {
        IntSet::new()
    }
}

// ------------------------------------------------------------------------------------------------------ PDB

fn u32at(d: &[u8], o: usize) -> u32 {
    match d.get(o..o + 4) {
        Some(b) => u32::from_le_bytes(b.try_into().unwrap()),
        None => raise("struct.error", format!("unpack_from requires a buffer of at least {} bytes", o + 4)),
    }
}
fn u16at(d: &[u8], o: usize) -> u16 {
    match d.get(o..o + 2) {
        Some(b) => u16::from_le_bytes(b.try_into().unwrap()),
        None => raise("struct.error", format!("unpack_from requires a buffer of at least {} bytes", o + 2)),
    }
}

fn msf_streams(path: &str) -> Vec<Vec<u8>> {
    let d = std::fs::read(path).unwrap_or_else(|_| crate::no_file(path));
    if !d.starts_with(b"Microsoft C/C++ MSF 7.00") {
        raise("SystemExit", format!("{}: not an MSF 7.00 PDB", path));
    }
    let bs = u32at(&d, 0x20) as usize;
    let dirsize = u32at(&d, 0x2c) as usize;
    let dirmap = u32at(&d, 0x34) as usize;
    let page = |p: usize| -> &[u8] { let a = (p * bs).min(d.len()); &d[a..((p + 1) * bs).min(d.len())] };
    let ndp = dirsize.div_ceil(bs);
    let mut dr = vec![];
    for k in 0..ndp {
        dr.extend_from_slice(page(u32at(&d, dirmap * bs + 4 * k) as usize));
    }
    dr.truncate(dirsize);
    let n = u32at(&dr, 0) as usize;
    let sizes: Vec<u32> = (0..n).map(|k| u32at(&dr, 4 + 4 * k)).collect();
    let mut o = 4 + 4 * n;
    let mut out = vec![];
    for s in sizes {
        if s == 0xffffffff {
            out.push(vec![]);
            continue;
        }
        let s = s as usize;
        let k = s.div_ceil(bs);
        let mut b = vec![];
        for j in 0..k {
            b.extend_from_slice(page(u32at(&dr, o + 4 * j) as usize));
        }
        o += 4 * k;
        b.truncate(s);
        out.push(b);
    }
    out
}

fn pdbutil() -> String {
    for c in [std::env::var("LLVM_PDBUTIL").ok(), Some("/opt/homebrew/opt/llvm/bin/llvm-pdbutil".into()),
              Some("/usr/local/opt/llvm/bin/llvm-pdbutil".into())].into_iter().flatten() {
        if !c.is_empty() && std::path::Path::new(&c).exists() {
            return c;
        }
    }
    "llvm-pdbutil".into()
}

/// [(final rva, kind, symbol)]: publics, through OMAP_FROM_SRC when the PDB has one.
fn pdb_names(pdb: &str) -> Vec<(i64, String, String)> {
    let st = msf_streams(pdb);
    let dbi = &st[3];
    let i32at = |o: usize| u32at(dbi, o) as i32 as i64;
    let (modsz, scsz, secmapsz, filesz, tssz, dbghdrsz, ecsz) = (i32at(24), i32at(28), i32at(32), i32at(36), i32at(40), i32at(48), i32at(52));
    let base = (64 + modsz + scsz + secmapsz + filesz + tssz + ecsz) as usize;
    let idx: Vec<u16> = (0..(dbghdrsz / 2).max(0) as usize).map(|k| u16at(dbi, base + 2 * k)).collect();
    let stream = |k: usize| -> Vec<u8> {
        if k < idx.len() && idx[k] != 0xffff {
            st.get(idx[k] as usize).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range"))
        } else {
            vec![]
        }
    };
    let omap = stream(4);
    let mut hdrs = stream(10);
    if hdrs.is_empty() {
        hdrs = stream(5);
    }
    let secs: Vec<(i64, i64)> = (0..hdrs.len() / 40).map(|k| (u32at(&hdrs, 40 * k + 12) as i64, u32at(&hdrs, 40 * k + 8) as i64)).collect();
    let om: Vec<(i64, i64)> = (0..omap.len() / 8).map(|k| (u32at(&omap, 8 * k) as i64, u32at(&omap, 8 * k + 4) as i64)).collect();
    let tr = |rva: i64| -> Option<i64> {
        if om.is_empty() {
            return Some(rva);
        }
        let k = om.partition_point(|x| x.0 <= rva) as i64 - 1;
        if k < 0 || om[k as usize].1 == 0 {
            return None;
        }
        Some(om[k as usize].1 + (rva - om[k as usize].0))
    };
    let exe = pdbutil();
    let o = std::process::Command::new(&exe).args(["dump", "-publics", pdb]).output()
        .unwrap_or_else(|_| raise("FileNotFoundError", "[WinError 2] The system cannot find the file specified"));
    if !o.status.success() {
        raise("subprocess.CalledProcessError", format!("Command '[{}, 'dump', '-publics', {}]' returned non-zero exit status {}.",
              crate::py_repr(&exe), crate::py_repr(pdb), o.status.code().unwrap_or(1)));
    }
    let txt = trace::driver::read_cp1252(&o.stdout).replace("\r\n", "\n");
    let rx = crate::re!(r"S_PUB32 \[size = \d+\] `([^`]*)`\s*\n\s*flags = ([^,]*), addr = (\d+):(\d+)");
    let mut out = vec![];
    for m in rx.captures_iter(&txt) {
        let s: i64 = m[3].parse().unwrap();
        let off: i64 = m[4].parse().unwrap();
        if !(1 <= s && s as usize <= secs.len()) {
            continue;
        }
        if let Some(rva) = tr(secs[s as usize - 1].0 + off) {
            out.push((rva, if m[2].contains("function") { "function".into() } else { "data".into() }, m[1].to_string()));
        }
    }
    out.sort();
    out
}

// ------------------------------------------------------------------------------------------------------ image

/// rva -> (size, sig id, kind, target): kind 0 plain, 1 jcc, 2 jmp, 3 call, 4 ret, 5 indirect jmp
type Ins = (i64, u32, u8, i64);

/// Instruction signatures interned across both images (a function's signature = a multiset of ids).
#[derive(Default)]
struct Sigs {
    ids: HashMap<Vec<u8>, u32>,
}
impl Sigs {
    fn id(&mut self, b: Vec<u8>) -> u32 {
        let n = self.ids.len() as u32;
        *self.ids.entry(b).or_insert(n)
    }
}

/// A function: its signature multiset (sorted (sig, count)), callees in visit order, its instructions (Python's
/// visited set, in that set's order).
struct Func {
    sig: Vec<(u32, u32)>,
    calls: Vec<i64>,
    visited: Vec<i64>,
}

struct Img {
    base: i64,
    mem: Vec<u8>,
    tlo: i64,
    thi: i64,
    entry: i64,
    rel: IntSet,
    relh: HashSet<i64>,
    relsorted: Vec<i64>,
    exports: Vec<i64>,
    ins: HashMap<i64, Ins>,
    md: c2core::capstone::Disassembler,
    funcs: indexmap::IndexMap<i64, Func>,
}

fn adj_ptr(v: i64, falign: i64) -> i64 {
    if falign < 0x200 { v } else { (v / 0x200) * 0x200 }
}
fn adj_va(v: i64, salign: i64, falign: i64) -> i64 {
    let sa = if salign < 0x1000 { falign } else { salign };
    if sa != 0 && v % sa != 0 { sa * (v / sa) } else { v }
}

impl Img {
    fn new(path: &str) -> Img {
        let d = std::fs::read(path).unwrap_or_else(|e| raise("FileNotFoundError", if e.raw_os_error() == Some(3) { format!("[WinError 3] The system cannot find the path specified: {}", crate::py_repr(path)) } else { format!("[WinError 2] The system cannot find the file specified: {}", crate::py_repr(path)) }));
        let u16_ = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as i64).unwrap_or(0);
        let u32_ = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as i64).unwrap_or(0);
        if d.len() < 0x40 || &d[..2] != b"MZ" {
            raise("pefile.PEFormatError", "'DOS Header magic not found.'");
        }
        let pe = u32_(0x3c) as usize;
        let nsec = u16_(pe + 6) as usize;
        let optsz = u16_(pe + 20) as usize;
        let opt = pe + 24;
        let pe64 = u16_(opt) == 0x20b;
        let base = if pe64 { c2core::pe::u64_le(&d, opt + 24) as i64 } else { u32_(opt + 28) };
        let entry = u32_(opt + 16);
        let (salign, falign) = (u32_(opt + 32), u32_(opt + 36));
        let hsize = u32_(opt + 60) as usize;
        let dd = opt + if pe64 { 112 } else { 96 };
        let dir = |n: usize| if dd + 8 * n + 8 <= opt + optsz { (u32_(dd + 8 * n), u32_(dd + 8 * n + 4)) } else { (0, 0) };
        let so = opt + optsz;
        let secs: Vec<(i64, i64, i64, i64)> = (0..nsec).map(|k| { let hh = so + 40 * k; (u32_(hh + 12), u32_(hh + 8), u32_(hh + 16), u32_(hh + 20)) }).collect();
        // pefile get_memory_mapped_image
        let mut mem = d[..hsize.min(d.len())].to_vec();
        for &(va, vs, rs, rp) in &secs {
            if vs == 0 && rs == 0 {
                continue;
            }
            let prd = adj_ptr(rp, falign);
            let vadj = adj_va(va, salign, falign);
            let n = d.len() as i64;
            if rs > n || prd > n || rs + prd > n || vadj >= 0x10000000 {
                continue;
            }
            let pad = vadj - mem.len() as i64;
            if pad > 0 {
                mem.resize(vadj as usize, 0);
            } else if pad < 0 {
                mem.truncate(vadj as usize);
            }
            let end = (prd + rs).min(rp + rs).min(n);
            if prd < end {
                mem.extend_from_slice(&d[prd as usize..end as usize]);
            }
        }
        let (tlo, thi) = secs.first().map(|s| (s.0, s.0 + s.1)).unwrap_or_else(|| raise("IndexError", "list index out of range"));
        let mut rel = IntSet::new();
        let (rva, size) = dir(5);
        let raw: Vec<u8> = mem.get(rva as usize..((rva + size) as usize).min(mem.len())).map(|x| x.to_vec()).unwrap_or_default();
        let mut o = 0usize;
        while o + 8 <= raw.len() {
            let page = u32at(&raw, o) as i64;
            let sz = u32at(&raw, o + 4) as usize;
            if sz < 8 {
                break;
            }
            for k in 0..(sz - 8) / 2 {
                let e = u16at(&raw, o + 8 + 2 * k) as i64;
                if e >> 12 == 3 {
                    rel.add(page + (e & 0xfff));
                }
            }
            o += sz;
        }
        let mut relsorted = rel.order();
        relsorted.sort();
        let relh: HashSet<i64> = relsorted.iter().copied().collect();
        // pefile's export symbols: the named ones by name index, then the unnamed by ordinal (address 0 skipped)
        let mut exports = vec![];
        let (erva, esize) = dir(0);
        if erva != 0 && esize != 0 {
            let at = |r: i64| -> i64 { mem.get(r as usize..r as usize + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as i64).unwrap_or(0) };
            let ebase = at(erva + 16);
            let (nfun, nnam, afun, aord) = (at(erva + 20), at(erva + 24), at(erva + 28), at(erva + 36));
            let mut ords = HashSet::new();
            for i in 0..nnam {
                let ord = mem.get((aord + 2 * i) as usize..(aord + 2 * i + 2) as usize).map(|b| u16::from_le_bytes([b[0], b[1]]) as i64).unwrap_or(0);
                exports.push(at(afun + 4 * ord));
                ords.insert(ord + ebase);
            }
            for i in 0..nfun {
                if ords.contains(&(i + ebase)) {
                    continue;
                }
                let a = at(afun + 4 * i);
                if a != 0 {
                    exports.push(a);
                }
            }
        }
        let md = c2core::capstone::Disassembler::new(false).unwrap_or_else(|e| raise("ImportError", e));
        Img { base, mem, tlo, thi, entry, rel, relh, relsorted, exports, ins: HashMap::new(), md, funcs: indexmap::IndexMap::new() }
    }

    fn code(&self, rva: i64) -> bool {
        self.tlo <= rva && rva < self.thi
    }

    fn dword(&self, rva: i64) -> i64 {
        if rva < 0 {
            raise("struct.error", "offset out of range");
        }
        u32at(&self.mem, rva as usize) as i64
    }

    fn slice(&self, a: i64, n: i64) -> &[u8] {
        let l = self.mem.len() as i64;
        let (a, b) = (a.clamp(0, l), (a + n).clamp(0, l));
        &self.mem[a as usize..b.max(a) as usize]
    }

    /// Decode forward from rva until an instruction that ends a block; cache every instruction.
    fn decode(&mut self, mut rva: i64, sigs: &mut Sigs) -> Vec<(i64, Ins)> {
        let mut out = vec![];
        while self.code(rva) {
            let i = match self.ins.get(&rva) {
                Some(i) => *i,
                None => {
                    let g = self.md.disasm_count(self.slice(rva, 16), rva as u64, 1);
                    let Some(g) = g.into_iter().next() else { break };
                    let size = g.size as i64;
                    let b = self.slice(rva, size).to_vec();
                    let s8 = |k: usize| b[k] as i8 as i64;
                    let s32 = |k: usize| i32::from_le_bytes(b[k..k + 4].try_into().unwrap()) as i64;
                    let (mut kind, mut tgt) = (0u8, 0i64);
                    if b[0] == 0xe8 {
                        (kind, tgt) = (3, rva + 5 + s32(1));
                    } else if b[0] == 0xe9 {
                        (kind, tgt) = (2, rva + 5 + s32(1));
                    } else if b[0] == 0xeb {
                        (kind, tgt) = (2, rva + 2 + s8(1));
                    } else if (0x70..=0x7f).contains(&b[0]) || (0xe0..=0xe3).contains(&b[0]) {
                        (kind, tgt) = (1, rva + 2 + s8(1));
                    } else if b[0] == 0x0f && (0x80..=0x8f).contains(&b[1]) {
                        (kind, tgt) = (1, rva + 6 + s32(2));
                    } else if ["ret", "retf", "int3", "iretd"].contains(&g.mnemonic.as_str()) {
                        kind = 4;
                    } else if g.mnemonic == "jmp" {
                        kind = 5;
                    }
                    let sig = if (1..=3).contains(&kind) {
                        vec![[b'J', b'j', b'c'][kind as usize - 1]]
                    } else {
                        let mut sb = b.clone();
                        let mut k = self.relsorted.partition_point(|&r| r < rva);
                        while k < self.relsorted.len() && self.relsorted[k] <= rva + size - 4 {
                            let o = (self.relsorted[k] - rva) as usize;
                            for x in sb.iter_mut().skip(o).take(4) {
                                *x = 0;
                            }
                            k += 1;
                        }
                        sb
                    };
                    let i = (size, sigs.id(sig), kind, tgt);
                    self.ins.insert(rva, i);
                    i
                }
            };
            out.push((rva, i));
            if matches!(i.2, 2 | 4 | 5) {
                break;
            }
            rva += i.0;
        }
        out
    }

    /// Targets of `jmp [reg*4 + table]`: consecutive relocated code pointers at table.
    fn jumptable(&self, rva: i64, size: i64) -> Vec<i64> {
        let b = self.slice(rva, size);
        if size == 7 && b[0] == 0xff && b[1] == 0x24 && self.relh.contains(&(rva + 3)) {
            let mut t = self.dword(rva + 3) - self.base;
            let (mut out, mut holes) = (vec![], 0);
            while holes < 8 {
                if self.relh.contains(&t) && self.code(self.dword(t) - self.base) {
                    out.push(self.dword(t) - self.base);
                    holes = 0;
                } else if self.dword(t) == 0 && !self.relh.contains(&t) {
                    holes += 1;
                } else {
                    break;
                }
                t += 4;
            }
            return out;
        }
        vec![]
    }

    /// Function entries = call targets (found transitively) + exports + relocated code pointers outside the code.
    fn explore(&mut self, sigs: &mut Sigs) {
        let mut entries = IntSet::or(&IntSet::from_list(&self.exports), &IntSet::from_list(&[self.entry]));
        for r in self.rel.order() {
            if !self.code(r) {
                let v = self.dword(r) - self.base;
                if self.code(v) {
                    entries.add(v);
                }
            }
        }
        let mut work = entries.order();
        let mut seen_entry: HashSet<i64> = work.iter().copied().collect();
        let mut funcs = indexmap::IndexMap::new();
        while let Some(e) = work.pop() {
            if funcs.contains_key(&e) {
                continue;
            }
            let mut sig: BTreeMap<u32, u32> = BTreeMap::new();
            let (mut calls, mut todo, mut visited) = (vec![], vec![e], IntSet::new());
            while let Some(a) = todo.pop() {
                if visited.contains(a) || !self.code(a) {
                    continue;
                }
                for (rva, (size, s, kind, tgt)) in self.decode(a, sigs) {
                    if visited.contains(rva) {
                        break;
                    }
                    visited.add(rva);
                    *sig.entry(s).or_default() += 1;
                    match kind {
                        3 => {
                            calls.push(tgt);
                            if !seen_entry.contains(&tgt) && self.code(tgt) {
                                seen_entry.insert(tgt);
                                work.push(tgt);
                            }
                        }
                        1 | 2 => {
                            if kind == 2 && seen_entry.contains(&tgt) && tgt != e {
                                calls.push(tgt);
                            } else {
                                todo.push(tgt);
                            }
                        }
                        5 => todo.extend(self.jumptable(rva, size)),
                        _ => {}
                    }
                }
            }
            funcs.insert(e, Func { sig: sig.into_iter().collect(), calls, visited: visited.order() });
        }
        self.funcs = funcs;
    }
}

fn total(a: &[(u32, u32)]) -> u32 {
    a.iter().map(|x| x.1).sum()
}

fn sim(a: &[(u32, u32)], b: &[(u32, u32)]) -> f64 {
    let (mut i, mut j, mut inter) = (0, 0, 0u32);
    while i < a.len() && j < b.len() {
        match a[i].0.cmp(&b[j].0) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += a[i].1.min(b[j].1);
                i += 1;
                j += 1;
            }
        }
    }
    let tot = total(a).max(total(b));
    if tot != 0 { inter as f64 / tot as f64 } else { 0.0 }
}

fn hx(v: i64) -> String {
    if v < 0 { format!("-{:x}", -v) } else { format!("{:x}", v) }
}

/// csv.writer (excel dialect) row, `\r\n`-terminated.
fn csv_row(f: &[String]) -> String {
    let q: Vec<String> = f.iter().map(|x| {
        if x.contains([',', '"', '\r', '\n']) { format!("\"{}\"", x.replace('"', "\"\"")) } else { x.clone() }
    }).collect();
    q.join(",") + "\r\n"
}

fn csv_get(r: &[(String, Option<String>)], k: &str) -> String {
    match r.iter().find(|x| x.0 == k) {
        Some((_, Some(v))) => v.clone(),
        Some((_, None)) => raise("TypeError", "NoneType"),
        None => raise("KeyError", crate::py_repr(k)),
    }
}

fn int16(s: &str) -> i64 {
    crate::unit::int16(s)
}

fn write_file(p: &str, t: &str) {
    std::fs::write(p, t).unwrap_or_else(|_| crate::no_file(p));
}

// ------------------------------------------------------------------------------------------------------ match

fn do_match(refp: &str, namesp: &str, tgtp: &str, outp: &str) {
    let mut refi = Img::new(refp);
    let mut tgt = Img::new(tgtp);
    let names: Vec<(i64, String, String)> = csv_dicts(namesp).iter()
        .map(|r| (int16(&csv_get(r, "rva")), csv_get(r, "kind"), csv_get(r, "symbol"))).collect();
    let mut fnames: indexmap::IndexMap<i64, String> = indexmap::IndexMap::new();
    for (rva, kind, sym) in &names {
        if kind == "function" && refi.code(*rva) {
            fnames.entry(*rva).or_insert_with(|| sym.clone());
        }
    }
    let fk: Vec<i64> = fnames.keys().copied().collect();
    refi.exports = IntSet::or(&IntSet::from_list(&refi.exports), &IntSet::from_dict_keys(&fk)).order();
    let mut sigs = Sigs::default();
    refi.explore(&mut sigs);
    tgt.explore(&mut sigs);
    let (rf, tf) = (&refi.funcs, &tgt.funcs);
    let mut rk: indexmap::IndexMap<&[(u32, u32)], Vec<i64>> = indexmap::IndexMap::new();
    let mut tk: HashMap<&[(u32, u32)], Vec<i64>> = HashMap::new();
    for (e, f) in rf {
        rk.entry(&f.sig).or_default().push(*e);
    }
    for (e, f) in tf {
        tk.entry(&f.sig).or_default().push(*e);
    }
    let log = |s: String| eprintln!("c2port match: {}", s);
    log(format!("explored {} reference / {} target functions", rf.len(), tf.len()));
    let mut m: indexmap::IndexMap<i64, i64> = indexmap::IndexMap::new();
    let mut how: HashMap<i64, (&str, f64)> = HashMap::new();
    for (k, es) in &rk {
        if es.len() == 1 && tk.get(k).map(|v| v.len()) == Some(1) && total(&rf[&es[0]].sig) >= 8 {
            m.insert(es[0], tk[k][0]);
            how.insert(es[0], ("sig", 1.0));
        }
    }
    let mut used: HashSet<i64> = m.values().copied().collect();
    let mut callers_r: HashMap<i64, HashSet<i64>> = HashMap::new();
    let mut callers_t: HashMap<i64, HashSet<i64>> = HashMap::new();
    for (e, f) in rf {
        for c in &f.calls {
            callers_r.entry(*c).or_default().insert(*e);
        }
    }
    for (e, f) in tf {
        for c in &f.calls {
            callers_t.entry(*c).or_default().insert(*e);
        }
    }
    log(format!("sig: {}", m.len()));
    let empty = HashSet::new();
    let mut seen: HashMap<(i64, usize), (Vec<i64>, Vec<i64>)> = HashMap::new();
    let (mut changed, mut rounds) = (true, 0);
    while changed {
        changed = false;
        rounds += 1;
        let keys: Vec<i64> = m.keys().copied().collect();
        for e in keys {
            let me = m[&e];
            let sides: [(HashSet<i64>, HashSet<i64>); 2] = [
                (rf[&e].calls.iter().copied().collect(), tf[&me].calls.iter().copied().collect()),
                (callers_r.get(&e).unwrap_or(&empty).clone(), callers_t.get(&me).unwrap_or(&empty).clone()),
            ];
            for (side, (rset, tset)) in sides.iter().enumerate() {
                let mut ru: Vec<i64> = rset.iter().copied().filter(|x| !m.contains_key(x) && rf.contains_key(x)).collect();
                let mut tu: Vec<i64> = tset.iter().copied().filter(|x| !used.contains(x) && tf.contains_key(x)).collect();
                if ru.is_empty() || tu.is_empty() {
                    continue;
                }
                ru.sort();
                tu.sort();
                let sg = (ru.clone(), tu.clone());
                if seen.get(&(e, side)) == Some(&sg) {
                    continue;
                }
                seen.insert((e, side), sg);
                let mut sc: Vec<(f64, i64, i64)> = vec![];
                for &a in &ru {
                    for &b in &tu {
                        sc.push((sim(&rf[&a].sig, &tf[&b].sig), a, b));
                    }
                }
                sc.sort_by(|x, y| y.partial_cmp(x).unwrap());
                let mut by_a: HashMap<i64, Vec<(f64, i64)>> = HashMap::new();
                let mut by_b: HashMap<i64, Vec<(f64, i64)>> = HashMap::new();
                for &(s2, a2, b2) in &sc {
                    by_a.entry(a2).or_default().push((s2, b2));
                    by_b.entry(b2).or_default().push((s2, a2));
                }
                for &(s, a, b) in &sc {
                    if m.contains_key(&a) || used.contains(&b) {
                        continue;
                    }
                    let r1 = by_a[&a].iter().find(|x| x.1 != b && !used.contains(&x.1)).map(|x| x.0).unwrap_or(0.0);
                    let r2 = by_b[&b].iter().find(|x| x.1 != a && !m.contains_key(&x.1)).map(|x| x.0).unwrap_or(0.0);
                    let rival = r1.max(r2);
                    if s >= 0.5 && s - rival >= 0.1 || (ru.len() == 1 && tu.len() == 1 && s >= 0.3) {
                        m.insert(a, b);
                        used.insert(b);
                        how.insert(a, ("calls", s));
                        changed = true;
                    }
                }
            }
        }
        log(format!("calls round {}: {} matched", rounds, m.len()));
    }
    // leftovers among named functions: global best similarity
    let left_t: Vec<i64> = tf.keys().copied().filter(|b| !used.contains(b) && total(&tf[b].sig) >= 12).collect();
    let mut fsorted: Vec<i64> = fnames.keys().copied().collect();
    fsorted.sort();
    for &a in &fsorted {
        if m.contains_key(&a) || !rf.contains_key(&a) || total(&rf[&a].sig) < 12 {
            continue;
        }
        let na = total(&rf[&a].sig) as f64;
        let mut sc: Vec<(f64, i64)> = left_t.iter().copied().filter(|b| {
            let nb = total(&tf[b].sig) as f64;
            !used.contains(b) && 0.6 * na <= nb && nb <= na / 0.6
        }).map(|b| (sim(&rf[&a].sig, &tf[&b].sig), b)).collect();
        sc.sort_by(|x, y| y.partial_cmp(x).unwrap());
        sc.truncate(2);
        if !sc.is_empty() && sc[0].0 >= 0.6 && (sc.len() == 1 || sc[0].0 - sc[1].0 >= 0.15) {
            m.insert(a, sc[0].1);
            used.insert(sc[0].1);
            how.insert(a, ("near", sc[0].0));
        }
    }
    // data: unique instructions with relocated operands in matched pairs
    let mut votes: indexmap::IndexMap<i64, indexmap::IndexMap<i64, u32>> = indexmap::IndexMap::new();
    for (&a, &b) in &m {
        let mut ia: indexmap::IndexMap<u32, Vec<i64>> = indexmap::IndexMap::new();
        let mut ib: HashMap<u32, Vec<i64>> = HashMap::new();
        for rva in &refi.funcs[&a].visited {
            let (size, s, kind, _) = refi.ins[rva];
            if kind == 0 && size >= 5 {
                ia.entry(s).or_default().push(*rva);
            }
        }
        for rva in &tgt.funcs[&b].visited {
            let (size, s, kind, _) = tgt.ins[rva];
            if kind == 0 && size >= 5 {
                ib.entry(s).or_default().push(*rva);
            }
        }
        for (s, la) in &ia {
            let lb = ib.get(s).map(|v| v.as_slice()).unwrap_or(&[]);
            if la.len() == 1 && lb.len() == 1 {
                let size = refi.ins[&la[0]].0;
                for o in 0..(size - 3).max(0) {
                    if refi.relh.contains(&(la[0] + o)) && tgt.relh.contains(&(lb[0] + o)) {
                        *votes.entry(refi.dword(la[0] + o) - refi.base).or_default().entry(tgt.dword(lb[0] + o) - tgt.base).or_default() += 1;
                    }
                }
            }
        }
    }
    let mut dnames: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for (rva, _kind, sym) in &names {
        if !refi.code(*rva) {
            dnames.entry(*rva).or_default().push(sym.clone());
        }
    }
    let dstarts: Vec<i64> = dnames.keys().copied().collect();
    let mut rows: Vec<[String; 7]> = vec![];
    for &a in &fsorted {
        match m.get(&a) {
            Some(&b) => rows.push([fnames[&a].clone(), "function".into(), hx(a), hx(b), how[&a].0.into(), format!("{:.2}", how[&a].1), String::new()]),
            None => rows.push([fnames[&a].clone(), "function".into(), hx(a), String::new(), "none".into(), String::new(), String::new()]),
        }
    }
    let mut drow: HashMap<i64, (i64, u32, u32, String)> = HashMap::new();
    for (&v, c) in &votes {
        if refi.code(v) {
            continue;
        }
        let k = dstarts.partition_point(|&x| x <= v) as i64 - 1;
        if k < 0 {
            continue;
        }
        let s0 = dstarts[k as usize];
        let best = c.values().copied().max().unwrap();
        let (&t, &n) = c.iter().find(|x| *x.1 == best).unwrap();
        let tot: u32 = c.values().sum();
        if v == s0 {
            drow.insert(s0, (t, n, tot, "exact".into()));
        } else if !drow.contains_key(&s0) || drow[&s0].3 != "exact" && n > drow[&s0].1 {
            drow.insert(s0, (t - (v - s0), n, tot, format!("offset+0x{:x}", v - s0)));
        }
    }
    for &s0 in &dstarts {
        for sym in &dnames[&s0] {
            if let Some((t, n, tot, hw)) = drow.get(&s0) {
                rows.push([sym.clone(), "data".into(), hx(s0), hx(*t), hw.clone(), format!("{:.2}", *n as f64 / *tot as f64), format!("{}/{}", n, tot)]);
            }
        }
    }
    let mut out = csv_row(&["symbol", "kind", "ref_rva", "rva", "how", "score", "votes"].map(String::from));
    for r in &rows {
        out += &csv_row(r);
    }
    write_file(outp, &out);
    let mut c: Vec<(String, usize)> = vec![];
    for r in rows.iter().filter(|r| r[1] == "function") {
        match c.iter_mut().find(|x| x.0 == r[4]) {
            Some(x) => x.1 += 1,
            None => c.push((r[4].clone(), 1)),
        }
    }
    let cs = c.iter().map(|(k, n)| format!("{}: {}", crate::py_repr(k), n)).collect::<Vec<_>>().join(", ");
    let base = outp.rsplit(['\\', '/']).next().unwrap_or(outp);
    println!("{}: {} ref functions explored, {} target; named functions: {{{}}}; data symbols mapped: {}", base, rf.len(), tf.len(), cs,
             rows.iter().filter(|r| r[1] == "data").count());
}

// ------------------------------------------------------------------------------------------------------ table

/// every c2 function the tracing tools hook by name (c2regs, c2scratch, c2il default passes, c2sched, tests)
const HOOKED: &str = "@Color@4 @OrderGlobregs@12 @ChoosePhysReg@12 @SpillOrDefer@12 @HandleCurrUncolorable@8 @Spillcosts@12
@InsertInList@8 @InsertByBenefit@8 @SpillObvious@16 @InsertNewGlobregs@8 @InsertSplitPoints@28
@RegSimpleAssign@4 @RegAssign@8 @CmdSetNextPos@8 @Encode@4 @EncSetOffsets@12
@dop2_PreLowerGlobalOpts@4 @dop2_Codegen@4 @dop2_PostLowerPreRegAllocGlobalOpts@4 @dop2_GlobalRegAlloc@4
@FgEarlyTailDup@4 @Globregs@4 @GrgIdentifyCandidates@4 @dop2_CodegenUpdate@4 @dop2_CodegenFinish@4
@dop2_FinalFlowOpts@4 @FgCodeMotion@4 @FgCoalesceLabels@4 @dop2_PreEncode@4 @MscClean@4 @MdmSuperHack@4
@dop2_EncodeAndRelated@4 @EncEmitFunc@4 @Schedule@8 @SchSchedGraph@4 @SchAddToReadyList@4 @SchSelectInstrs@4
@SchComputeStaticPriority@4 @RegResetRegMap@4 @RegSpill@12 @RegFixConflict@8 @RegBuildGlobalConflict@4
@FPColor@4 @FPSpillcosts@8 @FPAddToPriorityList@8 @FPSpillWorthless@12
@FPCheckColorability@12";

/// Bytes of contiguous code from entry e that belong to the function (its blocks may continue elsewhere).
fn extent(img: &mut Img, e: i64, sigs: &mut Sigs) -> i64 {
    let mut seen: HashMap<i64, i64> = HashMap::new();
    let mut todo = vec![e];
    while let Some(a) = todo.pop() {
        if seen.contains_key(&a) || !img.code(a) {
            continue;
        }
        for (rva, (size, _s, kind, tgt)) in img.decode(a, sigs) {
            if seen.contains_key(&rva) {
                break;
            }
            seen.insert(rva, size);
            if kind == 1 || kind == 2 && (tgt - e).abs() < 0x400 {
                todo.push(tgt);
            } else if kind == 5 {
                todo.extend(img.jumptable(rva, size));
            }
        }
    }
    let mut n = 0;
    while let Some(s) = seen.get(&(e + n)) {
        n += s;
    }
    n
}

fn py_float(s: &str) -> f64 {
    crate::argp::py_float(s).unwrap_or_else(|| raise("ValueError", format!("could not convert string to float: {}", crate::py_repr(s))))
}

fn table(tgtp: &str, matchp: &str, jsonp: &str, index: Option<&str>) {
    let mut img = Img::new(tgtp);
    let mut sigs = Sigs::default();
    let mut rows: indexmap::IndexMap<String, Vec<(String, Option<String>)>> = indexmap::IndexMap::new();
    for r in csv_dicts(matchp) {
        if csv_get(&r, "kind") == "function" && !csv_get(&r, "rva").is_empty() {
            rows.insert(csv_get(&r, "symbol"), r);
        }
    }
    let mut t = crate::json_loads(&crate::read_text(jsonp).unwrap_or_else(|_| crate::no_file(jsonp)));
    let mut fns: Vec<(String, J)> = vec![];
    if let Some(J::Obj(f)) = t.get("functions") {
        for (k, v) in f {
            let v3 = v.list().get(3).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range"));
            if jstr(&v3).starts_with("manual") {
                fns.push((k.clone(), v.clone()));
            }
        }
    }
    for name in HOOKED.split_whitespace() {
        if fns.iter().any(|x| x.0 == name) {
            continue;
        }
        let Some(r) = rows.get(name) else {
            println!("  not matched: {}", name);
            continue;
        };
        let rva = int16(&csv_get(r, "rva"));
        let (hw, score) = (csv_get(r, "how"), csv_get(r, "score"));
        let conf = if hw == "sig" || (if score.is_empty() { 0.0 } else { py_float(&score) }) >= 0.9 { "high" } else { "medium" };
        let ext = extent(&mut img, rva, &mut sigs);
        fns.push((name.to_string(), J::List(vec![J::Str(hx(rva)), J::Int(ext), J::Str(conf.into()),
                  J::Str(format!("{} {} from 6030 rva {}", hw, score, csv_get(r, "ref_rva")))])));
    }
    fns.sort_by_key(|kv| int16(&jstr(&kv.1.list()[0])));
    let n = fns.len();
    t.set("functions", J::Obj(fns.into_iter().collect()));
    crate::write_text(jsonp, &dumps(&t, Some(1))).unwrap_or_else(|_| crate::no_file(jsonp));
    println!("{}: {} functions", jsonp, n);
    if let Some(index) = index {
        let d = dirname(index);
        if d.is_empty() {
            raise("FileNotFoundError", "[WinError 3] The system cannot find the path specified: ''");
        }
        let _ = std::fs::create_dir_all(&d);
        let mut out = csv_row(&["va", "size", "size_src", "module", "obj", "flags", "symbol"].map(String::from));
        let mut rs: Vec<(&String, &Vec<(String, Option<String>)>)> = rows.iter().collect();
        rs.sort_by_key(|kv| int16(&csv_get(kv.1, "rva")));
        for (name, r) in rs {
            let hw = csv_get(r, "how");
            if hw == "near" {
                continue;
            }
            let rva = int16(&csv_get(r, "rva"));
            let ext = extent(&mut img, rva, &mut sigs);
            out += &csv_row(&[format!("{:08x}", img.base + rva), ext.to_string(), hw, String::new(), String::new(), "function".into(), name.clone()]);
        }
        write_file(index, &out);
        println!("index -> {}", index);
    }
}

// ------------------------------------------------------------------------------------------------------ CLI

fn main_(a: Vec<String>) -> i32 {
    let first = a.first().map(String::as_str);
    if first == Some("table") && (a.len() == 4 || a.len() == 6) {
        let idx = if a.len() == 6 && a[4] == "--index" { Some(a[5].as_str()) } else { None };
        table(&a[1], &a[2], &a[3], idx);
        return 0;
    }
    if first == Some("names") && a.len() == 4 {
        let rows = pdb_names(&a[2]);
        let mut out = csv_row(&["rva", "kind", "symbol"].map(String::from));
        for (rva, kind, sym) in &rows {
            out += &csv_row(&[hx(*rva), kind.clone(), sym.clone()]);
        }
        write_file(&a[3], &out);
        println!("{} publics -> {}", rows.len(), a[3]);
    } else if first == Some("match") && a.len() == 5 {
        do_match(&a[1], &a[2], &a[3], &a[4]);
    } else {
        raise("SystemExit", doc());
    }
    0
}

/// `c2scope c2port ..` = tools/c2port.py
pub fn run(argv: Vec<String>) -> i32 {
    match catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "c2port"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn intset_order() {
        // python -c "s=set(); [s.add(x) for x in (17, 1, 9, 33, 8, 100000, 25)]; print(list(s))"
        let s = IntSet::from_list(&[17, 1, 9, 33, 8, 100000, 25]);
        assert_eq!(s.order(), vec![100000, 33, 1, 8, 9, 17, 25]);
        let a = IntSet::from_list(&[5, 13, 21, 29, 37, 45]);
        assert_eq!(IntSet::or(&a, &IntSet::from_list(&[7])).order(), vec![29, 45, 7, 37, 5, 21, 13]);
        let d: Vec<i64> = (3..60).step_by(7).collect();
        assert_eq!(IntSet::or(&a, &IntSet::from_dict_keys(&d)).order(), vec![3, 37, 5, 38, 10, 45, 13, 17, 52, 21, 24, 59, 29, 31]);
    }
}
