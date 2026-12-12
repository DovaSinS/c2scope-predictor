//! tools/slotwant.py in Rust (docs/c2/slotwant.md): the frame-colouring inverse, x64 (cl 17.00).
//!
//!   c2scope slotwant <src> --func F (--asm-vs ORIG.s | --image EXE --va VA | --want W ...) [--want W ...]
//!                    [--max-compiles N] [--jobs J] [--depth 1|2|3] [--no-verify] [--keep DIR] [--c2 BUILD]
//!                    [-- <cl args>]
//!
//! The same four steps and the same report as slotwant.py: the base compile (slots trace), the wants (explicit or
//! derived from the original's slots, framefields::orig_map64), why, the model search (want::search, the engine
//! slotwant.py itself calls) over model_edits' candidates, the source levers, and the verification compiles
//! (--jobs threads, verified.json). Not ported: the x86 original (orig_keys of 32-bit ESP frames,
//! orig_keys_ourdepth, merge_orig; wave 4): an x86 build with --asm-vs / --image exits with a note.
//! tsweep's bdiff / regdiff / listing_offsets / cl_errors: c2core::tsweep.

use crate::framefields::{orig_map64, read_orig};
use crate::model::{align4, opt, py_repr, Err, Model, Res, Snap, Why};
use crate::slotlog::{self, build_info, Info};
use crate::want::{self, Ctx};
use c2core::capstone::Disassembler;
use c2core::listing::{listing_instrs, listing_proc, orig_instrs};
use c2core::pe::PeImage;
use c2core::tsweep::{bdiff, cl_errors, regdiff};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use trace::pyjson::{self, J};

type R<T> = Result<T, Err>;

fn crash<T>(m: impl Into<String>) -> R<T> {
    Err(Err::Crash(m.into()))
}

macro_rules! p {
    ($o:expr, $($t:tt)*) => { writeln!($o, $($t)*).map_err(|e| Err::Crash(e.to_string()))? };
}

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

const BUILTIN: [&str; 25] = ["char", "signed", "unsigned", "short", "int", "long", "float", "double", "bool", "__int64",
    "__int8", "__int16", "__int32", "wchar_t", "uint8", "uint16", "uint32", "int8", "int16", "int32", "DWORD", "WORD",
    "BYTE", "BOOL", "size_t"];
const KEYWORDS: [&str; 21] = ["return", "if", "else", "while", "for", "do", "switch", "case", "default", "break",
    "continue", "goto", "delete", "new", "throw", "try", "catch", "sizeof", "typedef", "using", "namespace"];

// ================================================================ Python helpers

/// int(t, base) (base 0: the literal's prefix), its ValueError's text on failure
fn py_int(t: &str, base: u32) -> Result<i64, String> {
    let err = || format!("invalid literal for int() with base {}: {}", base, py_repr(t));
    let s = t.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let lo = s.to_ascii_lowercase();
    let (b, digits, pre) = match base {
        0 if lo.starts_with("0x") => (16, &s[2..], true),
        0 if lo.starts_with("0o") => (8, &s[2..], true),
        0 if lo.starts_with("0b") => (2, &s[2..], true),
        0 => (10, s, false),
        16 if lo.starts_with("0x") => (16, &s[2..], true),
        b => (b, s, false),
    };
    let digits = if pre { digits.strip_prefix('_').unwrap_or(digits) } else { digits };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return Err(err());
    }
    let d: String = digits.chars().filter(|&c| c != '_').collect();
    if !d.chars().all(|c| c.is_digit(b)) {
        return Err(err());
    }
    if base == 0 && b == 10 && d.len() > 1 && d.starts_with('0') && d.chars().any(|c| c != '0') {
        return Err(err());
    }
    i64::from_str_radix(&d, b).map(|v| if neg { -v } else { v }).map_err(|_| err())
}

fn int_or_crash(t: &str, base: u32) -> R<i64> {
    py_int(t, base).map_err(Err::Crash)
}

/// c2slots._num
fn cs_num(t: &str) -> R<i64> {
    if t.starts_with("0x") { int_or_crash(t, 16) } else { int_or_crash(t, 10) }
}

/// A CPython set of small non-negative ints: its iteration order (the hash table's slot order) decides ties.
struct PySet {
    table: Vec<Option<i64>>,
    fill: usize,
    used: usize,
}

impl PySet {
    fn new() -> PySet {
        PySet { table: vec![None; 8], fill: 0, used: 0 }
    }
    fn slot(table: &[Option<i64>], key: i64) -> (usize, bool) {
        let mask = table.len() - 1;
        let mut perturb = key as u64;
        let mut i = (key as u64 as usize) & mask;
        loop {
            let probes = if i + 9 <= mask { 9 } else { 0 };
            for j in 0..=probes {
                match table[i + j] {
                    None => return (i + j, false),
                    Some(k) if k == key => return (i + j, true),
                    _ => {}
                }
            }
            perturb >>= 5;
            i = ((i as u64).wrapping_mul(5).wrapping_add(1).wrapping_add(perturb) as usize) & mask;
        }
    }
    fn add(&mut self, key: i64) {
        let (e, found) = PySet::slot(&self.table, key);
        if found {
            return;
        }
        self.table[e] = Some(key);
        self.fill += 1;
        self.used += 1;
        let mask = self.table.len() - 1;
        if self.fill * 5 < mask * 3 {
            return;
        }
        let minused = if self.used > 50000 { self.used * 2 } else { self.used * 4 };
        let mut n = 8;
        while n <= minused {
            n <<= 1;
        }
        let old = std::mem::replace(&mut self.table, vec![None; n]);
        for k in old.into_iter().flatten() {
            let (e, _) = PySet::slot(&self.table, k);
            self.table[e] = Some(k);
        }
        self.fill = self.used;
    }
    fn update(&mut self, it: impl IntoIterator<Item = i64>) {
        for k in it {
            self.add(k);
        }
    }
    fn items(&self) -> Vec<i64> {
        self.table.iter().flatten().cloned().collect()
    }
    fn is_empty(&self) -> bool {
        self.used == 0
    }
}

/// ntpath.abspath (no symlinks: the normalised join with the current directory)
fn abspath(p: &str) -> String {
    let p = p.replace('/', "\\");
    let cwd = std::env::current_dir().map(|c| c.to_string_lossy().replace('/', "\\")).unwrap_or_default();
    let full = if p.len() >= 3 && p.as_bytes()[1] == b':' && p.as_bytes()[2] == b'\\' {
        p
    } else if p.starts_with('\\') {
        format!("{}{}", &cwd[..2.min(cwd.len())], p)
    } else {
        format!("{}\\{}", cwd.trim_end_matches('\\'), p)
    };
    let (drive, rest) = if full.as_bytes().get(1) == Some(&b':') { full.split_at(2) } else { ("", full.as_str()) };
    let mut parts: Vec<&str> = vec![];
    for c in rest.split('\\') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("{}\\{}", drive, parts.join("\\"))
}

/// c2build.relpath: os.path.relpath, the absolute path when there is no relative form (another drive)
fn relpath(p: &str, start: Option<&str>) -> String {
    let pa = abspath(p);
    let sa = abspath(start.unwrap_or("."));
    let split = |x: &str| -> (String, Vec<String>) {
        let (d, r) = if x.as_bytes().get(1) == Some(&b':') { x.split_at(2) } else { ("", x) };
        (d.to_lowercase(), r.split('\\').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect())
    };
    let (pd, pl) = split(&pa);
    let (sd, sl) = split(&sa);
    if pd != sd {
        return pa;
    }
    let i = sl.iter().zip(pl.iter()).take_while(|(a, b)| a.to_lowercase() == b.to_lowercase()).count();
    let mut rel: Vec<String> = vec!["..".to_string(); sl.len() - i];
    rel.extend(pl[i..].iter().cloned());
    if rel.is_empty() { ".".into() } else { rel.join("\\") }
}

fn dirname(p: &str) -> String {
    match p.rfind(['\\', '/']) {
        Some(k) => {
            let d = p[..k].trim_end_matches(['\\', '/']);
            if d.is_empty() || d.ends_with(':') { p[..k + 1].to_string() } else { d.to_string() }
        }
        None => String::new(),
    }
}

fn basename(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or("").to_string()
}

fn splitext0(name: &str) -> String {
    let lead = name.len() - name.trim_start_matches('.').len();
    match name[lead..].rfind('.') {
        Some(k) => name[..lead + k].to_string(),
        None => name.to_string(),
    }
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bl = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bl.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

/// Python's text-mode read: undecodable bytes replaced, "\r\n" and "\r" as "\n"
fn read_text(p: &Path) -> std::io::Result<String> {
    let b = std::fs::read(p)?;
    Ok(String::from_utf8_lossy(&b).replace("\r\n", "\n").replace('\r', "\n"))
}


// ================================================================ element identity across compiles

type Key = (String, String, usize);

fn stem(lname: &str) -> String {
    static TV: OnceLock<Regex> = OnceLock::new();
    if lname.starts_with("$T") {
        return "$T".into();
    }
    if TV.get_or_init(|| re(r"^tv\d+$")).is_match(lname) {
        return "tv".into();
    }
    lname.split('$').next().unwrap_or("").to_string()
}

fn lent(s: &Snap, i: i64) -> Option<&crate::model::ListEntry> {
    s.listing.get(&i).filter(|l| l.nonempty)
}

fn lname(s: &Snap, i: i64) -> Option<String> {
    lent(s, i).and_then(|l| l.lname.clone()).filter(|n| !n.is_empty())
}

/// slotwant.keymap: {(stem, first line, k): idx}
fn keymap(s: &Snap) -> IndexMap<Key, i64> {
    let mut ids: Vec<i64> = s.order.clone();
    ids.sort_by_key(|i| (s.elems[i].size, *i));
    let mut out = IndexMap::new();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for i in ids {
        let line = lent(s, i).map(|l| if l.line.is_null() { "None".to_string() } else { l.line.to_string() })
            .unwrap_or_else(|| "None".into());
        let k = (stem(&lname(s, i).unwrap_or_else(|| s.ename(i))), line);
        let n = seen.entry(k.clone()).or_insert(0);
        out.insert((k.0, k.1, *n), i);
        *n += 1;
    }
    out
}

fn ikey(km: &IndexMap<Key, i64>, i: i64) -> Option<Key> {
    km.iter().find(|(_, j)| **j == i).map(|(k, _)| k.clone())
}

// ================================================================ frames

/// slotwant.frame_alloc (a ValueError of its last branch is the Python's crash)
fn frame_alloc(ins: &[(String, String)]) -> R<Option<i64>> {
    static E: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (chk, esp, mov) = E.get_or_init(|| (re(r"^eax,\s*(0x[0-9a-f]+|\d+)"), re(r"^esp,"), re(r"^eax,\s*(\w+)")));
    let hexh = |v: &str| -> R<i64> {
        if let Some(h) = v.strip_suffix('h') { int_or_crash(h, 16) } else { cs_num(v) }
    };
    for (k, (mn, ops)) in ins.iter().take(24).enumerate() {
        if mn == "mov" && k + 1 < ins.len() && ins[k + 1].0 == "call" && ins[k + 1].1.to_lowercase().contains("chkstk") {
            if let Some(m) = chk.captures(&ops.to_lowercase()) {
                return Ok(Some(cs_num(&m[1].replace('h', ""))?));
            }
        }
        if mn == "sub" && esp.is_match(&ops.replace(' ', "")) {
            let v = ops.split_once(',').map(|x| x.1).unwrap_or("").trim().to_lowercase();
            return Ok(hexh(&v).ok());
        }
        if mn == "call" && k > 0 && ins[k - 1].0 == "mov" && ins[k - 1].1.contains("eax") {
            if let Some(m) = mov.captures(&ins[k - 1].1.to_lowercase()) {
                return Ok(Some(hexh(&m[1])?));
            }
        }
    }
    Ok(None)
}

fn our_frame(asm: &Path, func: &str, x64: bool) -> R<Option<i64>> {
    match listing_instrs(asm, func, x64) {
        Ok(l) => frame_alloc(&l.raw),
        Err(_) => Ok(None),
    }
}

fn func_first_line(asm: &Path, func: &str) -> R<Option<usize>> {
    let text = read_text(asm).map_err(|e| Err::Crash(e.to_string()))?;
    let (i, j) = listing_proc(&text, func).map_err(Err::Crash)?;
    static L: OnceLock<Regex> = OnceLock::new();
    Ok(L.get_or_init(|| re(r"(?m)^; (\d+)\s*:")).captures(&text[i..j]).and_then(|m| m[1].parse().ok()))
}

// ================================================================ the original

/// c2slots.read_orig's image path: recursive descent from VA with x64 jump tables (`lea rB, [rip - X]` = the image
/// base, `mov ecx, dword ptr [rB + rI*4 + T]`) and x86 ones (`jmp dword ptr [reg*4 + T]`)
pub fn read_orig_image(image: &str, va: Option<i64>, x64: bool) -> R<Vec<(i64, String, String)>> {
    let pe = PeImage::load(Path::new(image)).map_err(Err::Crash)?;
    let base = pe.image_base as i64;
    let Some(va) = va else { return crash("unsupported operand type(s) for -: 'NoneType' and 'int'") };
    let md = Disassembler::new(x64).map_err(Err::Crash)?;
    // pefile get_data: the section's raw data (cut at its end), else the file's bytes at the RVA
    let rd = |a: i64, n: usize| -> R<Vec<u8>> {
        let rva = a - base;
        for s in &pe.sections {
            let (v, z) = (s.vaddr as i64, s.vsize.max(s.raw_size) as i64);
            if v <= rva && rva < v + z {
                let off = (s.raw_ptr as i64 + rva - v) as usize;
                let end = (off + n).min(s.raw_ptr as usize + s.raw_size as usize).min(pe.data.len());
                return Ok(if off < end { pe.data[off..end].to_vec() } else { vec![] });
            }
        }
        if rva >= 0 && (rva as usize) < pe.data.len() {
            return Ok(pe.data[rva as usize..(rva as usize + n).min(pe.data.len())].to_vec());
        }
        crash("data at RVA can't be fetched. Corrupt header?")
    };
    let le = |b: &[u8]| b.iter().rev().fold(0i64, |acc, x| (acc << 8) | *x as i64);
    static E: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (rip_re, tb_re, t86) = E.get_or_init(|| (re(r"^(r\w+), \[rip ([+-]) (0x[0-9a-f]+)\]$"),
                                                 re(r"^\w+, dword ptr \[(r\w+) \+ r\w+\*4 \+ (0x[0-9a-f]+)\]$"),
                                                 re(r"\+ (0x[0-9a-f]+)\]")));
    let hex = |t: &str| i64::from_str_radix(t.trim_start_matches("0x"), 16).unwrap_or(0);
    let mut seen: BTreeMap<i64, (i64, String, String)> = BTreeMap::new();
    let mut work = vec![va];
    while let Some(mut a) = work.pop() {
        let mut ibase: HashSet<String> = HashSet::new();
        while !seen.contains_key(&a) {
            let code = rd(a, 16)?;
            let Some(i) = md.disasm_all(&code, a as u64).into_iter().next() else { break };
            let (addr, m, ops) = (i.address as i64, i.mnemonic.clone(), i.op_str.clone());
            seen.insert(a, (addr, m.clone(), ops.clone()));
            if x64 {
                let rip = if m == "lea" { rip_re.captures(&ops) } else { None };
                let hit = rip.as_ref().map_or(false, |r| {
                    addr + i.size as i64 + hex(&r[3]) * if &r[2] == "+" { 1 } else { -1 } == base
                });
                if hit {
                    ibase.insert(rip.unwrap()[1].to_string());
                } else if let Some(tb) = if m == "mov" { tb_re.captures(&ops) } else { None } {
                    if ibase.contains(&tb[1]) {
                        let t = base + hex(&tb[2]);
                        for k in 0..4096 {
                            let v = base + le(&rd(t + 4 * k, 4)?);
                            if !(va <= v && v < va + 0x100000) {
                                break;
                            }
                            work.push(v);
                        }
                    }
                }
            }
            if m == "ret" || (m == "jmp" && !ops.starts_with("0x")) {
                if m == "jmp" && ops.contains("*4 +") {
                    if let Some(t) = t86.captures(&ops) {
                        let t = hex(&t[1]);
                        for k in 0..4096 {
                            let v = le(&rd(t + 4 * k, 4)?);
                            if !(va <= v && v < va + 0x100000) {
                                break;
                            }
                            work.push(v);
                        }
                    }
                }
                break;
            }
            if m.starts_with('j') && ops.starts_with("0x") {
                work.push(hex(&ops));
                if m == "jmp" {
                    break;
                }
            }
            a += i.size as i64;
        }
    }
    Ok(seen.into_values().collect())
}

/// derive_wants: (kind, a, b, weight) for well-voted elements of min_size bytes or more
fn derive_wants(s: &Snap, res: &Res, om: &IndexMap<i64, (i64, i64, i64)>, min_size: i64, cap: usize) -> Vec<(String, i64, i64, i64)> {
    let good: BTreeMap<i64, i64> = om.iter().filter(|(i, (_, n, t))| {
        let e = &s.elems[i];
        *n >= 2 && 2 * n > *t && e.size >= min_size && !e.param
    }).map(|(i, (o, _, _))| (*i, *o)).collect();
    let ids: Vec<i64> = good.keys().cloned().collect();
    let mut out = vec![];
    for (x, &a) in ids.iter().enumerate() {
        for &b in &ids[x + 1..] {
            let same_o = good[&a] == good[&b];
            let same_u = res.off(a) == res.off(b);
            if same_o != same_u {
                let w = s.elems[&a].size.min(s.elems[&b].size);
                out.push((if same_o { "with" } else { "apart" }.to_string(), a, b, w));
            }
        }
    }
    out.sort_by_key(|w| (-w.3, w.1, w.2));
    out.truncate(cap);
    out
}

// ================================================================ wants

#[derive(Clone)]
struct SW {
    kind: String,
    a: Option<i64>,
    b: Option<i64>,
    val: Option<i64>,
    w: i64,
    text: Option<String>,
}

impl SW {
    fn new(kind: &str, a: Option<i64>, b: Option<i64>, val: Option<i64>, w: i64) -> SW {
        SW { kind: kind.into(), a, b, val, w, text: None }
    }
    fn engine(&self) -> want::Want {
        want::Want { kind: self.kind.clone(), a: self.a, b: self.b, val: self.val, w: self.w }
    }
    fn met(&self, offs: &HashMap<i64, Option<i64>>, frame: Option<i64>, sizes: &HashMap<i64, i64>) -> bool {
        self.engine().met(offs, frame, sizes)
    }
    fn label(&self, s: &Snap) -> String {
        if let Some(t) = &self.text {
            return t.clone();
        }
        let n = |i: Option<i64>| i.map(|i| s.ename(i)).unwrap_or_else(|| "None".into());
        match self.kind.as_str() {
            "frame" => format!("frame={}", opt(self.val)),
            "ncol" => format!("ncol:{}={}", opt(self.b), opt(self.val)),
            "at" => format!("at:{}={}", n(self.a), opt(self.val)),
            k => format!("{}:{},{}", k, n(self.a), n(self.b)),
        }
    }
    /// Want.remap: the same want on a variant's snapshot (elements matched by key); None when an element is gone
    fn remap(&self, km0: &IndexMap<Key, i64>, s0: &Snap, km: &IndexMap<Key, i64>) -> Option<SW> {
        let m = |i: Option<i64>| -> Option<i64> {
            let i = i?;
            let k = ikey(km0, i)?;
            km.get(&k).cloned()
        };
        let text = Some(self.label(s0));
        if self.kind == "frame" || self.kind == "ncol" {
            return Some(SW { a: None, text, ..self.clone() });
        }
        let (a, b) = (m(self.a), m(self.b));
        if (self.kind == "with" || self.kind == "apart") && (a.is_none() || b.is_none()) {
            return None;
        }
        if self.kind == "at" && a.is_none() {
            return None;
        }
        Some(SW { a, b, text, ..self.clone() })
    }
}

fn sizes(s: &Snap) -> HashMap<i64, i64> {
    s.elems.iter().map(|(i, e)| (*i, e.size)).collect()
}

fn elem<'a>(s: &'a Snap, i: i64) -> R<&'a crate::model::Elem> {
    s.elems.get(&i).ok_or_else(|| Err::Crash(format!("KeyError: {}", i)))
}

fn parse_want(s: &Snap, text: &str) -> R<SW> {
    let (kind, arg) = text.split_once(':').unwrap_or((text, ""));
    if text.starts_with("frame=") {
        return Ok(SW::new("frame", None, None, Some(int_or_crash(text.split_once('=').unwrap().1, 0)?), 4));
    }
    match kind {
        "ncol" => {
            let (z, n) = arg.split_once('=').unwrap_or((arg, ""));
            let z = int_or_crash(z, 10)?;
            Ok(SW::new("ncol", None, Some(z), Some(int_or_crash(n, 10)?), 4.max(z)))
        }
        "with" | "apart" => {
            let mut parts = arg.splitn(2, ',');
            let a = s.resolve(parts.next().unwrap_or("").trim())?;
            let Some(b) = parts.next() else { return crash("not enough values to unpack (expected 2, got 1)") };
            let b = s.resolve(b.trim())?;
            let w = 4.max(elem(s, a)?.size.min(elem(s, b)?.size));
            Ok(SW::new(kind, Some(a), Some(b), None, w))
        }
        "at" => {
            let (nm, v) = arg.split_once('=').unwrap_or((arg, ""));
            let a = s.resolve(nm)?;
            let val = int_or_crash(v, 0)?;
            Ok(SW::new("at", Some(a), None, Some(val), 4.max(elem(s, a)?.size)))
        }
        _ => Err(Err::Exit(format!("want {}: with:A,B apart:A,B at:A=OFF frame=N ncol:SIZE=N", py_repr(text)))),
    }
}

// ================================================================ why

fn model_of(s: &Snap) -> Model<'_> {
    let n = s.max_elem().max(s.nstack.unwrap_or(0)) + 1;
    Model::new(&s.elems, &s.lod, s, n.max(s.nstack.unwrap_or(0)))
}

fn lod(m: &Model, x: i64, b: i64) -> bool {
    m.lod.get(&x).map_or(false, |l| l.test(b))
}

fn pos(order: &[i64], i: i64) -> R<usize> {
    order.iter().position(|&x| x == i).ok_or_else(|| Err::Crash(format!("{} is not in list", i)))
}

fn why_text(w: &Why) -> String {
    match w {
        Why::Size => "size".into(),
        Why::Align => "align".into(),
        Why::Gs => "gs".into(),
        Why::Conf(m) => format!("('conf', {})", m),
    }
}

/// slotwant.why_with: (words, X, Y, blockers)
fn why_with(s: &Snap, res: &Res, a: i64, b: i64) -> R<(String, i64, i64, Vec<i64>)> {
    let order = s.base_order();
    let (pa, pb) = (pos(&order, a)?, pos(&order, b)?);
    let (x, y) = if pa > pb { (a, b) } else { (b, a) };
    let ex = elem(s, x)?;
    let log = res.log.get(&x);
    let nm = |i: i64| s.ename(i);
    let Some(cy) = res.log.get(&y).map(|l| l.res) else {
        return Ok((format!("{}: {} has no local colour (a parameter home?)", nm(x), nm(y)), x, y, vec![]));
    };
    let mut tried: HashMap<usize, &Why> = HashMap::new();
    for (c, w) in log.map(|l| l.tries.as_slice()).unwrap_or(&[]) {
        tried.insert(*c, w);
    }
    let col = res.arena.get(cy);
    let mut out = format!("{} (size {}, uses {}, visit {}) is visited after {} (visit {}, colour {} made by {}): ",
                          nm(x), ex.size, ex.uses, pos(&order, x)?, nm(y), pos(&order, y)?, cy,
                          col.map(|c| nm(c.members[0])).unwrap_or_else(|| "?".into()));
    let w = tried.get(&cy).cloned();
    let mut blockers = vec![];
    match w {
        Some(Why::Size) => out += &format!("colour {} is refused for size ({} > 2 x the colour's size then)", cy, ex.size),
        Some(Why::Conf(m0)) => {
            let mdl = model_of(s);
            let px = pos(&order, x)?;
            for &m in &col.ok_or_else(|| Err::Crash("'NoneType' object is not subscriptable".into()))?.members {
                if pos(&order, m)? < px && (lod(&mdl, x, m) || lod(&mdl, m, x)) {
                    blockers.push(m);
                }
            }
            let names = blockers.iter().map(|&m| nm(m)).collect::<Vec<_>>().join(", ");
            out += &format!("colour {} is refused for a conflict with {}", cy, if names.is_empty() { nm(*m0) } else { names });
        }
        _ => match log {
            Some(l) if l.res != cy => {
                let newer: Vec<usize> = l.tries.iter().map(|t| t.0).collect();
                out += &if !newer.contains(&cy) {
                    format!("it joined colour {} (newest first) before trying colour {}", l.res, cy)
                } else {
                    format!("colour {} tried: {}", cy, w.map(why_text).unwrap_or_else(|| "None".into()))
                };
            }
            _ => out += "?",
        },
    }
    Ok((out, x, y, blockers))
}

// ================================================================ model search

/// slotwant.model_edits: candidate single edits (lists of c2slots EDIT strings) for the focus elements
fn model_edits(s: &Snap, res: &Res, wants: &[SW], focus: &PySet) -> R<Vec<Vec<String>>> {
    let mut cands: Vec<Vec<String>> = vec![];
    let mut fs = focus.items();
    fs.sort();
    for i in fs {
        let e = elem(s, i)?;
        if e.param {
            continue;
        }
        let nm = format!("#{}", i);
        for d in [-3, -2, -1, 1, 2, 3] {
            let u = e.uses + d;
            if u >= 1 {
                cands.push(vec![format!("uses:{}={}", nm, u)]);
                cands.push(vec![format!("uses:{}={}^", nm, u)]);
            }
        }
        let z = e.size;
        let ns: BTreeSet<i64> = if z >= 8 {
            [z.div_euclid(2), z * 2, z.div_euclid(4)].into_iter().collect()
        } else {
            [1, 2, 4, 8].into_iter().filter(|&n| n != z).collect()
        };
        for n in ns {
            if n >= 1 {
                cands.push(vec![format!("size:{}={}", nm, n)]);
                cands.push(vec![format!("size:{}={}^", nm, n)]);
            }
        }
        if let Some(lg) = res.log.get(&i) {
            for (_, why) in &lg.tries {
                if let Why::Conf(m) = why {
                    cands.push(vec![format!("conf-:{},#{}", nm, m)]);
                }
            }
            if !lg.new {
                for &m in res.arena[lg.res].members.iter().take(6) {
                    if m != i {
                        cands.push(vec![format!("conf+:{},#{}", nm, m)]);
                    }
                }
            }
        }
    }
    let mdl = model_of(s);
    let order = s.base_order();
    for w in wants {
        if w.kind == "with" {
            let (wa, wb) = (w.a.unwrap(), w.b.unwrap());
            let (x, y) = if pos(&order, wa)? > pos(&order, wb)? { (wa, wb) } else { (wb, wa) };
            let Some(cy) = res.log.get(&y).map(|l| l.res) else { continue };
            let c = &res.arena[cy];
            let bl: Vec<i64> = c.members.iter().cloned().filter(|&m| m != x && (lod(&mdl, x, m) || lod(&mdl, m, x))).collect();
            if !bl.is_empty() {
                cands.push(bl.iter().map(|m| format!("conf-:#{},#{}", x, m)).collect());
            }
            let px = pos(&order, x)?;
            let mut before = vec![];
            for &m in &c.members {
                if pos(&order, m)? < px {
                    before.push(elem(s, m)?.size);
                }
            }
            let csz = before.into_iter().max().unwrap_or(c.size);
            let xs = elem(s, x)?.size;
            if xs > 2 * csz {
                let mut z = (csz + 1).max((xs + 1).div_euclid(2));
                if z <= 2 * csz {
                    z = (z + 3).div_euclid(4) * 4;
                    let mut conf: BTreeSet<i64> = (0..order.len() as i64).filter(|&m| lod(&mdl, y, m) || lod(&mdl, m, y)).collect();
                    for c2 in &res.arena[cy + 1..] {
                        if 2 * c2.size >= z {
                            conf.extend(c2.members.iter().cloned());
                        }
                    }
                    let conf: Vec<String> = conf.into_iter().filter(|c| s.elems.contains_key(c) && !c_has(&res.arena[cy].members, *c))
                        .map(|c| format!("#{}", c)).collect();
                    cands.push(vec![format!("add:bridge{},{},1,conf={}", z, z, conf.join(";"))]);
                }
            }
        }
        if w.kind == "apart" {
            cands.push(vec![format!("conf+:#{},#{}", opt(w.a), opt(w.b))]);
        }
    }
    let mut seen = HashSet::new();
    Ok(cands.into_iter().filter(|c| seen.insert(c.clone())).collect())
}

fn c_has(v: &[i64], x: i64) -> bool {
    v.contains(&x)
}

// ================================================================ the source

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn is_ws(b: u8) -> bool {
    b == b' ' || (9..=13).contains(&b) || (0x1c..=0x1f).contains(&b)
}

/// t with comments, string and char literals and preprocessor lines blanked (same length, newlines kept)
fn mask_text(t: &[u8]) -> Vec<u8> {
    let n = t.len();
    let mut out = t.to_vec();
    let find = |from: usize, pat: &[u8]| -> Option<usize> {
        (from..=n.saturating_sub(pat.len())).find(|&k| k + pat.len() <= n && &t[k..k + pat.len()] == pat)
    };
    let mut i = 0;
    while i < n {
        let c = t[i];
        if t[i..].starts_with(b"//") {
            let j = find(i, b"\n").unwrap_or(n);
            out[i..j].iter_mut().for_each(|x| *x = b' ');
            i = j;
        } else if t[i..].starts_with(b"/*") {
            let j = find(i + 2, b"*/").map(|j| j + 2).unwrap_or(n);
            for k in i..j {
                if t[k] != b'\n' {
                    out[k] = b' ';
                }
            }
            i = j;
        } else if c == b'"' || c == b'\'' {
            let mut j = i + 1;
            while j < n && t[j] != c {
                j += if t[j] == b'\\' { 2 } else { 1 };
            }
            for k in i + 1..j.min(n) {
                if t[k] != b'\n' {
                    out[k] = b' ';
                }
            }
            i = j + 1;
        } else if c == b'#' && (i == 0 || t[i - 1] == b'\n') {
            let j = find(i, b"\n").unwrap_or(n);
            out[i..j].iter_mut().for_each(|x| *x = b' ');
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

struct Source {
    text: String,
    m: Vec<u8>,
    lstart: Vec<usize>,
}

#[derive(Clone)]
struct Decl {
    st: usize,
    en: usize,
    block: (usize, usize),
    ty: String,
    dims: String,
    init: bool,
    multi: bool,
    name: String,
}

impl Source {
    fn new(path: &Path) -> R<Source> {
        let text = read_text(path).map_err(|e| Err::Crash(e.to_string()))?;
        let m = mask_text(text.as_bytes());
        let mut lstart = vec![0];
        lstart.extend(text.bytes().enumerate().filter(|(_, c)| *c == b'\n').map(|(k, _)| k + 1));
        Ok(Source { text, m, lstart })
    }
    fn ms(&self, a: usize, b: usize) -> String {
        String::from_utf8_lossy(&self.m[a..b.min(self.m.len())]).into_owned()
    }
    fn line_of(&self, p: usize) -> usize {
        self.lstart.partition_point(|&x| x <= p)
    }
    fn pos_of_line(&self, ln: i64) -> R<usize> {
        let k = if ln >= 1 { ln - 1 } else { ln - 1 + self.lstart.len() as i64 };
        self.lstart.get(k as usize).cloned().filter(|_| k >= 0).ok_or_else(|| Err::Crash("list index out of range".into()))
    }
    fn body(&self, first_line: usize) -> R<(usize, usize)> {
        let p = self.pos_of_line(first_line as i64)?;
        let Some(o) = self.m[p..].iter().position(|&c| c == b'{').map(|k| k + p) else {
            return crash("slotwant: no `{` after the function's first line (the Python reads m[-1] here)");
        };
        Ok((o, self.match_(o)))
    }
    fn match_(&self, o: usize) -> usize {
        let mut d = 0;
        for k in o..self.m.len() {
            match self.m[k] {
                b'{' => d += 1,
                b'}' => {
                    d -= 1;
                    if d == 0 {
                        return k;
                    }
                }
                _ => {}
            }
        }
        self.m.len().saturating_sub(1)
    }
    fn blocks(&self, o: usize, c: usize) -> Vec<(usize, usize)> {
        let mut out = vec![(o, c)];
        let mut st = vec![];
        for k in o + 1..c {
            match self.m[k] {
                b'{' => st.push(k),
                b'}' => {
                    if let Some(x) = st.pop() {
                        out.push((x, k));
                    }
                }
                _ => {}
            }
        }
        out
    }
    fn statements(&self, o: usize, c: usize) -> Vec<(usize, usize)> {
        let m = &self.m;
        let skip = |mut k: usize| {
            while k < c && is_ws(m[k]) {
                k += 1;
            }
            k
        };
        let mut out = vec![];
        let mut k = o + 1;
        loop {
            k = skip(k);
            if k >= c {
                break;
            }
            let st = k;
            let (mut par, mut br) = (0i64, 0i64);
            let mut prev = 0u8;
            let mut init: Vec<bool> = vec![];
            let w3 = &m[k..(k + 3).min(m.len())];
            let starts_do = w3.starts_with(b"do") && (w3.len() == 2 || !is_word(w3[2]));
            while k < c {
                let ch = m[k];
                match ch {
                    b'(' => par += 1,
                    b')' => par -= 1,
                    b'{' => {
                        init.push(prev == b'=' || prev == b',' || prev == b'(' || par > 0);
                        br += 1;
                    }
                    b'}' => {
                        br -= 1;
                        let was = init.pop().unwrap_or(false);
                        if br == 0 && par == 0 && !was {
                            let nx = skip(k + 1);
                            let win = &m[nx.min(m.len())..(nx + 8).min(m.len())];
                            let wl = win.iter().take_while(|&&b| is_word(b)).count();
                            let word = String::from_utf8_lossy(if wl > 0 { &win[..wl] } else { &win[..win.len().min(1)] }).into_owned();
                            if word != "else" && word != "catch" && !(starts_do && word == "while") && word != ";" {
                                k += 1;
                                break;
                            }
                        }
                    }
                    b';' if par == 0 && br == 0 => {
                        k += 1;
                        break;
                    }
                    _ => {}
                }
                if !is_ws(ch) {
                    prev = ch;
                }
                k += 1;
            }
            out.push((st, k));
        }
        out
    }
    /// positions (relative to a) of `name` as an identifier not after `.`, `>` or `:`
    fn ident_at(&self, name: &str, a: usize, b: usize) -> Vec<usize> {
        let s = &self.m[a..b.min(self.m.len())];
        let nb = name.as_bytes();
        let mut out = vec![];
        if nb.is_empty() {
            return out;
        }
        let mut p = 0;
        while p + nb.len() <= s.len() {
            let before_ok = p == 0 || !(is_word(s[p - 1]) || matches!(s[p - 1], b'.' | b'>' | b':'));
            let after = p + nb.len();
            let after_ok = !is_word(nb[nb.len() - 1]) || after == s.len() || !is_word(s[after]);
            if &s[p..after] == nb && before_ok && after_ok {
                out.push(p);
                p = after;
            } else {
                p += 1;
            }
        }
        out
    }
}

fn decl_re(name: &str) -> Regex {
    re(&format!(r"^\s*((?:(?:const|static|volatile|unsigned|signed|struct|class|register)\s+)*[A-Za-z_][\w:]*(?:\s*<[^;{{}}()]*>)?(?:\s*[*&]+\s*|\s+)){}\s*((?:\[[^\]]*\])*)\s*(=|;|\(|\{{)",
                regex::escape(name)))
}

fn first_word(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

fn find_decl(src: &Source, body: (usize, usize), name: &str, line: i64) -> R<Option<Decl>> {
    let rx = decl_re(name);
    let mut best: Option<Decl> = None;
    for (bo, bc) in src.blocks(body.0, body.1) {
        for (st, en) in src.statements(bo, bc) {
            let seg = src.ms(st, en);
            let Some(mm) = rx.captures(&seg) else { continue };
            if KEYWORDS.contains(&first_word(&seg)) {
                continue;
            }
            if src.line_of(st) as i64 > line {
                continue;
            }
            let pl = src.pos_of_line(line)?;
            if !(bo <= pl && pl <= bc) {
                continue;
            }
            if best.as_ref().map_or(true, |b| st > b.st) {
                let g3 = mm.get(3).unwrap();
                best = Some(Decl {
                    st,
                    en,
                    block: (bo, bc),
                    ty: mm[1].trim().to_string(),
                    dims: mm[2].to_string(),
                    init: g3.as_str() != ";",
                    multi: src.m[st + g3.end() - 1..en].contains(&b',') && g3.as_str() == ";",
                    name: name.to_string(),
                });
            }
        }
    }
    Ok(best)
}

fn uses_in(src: &Source, d: &Decl) -> Vec<(usize, usize)> {
    src.statements(d.block.0, d.block.1).into_iter().filter(|&(st, en)| st >= d.en && !src.ident_at(&d.name, st, en).is_empty()).collect()
}

fn base_type_builtin(t: &str) -> bool {
    static W: OnceLock<Regex> = OnceLock::new();
    let w: Vec<&str> = W.get_or_init(|| re(r"[A-Za-z_]\w*")).find_iter(t).map(|m| m.as_str())
        .filter(|x| !["const", "static", "volatile", "unsigned", "signed", "register"].contains(x)).collect();
    w.is_empty() || w.iter().all(|x| BUILTIN.contains(x)) || t.trim_end().ends_with('*')
}

/// A source edit: (pos, old, new) replacements on the original text; positions do not move lines
#[derive(Clone)]
struct Edit {
    name: String,
    what: String,
    reps: Vec<(usize, String, String)>,
    note: String,
    alias: IndexMap<String, String>,
}

impl Edit {
    fn new(name: String, what: String, reps: Vec<(usize, String, String)>) -> Edit {
        Edit { name, what, reps, note: String::new(), alias: IndexMap::new() }
    }
    fn apply(&self, text: &str) -> R<String> {
        let mut reps = self.reps.clone();
        reps.sort_by_key(|r| std::cmp::Reverse(r.0));
        let mut out = text.to_string();
        for (p, old, new) in reps {
            if out.get(p..p + old.len()) != Some(old.as_str()) {
                return crash(format!("({}, {}, {})", py_repr(&self.name), p, py_repr(&old)));
            }
            out.replace_range(p..p + old.len(), &new);
        }
        Ok(out)
    }
    fn diff(&self, src: &Source) -> R<String> {
        let new = self.apply(&src.text)?;
        let cut = |s: &str| s.trim().chars().take(110).collect::<String>();
        let lines: Vec<String> = src.text.split('\n').zip(new.split('\n')).enumerate().filter(|(_, (a, b))| a != b)
            .map(|(k, (a, b))| format!("    L{}: {}\n      -> {}", k + 1, cut(a), cut(b))).collect();
        Ok(lines.join("\n"))
    }
}

fn blank(t: &str) -> String {
    t.chars().map(|c| if c == '\n' { '\n' } else { ' ' }).collect()
}

fn one_line(t: &str) -> String {
    static W: OnceLock<Regex> = OnceLock::new();
    W.get_or_init(|| re(r"\s+")).replace_all(t, " ").trim().to_string()
}

fn lever_narrow(src: &Source, d: &Decl, late: bool) -> Option<Edit> {
    static N: OnceLock<Regex> = OnceLock::new();
    let nre = N.get_or_init(|| re(r"^\s*(?:const\s+|static\s+|unsigned\s+|struct\s+)*[A-Za-z_][\w:]*(?:\s*<[^;{}()]*>)?[\s*&]+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])*\s*(?:=|;|\(|,)"));
    let us = uses_in(src, d);
    if us.is_empty() {
        return None;
    }
    let sts = src.statements(d.block.0, d.block.1);
    let ist: Vec<usize> = sts.iter().map(|x| x.0).collect();
    let (first_use, last_use) = (us[0], us[us.len() - 1]);
    let mut start = d.st;
    let mut reps = vec![];
    let dtext = &src.text[d.st..d.en];
    if late {
        let k = ist.iter().position(|&x| x == d.st)?;
        if d.init || d.multi || first_use.0 == sts.get(k + 1)?.0 {
            return None;
        }
        start = first_use.0;
        reps.push((d.st, dtext.to_string(), blank(dtext)));
    }
    let k0 = ist.iter().position(|&x| x == start)?;
    let k1 = ist.iter().position(|&x| x == last_use.0)?;
    if k1 == sts.len() - 1 {
        return None;
    }
    for &(st, en) in &sts[k0..=k1] {
        let seg = src.ms(st, en);
        if let Some(mm) = nre.captures(&seg) {
            if !KEYWORDS.contains(&first_word(&seg)) && &mm[1] != d.name {
                for &(st2, en2) in &sts[k1 + 1..] {
                    if !src.ident_at(&mm[1], st2, en2).is_empty() {
                        return None;
                    }
                }
            }
        }
    }
    reps.push((last_use.1, String::new(), " }".into()));
    if late {
        reps.push((start, String::new(), format!("{{ {} ", one_line(dtext))));
    } else {
        reps.push((start, String::new(), "{ ".into()));
    }
    let what = format!("{{ {} .. L{} }}", if late {
        format!("move `{}` down to L{},", d.name, src.line_of(start))
    } else {
        format!("`{}` from L{}", d.name, src.line_of(d.st))
    }, src.line_of(last_use.1 - 1));
    Some(Edit::new(format!("{}{}@L{}", if late { "narrow-late:" } else { "narrow:" }, d.name, src.line_of(d.st)), what, reps))
}

fn lever_widen(src: &Source, body: (usize, usize), d: &Decl) -> Option<Edit> {
    if d.init || d.multi || !(!d.dims.is_empty() || base_type_builtin(&d.ty)) {
        return None;
    }
    if d.block == body {
        return None;
    }
    let o = body.0;
    let txt = &src.text[d.st..d.en];
    let one = one_line(txt);
    let reps = vec![(d.st, txt.to_string(), blank(txt)), (o + 1, String::new(), format!(" {}", one))];
    Some(Edit::new(format!("widen:{}@L{}", d.name, src.line_of(d.st)),
                   format!("`{}` moved up to the function body (L{})", one, src.line_of(o)), reps))
}

fn lever_share(src: &Source, body: (usize, usize), dx: &Decl, dy: &Decl) -> Option<Edit> {
    if dx.ty != dy.ty || dx.dims != dy.dims || dx.init || dy.init || dx.multi || dy.multi {
        return None;
    }
    let lo = dx.st.min(dy.st);
    let hi = dx.en.max(dy.en);
    let mut bb: Option<(usize, usize)> = None;
    for b in src.blocks(body.0, body.1) {
        if b.0 <= lo && hi <= b.1 && bb.map_or(true, |x| b.0 > x.0) {
            bb = Some(b);
        }
    }
    let bb = bb?;
    let (tx, ty) = (&src.text[dx.st..dx.en], &src.text[dy.st..dy.en]);
    let mut reps = vec![(dy.st, ty.to_string(), blank(ty))];
    for (st, en) in uses_in(src, dy) {
        for p in src.ident_at(&dy.name, st, en) {
            reps.push((st + p, dy.name.clone(), dx.name.clone()));
        }
    }
    if dx.block != bb {
        reps.push((dx.st, tx.to_string(), blank(tx)));
        reps.push((bb.0 + 1, String::new(), format!(" {}", one_line(tx))));
    }
    if reps.iter().any(|(_, o, n)| n.chars().count() != o.chars().count() && o.contains('\n')) {
        return None;
    }
    let mut ed = Edit::new(format!("share:{},{}", dx.name, dy.name),
                           format!("one `{}` for both (L{} and L{})", dx.name, src.line_of(dx.st), src.line_of(dy.st)), reps);
    ed.alias.insert(format!("_{}", dy.name), format!("_{}", dx.name));
    ed.alias.insert(dy.name.clone(), dx.name.clone());
    Some(ed)
}

fn lever_size(src: &Source, d: &Decl, n: i64, esize: i64) -> R<Option<Edit>> {
    static E: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (dre, num) = E.get_or_init(|| (re(r"\[([^\]]*)\]"), re(r"^\s*\d+\s*$")));
    if d.dims.is_empty() {
        return Ok(None);
    }
    let dims: Vec<String> = dre.captures_iter(&d.dims).map(|c| c[1].to_string()).collect();
    if dims.len() != 1 || !num.is_match(&dims[0]) {
        return Ok(None);
    }
    let old = int_or_crash(&dims[0], 10)?;
    if old == 0 || esize.rem_euclid(old) != 0 {
        return Ok(None);
    }
    let per = esize.div_euclid(old);
    if n.rem_euclid(per) != 0 {
        return Ok(None);
    }
    let new = n.div_euclid(per);
    let txt = &src.text[d.st..d.en];
    let pat = format!("[{}]", dims[0]);
    let Some(k) = txt.find(&pat) else { return crash("substring not found") };
    let mut ed = Edit::new(format!("size:{}@L{}={}", d.name, src.line_of(d.st), new),
                           format!("`{}[{}]` -> `{}[{}]`", d.name, old, d.name, new), vec![(d.st + k, pat, format!("[{}]", new))]);
    ed.note = "changes the array's size".into();
    Ok(Some(ed))
}

fn combine(eds: Vec<Option<Edit>>) -> Option<Edit> {
    let eds: Vec<Edit> = eds.into_iter().flatten().collect();
    if eds.len() <= 1 {
        return eds.into_iter().next();
    }
    let reps: Vec<(usize, String, String)> = eds.iter().flat_map(|e| e.reps.iter().cloned()).collect();
    let mut spans: Vec<(usize, usize)> = reps.iter().map(|(p, o, _)| (*p, p + o.len())).collect();
    spans.sort();
    if spans.windows(2).any(|w| w[0].1 > w[1].0) {
        return None;
    }
    let notes: BTreeSet<String> = eds.iter().filter(|e| !e.note.is_empty()).map(|e| e.note.clone()).collect();
    let mut ed = Edit::new(eds.iter().map(|e| e.name.clone()).collect::<Vec<_>>().join(" + "),
                           eds.iter().map(|e| e.what.clone()).collect::<Vec<_>>().join("; "), reps);
    ed.note = notes.into_iter().collect::<Vec<_>>().join("; ");
    for e in &eds {
        for (k, v) in &e.alias {
            ed.alias.insert(k.clone(), v.clone());
        }
    }
    Some(ed)
}

/// Listing names that some `lea` of the function takes the address of
fn lea_names(asm: &Path, func: &str) -> R<HashSet<String>> {
    static O: OnceLock<Regex> = OnceLock::new();
    let opsym = O.get_or_init(|| re(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)"));
    let mut out = HashSet::new();
    for t in c2core::tsweep::listing_offsets(asm, func).map_err(Err::Crash)?.values() {
        if t.starts_with("lea ") {
            out.extend(opsym.captures_iter(t).map(|c| c[1].to_string()));
        }
    }
    Ok(out)
}

type Row = ([i64; 4], Vec<String>, Option<i64>);

/// slotwant.levers_for: [(Edit, why)] from the model's winning edits, then the catalogue on the wants' elements
fn levers_for(src: &Source, body: (usize, usize), s: &Snap, rows: &[Row], wants: &[SW], focus: &PySet,
              addr: &HashSet<String>) -> R<Vec<(Edit, String)>> {
    let decl = |i: i64| -> R<Option<Decl>> {
        let nm = lname(s, i).unwrap_or_default();
        let line = lent(s, i).map(|l| l.line.clone()).unwrap_or(serde_json::Value::Null);
        if nm.starts_with('$') || nm.starts_with("tv") || !crate::model::truthy(Some(&line)) {
            return Ok(None);
        }
        let Some(line) = line.as_i64() else { return crash("slotwant: a listing line that is not an int") };
        let head = nm.split('$').next().unwrap_or("");
        let name = if nm.starts_with('_') { head.trim_start_matches('_') } else { head };
        for cand in [name.to_string(), format!("_{}", name)] {
            if let Some(d) = find_decl(src, body, &cand, line)? {
                return Ok(Some(d));
            }
        }
        Ok(None)
    };
    let scoped = |i: i64| lname(s, i).map_or(false, |n| addr.contains(&n));
    let one = |e: &str| -> R<Vec<Option<Edit>>> {
        let (kind, arg) = e.split_once(':').unwrap_or((e, ""));
        if kind == "size" {
            let (nm, v) = arg.split_once('=').unwrap_or((arg, ""));
            let i = int_or_crash(&nm[1.min(nm.len())..], 10)?;
            let d = decl(i)?;
            return Ok(match d {
                Some(d) => vec![lever_size(src, &d, int_or_crash(v.trim_end_matches('^'), 10)?, elem(s, i)?.size)?],
                None => vec![],
            });
        }
        let mut out = vec![];
        if kind == "conf-" || kind == "conf+" {
            for x in arg.split(',') {
                let i = int_or_crash(&x[1.min(x.len())..], 10)?;
                let d = if scoped(i) { decl(i)? } else { None };
                if let Some(d) = d {
                    if kind == "conf-" {
                        out.push(lever_narrow(src, &d, false));
                        out.push(lever_narrow(src, &d, true));
                    } else {
                        out.push(lever_widen(src, body, &d));
                    }
                }
            }
        }
        Ok(out.into_iter().filter(|x| x.is_some()).collect())
    };
    let mut out: Vec<(Edit, String)> = vec![];
    let mut seen: HashSet<Vec<(usize, String, String)>> = HashSet::new();
    let mut add = |ed: Option<Edit>, why: String| {
        if let Some(ed) = ed {
            let mut key = ed.reps.clone();
            key.sort();
            if seen.insert(key) {
                out.push((ed, why));
            }
        }
    };
    for (_, eds, _) in rows {
        let opts: Vec<Vec<Option<Edit>>> = eds.iter().map(|e| one(e)).collect::<R<_>>()?;
        if opts.iter().any(|o| o.is_empty()) {
            continue;
        }
        // itertools.islice(itertools.product(*opts), 4): the last position varies fastest
        let total: usize = opts.iter().map(|o| o.len()).product();
        for mut n in 0..total.min(4) {
            let mut combo: Vec<Option<Edit>> = vec![None; opts.len()];
            for p in (0..opts.len()).rev() {
                combo[p] = opts[p][n % opts[p].len()].clone();
                n /= opts[p].len();
            }
            add(combine(combo), eds.join(" "));
        }
    }
    for w in wants {
        if w.kind == "with" {
            if let (Some(da), Some(db)) = (decl(w.a.unwrap())?, decl(w.b.unwrap())?) {
                if da.st != db.st {
                    add(if da.st < db.st { lever_share(src, body, &da, &db) } else { lever_share(src, body, &db, &da) }, w.label(s));
                }
            }
        }
    }
    let mut fs = focus.items();
    let mut keyed = vec![];
    for i in fs.drain(..) {
        keyed.push((-elem(s, i)?.size, i));
    }
    keyed.sort_by_key(|x| x.0);
    for (_, i) in keyed {
        let d = if scoped(i) { decl(i)? } else { None };
        if let Some(d) = d {
            add(lever_narrow(src, &d, false), "focus".into());
            add(lever_narrow(src, &d, true), "focus".into());
            add(lever_widen(src, body, &d), "focus".into());
        }
    }
    Ok(out)
}

// ================================================================ compiles

struct Base {
    s: Snap,
    res: Res,
    bad: Vec<String>,
    asm: PathBuf,
    frame: Option<i64>,
    func: String,
}

/// slotwant.trace_one: Ok(Err(reason)) when the compile gives no packing
fn trace_one(info: &Info, src: &Path, func: &str, cl: &[String], keep: &Path) -> R<Result<Base, String>> {
    std::fs::create_dir_all(keep).map_err(|e| Err::Crash(e.to_string()))?;
    let hooks: Vec<String> = info.hooks.iter().map(|h| slotlog::expand(h, info)).collect();
    let fpat = std::env::var("C2TRACE_FUNC").ok().unwrap_or_else(|| func.to_string());
    let r = match trace::runner::run_trace_inproc(&info.name, src, keep, Some(&fpat), &hooks, cl, false, None, false) {
        Ok(r) => r,
        Err(e) => return Ok(Err(format!("compile failed: {}", e))),
    };
    let fname = |f: &slotlog::Func| if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
    let mut funcs: Vec<slotlog::Func> = slotlog::parse(&r.log_text, info)?.into_iter().filter(|f| c2core::func_match(func, &fname(f))).collect();
    funcs.sort_by_key(|f| fname(f).trim_matches('"') != func);
    let asm = keep.join(format!("{}.asm", splitext0(&basename(&src.to_string_lossy()))));
    let Some(f) = funcs.first() else {
        return Ok(Err(if r.rc != 0 { format!("cl rc {}: {}", r.rc, cl_errors(&r.cl_out, 300)) } else { "no stack packing traced".into() }));
    };
    let (_, s, res, bad) = slotlog::trace_snap(f, info, &asm)?;
    let frame = if asm.exists() { our_frame(&asm, &fname(f), info.x64)? } else { None };
    Ok(Ok(Base { s, res, bad, asm, frame, func: fname(f) }))
}

fn bdiff_of(asm: &Path, func: &str, orig: Option<&str>, x64: bool) -> Option<i64> {
    let o = orig?;
    let a = listing_instrs(asm, func, x64).ok()?;
    let b = orig_instrs(Path::new(o), x64).ok()?;
    Some(bdiff(&a, &b, x64))
}

fn code_change(a: &Path, b: &Path, func: &str, x64: bool) -> Option<i64> {
    let la = listing_instrs(a, func, x64).ok()?;
    let lb = listing_instrs(b, func, x64).ok()?;
    Some(regdiff(&la, &lb.raw, x64))
}

/// Elements (base names) whose set of slot-mates differs between two packings
fn partition_changes(s0: &Snap, r0: &Res, r1: &Res, km0: &IndexMap<Key, i64>, km1: &IndexMap<Key, i64>) -> Vec<String> {
    let groups = |r: &Res, km: &IndexMap<Key, i64>| -> HashMap<Key, BTreeSet<Key>> {
        let mut inv: HashMap<i64, Key> = HashMap::new();
        for (k, j) in km {
            inv.insert(*j, k.clone());
        }
        let mut by: HashMap<Option<i64>, BTreeSet<Key>> = HashMap::new();
        for (i, o) in &r.offs {
            if let Some(k) = inv.get(i) {
                by.entry(*o).or_default().insert(k.clone());
            }
        }
        by.values().flat_map(|g| g.iter().map(move |k| (k.clone(), g.clone()))).collect()
    };
    let (g0, g1) = (groups(r0, km0), groups(r1, km1));
    km0.iter().filter(|(k, _)| g0.contains_key(*k) && g0.get(*k) != g1.get(*k)).map(|(_, i)| s0.ename(*i)).collect()
}

// ================================================================ driver

#[derive(Default)]
struct Args {
    src: Option<String>,
    func: Option<String>,
    asm_vs: Option<String>,
    image: Option<String>,
    va: Option<String>,
    want: Vec<String>,
    diag: bool,
    depth: i64,
    max_compiles: i64,
    jobs: i64,
    no_verify: bool,
    min_size: i64,
    keep: Option<String>,
    top: i64,
    c2: Option<String>,
    cl: Vec<String>,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (&argv[..k], argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let mut a = Args { depth: 2, max_compiles: 16, jobs: 4, min_size: 8, top: 12, cl, ..Default::default() };
    let mut k = 0;
    while k < argv.len() {
        let (opt, inl) = match argv[k].split_once('=') {
            Some((o, v)) if argv[k].starts_with("--") => (o.to_string(), Some(v.to_string())),
            _ => (argv[k].clone(), None),
        };
        let mut v = || -> Result<String, String> {
            if let Some(x) = &inl {
                return Ok(x.clone());
            }
            k += 1;
            argv.get(k).cloned().ok_or_else(|| format!("argument {}: expected one argument", opt))
        };
        let num = |s: String, o: &str| py_int(&s, 10).map_err(|_| format!("argument {}: invalid int value: {}", o, py_repr(&s)));
        match opt.as_str() {
            "--func" => a.func = Some(v()?),
            "--asm-vs" => a.asm_vs = Some(v()?),
            "--image" => a.image = Some(v()?),
            "--va" => a.va = Some(v()?),
            "--want" => a.want.push(v()?),
            "--keep" => a.keep = Some(v()?),
            "--c2" => a.c2 = Some(v()?),
            "--depth" => a.depth = num(v()?, "--depth")?,
            "--max-compiles" => a.max_compiles = num(v()?, "--max-compiles")?,
            "--jobs" => a.jobs = num(v()?, "--jobs")?,
            "--min-size" => a.min_size = num(v()?, "--min-size")?,
            "--top" => a.top = num(v()?, "--top")?,
            "--diag" => a.diag = true,
            "--no-verify" => a.no_verify = true,
            "--allow-local" => {}
            s if !s.starts_with('-') && a.src.is_none() => a.src = Some(s.to_string()),
            s => return Err(format!("unrecognized arguments: {}", s)),
        }
        k += 1;
    }
    let mut miss = vec![];
    if a.src.is_none() {
        miss.push("src");
    }
    if a.func.is_none() {
        miss.push("--func");
    }
    if !miss.is_empty() {
        return Err(format!("the following arguments are required: {}", miss.join(", ")));
    }
    Ok(a)
}

/// `c2scope slotwant ..`
pub fn run(argv: &[String], stdout: &mut dyn Write) -> i32 {
    let a = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("usage: slotwant.py <src> --func F (--asm-vs ORIG.s | --image EXE --va VA | --want W ...)\nslotwant.py: error: {}", e);
            return 2;
        }
    };
    match main_(&a, stdout) {
        Ok(rc) => rc,
        Err(e) => {
            let _ = stdout.flush();
            crate::fail(e)
        }
    }
}

fn main_(a: &Args, out: &mut dyn Write) -> R<i32> {
    let info = build_info(a.c2.as_deref())?;
    let x64 = info.x64;
    let func_arg = a.func.clone().unwrap();
    let here = c2core::repo_root().ok_or_else(|| Err::Crash("c2scope: cannot locate repo root".into()))?;
    let here_s = here.to_string_lossy().into_owned();
    let src_path = abspath(a.src.as_deref().unwrap());
    let mut cl = a.cl.clone();
    cl.push(format!("/I{}", dirname(&src_path)));
    let c2env = a.c2.clone().or_else(|| std::env::var("C2_BUILD").ok());
    let mut hb = std::fs::read(&src_path).map_err(|e| Err::Crash(format!("{}: {}", src_path, e)))?;
    hb.extend(format!("({}, [{}], {})", py_repr(&func_arg), cl.iter().map(|c| py_repr(c)).collect::<Vec<_>>().join(", "),
                      c2env.as_deref().map(py_repr).unwrap_or_else(|| "None".into())).as_bytes());
    let h = &sha1_hex(&hb)[..10];
    let sstem = splitext0(&basename(&src_path));
    let wd = match &a.keep {
        Some(k) => k.clone(),
        None => format!("{}\\work\\slotwant\\{}-{}", here_s.trim_end_matches('\\'), sstem, h),
    };
    let wdp = PathBuf::from(&wd);
    std::fs::create_dir_all(&wdp).map_err(|e| Err::Crash(e.to_string()))?;
    p!(out, "# slotwant {} --func {}  (work dir {})", relpath(&src_path, None), func_arg, relpath(&wd, Some(&here_s)));

    let base = match trace_one(&info, Path::new(&src_path), &func_arg, &cl, &wdp.join("base"))? {
        Ok(b) => b,
        Err(e) => return Err(Err::Exit(format!("slotwant: the base compile: {}", e))),
    };
    let (s, res, frame0) = (&base.s, &base.res, base.frame);
    let func = base.func.clone();
    p!(out, "# {}: {} elements, {} colours, T={}, frame {}{}; model {}", func, s.elems.len(), res.perm.len(), res.t, opt(frame0),
       if res.sort { " sorted" } else { "" },
       if base.bad.is_empty() { "exact".to_string() } else { format!("INEXACT ({} differences): what-ifs are weaker", base.bad.len()) });

    let truthy = |x: &Option<String>| x.as_deref().map_or(false, |v| !v.is_empty());
    let mut orig_path = a.asm_vs.clone();
    let mut ofr: Option<i64> = None;
    let mut om: IndexMap<i64, (i64, i64, i64)> = IndexMap::new();
    if truthy(&a.asm_vs) || truthy(&a.image) {
        if !x64 {
            return Err(Err::Exit("c2scope slotwant: the x86 original (orig_keys, orig_keys_ourdepth, merge_orig) is not ported: tools/slotwant.py runs it".into()));
        }
        let va = match &a.va {
            Some(v) if !v.is_empty() => Some(int_or_crash(v, 16)?),
            _ => None,
        };
        let ins = if truthy(&a.asm_vs) {
            read_orig(Path::new(a.asm_vs.as_deref().unwrap())).map_err(Err::Crash)?
        } else {
            read_orig_image(a.image.as_deref().unwrap_or(""), va, x64)?
        };
        if !truthy(&a.asm_vs) {
            let op = wdp.join("orig.s");
            let text: String = ins.iter().map(|(v, mn, ops)| format!("{:08x} {} {}\n", v, mn, ops)).collect();
            std::fs::write(&op, crate::text_mode(&text)).map_err(|e| Err::Crash(e.to_string()))?;
            orig_path = Some(op.to_string_lossy().into_owned());
        }
        ofr = frame_alloc(&ins.iter().map(|(_, m, o)| (m.clone(), o.clone())).collect::<Vec<_>>())?;
        let (m, _) = orig_map64(s, &base.asm, &ins).map_err(Err::Crash)?;
        om = m.into_iter().map(|(i, (o, n, t))| (i, (o, n as i64, t as i64))).collect();
        let agree = om.iter().filter(|(i, (o, _, _))| res.off(**i) == Some(*o)).count();
        p!(out, "# original: frame {} (ours {}, {:+}), {} of our elements seen in its code, {} at our offset; bdiff {}",
           opt(ofr), opt(frame0), frame0.unwrap_or(0) - ofr.unwrap_or(0), om.len(), agree,
           opt(bdiff_of(&base.asm, &func, orig_path.as_deref(), x64)));
    }

    let mut wants: Vec<SW> = a.want.iter().map(|w| parse_want(s, w)).collect::<R<_>>()?;
    if wants.is_empty() && !om.is_empty() {
        if ofr.is_some() && ofr != frame0 {
            wants.push(SW::new("frame", None, None, ofr, 4));
        }
        wants.extend(derive_wants(s, res, &om, a.min_size, 24).into_iter().map(|(k, x, y, w)| SW::new(&k, Some(x), Some(y), None, w)));
    }
    if a.diag || wants.is_empty() {
        p!(out, "\n## wants derived from the original (name the ones that matter with --want)");
        let mut ws: Vec<SW> = if ofr.map_or(false, |x| x != 0) { vec![SW::new("frame", None, None, ofr, 1)] } else { vec![] };
        ws.extend(derive_wants(s, res, &om, a.min_size, 60).into_iter().map(|(k, x, y, w)| SW::new(&k, Some(x), Some(y), None, w)));
        for w in &ws {
            let mut ex = String::new();
            if w.kind == "with" || w.kind == "apart" {
                let (wa, wb) = (w.a.unwrap(), w.b.unwrap());
                ex = format!("   ours {} / {}, orig {} / {}", opt(res.off(wa)), opt(res.off(wb)), om[&wa].0, om[&wb].0);
            }
            p!(out, "  --want '{}'{}", w.label(s), ex);
        }
        if wants.is_empty() || a.diag {
            return Ok(0);
        }
    }

    p!(out, "\n## wants ({})", wants.len());
    let sz0 = sizes(s);
    let mut focus = PySet::new();
    for w in &wants {
        let met = w.met(&res.offs, frame0, &sz0);
        let mut st = if met { "met".to_string() } else { "NOT met".to_string() };
        if w.kind == "ncol" {
            st += &format!(" (ours {})", want::ncols(&res.offs, &sz0).get(&w.b.unwrap()).cloned().unwrap_or(0));
        }
        p!(out, "  {:<48} {}", w.label(s), st);
        if w.kind == "with" && !met {
            let (txt, x, y, bl) = why_with(s, res, w.a.unwrap(), w.b.unwrap())?;
            p!(out, "      why: {}", txt);
            focus.update([x, y].into_iter().chain(bl));
            if let Some(cy) = res.log.get(&y).map(|l| l.res) {
                focus.update(res.arena[cy].members.iter().cloned());
            }
        } else if w.kind == "apart" || w.kind == "at" {
            focus.add(w.a.unwrap());
            if let Some(b) = w.b {
                focus.add(b);
            }
        }
    }
    for w in &wants {
        if w.kind == "ncol" {
            for &pk in &res.perm {
                let c = &res.arena[pk];
                if Some(align4(c.size)) == w.b {
                    focus.update(c.members.iter().cloned());
                }
            }
        }
    }
    if focus.is_empty() {
        let mut cols: Vec<usize> = res.perm.clone();
        cols.sort_by_key(|&pk| -res.arena[pk].size);
        for pk in cols.into_iter().take(6) {
            focus.update(res.arena[pk].members.iter().cloned());
        }
    }

    let mut orig_part: Vec<(i64, i64)> = vec![];
    for (i, (o, n, t)) in &om {
        let e = elem(s, *i)?;
        if *n >= 2 && 2 * n > *t && e.size >= a.min_size && !e.param {
            orig_part.push((*i, *o));
        }
    }
    let nop = orig_part.len();
    let cands = model_edits(s, res, &wants, &focus)?;
    let ctx = Ctx { wants: wants.iter().map(|w| w.engine()).collect(), orig_part, ofr };
    let (base_s, rows) = want::search(s, &ctx, &cands, frame0, a.depth, 40, a.top.max(0) as usize)?;
    p!(out, "\n## model: edits that meet more wants (base: weight {} of {} met, {} of {} elements share slots as in the original, frame {})",
       base_s[0], wants.iter().map(|w| w.w).sum::<i64>(), base_s[1], nop, opt(frame0));
    static CONF: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (conf_re, num_re) = CONF.get_or_init(|| (re(r",conf=.*"), re(r"#\d+")));
    for (sc, eds, fr) in &rows {
        let shown: Vec<String> = eds.iter().map(|e| if e.starts_with("add:") {
            conf_re.replacen(e, 1, format!(",conf=<{}>", e.matches('#').count()).as_str()).into_owned()
        } else { e.clone() }).collect();
        let j = shown.join(" ");
        let names: Vec<String> = num_re.find_iter(&j).map(|m| s.ename(m.as_str()[1..].parse().unwrap_or(0))).collect();
        p!(out, "  {:>4}  as orig {:<3} frame {:<6} moved {:<3}  {}   ({})", sc[0], sc[1], opt(*fr), -sc[3], j, names.join(", "));
        for e in eds {
            if e.starts_with("add:bridge") {
                p!(out, "        add:bridge = the original has an element we lack: {} bytes, live where the smaller one is (its conflicts), joining that colour before the larger one is visited",
                   e.split(',').nth(1).unwrap_or(""));
            }
        }
    }
    if rows.is_empty() {
        p!(out, "  no single edit or pair of the model's edits meets more of the wants");
    }

    let Some(func_line) = func_first_line(&base.asm, &func)? else {
        p!(out, "\n(no source lines in the listing: no levers)");
        return Ok(0);
    };
    let src = Source::new(Path::new(&src_path))?;
    let body = src.body(func_line)?;
    let lev = levers_for(&src, body, s, &rows, &wants, &focus, &lea_names(&base.asm, &func)?)?;
    p!(out, "\n## levers ({} source edits{})", lev.len(), if a.no_verify { ", not compiled" } else { "" });
    for (k, (ed, why)) in lev.iter().enumerate() {
        p!(out, "  [{}] {:<32} {}   (from {}){}", k, ed.name, ed.what, why, if ed.note.is_empty() { String::new() } else { format!("  NOTE {}", ed.note) });
    }
    if lev.is_empty() {
        p!(out, "  none: the model's edits name elements that are not address-taken (their lifetimes are their definitions and uses: a statement moved, not a scope) or edits with no catalogue lever (uses, pos)");
    }
    if a.no_verify || lev.is_empty() {
        return Ok(0);
    }

    let lev: Vec<(Edit, String)> = lev.into_iter().take(a.max_compiles.max(0) as usize).collect();
    let km0 = keymap(s);
    out.flush().ok();
    let results: Mutex<Vec<Option<(Option<Base>, String)>>> = Mutex::new((0..lev.len()).map(|_| None).collect());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let src_base = basename(&src_path);
    std::thread::scope(|sc| {
        for _ in 0..a.jobs.max(1) {
            sc.spawn(|| loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if k >= lev.len() {
                    break;
                }
                let d = wdp.join(format!("v{}", k));
                let job = || -> R<Result<Base, String>> {
                    std::fs::create_dir_all(&d).map_err(|e| Err::Crash(e.to_string()))?;
                    let p = d.join(&src_base);
                    std::fs::write(&p, crate::text_mode(&lev[k].0.apply(&src.text)?)).map_err(|e| Err::Crash(e.to_string()))?;
                    trace_one(&info, &p, &func_arg, &cl, &d.join("t"))
                };
                let r = match job() {
                    Ok(Ok(b)) => (Some(b), String::new()),
                    Ok(Err(e)) => (None, e),
                    Err(Err::Exit(m)) | Err(Err::Crash(m)) => (None, format!("error: {}", m)),
                };
                eprintln!("  compiled [{}] {}{}", k, lev[k].0.name,
                          if r.0.is_some() { String::new() } else { format!(": {}", r.1.chars().take(100).collect::<String>()) });
                results.lock().unwrap()[k] = Some(r);
            });
        }
    });
    let results: Vec<(Option<Base>, String)> = results.into_inner().unwrap().into_iter().map(|r| r.unwrap()).collect();

    p!(out, "\n## verified (each lever compiled with the slots trace)");
    let good = |(_, n, t): &(i64, i64, i64)| *n >= 2 && 2 * n > *t;
    let mut table: Vec<(Vec<i64>, usize, Result<IndexMap<String, J>, String>)> = vec![];
    for (k, (ed, _)) in lev.iter().enumerate() {
        let (v, err) = &results[k];
        let Some(v) = v else {
            let first = crate::pylines(err).first().map(|l| l.chars().take(120).collect::<String>()).unwrap_or_default();
            table.push((vec![-1], k, Err(if !err.is_empty() { format!("did not compile: {}", first) } else { "failed".into() })));
            continue;
        };
        let mut km = keymap(&v.s);
        if ed.name.starts_with("share:") {
            let keys0: Vec<Key> = km0.keys().cloned().collect();
            for kk in &keys0 {
                let Some(al) = ed.alias.get(&stem(&kk.0)).filter(|x| !x.is_empty()) else { continue };
                if km.contains_key(kk) {
                    continue;
                }
                let targets: Vec<Option<i64>> = km0.keys().filter(|k3| k3.0 == *al).map(|k3| km.get(k3).cloned()).collect();
                let xs: Vec<Key> = km.iter().filter(|(k2, j)| k2.0 == *al && k2.2 == kk.2 && targets.contains(&Some(**j)))
                    .map(|(k2, _)| k2.clone()).collect();
                if xs.len() == 1 {
                    let j = km[&xs[0]];
                    km.insert(kk.clone(), j);
                }
            }
        }
        let ws: Vec<Option<SW>> = wants.iter().map(|w| w.remap(&km0, s, &km)).collect();
        let szv = sizes(&v.s);
        let met: Vec<&SW> = ws.iter().flatten().filter(|w| w.met(&v.res.offs, v.frame, &szv)).collect();
        let lost: Vec<String> = wants.iter().zip(&ws).filter(|(_, w2)| w2.is_none()).map(|(w, _)| w.label(s)).collect();
        let mw: i64 = met.iter().map(|w| w.w).sum();
        let mut moved = vec![];
        let mut inv: HashMap<i64, Key> = HashMap::new();
        for (kk, j) in &km {
            inv.insert(*j, kk.clone());
        }
        for (kk, i) in &km0 {
            match km.get(kk) {
                None => moved.push(format!("{} gone", s.ename(*i))),
                Some(j) if res.off(*i) != v.res.off(*j) => moved.push(format!("{} {}->{}", s.ename(*i), opt(res.off(*i)), opt(v.res.off(*j)))),
                _ => {}
            }
        }
        let new: Vec<String> = v.s.order.iter().filter(|j| inv.get(j).map_or(true, |kk| !km0.contains_key(kk))).map(|j| v.s.ename(*j)).collect();
        let regroup = partition_changes(s, res, &v.res, &km0, &km);
        let at_o = om.iter().filter(|(i, x)| good(x) && ikey(&km0, **i).and_then(|kk| km.get(&kk).cloned())
            .map_or(false, |j| v.res.off(j) == Some(x.0))).count() as i64;
        let bd = bdiff_of(&v.asm, &func, orig_path.as_deref(), x64);
        let cc = code_change(&base.asm, &v.asm, &func, x64);
        let vf = v.frame.unwrap_or(0);
        let key = vec![mw, -(vf - ofr.unwrap_or(vf)).abs(), -bd.unwrap_or(0)];
        let strs = |v: &[String]| J::List(v.iter().map(|x| J::Str(x.clone())).collect());
        let oj = |o: Option<i64>| o.map_or(J::Null, J::Int);
        let mut info = IndexMap::new();
        info.insert("met".into(), strs(&met.iter().map(|w| w.text.clone().unwrap_or_else(|| w.label(&v.s))).collect::<Vec<_>>()));
        info.insert("mw".into(), J::Int(mw));
        info.insert("frame".into(), oj(v.frame));
        info.insert("bd".into(), oj(bd));
        info.insert("cc".into(), oj(cc));
        info.insert("moved".into(), strs(&moved));
        info.insert("new".into(), strs(&new));
        info.insert("lost".into(), strs(&lost));
        info.insert("exact".into(), J::Bool(v.bad.is_empty()));
        info.insert("regroup".into(), strs(&regroup));
        info.insert("at_o".into(), J::Int(at_o));
        table.push((key, k, Ok(info)));
    }
    table.sort_by(|x, y| y.0.cmp(&x.0));
    let tot: i64 = wants.iter().map(|w| w.w).sum();
    let b0 = bdiff_of(&base.asm, &func, orig_path.as_deref(), x64);
    let ngood = om.values().filter(|x| good(x)).count();
    let a0 = om.iter().filter(|(i, x)| good(x) && res.off(**i) == Some(x.0)).count();
    p!(out, "  base: weight {} of {}, frame {}, bdiff {}{}", base_s[0], tot, opt(frame0), opt(b0),
       if om.is_empty() { String::new() } else { format!(", {} of {} elements at the original's offset", a0, ngood) });
    let gi = |m: &IndexMap<String, J>, k: &str| m.get(k).and_then(|x| x.as_i64());
    let gs = |m: &IndexMap<String, J>, k: &str| -> Vec<String> {
        m.get(k).map(|x| x.list().iter().map(|y| y.py_str()).collect()).unwrap_or_default()
    };
    for (_, k, info) in &table {
        let ed = &lev[*k].0;
        let info = match info {
            Err(t) => {
                p!(out, "  [{}] {:<30} {}", k, ed.name, t);
                continue;
            }
            Ok(i) => i,
        };
        let mw = gi(info, "mw").unwrap_or(0);
        let verdict = if mw == tot { "WANT" } else if mw > base_s[0] { "better" } else if mw == base_s[0] { "no" } else { "worse" };
        p!(out, "  [{}] {:<30} {:<6} weight {}/{}  frame {}  bdiff {} (base {})  code changed {}  regrouped {}{}{}",
           k, ed.name, verdict, mw, tot, opt(gi(info, "frame")), opt(gi(info, "bd")), opt(b0), opt(gi(info, "cc")),
           gs(info, "regroup").len(), if matches!(info.get("exact"), Some(J::Bool(true))) { "" } else { "  (model inexact)" },
           if om.is_empty() { String::new() } else { format!("  at orig {}/{}", gi(info, "at_o").unwrap_or(0), ngood) });
        if mw > base_s[0] || verdict == "WANT" {
            p!(out, "      met: {}", gs(info, "met").join("; "));
            p!(out, "{}", ed.diff(&src)?);
            let rg = gs(info, "regroup");
            if !rg.is_empty() {
                p!(out, "      regrouped (slot-mates changed): {}{}", rg.iter().take(12).cloned().collect::<Vec<_>>().join(", "),
                   if rg.len() > 12 { " ..." } else { "" });
            }
            let nw = gs(info, "new");
            if !nw.is_empty() {
                p!(out, "      new elements: {}", nw.iter().take(8).cloned().collect::<Vec<_>>().join(", "));
            }
        }
    }
    let rows_j: Vec<J> = table.iter().map(|(_, k, info)| {
        let mut o = IndexMap::new();
        o.insert("k".to_string(), J::Int(*k as i64));
        o.insert("edit".to_string(), J::Str(lev[*k].0.name.clone()));
        o.insert("what".to_string(), J::Str(lev[*k].0.what.clone()));
        o.insert("info".to_string(), match info { Ok(i) => J::Obj(i.clone()), Err(t) => J::Str(t.clone()) });
        J::Obj(o)
    }).collect();
    std::fs::write(wdp.join("verified.json"), crate::text_mode(&pyjson::dumps(&J::List(rows_j), Some(1))))
        .map_err(|e| Err::Crash(e.to_string()))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pyset_order() {
        // CPython 3.12 list(set) after adding in this order
        let cases: [(&[i64], &[i64]); 3] = [
            (&[3, 9, 12], &[9, 3, 12]),
            (&[17, 1, 33, 8, 25, 2, 40, 64, 5, 72, 9, 100, 11], &[64, 1, 33, 2, 100, 5, 8, 40, 72, 9, 11, 17, 25]),
            (&[0, 16, 8, 24, 32, 1, 2, 3, 4, 5, 6, 7, 40, 48, 56], &[0, 32, 1, 2, 3, 4, 5, 6, 8, 7, 40, 16, 48, 24, 56]),
        ];
        for (inp, want) in cases {
            let mut s = PySet::new();
            s.update(inp.iter().cloned());
            assert_eq!(s.items(), want.to_vec());
        }
        let mut s = PySet::new();
        s.update([5, 13]);
        s.update([21, 29, 3, 37, 45]);
        s.add(53);
        assert_eq!(s.items(), vec![3, 5, 37, 13, 45, 21, 53, 29]);
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
}
