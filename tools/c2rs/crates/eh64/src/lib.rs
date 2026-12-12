//! eh64: x64 executables read alone.
//!
//!   c2scope ehinfo64 VA [VA ..]                         = tools/ehinfo64.py (LIFT64_BINARY, LIFT64_SYMBOLS)
//!   c2scope frameinfo64 VA [VA ..] [--binary EXE] [--index FILE]   = tools/frameinfo64.py (LIFT64_INDEX)
//!
//! tests/eh64_rs_diff.py diffs both against the Python on the functions of a real executable.

use c2core::capstone::{CsFullInsn, Disassembler};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use trace::pyjson::{self, J};

pub type R<T> = Result<T, String>;

const MAGICS: [u32; 3] = [0x19930520, 0x19930521, 0x19930522];
pub const REG: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

fn le(b: &[u8], k: usize, n: usize) -> R<u64> {
    if b.len() < k + n {
        return Err(format!("struct.error: unpack requires a buffer of {} bytes", n));
    }
    let mut v = 0u64;
    for j in (0..n).rev() {
        v = (v << 8) | b[k + j] as u64;
    }
    Ok(v)
}

/// lift2il64.Image: the executable as lift2il64 reads it. Not core::image::Image (that is tools/image.py's c2.dll
/// reader; core::pe::PeImage maps a VA with max(virtual, raw size), lift2il64 with min).
/// TODO(port): use the lifter crate's lift2il64 Image (agent D, crates/lift64 img.rs) once it is in the workspace.
pub struct Image {
    pub data: Vec<u8>,
    pub base: u64,
    secs: Vec<(u64, u64, u64, u64)>,
    opt: usize,
    pub md: Disassembler,
    pdata: Option<HashMap<u64, (u64, u64)>>,
}

impl Image {
    pub fn load(path: &str) -> R<Image> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        let pe = le(&data, 0x3c, 4)? as usize;
        let nsec = le(&data, pe + 6, 2)? as usize;
        let osz = le(&data, pe + 20, 2)? as usize;
        let opt = pe + 24;
        let base = le(&data, opt + 24, 8)?;
        let mut secs = vec![];
        for i in 0..nsec {
            let h = opt + osz + 40 * i;
            secs.push((base + le(&data, h + 12, 4)?, le(&data, h + 8, 4)?, le(&data, h + 20, 4)?, le(&data, h + 16, 4)?));
        }
        let md = Disassembler::new(true)?;
        Ok(Image { data, base, secs, opt, md, pdata: None })
    }
    pub fn off(&self, va: u64) -> Option<usize> {
        for &(v, vs, p, ps) in &self.secs {
            if v <= va && va < v + vs.min(ps) {
                return Some((p + va - v) as usize);
            }
        }
        None
    }
    pub fn read(&self, va: u64, n: usize) -> &[u8] {
        match self.off(va) {
            Some(o) if o < self.data.len() => &self.data[o..(o + n).min(self.data.len())],
            _ => &[],
        }
    }
    pub fn u32(&self, va: u64) -> R<u64> {
        le(self.read(va, 4), 0, 4)
    }
    pub fn i32(&self, va: u64) -> R<i64> {
        Ok(self.u32(va)? as u32 as i32 as i64)
    }
    pub fn insns(&self, va: u64, size: usize) -> Vec<CsFullInsn> {
        self.md.disasm_all(self.read(va, size), va)
    }
    /// OPTIONAL_HEADER.DATA_DIRECTORY[k]: (VirtualAddress, Size)
    pub fn dir(&self, k: usize) -> (u64, u64) {
        let d = self.opt + 112 + 8 * k;
        (le(&self.data, d, 4).unwrap_or(0), le(&self.data, d + 4, 4).unwrap_or(0))
    }
    /// ehinfo64.pdata: {begin VA: (end VA, unwind VA)}, a function's end past its chained parts (pdata_rows)
    pub fn pdata(&mut self) -> &HashMap<u64, (u64, u64)> {
        if self.pdata.is_none() {
            let (va, sz) = self.dir(3);
            let raw = self.read(self.base + va, sz as usize);
            let rows = pdata_rows(raw, self.base, |v, n| self.read(v, n).to_vec());
            self.pdata = Some(rows.into_iter().map(|(b, e, u, _)| (b, (e, u))).collect());
        }
        self.pdata.as_ref().unwrap()
    }
}

/// The .pdata rows as VAs (begin, end, unwind, chained), each function's end moved past its chained parts.
/// A row whose unwind info has UNW_FLAG_CHAININFO is a later part of the function its unwind info points to (cl
/// shrink-wraps: `mov [rsp+30h], rbx` saved only on the path that needs it starts a new part, 0x14175b320); when it
/// starts where that function ends so far, the function ends where the part does. Every chained row of Fallout4.exe
/// is such a part (91992 of them). The Python (lift2il64.index, ehinfo64.pdata) stops at the first part, so a jump
/// into a later part is a goto whose label is never written. `read(va, n)`: up to n bytes at va.
pub fn pdata_rows(raw: &[u8], base: u64, read: impl Fn(u64, usize) -> Vec<u8>) -> Vec<(u64, u64, u64, bool)> {
    let u32at = |b: &[u8], k: usize| u32::from_le_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]) as u64;
    let mut rows = vec![];
    let mut k = 0;
    while k + 11 < raw.len() {
        let (b, e, u) = (u32at(raw, k), u32at(raw, k + 4), u32at(raw, k + 8));
        k += 12;
        if b != 0 {
            let ch = read(base + u, 1).first().map_or(false, |f| (f >> 3) & 4 != 0);
            rows.push((base + b, base + e, base + u, ch));
        }
    }
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by_key(|&i| rows[i].0);
    let mut owner: HashMap<u64, usize> = HashMap::new();     // a part's begin -> the row of its function
    for i in order {
        let (b, e, u, ch) = rows[i];
        let mut o = i;
        if ch {
            // UNWIND_INFO: version/flags, prolog size, code count, frame; the codes (even count); then the parent
            let n = read(u + 2, 1).first().copied().unwrap_or(0) as u64;
            let p = read(u + 4 + ((n + 1) & !1) * 2, 4);
            if let Some(&r) = (p.len() == 4).then(|| base + u32at(&p, 0)).and_then(|pb| owner.get(&pb)) {
                if rows[r].1 == b {
                    rows[r].1 = e;
                    o = r;
                }
            }
        }
        owner.insert(b, o);
    }
    rows
}

pub struct Unwind {
    pub flags: u8,
    pub plen: u8,
    pub codes: Vec<(u8, u8, u8, Option<u64>)>,
    pub freg: usize,
    pub foff: u64,
    pub hva: Option<u64>,
    pub hdata: Option<u64>,
    pub chain: Option<(u64, u64)>,
}

/// ehinfo64.unwind
pub fn unwind(img: &Image, uva: u64) -> R<Unwind> {
    let b = img.read(uva, 4);
    le(b, 0, 4)?;
    let (flags, plen, n, fr) = (b[0] >> 3, b[1], b[2] as usize, b[3]);
    let raw = img.read(uva + 4, 2 * n);
    let byte = |j: usize| raw.get(j).copied().ok_or_else(|| "IndexError: index out of range".to_string());
    let mut codes = vec![];
    let mut k = 0;
    while k < n {
        let (off, op) = (byte(2 * k)?, byte(2 * k + 1)?);
        let (uop, info) = (op & 15, op >> 4);
        let mut ext = None;
        if uop == 1 {
            if info == 0 {
                ext = Some(le(raw, 2 * k + 2, 2)? * 8);
                k += 1;
            } else {
                ext = Some(le(raw, 2 * k + 2, 4)?);
                k += 2;
            }
        } else if uop == 4 || uop == 8 {
            ext = Some(le(raw, 2 * k + 2, 2)? * if uop == 4 { 8 } else { 16 });
            k += 1;
        } else if uop == 5 || uop == 9 {
            ext = Some(le(raw, 2 * k + 2, 4)?);
            k += 2;
        }
        codes.push((off, uop, info, ext));
        k += 1;
    }
    let tail = uva + 4 + 2 * ((n as u64 + 1) & !1);
    let (mut hva, mut hdata, mut chain) = (None, None, None);
    if flags & 4 != 0 {
        let cb = img.read(tail, 12);
        chain = Some((img.base + le(cb, 0, 4)?, img.base + le(cb, 8, 4)?));
    } else if flags & 3 != 0 {
        hva = Some(img.base + img.u32(tail)?);
        hdata = Some(tail + 4);
    }
    Ok(Unwind { flags, plen, codes, freg: (fr & 15) as usize, foff: (fr >> 4) as u64 * 16, hva, hdata, chain })
}

pub struct Frame {
    pub pushes: Vec<&'static str>,
    pub alloc: u64,
    pub saves: Vec<(&'static str, u64)>,
    pub fpreg: Option<(&'static str, u64)>,
    pub total: i64,
}

/// ehinfo64.frame_of
pub fn frame_of(codes: &[(u8, u8, u8, Option<u64>)], freg: usize, foff: u64) -> Frame {
    let (mut pushes, mut alloc, mut saves, mut fp) = (vec![], 0u64, Vec::<(&'static str, u64)>::new(), None);
    for &(_, uop, info, ext) in codes {
        match uop {
            0 => pushes.push(REG[info as usize]),
            1 => alloc += ext.unwrap_or(0),
            2 => alloc += info as u64 * 8 + 8,
            3 => fp = Some((REG[freg], foff)),
            4 | 5 => {
                let r = REG[info as usize];
                match saves.iter_mut().find(|s| s.0 == r) {
                    Some(s) => s.1 = ext.unwrap_or(0),
                    None => saves.push((r, ext.unwrap_or(0))),
                }
            }
            _ => {}
        }
    }
    pushes.reverse();
    let total = 8 * pushes.len() as i64 + alloc as i64;
    Frame { pushes, alloc, saves, fpreg: fp, total }
}

/// ehinfo64.funcinfo_of: (primary begin VA, unwind, FuncInfo VA)
pub fn funcinfo_of(img: &mut Image, va: u64) -> R<Option<(u64, Unwind, u64)>> {
    let Some(&(_, uva)) = img.pdata().get(&va) else { return Ok(None) };
    let mut va = va;
    let mut u = unwind(img, uva)?;
    let mut seen = 0;
    while let Some((cva, cuva)) = u.chain {
        if seen >= 16 {
            break;
        }
        va = cva;
        u = unwind(img, cuva)?;
        seen += 1;
    }
    if u.hva.is_none() || u.flags & 3 == 0 {
        return Ok(None);
    }
    let fi = img.base + img.u32(u.hdata.unwrap())?;
    if !MAGICS.contains(&(img.u32(fi)? as u32)) {
        return Ok(None);
    }
    Ok(Some((va, u, fi)))
}

/// Where rcx points (a Python tuple; printed with its repr)
#[derive(Clone, Debug, PartialEq)]
pub enum Rcx {
    Frame(i64),
    Framep(i64, i64),
    FramepPlus(i64, i64),
    Argval(i64),
    Home(i64, i64),
}

impl Rcx {
    pub fn repr(&self) -> String {
        match self {
            Rcx::Frame(o) => format!("('frame', {})", o),
            Rcx::Framep(o, a) => format!("('framep', {}, {})", o, a),
            Rcx::FramepPlus(o, a) => format!("('framep+', {}, {})", o, a),
            Rcx::Argval(n) => format!("('argval', {})", n),
            Rcx::Home(n, a) => format!("('home', {}, {})", n, a),
        }
    }
}

fn reg_ok(r: &str) -> bool {
    REG.contains(&r)
}

/// Python int(s, 16)
pub fn py_hex(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(t) => (true, t),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s).replace('_', "");
    if s.is_empty() {
        return None;
    }
    let v = i64::from_str_radix(&s, 16).ok()?;
    Some(if neg { -v } else { v })
}

/// floor division and modulo as Python's
fn pdiv(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

fn rcx_from(insns: &[CsFullInsn], k: usize, total: i64) -> Option<Rcx> {
    let mut base: HashMap<String, i64> = HashMap::from([("rdx".to_string(), 0)]);
    let mut val: HashMap<String, (i64, i64)> = HashMap::new();
    for i in &insns[..k] {
        let m = i.mnemonic.as_str();
        let ops: Vec<String> = i.op_str.split(',').map(|o| o.trim().to_string()).collect();
        if m == "mov" && ops.len() == 2 && base.contains_key(&ops[1]) && reg_ok(&ops[0]) {
            let b = base[&ops[1]];
            base.insert(ops[0].clone(), b);
            val.remove(&ops[0]);
        } else if (m == "mov" || m == "lea") && ops.len() == 2 && reg_ok(&ops[0]) && ops[1].starts_with("qword ptr [")
            || m == "lea" && ops.len() == 2 && reg_ok(&ops[0])
        {
            let Some(lb) = ops[1].find('[') else { continue };
            let o1 = &ops[1];
            let inner: String = o1[lb + 1..o1.len().saturating_sub(1).max(lb + 1)].replace(' ', "");
            let (mut r, mut d, mut neg) = match inner.split_once('+') {
                Some((a, b)) => (a.to_string(), b.to_string(), false),
                None => (inner.clone(), String::new(), false),
            };
            if d.is_empty() && inner.contains('-') {
                let (a, b) = inner.split_once('-').unwrap();
                r = a.to_string();
                d = b.to_string();
                neg = true;
            }
            let dv = if d.is_empty() { Some(0) } else { py_hex(&d) };
            let Some(mut dv) = dv else {
                base.remove(&ops[0]);
                val.remove(&ops[0]);
                continue;
            };
            if neg {
                dv = -dv;
            }
            if let Some(&b) = base.get(&r) {
                let off = b + dv;
                if m == "lea" {
                    base.insert(ops[0].clone(), off);
                    val.remove(&ops[0]);
                } else {
                    val.insert(ops[0].clone(), (off, 0));
                    base.remove(&ops[0]);
                }
            } else if val.contains_key(&r) && m == "lea" {
                let v = val[&r];
                val.insert(ops[0].clone(), (v.0, v.1 + dv));
                base.remove(&ops[0]);
            } else {
                base.remove(&ops[0]);
                val.remove(&ops[0]);
            }
        } else if m == "add" && ops.len() == 2 && val.contains_key(&ops[0]) {
            match py_hex(&ops[1]) {
                Some(x) => {
                    let v = val[&ops[0]];
                    val.insert(ops[0].clone(), (v.0, v.1 + x));
                }
                None => {
                    val.remove(&ops[0]);
                }
            }
        }
    }
    if let Some(&(off, add)) = val.get("rcx") {
        let h = off - total - 8;
        if h >= 0 && h % 8 == 0 && pdiv(h, 8) < 4 {
            return Some(Rcx::Home(h / 8, add));
        }
        return Some(if add == 0 { Rcx::Framep(off, add) } else { Rcx::FramepPlus(off, add) });
    }
    if let Some(&off) = base.get("rcx") {
        let h = off - total - 8;
        if h >= 0 && h % 8 == 0 && h / 8 < 4 {
            return Some(Rcx::Argval(h / 8));
        }
        return Some(Rcx::Frame(off));
    }
    None
}

pub struct Call {
    pub target: u64,
    pub via: &'static str,
    pub rcx: Option<Rcx>,
    pub name: Option<String>,
}

pub struct Cleanup {
    pub calls: Vec<Call>,
    pub raw: Vec<String>,
}

fn rip_disp(op: &str) -> Option<i64> {
    let i = op.find("[rip")?;
    let rest = op[i + 4..].trim_start();
    let rest = rest.trim_end_matches(']').trim();
    if rest.is_empty() {
        return Some(0);
    }
    let (neg, num) = if let Some(t) = rest.strip_prefix('-') { (true, t.trim()) } else { (false, rest.strip_prefix('+')?.trim()) };
    let v = py_hex(num)?;
    Some(if neg { -v } else { v })
}

/// ehinfo64.cleanup
pub fn cleanup(img: &Image, va: u64, total: i64, names: Option<&HashMap<u64, String>>) -> Cleanup {
    let ins = img.insns(va, 0x80);
    let mut body = vec![];
    for i in ins {
        let stop = matches!(i.mnemonic.as_str(), "ret" | "jmp" | "int3");
        body.push(i);
        if stop {
            break;
        }
    }
    let raw = body.iter().map(|i| format!("{} {}", i.mnemonic, i.op_str)).collect();
    let mut calls = vec![];
    for (k, i) in body.iter().enumerate() {
        if (i.mnemonic == "call" || i.mnemonic == "jmp") && i.imm0.is_some() {
            let t = i.imm0.unwrap() as u64;
            if i.mnemonic == "jmp" && va <= t && t < va + 0x80 {
                continue;
            }
            calls.push(Call { target: t, via: if i.mnemonic == "call" { "call" } else { "jmp" }, rcx: rcx_from(&body, k, total),
                              name: names.and_then(|n| n.get(&t).cloned()) });
        } else if i.mnemonic == "call" && i.op_str.contains("qword ptr [rip") {
            let t = (i.address as i64 + i.size as i64 + rip_disp(&i.op_str).unwrap_or(0)) as u64;
            calls.push(Call { target: t, via: "icall", rcx: rcx_from(&body, k, total), name: names.and_then(|n| n.get(&t).cloned()) });
        }
    }
    Cleanup { calls, raw }
}

pub struct State {
    pub state: i64,
    pub to: i64,
    pub action: u64,
    pub cleanup: Option<Cleanup>,
}

pub struct Catch {
    pub adj: u64,
    pub ty: u64,
    pub obj: i64,
    pub handler: u64,
    pub frame: u64,
}

pub struct Try {
    pub low: i64,
    pub high: i64,
    pub catch_high: i64,
    pub catches: Vec<Catch>,
}

pub struct Info {
    pub va: u64,
    pub primary: u64,
    pub funcinfo: u64,
    pub magic: u64,
    pub max_state: i64,
    pub unwind_help: i64,
    pub frame: Frame,
    pub prolog: u8,
    pub states: Vec<State>,
    pub tries: Vec<Try>,
    pub ip2state: Vec<(u64, i64)>,
}

/// ehinfo64.eh_info
pub fn eh_info(img: &mut Image, va: u64, names: Option<&HashMap<u64, String>>) -> R<Option<Info>> {
    let Some((pva, u, fi)) = funcinfo_of(img, va)? else { return Ok(None) };
    let frame = frame_of(&u.codes, u.freg, u.foff);
    let h = img.read(fi, 32);
    let w = |k: usize| le(h, 4 * k, 4);
    let (magic, maxst, d_um, ntry, d_try, nip, d_ip, uhelp) =
        (w(0)?, w(1)? as u32 as i32 as i64, w(2)?, w(3)?, w(4)?, w(5)?, w(6)?, w(7)? as u32 as i32 as i64);
    let base = img.base;
    let mut states = vec![];
    for s in 0..maxst.max(0) {
        let e = base + d_um + 8 * s as u64;
        let (to, act) = (img.i32(e)?, img.u32(e + 4)?);
        let cl = if act != 0 { Some(cleanup(img, base + act, frame.total, names)) } else { None };
        states.push(State { state: s, to, action: if act != 0 { base + act } else { 0 }, cleanup: cl });
    }
    let mut tries = vec![];
    for t in 0..ntry {
        let e = base + d_try + 20 * t;
        let b = img.read(e, 20);
        let g = |k: usize| le(b, 4 * k, 4);
        let (lo, hi, ch, nc, dh) = (g(0)? as u32 as i32 as i64, g(1)? as u32 as i32 as i64, g(2)? as u32 as i32 as i64, g(3)?, g(4)?);
        let mut cs = vec![];
        for c in 0..nc {
            let b = img.read(base + dh + 20 * c, 20);
            let g = |k: usize| le(b, 4 * k, 4);
            let (adj, dt, obj, dho, dfr) = (g(0)?, g(1)?, g(2)? as u32 as i32 as i64, g(3)?, g(4)?);
            cs.push(Catch { adj, ty: if dt != 0 { base + dt } else { 0 }, obj, handler: base + dho, frame: dfr });
        }
        tries.push(Try { low: lo, high: hi, catch_high: ch, catches: cs });
    }
    let mut ip = vec![];
    for k in 0..nip {
        let e = base + d_ip + 8 * k;
        ip.push((base + img.u32(e)?, img.i32(e + 4)?));
    }
    Ok(Some(Info { va, primary: pva, funcinfo: fi, magic, max_state: maxst, unwind_help: uhelp, frame, prolog: u.plen, states, tries,
                   ip2state: ip }))
}

/// Python "%x" / "%#x" of a possibly negative int
pub fn hx(v: i64, alt: bool) -> String {
    let p = if alt { "0x" } else { "" };
    if v < 0 { format!("-{}{:x}", p, -v) } else { format!("{}{:x}", p, v) }
}

fn repr_list(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|s| repr_str(s)).collect::<Vec<_>>().join(", "))
}

fn repr_str(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            c if c == q => {
                o.push('\\');
                o.push(c);
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

/// ehinfo64.describe
pub fn describe(info: &Info) -> String {
    let f = &info.frame;
    let mut out = String::new();
    let saves = if f.saves.is_empty() {
        String::new()
    } else {
        format!("  saves {}", f.saves.iter().map(|(r, o)| format!("{}@{}", r, hx(*o as i64, true))).collect::<Vec<_>>().join(","))
    };
    let pushes = f.pushes.join(",");
    let _ = write!(out, "0x{:x}  FuncInfo 0x{:x}  states {}  tries {}  UnwindHelp [rsp+{}]  frame: push {} alloc {} total {}{}", info.va,
                   info.funcinfo, info.max_state, info.tries.len(), hx(info.unwind_help, true), if pushes.is_empty() { "-" } else { &pushes },
                   hx(f.alloc as i64, true), hx(f.total, true), saves);
    for s in &info.states {
        let calls: Vec<String> = s.cleanup.as_ref().map(|c| c.calls.iter().map(|x| {
            format!("{} {}({})", x.via, x.name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| format!("0x{:x}", x.target)),
                    x.rcx.as_ref().map(|r| r.repr()).unwrap_or_else(|| "None".into()))
        }).collect()).unwrap_or_default();
        let calls = calls.join("; ");
        let tail = if !calls.is_empty() {
            calls
        } else {
            match &s.cleanup {
                None => "(no action)".into(),
                Some(c) => c.raw.join(" | "),
            }
        };
        let _ = write!(out, "\n  state {} -> {}  {}", s.state, s.to, tail);
    }
    for t in &info.tries {
        let cs: Vec<String> = t.catches.iter().map(|c| format!("0x{:x} adj {:x} obj {}", c.handler, c.adj, hx(c.obj, true))).collect();
        let _ = write!(out, "\n  try {}..{} catch..{}  {}", t.low, t.high, t.catch_high, repr_list(&cs));
    }
    let ip: Vec<String> = info.ip2state.iter().map(|(a, s)| format!("{}:{}", hx(*a as i64 - info.va as i64, false), s)).collect();
    let _ = write!(out, "\n  ip2state {}", ip.join(" "));
    out
}

/// ehinfo64.load_names: LIFT64_SYMBOLS {"symbols": {name: "0x..."}}
pub fn load_names() -> HashMap<u64, String> {
    let mut out = HashMap::new();
    let Ok(p) = std::env::var("LIFT64_SYMBOLS") else { return out };
    if p.is_empty() {
        return out;
    }
    let Ok(text) = std::fs::read_to_string(&p) else { return out };
    let Ok(d) = pyjson::parse(&text) else { return out };
    if let Some(J::Obj(m)) = d.get("symbols") {
        for (k, v) in m {
            if let Some(a) = v.as_str().and_then(py_hex) {
                out.entry(a as u64).or_insert_with(|| k.clone());
            }
        }
    }
    out
}

fn binary(arg: Option<String>) -> R<Image> {
    let p = arg.or_else(|| std::env::var("LIFT64_BINARY").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| "lift2il64: give the executable with --binary (or LIFT64_BINARY)".to_string())?;
    Image::load(&p)
}

fn crash(e: String) -> i32 {
    eprintln!("c2scope: error (the Python code raises here): {}", e);
    1
}

/// `c2scope ehinfo64 VA ..`
pub fn run_ehinfo(args: Vec<String>) -> i32 {
    let mut img = match binary(None) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let names = load_names();
    let mut out = std::io::stdout();
    for a in &args {
        let Some(va) = py_hex(a) else { return crash(format!("ValueError: invalid literal for int() with base 16: '{}'", a)) };
        match eh_info(&mut img, va as u64, if names.is_empty() { None } else { Some(&names) }) {
            Ok(Some(info)) => println!("{}", describe(&info)),
            Ok(None) => println!("0x{}: no C++ frame handler", a),
            Err(e) => return crash(e),
        }
        let _ = std::io::Write::flush(&mut out);
    }
    0
}

// ------------------------------------------------------------------------------------------------- frameinfo64

const ARGS: [&str; 4] = ["rcx", "rdx", "r8", "r9"];

struct Fi {
    img: Image,
    ret: HashMap<u64, HashSet<&'static str>>,
}

fn argreg(s: &str) -> &'static str {
    ARGS.iter().find(|a| **a == s).copied().unwrap_or("rcx")
}

impl Fi {
    /// frameinfo64.returns_arg
    fn returns_arg(&mut self, va: u64, depth: i64) -> HashSet<&'static str> {
        if let Some(r) = self.ret.get(&va) {
            return r.clone();
        }
        self.ret.insert(va, HashSet::new());
        let end = self.img.pdata().get(&va).map(|x| x.0).unwrap_or(va + 0x200);
        let n = 16i64.max((end as i64 - va as i64).min(0x800)) as usize;
        let body = self.img.insns(va, n);
        if !body.is_empty() && body[0].mnemonic == "jmp" && body[0].imm0.is_some() && depth < 3 {
            let r = self.returns_arg(body[0].imm0.unwrap() as u64, depth + 1);
            self.ret.insert(va, r.clone());
            return r;
        }
        let rx1 = Regex::new(r"^rax, (rcx|rdx|r8|r9)$").unwrap();
        let rx2 = Regex::new(r"^(r\w+), (rcx|rdx|r8|r9)$").unwrap();
        let rx3 = Regex::new(r"^rax, (r\w+)$").unwrap();
        let isret = |m: &str| m == "ret" || m == "repz ret";
        let mut out = HashSet::new();
        for n in 0..body.len().saturating_sub(1) {
            let (b, nx) = (&body[n], &body[n + 1]);
            if isret(&nx.mnemonic) || (nx.mnemonic == "pop" && n + 2 < body.len() && isret(&body[n + 2].mnemonic))
                || (nx.mnemonic == "add" && nx.op_str.starts_with("rsp"))
            {
                if b.mnemonic == "mov" {
                    if let Some(m) = rx1.captures(&b.op_str) {
                        out.insert(argreg(&m[1]));
                    }
                }
            }
        }
        let mut saved: HashMap<String, &'static str> = HashMap::new();
        for b in &body {
            if b.mnemonic != "mov" {
                continue;
            }
            if let Some(m) = rx2.captures(&b.op_str) {
                if !ARGS.contains(&&m[1]) && &m[1] != "rax" {
                    saved.entry(m[1].to_string()).or_insert(argreg(&m[2]));
                }
            }
        }
        for n in 0..body.len().saturating_sub(1) {
            let b = &body[n];
            if b.mnemonic != "mov" {
                continue;
            }
            if let Some(m) = rx3.captures(&b.op_str) {
                if let Some(s) = saved.get(&m[1]) {
                    if body[n + 1..(n + 6).min(body.len())].iter().any(|x| isret(&x.mnemonic)) {
                        out.insert(*s);
                    }
                }
            }
        }
        self.ret.insert(va, out.clone());
        out
    }

    fn frame_total(&mut self, va: u64) -> R<Option<i64>> {
        funcinfo_of(&mut self.img, va)?;
        let Some(&(_, uva)) = self.img.pdata().get(&va) else { return Ok(None) };
        let u = unwind(&self.img, uva)?;
        Ok(Some(frame_of(&u.codes, u.freg, u.foff).total))
    }

    fn slots(&mut self, va: u64, size: usize) -> Vec<(i64, u64, String, i64, &'static str)> {
        let ins = self.img.insns(va, size);
        let rx = Regex::new(r"^(rcx|rdx|r8|r9), \[rsp \+ (0x[0-9a-f]+)\]$").unwrap();
        let mut out = vec![];
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic != "call" || i.imm0.is_none() {
                continue;
            }
            let t = i.imm0.unwrap() as u64;
            let mut seen: HashSet<String> = HashSet::new();
            let lo = (k as i64 - 8).max(-1);
            let mut j = k as i64 - 1;
            while j > lo {
                let x = &ins[j as usize];
                if x.mnemonic == "lea" {
                    if let Some(m) = rx.captures(&x.op_str) {
                        if !seen.contains(&m[1]) {
                            seen.insert(m[1].to_string());
                            let kind = if self.returns_arg(t, 0).contains(&m[1]) { "return slot" } else { "out param" };
                            out.push((i.address as i64 - va as i64, t, m[1].to_string(), py_hex(&m[2]).unwrap_or(0), kind));
                        }
                    }
                }
                if x.mnemonic == "call" {
                    break;
                }
                j -= 1;
            }
        }
        out
    }

    fn report(&mut self, va: u64, size: usize) -> R<Vec<String>> {
        let tot = self.frame_total(va)?;
        let mut lines = vec![];
        for (off, t, reg, so, kind) in self.slots(va, size) {
            let mut wh = format!("[rsp+0x{:x}]", so);
            if let Some(tot) = tot {
                if so >= tot + 8 {
                    let h = pdiv(so - tot - 8, 8);
                    if h < 4 {
                        let _ = write!(wh, " home {}", h);
                    }
                }
            }
            lines.push(format!("  call +{} FUN_{:x}({}=&{})  {}", hx(off, true), t, reg, wh, kind));
        }
        Ok(lines)
    }
}

/// lift2il64.index: va -> size, from LIFT64_INDEX / --index, else the image's .pdata (whole functions: pdata_rows)
fn index(img: &mut Image, path: Option<String>) -> R<HashMap<u64, Option<i64>>> {
    let mut out = HashMap::new();
    if let Some(p) = path.filter(|s| !s.is_empty()) {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {}", p, e))?;
        let d = pyjson::parse(&text)?;
        for f in d.get("functions").map(|x| x.list().clone()).unwrap_or_default() {
            let a = f.get("address").and_then(|x| x.as_str()).and_then(py_hex).ok_or("KeyError: 'address'")?;
            out.insert(a as u64, f.get("size").and_then(|x| x.as_i64()));
        }
        return Ok(out);
    }
    let (va, sz) = img.dir(3);
    let raw = img.read(img.base + va, sz as usize);
    for (b, e, u, ch) in pdata_rows(raw, img.base, |v, n| img.read(v, n).to_vec()) {
        if !ch && !img.read(u, 1).is_empty() {
            out.insert(b, Some(e as i64 - b as i64));
        }
    }
    Ok(out)
}

/// `c2scope frameinfo64 VA .. [--binary EXE] [--index FILE]`
pub fn run_frameinfo(args: Vec<String>) -> i32 {
    let (mut vas, mut bin, mut idx) = (vec![], None, std::env::var("LIFT64_INDEX").ok());
    let mut k = 0;
    while k < args.len() {
        match args[k].as_str() {
            "--binary" => { bin = args.get(k + 1).cloned(); k += 1; }
            "--index" => { idx = args.get(k + 1).cloned(); k += 1; }
            a => vas.push(a.to_string()),
        }
        k += 1;
    }
    if vas.is_empty() {
        eprintln!("usage: frameinfo64.py [-h] [--binary BINARY] [--index INDEX] vas [vas ...]\nframeinfo64.py: error: the following arguments are required: vas");
        return 2;
    }
    let mut img = match binary(bin) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let ix = match index(&mut img, idx) {
        Ok(i) => i,
        Err(e) => return crash(e),
    };
    let mut fi = Fi { img, ret: HashMap::new() };
    for x in &vas {
        let Some(va) = py_hex(x) else { return crash(format!("ValueError: invalid literal for int() with base 16: '{}'", x)) };
        let va = va as u64;
        println!("0x{:x}", va);
        let Some(size) = ix.get(&va) else { return crash(format!("KeyError: {}", va)) };
        let Some(size) = *size else { return crash("TypeError: size".into()) };
        match fi.report(va, size.max(0) as usize) {
            Ok(l) if l.is_empty() => println!("  no stack addresses passed to calls"),
            Ok(l) => println!("{}", l.join("\n")),
            Err(e) => return crash(e),
        }
    }
    0
}
