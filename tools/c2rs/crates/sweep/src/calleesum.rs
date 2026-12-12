//! tools/calleesum.py: what a real callee does through each pointer parameter (docs/c2/callee.md), x86 and x64,
//! an abstract interpreter over capstone's operand detail. Same output as the Python tool.
//!
//! Func's custom register parameters (`regs=`, x86 only) are set by ltcgstub (`summarize_regs`; no calleesum CLI path).

use c2core::capstone::{CsDetInsn, Disassembler};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::rc::Rc;

type I = i128;
const M32: I = 0xffff_ffff;
const M64: I = 0xffff_ffff_ffff_ffff;
const HOME64: I = 0x20;
const MAXDEEP: i64 = 3;

// capstone 5.0.7 x86 ids (capstone.x86_const)
mod x {
    pub const PUSH: u32 = 609;
    pub const POP: u32 = 585;
    pub const MOV: u32 = 460;
    pub const MOVZX: u32 = 496;
    pub const MOVSX: u32 = 492;
    pub const MOVSXD: u32 = 493;
    pub const LEA: u32 = 332;
    pub const ADD: u32 = 8;
    pub const SUB: u32 = 715;
    pub const INC: u32 = 230;
    pub const DEC: u32 = 147;
    pub const XCHG: u32 = 1493;
    pub const LEAVE: u32 = 333;
    pub const CALL: u32 = 62;
    pub const RET: u32 = 633;
    pub const RETF: u32 = 351;
    pub const JMP: u32 = 172;
    pub const INT3: u32 = 240;
    pub const HLT: u32 = 223;
    pub const UD2: u32 = 748;
    pub const AND: u32 = 24;
    pub const OR: u32 = 512;
    pub const XOR: u32 = 1503;
    pub const SBB: u32 = 652;
    pub const PXOR: u32 = 456;
    pub const XORPS: u32 = 1505;
    pub const XORPD: u32 = 1504;
    pub const CMP: u32 = 105;
    pub const TEST: u32 = 734;
    pub const STRING: [u32; 17] = [486, 485, 491, 709, 708, 711, 345, 344, 108, 653, 109, 654, 489, 710, 346, 110, 655];
    // FST FSTP FIST FISTP FISTTP FNSTCW FNSTSW FBSTP FNSAVE FNSTENV FXSAVE STMXCSR
    pub const FP_STORES: [u32; 12] = [713, 714, 252, 253, 251, 195, 196, 174, 204, 208, 212, 707];
    pub const REG_FS: u32 = 32;
    pub const REG_GS: u32 = 33;
    pub const REG_RIP: u32 = 41;
    pub const REG_RSP: u32 = 44;
    pub const GRP_JUMP: u8 = 1;
    pub const GRP_CMOV: u8 = 137;
    pub const OP_REG: u32 = 1;
    pub const OP_IMM: u32 = 2;
    pub const OP_MEM: u32 = 3;
    pub const AC_READ: u8 = 1;
    pub const AC_WRITE: u8 = 2;
}

const CALLEE_SAVED: [&str; 4] = ["ebx", "ebp", "esi", "edi"];
pub(crate) const GPR: [&str; 7] = ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"];
pub(crate) const GPR64: [&str; 15] = ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const CALLEE_SAVED64: [&str; 8] = ["rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"];
const CALLER_SAVED64: [&str; 7] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
const ARGREGS64: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
const XMM: [&str; 6] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"];

pub(crate) fn full32(n: &str) -> Option<&'static str> {
    Some(match n {
        "eax" | "al" | "ah" | "ax" => "eax",
        "ecx" | "cl" | "ch" | "cx" => "ecx",
        "edx" | "dl" | "dh" | "dx" => "edx",
        "ebx" | "bl" | "bh" | "bx" => "ebx",
        "esp" | "sp" | "spl" => "esp",
        "ebp" | "bp" | "bpl" => "ebp",
        "esi" | "si" | "sil" => "esi",
        "edi" | "di" | "dil" => "edi",
        _ => return None,
    })
}

pub(crate) fn full64(n: &str) -> Option<&'static str> {
    Some(match n {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        _ => {
            let r = n.strip_prefix('r')?;
            let num = r.trim_end_matches(['d', 'w', 'b']);
            if r.len() - num.len() > 1 {
                return None;
            }
            let k: u32 = num.parse().ok()?;
            if !(8..16).contains(&k) || num.starts_with('0') {
                return None;
            }
            GPR64[k as usize - 1]
        }
    })
}

/// Python "%08x" (a negative number keeps its sign inside the width)
fn hx(v: I) -> String {
    if v < 0 { format!("-{:07x}", -v) } else { format!("{:08x}", v) }
}

fn sgn(v: I) -> String {
    format!("{:+}", v)
}

// ---- instructions ---------------------------------------------------------------------------------------------
pub struct Op {
    pub(crate) typ: u32,
    pub(crate) reg: u32,
    pub(crate) reg_n: String,
    pub(crate) imm: i64,
    pub(crate) segment: u32,
    pub(crate) base: u32,
    pub(crate) base_n: String,
    pub(crate) index: u32,
    pub(crate) index_n: String,
    pub(crate) scale: i32,
    pub(crate) disp: i64,
    pub(crate) size: u8,
    pub(crate) access: u8,
}

pub struct Ins {
    pub(crate) id: u32,
    pub(crate) address: i64,
    pub(crate) size: i64,
    pub(crate) mnemonic: String,
    pub(crate) op_str: String,
    pub(crate) groups: Vec<u8>,
    pub(crate) ops: Vec<Op>,
    pub(crate) rd: Vec<String>,
    pub(crate) wr: Vec<String>,
}

impl Ins {
    pub(crate) fn group(&self, g: u8) -> bool {
        self.groups.contains(&g)
    }
    fn op_imm(&self, k: usize) -> Option<i64> {
        self.ops.get(k).filter(|o| o.typ == x::OP_IMM).map(|o| o.imm)
    }
}

pub struct Exe {
    pub(crate) base: i64,
    pub(crate) size: i64,
    data: Vec<u8>,
    pub x64: bool,
    text: Vec<(i64, i64)>,
    md: Disassembler,
    names: RefCell<HashMap<u32, String>>,
    cache: RefCell<HashMap<i64, Option<Rc<Ins>>>>,
    q: RefCell<HashMap<i64, (Option<I>, bool, bool)>>,
    q64: RefCell<HashMap<i64, Rc<(BTreeSet<i64>, I, bool)>>>,
    q64active: RefCell<HashSet<i64>>,
    imports: HashMap<i64, String>,
}

impl Exe {
    pub fn new(path: &str) -> Exe {
        let img = c2core::image::Image::load(std::path::Path::new(path), None);
        let d = &img.pe.data;
        let lfanew = c2core::pe::u32_le(d, 0x3c) as usize;
        let nsec = c2core::pe::u16_le(d, lfanew + 6) as usize;
        let optsz = c2core::pe::u16_le(d, lfanew + 20) as usize;
        let mut text = vec![];
        for k in 0..nsec {
            let h = lfanew + 24 + optsz + 40 * k;
            if h + 40 > d.len() {
                break;
            }
            let (vs, va, rs, ch) = (c2core::pe::u32_le(d, h + 8), c2core::pe::u32_le(d, h + 12), c2core::pe::u32_le(d, h + 16),
                                    c2core::pe::u32_le(d, h + 36));
            if ch & 0x2000_0000 != 0 {
                let lo = img.base as i64 + va as i64;
                text.push((lo, lo + vs.max(rs) as i64));
            }
        }
        let md = Disassembler::new(img.x64).unwrap_or_else(|e| c2core::die(&e));
        Exe {
            base: img.base as i64,
            size: img.size as i64,
            x64: img.x64,
            text,
            md,
            names: RefCell::new(HashMap::new()),
            cache: RefCell::new(HashMap::new()),
            q: RefCell::new(HashMap::new()),
            q64: RefCell::new(HashMap::new()),
            q64active: RefCell::new(HashSet::new()),
            imports: img.imports.iter().map(|(k, v)| (*k as i64, v.clone())).collect(),
            data: img.data,
        }
    }

    pub(crate) fn in_image(&self, va: I) -> bool {
        (self.base + 0x1000) as I <= va && va < (self.base + self.size) as I
    }

    pub(crate) fn in_text(&self, va: i64) -> bool {
        self.text.iter().any(|&(lo, hi)| lo <= va && va < hi)
    }

    pub(crate) fn read(&self, va: I, n: usize) -> Vec<u8> {
        let o = va - self.base as I;
        if 0 <= o && (o as usize) < self.data.len() {
            let o = o as usize;
            self.data[o..(o + n).min(self.data.len())].to_vec()
        } else {
            vec![]
        }
    }

    pub(crate) fn u32(&self, va: I) -> Option<I> {
        let b = self.read(va, 4);
        (b.len() == 4).then(|| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as I)
    }

    fn rn(&self, id: u32) -> String {
        if id == 0 {
            return String::new();
        }
        self.names.borrow_mut().entry(id).or_insert_with(|| self.md.reg_name(id)).clone()
    }

    fn conv(&self, d: CsDetInsn) -> Ins {
        let ops = d.ops.iter().map(|o| Op {
            typ: o.typ, reg: o.reg, reg_n: if o.typ == x::OP_REG { self.rn(o.reg) } else { String::new() }, imm: o.imm,
            segment: if o.typ == x::OP_MEM { o.segment } else { 0 },
            base: if o.typ == x::OP_MEM { o.base } else { 0 }, base_n: if o.typ == x::OP_MEM { self.rn(o.base) } else { String::new() },
            index: if o.typ == x::OP_MEM { o.index } else { 0 }, index_n: if o.typ == x::OP_MEM { self.rn(o.index) } else { String::new() },
            scale: o.scale, disp: o.disp, size: o.size, access: o.access,
        }).collect();
        let (r, w) = d.regs.clone().unwrap_or_default();   // capstone.CsError: never for x86 with detail on
        Ins {
            id: d.id, address: d.address as i64, size: d.size as i64, mnemonic: d.mnemonic, op_str: d.op_str, groups: d.groups, ops,
            rd: r.iter().map(|&x| self.rn(x as u32)).collect(), wr: w.iter().map(|&x| self.rn(x as u32)).collect(),
        }
    }

    pub(crate) fn ins(&self, va: I) -> Option<Rc<Ins>> {
        let k = va as i64;
        if let Some(i) = self.cache.borrow().get(&k) {
            return i.clone();
        }
        let code = self.read(va, 16);
        let i = self.md.disasm_detail(&code, va as u64, 1).into_iter().next().map(|d| Rc::new(self.conv(d)));
        self.cache.borrow_mut().insert(k, i.clone());
        i
    }

    fn is_cookie_check(&self, va: I) -> bool {
        let b = self.read(va, 10);
        if self.x64 {
            return b.get(..3) == Some(&b"\x48\x3b\x0d"[..]) && (b.get(7) == Some(&0x75) || b.get(7) == Some(&0xf2));
        }
        b.get(..2) == Some(&b"\x3b\x0d"[..]) && b.get(6) == Some(&0x75)
    }

    fn is_chkstk64(&self, va: I) -> bool {
        self.read(va, 13) == b"\x48\x83\xec\x10\x4c\x89\x14\x24\x4c\x89\x5c\x24\x08"
    }

    pub(crate) fn quick64(&self, va: i64, depth: i64) -> Rc<(BTreeSet<i64>, I, bool)> {
        if let Some(r) = self.q64.borrow().get(&va) {
            return r.clone();
        }
        if depth > 3 || self.q64active.borrow().contains(&va) {
            return Rc::new((BTreeSet::new(), 0, false));
        }
        self.q64active.borrow_mut().insert(va);
        let argn = |f: &str| -> Option<i64> {
            ARGREGS64.iter().position(|r| *r == f).or_else(|| XMM[..4].iter().position(|r| *r == f)).map(|k| k as i64)
        };
        let allw: BTreeSet<&'static str> = ARGREGS64.iter().chain(XMM.iter()).copied().collect();
        let (mut used, mut nstk, mut ok, mut n) = (BTreeSet::new(), 0 as I, false, 0);
        let mut states: HashMap<i64, (BTreeSet<&'static str>, I)> = HashMap::new();
        states.insert(va, (BTreeSet::new(), 0));
        let mut work = vec![va];
        while !work.is_empty() && n < 6000 {
            let mut a = work.pop().unwrap();
            let (mut wr, mut d) = states[&a].clone();
            while n < 6000 {
                n += 1;
                let i = if self.in_text(a) { self.ins(a as I) } else { None };
                let Some(i) = i else { break };
                if [x::INT3, x::HLT, x::UD2].contains(&i.id) {
                    break;
                }
                if i.id == x::RET || i.id == x::RETF {
                    ok = true;
                    break;
                }
                let ops = &i.ops;
                if i.id == x::CALL {
                    if ops[0].typ == x::OP_IMM {
                        let u = self.quick64(ops[0].imm, depth + 1);
                        for &k in &u.0 {
                            if k < 4 && !wr.contains(ARGREGS64[k as usize]) && !wr.contains(XMM[k as usize]) {
                                used.insert(k);
                            }
                        }
                    }
                    wr = allw.clone();
                    a += i.size;
                    continue;
                }
                let succ: Vec<i64>;
                if i.id == x::JMP {
                    if ops[0].typ != x::OP_IMM {
                        break;
                    }
                    succ = vec![ops[0].imm];
                } else {
                    let mut same = ops.len() == 2 && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_REG && ops[0].reg == ops[1].reg
                        && [x::XOR, x::SUB, x::SBB, x::PXOR, x::XORPS, x::XORPD].contains(&i.id);
                    same = same || (ops.len() == 2 && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_IMM
                        && ((i.id == x::OR && (ops[1].imm as I + 1).rem_euclid((1 as I) << (8 * ops[0].size as u32)) == 0)
                            || (i.id == x::AND && ops[1].imm == 0)));
                    if !same {
                        for nm in &i.rd {
                            let f = full64(nm).unwrap_or(nm.as_str());
                            if let Some(k) = argn(f) {
                                if !wr.contains(f) {
                                    used.insert(k);
                                }
                            }
                        }
                    }
                    for op in ops {
                        if op.typ == x::OP_MEM && op.base == x::REG_RSP && op.index == 0 && (op.access == 0 || op.access & x::AC_READ != 0) {
                            let off = d + op.disp as I;
                            if off >= 8 + HOME64 {
                                nstk = nstk.max((off - 8 - HOME64).div_euclid(8) + 1);
                            }
                        }
                    }
                    for nm in &i.wr {
                        let f = full64(nm).unwrap_or(nm.as_str());
                        if let Some(s) = allw.get(f) {
                            wr.insert(s);
                        }
                    }
                    if i.id == x::PUSH {
                        d -= 8;
                    } else if i.id == x::POP {
                        d += 8;
                    } else if (i.id == x::ADD || i.id == x::SUB) && ops[0].typ == x::OP_REG && ops[0].reg == x::REG_RSP && ops[1].typ == x::OP_IMM {
                        d += if i.id == x::ADD { ops[1].imm as I } else { -(ops[1].imm as I) };
                    }
                    if i.group(x::GRP_JUMP) && !ops.is_empty() && ops[0].typ == x::OP_IMM {
                        succ = vec![a + i.size, ops[0].imm];
                    } else {
                        a += i.size;
                        continue;
                    }
                }
                for &t in &succ[1..] {
                    match states.get(&t) {
                        None => {
                            states.insert(t, (wr.clone(), d));
                            work.push(t);
                        }
                        Some(s) if !s.0.is_subset(&wr) => {
                            let ns = (s.0.intersection(&wr).copied().collect(), s.1);
                            states.insert(t, ns);
                            work.push(t);
                        }
                        _ => {}
                    }
                }
                let t = succ[0];
                if let Some(s) = states.get(&t) {
                    if !s.0.is_subset(&wr) {
                        let ns = (s.0.intersection(&wr).copied().collect(), s.1);
                        states.insert(t, ns);
                        work.push(t);
                    }
                    break;
                }
                states.insert(t, (wr.clone(), d));
                a = t;
            }
        }
        self.q64active.borrow_mut().remove(&va);
        let r = Rc::new((used, nstk, ok));
        self.q64.borrow_mut().insert(va, r.clone());
        r
    }

    fn quick(&self, va: i64) -> (Option<I>, bool, bool) {
        if let Some(r) = self.q.borrow().get(&va) {
            return *r;
        }
        let (mut pop, mut seen, mut work, mut n) = (None, HashSet::new(), vec![va], 0);
        while !work.is_empty() && n < 6000 {
            let mut a = work.pop().unwrap();
            while !seen.contains(&a) && self.in_text(a) && n < 6000 {
                seen.insert(a);
                n += 1;
                let Some(i) = self.ins(a as I) else { break };
                if i.id == x::RET || i.id == x::RETF {
                    if pop.is_none() {
                        pop = Some(i.ops.first().map_or(0, |o| o.imm as I));
                    }
                    break;
                }
                if i.id == x::JMP {
                    if i.ops[0].typ == x::OP_IMM {
                        a = i.ops[0].imm;
                        continue;
                    }
                    break;
                }
                if i.id == x::INT3 {
                    break;
                }
                if i.group(x::GRP_JUMP) && !i.ops.is_empty() && i.ops[0].typ == x::OP_IMM {
                    work.push(i.ops[0].imm);
                }
                a += i.size;
            }
        }
        let mut usev = [false, false];
        let mut done: HashSet<&str> = HashSet::new();
        let mut a = va;
        for _ in 0..40 {
            let Some(i) = self.ins(a as I) else { break };
            if i.group(x::GRP_JUMP) || i.id == x::CALL || i.id == x::RET {
                break;
            }
            let mut rd: HashSet<Option<&str>> = i.rd.iter().map(|r| full32(r)).collect();
            let wr: HashSet<Option<&str>> = i.wr.iter().map(|r| full32(r)).collect();
            let plain_push = i.id == x::PUSH && i.ops[0].typ == x::OP_REG;
            if [x::XOR, x::SUB, x::SBB].contains(&i.id) && i.ops.len() == 2 && i.ops[0].typ == x::OP_REG
                && i.ops[1].typ == x::OP_REG && i.ops[0].reg == i.ops[1].reg {
                rd.clear();
            }
            for (k, r) in ["ecx", "edx"].iter().enumerate() {
                if rd.contains(&Some(*r)) && !done.contains(r) && !plain_push {
                    usev[k] = true;
                }
                if wr.contains(&Some(*r)) {
                    done.insert(r);
                }
            }
            a += i.size;
        }
        let r = (pop, usev[0], usev[1]);
        self.q.borrow_mut().insert(va, r);
        r
    }
}

// ---- values ---------------------------------------------------------------------------------------------------
#[derive(Clone, PartialEq, Eq, Debug)]
enum V {
    P(i64, Option<I>),
    D(i64, i64),
    Sp(Option<I>),
    Init(&'static str),
    C(I),
    G(I),
    X(BTreeSet<i64>),
}

#[derive(Clone, Debug)]
enum A {
    Seg,
    Abs(I),
    Sp(Option<I>),
    P(i64, Option<I>),
    D(i64, i64),
}

fn is_spd(v: &Option<V>) -> bool {
    matches!(v, Some(V::Sp(_) | V::P(..) | V::D(..)))
}

#[derive(Clone, Default)]
struct State {
    regs: BTreeMap<&'static str, V>,
    slots: BTreeMap<I, V>,
    esp: I,
    pend: I,
    esc: BTreeSet<I>,
    awr: BTreeSet<&'static str>,
    awo: BTreeSet<I>,
}

impl State {
    fn r(&self, k: &str) -> Option<V> {
        self.regs.get(k).cloned()
    }
    fn setr(&mut self, k: &'static str, v: Option<V>) {
        match v {
            Some(v) => { self.regs.insert(k, v); }
            None => { self.regs.remove(k); }
        }
    }
    fn s(&self, k: I) -> Option<V> {
        self.slots.get(&k).cloned()
    }
    fn sets(&mut self, k: I, v: Option<V>) {
        match v {
            Some(v) => { self.slots.insert(k, v); }
            None => { self.slots.remove(&k); }
        }
    }
}

type Passed = (i64, Option<i64>, i64, bool);
type DPassed = (i64, Option<i64>, String);
type Call = (i64, Option<i64>, String, &'static str);
type LocalArg = (i64, Option<i64>, String, I, i64);

#[derive(Default)]
pub struct Summary {
    va: i64,
    nreg: i64,
    nstack: i64,
    pop: Option<I>,
    conv: String,
    rd: BTreeMap<i64, BTreeSet<(Option<I>, u8)>>,
    wr: BTreeMap<i64, BTreeSet<(Option<I>, u8)>>,
    drd: BTreeMap<i64, BTreeSet<i64>>,
    dwr: BTreeMap<i64, BTreeSet<i64>>,
    passed: BTreeMap<i64, Vec<Passed>>,
    dpassed: BTreeMap<i64, Vec<DPassed>>,
    stored: BTreeMap<i64, Vec<(i64, String)>>,
    pub(crate) returned: BTreeSet<i64>,
    touched: BTreeSet<i64>,
    lost: BTreeMap<i64, BTreeSet<String>>,
    shared: BTreeMap<i64, BTreeSet<i64>>,
    pub(crate) grd: BTreeMap<I, BTreeSet<i64>>,
    gwr: BTreeMap<I, BTreeSet<i64>>,
    unk_rd: Vec<i64>,
    unk_wr: Vec<i64>,
    calls: Vec<Call>,
    localargs: Vec<LocalArg>,
    warn: Vec<String>,
    bad_stack: bool,
    pub(crate) returns: Option<bool>,
    states: BTreeMap<i64, State>,
    /// custom (/LTCG) register parameters, in order (ltcgstub), else None
    regs: Option<Vec<String>>,
    /// Func.direct of the summarised run: stack offsets accessed directly (ltcgstub reads s.func.direct)
    pub(crate) direct: BTreeSet<I>,
}

impl Summary {
    fn nparams(&self) -> i64 {
        self.nreg + self.nstack
    }
}

pub struct Analyzer<'e> {
    exe: &'e Exe,
    tu: Option<(i64, i64)>,
    depth: i64,
    pops: HashMap<i64, I>,
    pure: HashSet<i64>,
    done: HashMap<(i64, Option<String>, Option<i64>, Vec<String>), Rc<Summary>>,
    active: HashSet<i64>,
}

impl<'e> Analyzer<'e> {
    pub fn new(exe: &'e Exe, tu: Option<(i64, i64)>, depth: i64, pops: HashMap<i64, I>, pure: HashSet<i64>) -> Self {
        Analyzer { exe, tu, depth, pops, pure, done: HashMap::new(), active: HashSet::new() }
    }

    fn in_tu(&self, va: i64) -> bool {
        self.tu.is_some_and(|(lo, hi)| lo <= va && va < hi)
    }

    pub fn summarize(&mut self, va: i64, conv: Option<&str>, nparams: Option<i64>, level: i64) -> Option<Rc<Summary>> {
        self.summarize_regs(va, conv, nparams, level, None)
    }

    /// summarize(.., regs=): custom register parameters (ltcgstub)
    pub fn summarize_regs(&mut self, va: i64, conv: Option<&str>, nparams: Option<i64>, level: i64, regs: Option<&[String]>)
                          -> Option<Rc<Summary>> {
        let key = (va, conv.map(String::from), nparams, regs.map(|r| r.to_vec()).unwrap_or_default());
        if let Some(s) = self.done.get(&key) {
            return Some(s.clone());
        }
        if self.active.contains(&va) {
            return None;
        }
        self.active.insert(va);
        let conv: String = if self.exe.x64 {
            "x64".into()
        } else {
            match conv {
                Some(c) => c.into(),
                None => {
                    let (pop, ecx, edx) = self.exe.quick(va);
                    let p = pop.is_some_and(|p| p != 0);
                    (if ecx && edx { "fastcall" } else if ecx { "thiscall" } else if p { "stdcall" } else { "cdecl" }).into()
                }
            }
        };
        let mut f = Func::new(self, va, &conv, nparams, level, regs);
        f.run();
        f.run();
        let (mut s, guessed) = (std::mem::take(&mut f.s), std::mem::take(&mut f.guessed));
        s.direct = std::mem::take(&mut f.direct);
        if s.bad_stack && !guessed.is_empty() {
            let saved = self.pops.clone();
            let sites: Vec<i64> = guessed.iter().copied().collect();
            let mut trials = vec![sites.clone()];
            trials.extend(sites.iter().map(|&x| vec![x]));
            for trial in trials {
                self.pops = saved.clone();
                for &x in &trial {
                    self.pops.insert(x, 0);
                }
                let mut g = Func::new(self, va, &conv, nparams, level, regs);
                g.run();
                g.run();
                if !g.s.bad_stack {
                    g.s.direct = std::mem::take(&mut g.direct);
                    g.s.warn.push(format!("indirect call(s) at {} taken as caller-cleanup (cdecl): the callee-cleanup guess \
                                           left the stack unbalanced", trial.iter().map(|&x| hx(x as I)).collect::<Vec<_>>().join(", ")));
                    s = std::mem::take(&mut g.s);
                    break;
                }
            }
            self.pops = saved;
        }
        self.active.remove(&va);
        let s = Rc::new(s);
        self.done.insert(key, s.clone());
        Some(s)
    }
}

struct Func<'a, 'e> {
    an: &'a mut Analyzer<'e>,
    exe: &'e Exe,
    va: i64,
    conv: String,
    level: i64,
    x64: bool,
    cs: &'static [&'static str],
    gpr: &'static [&'static str],
    sp: &'static str,
    bp: &'static str,
    ax: &'static str,
    w: I,
    s: Summary,
    want_nstack: Option<i64>,
    direct: BTreeSet<I>,
    homes: BTreeSet<I>,
    guessed: BTreeSet<i64>,
    maxarg: I,
    tables: HashMap<Option<&'static str>, (i64, I)>,
    regs: Option<Vec<String>>,
}

impl<'a, 'e> Func<'a, 'e> {
    fn new(an: &'a mut Analyzer<'e>, va: i64, conv: &str, nparams: Option<i64>, level: i64, regs: Option<&[String]>) -> Self {
        let exe = an.exe;
        let x64 = exe.x64;
        let regs: Option<Vec<String>> = if x64 { None } else { regs.filter(|r| !r.is_empty()).map(|r| r.to_vec()) };
        let mut s = Summary { va, conv: conv.into(), ..Default::default() };
        s.nreg = match &regs { Some(r) => r.len() as i64, None => match conv { "thiscall" => 1, "fastcall" => 2, _ => 0 } };
        s.regs = regs.clone();
        Func {
            an, exe, va, conv: conv.into(), level, x64,
            cs: if x64 { &CALLEE_SAVED64 } else { &CALLEE_SAVED },
            gpr: if x64 { &GPR64 } else { &GPR },
            sp: if x64 { "rsp" } else { "esp" },
            bp: if x64 { "rbp" } else { "ebp" },
            ax: if x64 { "rax" } else { "eax" },
            w: if x64 { 8 } else { 4 },
            s, want_nstack: nparams, direct: BTreeSet::new(), homes: BTreeSet::new(), guessed: BTreeSet::new(), maxarg: 0,
            tables: HashMap::new(),
            regs,
        }
    }

    fn full(&self, n: &str) -> Option<&'static str> {
        if self.x64 { full64(n) } else { full32(n) }
    }

    fn reg(&self, st: &State, name: &str) -> Option<V> {
        let f = self.full(name)?;
        if f == self.sp {
            return Some(V::Sp(Some(st.esp)));
        }
        st.r(f)
    }

    fn setreg(&mut self, st: &mut State, name: &str, v: Option<V>) {
        let Some(f) = self.full(name) else { return };
        if f == self.sp {
            if let Some(V::Sp(Some(o))) = v {
                st.esp = o;
            } else {
                self.warn(&format!("{} set to an untracked value", self.sp), None);
            }
            return;
        }
        st.setr(f, if name == f { v } else { None });
    }

    fn warn(&mut self, text: &str, site: Option<i64>) {
        let t = match site { Some(s) if s != 0 => format!("{}: {}", hx(s as I), text), _ => text.to_string() };
        if !self.s.warn.contains(&t) {
            self.s.warn.push(t);
        }
    }

    fn lose(&mut self, v: &Option<V>, site: i64, why: &str) {
        match v {
            Some(V::P(k, _)) => { self.s.lost.entry(*k).or_default().insert(format!("{} {}", hx(site as I), why)); }
            Some(V::X(ks)) => {
                for k in ks {
                    self.s.lost.entry(*k).or_default().insert(format!("{} merged with another value, used here", hx(site as I)));
                }
            }
            _ => {}
        }
    }

    fn xuse(&mut self, v: &Option<V>, site: i64) {
        if let Some(V::X(_)) = v {
            self.lose(v, site, "");
        }
    }

    fn addr(&mut self, st: &State, ins: &Ins, op: &Op) -> Option<A> {
        if op.segment == x::REG_FS || op.segment == x::REG_GS {
            return Some(A::Seg);
        }
        let disp = op.disp as I;
        if self.x64 {
            if op.base == x::REG_RIP {
                return Some(A::Abs((ins.address as I + ins.size as I + disp) & M64));
            }
            if op.base == 0 && op.index == 0 {
                return Some(A::Abs(disp & M64));
            }
            let bv = if op.base != 0 { self.reg(st, &op.base_n) } else { None };
            self.xuse(&bv, ins.address);
            if op.index != 0 {
                let xv = self.reg(st, &op.index_n);
                self.xuse(&xv, ins.address);
            }
            if let Some(V::G(g)) = bv {
                return Some(A::Abs((g + disp) & M64));
            }
        }
        if op.base == 0 && op.index == 0 {
            return Some(A::Abs(disp & M32));
        }
        let bv = if op.base != 0 { self.reg(st, &op.base_n) } else { None };
        let xv = if op.index != 0 { self.reg(st, &op.index_n) } else { None };
        if op.base != 0 && is_spd(&bv) {
            if op.index != 0 {
                self.lose(&xv, ins.address, "used as an index");
            }
            return Some(match bv.unwrap() {
                V::Sp(o) => A::Sp(if op.index == 0 { o.map(|o| o + disp) } else { None }),
                V::P(k, o) => A::P(k, if op.index == 0 { o.map(|o| o + disp) } else { None }),
                V::D(k, d) => A::D(k, d),
                _ => unreachable!(),
            });
        }
        if op.index != 0 && op.scale == 1 && is_spd(&xv) {
            return Some(match xv.unwrap() {
                V::P(k, _) => A::P(k, None),
                V::Sp(_) => A::Sp(None),
                V::D(k, d) => A::D(k, d),
                _ => unreachable!(),
            });
        }
        if op.index != 0 {
            self.lose(&xv, ins.address, "scaled");
        }
        if self.exe.in_image(disp & M32) {
            return Some(A::Abs(disp & M32));
        }
        None
    }

    fn load(&mut self, st: &State, a: Option<A>, size: u8, site: i64) -> Option<V> {
        let w = self.w;
        let Some(a) = a else {
            self.s.unk_rd.push(site);
            return None;
        };
        match a {
            A::Sp(o) => {
                let o = o?;
                self.direct.insert(o);
                if o >= (if self.x64 { 8 + HOME64 } else { 4 }) {
                    self.maxarg = self.maxarg.max(o);
                }
                let v = if size as I == w { st.s(o) } else { None };
                if let Some(V::P(k, _)) = v {
                    self.s.touched.insert(k);
                    self.homes.insert(o);
                }
                v
            }
            A::P(k, off) => {
                self.s.rd.entry(k).or_default().insert((off, size));
                self.s.touched.insert(k);
                if size as I == w { Some(V::D(k, 1)) } else { None }
            }
            A::D(k, d) => {
                self.s.drd.entry(k).or_default().insert(site);
                if size as I == w { Some(V::D(k, (d + 1).min(MAXDEEP))) } else { None }
            }
            A::Abs(g) => {
                self.s.grd.entry(g).or_default().insert(site);
                None
            }
            A::Seg => None,
        }
    }

    fn escape(&mut self, st: &mut State, v: &Option<V>, site: i64, wh: &str) {
        if v.is_none() {
            return;
        }
        self.xuse(v, site);
        match v {
            Some(V::P(k, _)) => self.s.stored.entry(*k).or_default().push((site, wh.to_string())),
            Some(V::D(k, _)) => self.s.dpassed.entry(*k).or_default().push((site, None, format!("stored to {}", wh))),
            Some(V::Sp(Some(o))) => { st.esc.insert(*o); }
            _ => {}
        }
    }

    fn store(&mut self, st: &mut State, a: Option<A>, v: Option<V>, size: u8, site: i64) {
        let Some(a) = a else {
            self.s.unk_wr.push(site);
            self.escape(st, &v, site, "memory of unknown origin");
            return;
        };
        match a {
            A::Sp(None) => {
                let ks: Vec<I> = st.slots.iter().filter(|(o, w)| **o < 0 && !matches!(w, V::Init(_))).map(|(o, _)| *o).collect();
                for o in ks {
                    let old = st.s(o);
                    self.lose(&old, site, "local overwritten by an indexed store");
                    st.slots.remove(&o);
                }
            }
            A::Sp(Some(o)) => {
                self.direct.insert(o);
                let w = self.w;
                for k in (o - w + 1)..(o + w) {
                    if k != o && st.slots.contains_key(&k) && k > o - w && k < o + size as I {
                        st.slots.remove(&k);
                    }
                }
                if self.x64 {
                    st.awo.insert(o - st.esp);
                }
                if size as I == w {
                    st.sets(o, v);
                } else {
                    st.slots.remove(&o);
                }
            }
            A::P(k, off) => {
                self.s.wr.entry(k).or_default().insert((off, size));
                self.s.touched.insert(k);
                self.escape(st, &v, site, &format!("*param{}", k));
            }
            A::D(k, _) => {
                self.s.dwr.entry(k).or_default().insert(site);
                self.escape(st, &v, site, &format!("memory reached through param{}", k));
            }
            A::Abs(g) => {
                self.s.gwr.entry(g).or_default().insert(site);
                self.escape(st, &v, site, &format!("global {}", hx(g)));
            }
            A::Seg => {}
        }
    }

    // ---- one instruction ----------------------------------------------------------------------------------------
    fn opval(&mut self, st: &State, ins: &Ins, op: &Op, site: i64) -> Option<V> {
        match op.typ {
            x::OP_REG => {
                let v = self.reg(st, &op.reg_n);
                if let Some(V::P(k, _)) = v {
                    self.s.touched.insert(k);
                }
                if self.full(&op.reg_n) == Some(op.reg_n.as_str()) { v } else { None }
            }
            x::OP_MEM => {
                let a = self.addr(st, ins, op);
                self.load(st, a, op.size, site)
            }
            x::OP_IMM if op.size == 4 => Some(V::C(op.imm as I & M32)),
            x::OP_IMM if op.size == 8 && self.x64 => Some(V::C(op.imm as u64 as I)),
            _ => None,
        }
    }

    fn step(&mut self, ins: &Ins, st: &mut State) -> Vec<i64> {
        if !self.x64 {
            return self.step1(ins, st);
        }
        let ops = &ins.ops;
        if (ins.id == x::MOV || ins.id == x::MOVSXD) && ops.len() == 2 && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_MEM
            && ops[1].size == 4 && ops[1].index != 0 && ops[1].scale == 4 {
            let bv = if ops[1].base != 0 { self.reg(st, &ops[1].base_n) } else { None };
            if bv == Some(V::G(self.exe.base as I)) {
                self.tables.insert(self.full(&ops[0].reg_n), (ins.address, self.exe.base as I + ops[1].disp as I));
            }
        }
        if [x::CALL, x::JMP, x::RET].contains(&ins.id) {
            return self.step1(ins, st);
        }
        let out = self.step1(ins, st);
        for r in &ins.wr {
            if let Some(f) = self.full(r) {
                if ARGREGS64.contains(&f) {
                    st.awr.insert(f);
                }
            }
        }
        out
    }

    fn step1(&mut self, ins: &Ins, st: &mut State) -> Vec<i64> {
        let (site, ops, nxt, i) = (ins.address, &ins.ops, ins.address + ins.size, ins.id);
        let w = self.w;
        if i == x::PUSH {
            let v = self.opval(st, ins, &ops[0], site);
            st.esp -= w;
            let cs = matches!(&v, Some(V::Init(r)) if self.cs.contains(r));
            st.sets(st.esp, v);
            st.pend = if cs { 0 } else { st.pend + 1 };
            return vec![nxt];
        }
        if i == x::POP {
            let v = st.slots.remove(&st.esp);
            st.esp += w;
            st.pend = (st.pend - 1).max(0);
            if ops[0].typ == x::OP_REG {
                self.setreg(st, &ops[0].reg_n, v);
            } else {
                let a = self.addr(st, ins, &ops[0]);
                self.store(st, a, v, w as u8, site);
            }
            return vec![nxt];
        }
        if i == x::MOV || i == x::MOVZX || i == x::MOVSX {
            if self.x64 && i == x::MOV && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_IMM && (ops[0].size == 4 || ops[0].size == 8) {
                if let Some(f) = self.full(&ops[0].reg_n).filter(|f| *f != self.sp) {
                    st.setr(f, Some(V::C(ops[1].imm as I & (((1 as I) << (8 * ops[0].size as u32)) - 1))));
                    return vec![nxt];
                }
            }
            let mut v = self.opval(st, ins, &ops[1], site);
            if i != x::MOV || ops[1].size as I != w {
                if !(self.x64 && ops[1].typ == x::OP_REG && ops[1].size < 8) {
                    let lv = if ops[1].typ == x::OP_REG { self.reg(st, &ops[1].reg_n) } else { None };
                    self.lose(&lv, site, "narrowed");
                }
                v = None;
            }
            if ops[0].typ == x::OP_REG {
                self.setreg(st, &ops[0].reg_n, v);
            } else {
                let a = self.addr(st, ins, &ops[0]);
                self.store(st, a, v, ops[0].size, site);
            }
            return vec![nxt];
        }
        if i == x::LEA {
            let a = self.addr(st, ins, &ops[1]);
            let mut v = match &a {
                Some(A::Sp(o)) => Some(V::Sp(*o)),
                Some(A::P(k, o)) => Some(V::P(*k, *o)),
                Some(A::D(k, d)) => Some(V::D(*k, *d)),
                _ => None,
            };
            if self.x64 && ops[1].base == x::REG_RIP && ops[0].size == 8 {
                if let Some(A::Abs(g)) = a {
                    v = Some(V::G(g));
                }
            }
            for (r, n) in [(ops[1].base, &ops[1].base_n), (ops[1].index, &ops[1].index_n)] {
                if r != 0 {
                    if let Some(V::P(k, _)) = self.reg(st, n) {
                        self.s.touched.insert(k);
                    }
                }
            }
            self.setreg(st, &ops[0].reg_n, v);
            return vec![nxt];
        }
        if (i == x::ADD || i == x::SUB) && ops[0].typ == x::OP_REG && self.full(&ops[0].reg_n) == Some(ops[0].reg_n.as_str()) {
            let name = self.full(&ops[0].reg_n).unwrap();
            let mut d = self.reg(st, name);
            self.xuse(&d, site);
            let mut kc = None;
            if self.x64 && name == self.sp && ops[1].typ == x::OP_REG {
                if let Some(V::C(c)) = self.full(&ops[1].reg_n).and_then(|f| st.r(f)) {
                    kc = Some(c);
                }
            }
            if ops[1].typ == x::OP_IMM || kc.is_some() {
                let k = kc.unwrap_or(ops[1].imm as I);
                let k = if i == x::ADD { k } else { -k };
                if name == self.sp {
                    st.esp += k;
                    st.pend = if k > 0 { (st.pend - k.div_euclid(4)).max(0) } else { 0 };
                    let esp = st.esp;
                    st.slots.retain(|o, _| *o >= esp);
                    return vec![nxt];
                }
                d = match d {
                    Some(V::Sp(o)) => Some(V::Sp(o.map(|o| o + k))),
                    Some(V::P(p, o)) => Some(V::P(p, o.map(|o| o + k))),
                    Some(V::D(..)) => d,
                    _ => None,
                };
                st.setr(name, d);
                return vec![nxt];
            }
            let v = self.opval(st, ins, &ops[1], site);
            if name == self.sp {
                self.warn(&format!("{} changed by a variable amount (alloca?)", self.sp), Some(site));
                self.s.bad_stack = true;
                return vec![nxt];
            }
            if is_spd(&d) {
                let same = match (&v, &d) {
                    (Some(V::Sp(a)), Some(V::Sp(b))) => a == b,
                    (Some(V::P(a, _)), Some(V::P(b, _))) => a == b,
                    (Some(V::D(a, _)), Some(V::D(b, _))) => a == b,
                    _ => false,
                };
                if same {
                    d = None;
                } else {
                    self.lose(&v, site, "added to another pointer");
                    d = match d {
                        Some(V::Sp(_)) => Some(V::Sp(None)),
                        Some(V::P(p, _)) => Some(V::P(p, None)),
                        other => other,
                    };
                }
            } else if i == x::ADD && is_spd(&v) {
                d = match v {
                    Some(V::Sp(_)) => Some(V::Sp(None)),
                    Some(V::P(p, _)) => Some(V::P(p, None)),
                    other => other,
                };
            } else {
                self.lose(&v, site, "subtracted");
                d = None;
            }
            st.setr(name, d);
            return vec![nxt];
        }
        if (i == x::INC || i == x::DEC) && ops[0].typ == x::OP_REG && self.gpr.contains(&ops[0].reg_n.as_str()) {
            let name = *self.gpr.iter().find(|g| **g == ops[0].reg_n).unwrap();
            let k: I = if i == x::INC { 1 } else { -1 };
            let d = st.r(name);
            self.xuse(&d, site);
            let d = match d {
                Some(V::Sp(o)) => Some(V::Sp(o.map(|o| o + k))),
                Some(V::P(p, o)) => Some(V::P(p, o.map(|o| o + k))),
                Some(V::D(..)) => d,
                _ => None,
            };
            st.setr(name, d);
            return vec![nxt];
        }
        if i == x::XCHG && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_REG {
            let (a, b) = (&ops[0].reg_n, &ops[1].reg_n);
            let (va, vb) = (self.reg(st, a), self.reg(st, b));
            self.setreg(st, a, vb);
            self.setreg(st, b, va);
            return vec![nxt];
        }
        if i == x::LEAVE {
            let Some(V::Sp(Some(b))) = st.r(self.bp) else {
                self.warn(&format!("leave with an untracked {}", self.bp), Some(site));
                self.s.bad_stack = true;
                return vec![nxt];
            };
            st.esp = b;
            let v = st.slots.remove(&st.esp);
            st.setr(self.bp, v);
            st.esp += w;
            return vec![nxt];
        }
        if i == x::CALL {
            self.call(ins, st, false);
            return vec![nxt];
        }
        if i == x::RET || i == x::RETF {
            self.ret(ins, st);
            return vec![];
        }
        if i == x::JMP {
            if ops[0].typ == x::OP_IMM {
                let t = ops[0].imm;
                if st.esp == 0 && t != self.va && (t < self.va || self.exe.read(t as I - 1, 1) == b"\xcc")
                    && self.cs.iter().all(|r| st.r(r) == Some(V::Init(r))) {
                    self.call(ins, st, true);
                    return vec![];
                }
                return vec![t];
            }
            let tbl = if self.x64 { self.switch64(ins) } else { self.switch(ins) };
            if let Some(t) = tbl {
                return t;
            }
            if ops[0].typ == x::OP_MEM {
                let a = self.addr(st, ins, &ops[0]);
                self.load(st, a, w as u8, site);
            }
            self.call(ins, st, true);
            return vec![];
        }
        if ins.group(x::GRP_JUMP) {
            return match ins.op_imm(0) { Some(t) => vec![nxt, t], None => vec![nxt] };
        }
        if [x::INT3, x::HLT, x::UD2].contains(&i) {
            return vec![];
        }
        if i == x::AND && ops[0].typ == x::OP_REG && ops[0].reg_n == self.sp {
            self.warn(&format!("stack realigned (and {}): local offsets after it are approximate", self.sp), Some(site));
            return vec![nxt];
        }
        // generic: memory operands by access, then every written register becomes unknown
        let cmov = ins.group(x::GRP_CMOV);
        let mut srcv: Vec<Option<V>> = vec![];
        for op in ops {
            if op.typ == x::OP_MEM {
                let a = self.addr(st, ins, op);
                if x::FP_STORES.contains(&i) {
                    self.store(st, a, None, op.size, site);
                    continue;
                }
                if op.access == 0 {
                    let v = self.load(st, a, op.size, site);
                    srcv.push(v);
                    continue;
                }
                if op.access & x::AC_READ != 0 {
                    let v = self.load(st, a.clone(), op.size, site);
                    srcv.push(v);
                }
                if op.access & x::AC_WRITE != 0 {
                    self.store(st, a, None, op.size, site);
                }
            } else if op.typ == x::OP_REG {
                let v = self.reg(st, &op.reg_n);
                if let Some(V::P(k, _)) = v {
                    self.s.touched.insert(k);
                }
                if op.access & x::AC_READ != 0 && !(self.x64 && op.size < 8) {
                    srcv.push(v);
                }
            }
        }
        let compare = i == x::CMP || i == x::TEST;
        for r in &ins.wr {
            let Some(name) = self.full(r) else { continue };
            if !self.gpr.contains(&name) {
                continue;
            }
            let old = st.r(name);
            if cmov && !srcv.is_empty() && *srcv.last().unwrap() == old {
                continue;
            }
            if matches!(old, Some(V::P(..) | V::D(..))) && x::STRING.contains(&i) {
                let n = match old { Some(V::P(k, _)) => Some(V::P(k, None)), o => o };
                st.setr(name, n);
                continue;
            }
            st.setr(name, None);
        }
        if !compare && !cmov {
            for v in &srcv {
                self.xuse(v, site);
                if let Some(V::P(k, _)) = v {
                    let held = self.gpr.iter().any(|r| matches!(st.regs.get(r), Some(V::P(j, _)) if j == k))
                        || st.slots.values().any(|w| matches!(w, V::P(j, _) if j == k));
                    if !held {
                        self.lose(v, site, &format!("used by `{}`", ins.mnemonic));
                    }
                }
            }
        }
        vec![nxt]
    }

    fn switch(&self, ins: &Ins) -> Option<Vec<i64>> {
        let op = &ins.ops[0];
        if op.typ != x::OP_MEM || op.index == 0 || op.scale != 4 || op.base != 0 {
            return None;
        }
        let tbl = op.disp as I & M32;
        if !self.exe.in_image(tbl) {
            return None;
        }
        let mut out: Vec<i64> = vec![];
        for k in 0..1024 {
            let Some(t) = self.exe.u32(tbl + 4 * k) else { break };
            if !self.exe.in_text(t as i64) || !(self.va as I <= t && t < self.va as I + 0x8000) {
                break;
            }
            if k != 0 && out.contains(&((tbl + 4 * k) as i64)) {
                break;
            }
            out.push(t as i64);
        }
        if out.is_empty() { None } else { Some(out.into_iter().collect::<BTreeSet<_>>().into_iter().collect()) }
    }

    fn switch64(&self, ins: &Ins) -> Option<Vec<i64>> {
        let op = &ins.ops[0];
        if op.typ != x::OP_REG {
            return None;
        }
        let t = *self.tables.get(&self.full(&op.reg_n))?;
        if !(0 < ins.address - t.0 && ins.address - t.0 < 32) {
            return None;
        }
        let mut out: Vec<i64> = vec![];
        for k in 0..1024 {
            let Some(r) = self.exe.u32(t.1 + 4 * k) else { break };
            let a = self.exe.base as I + r;
            if !self.exe.in_text(a as i64) || !(self.va as I <= a && a < self.va as I + 0x8000) {
                break;
            }
            out.push(a as i64);
        }
        if out.is_empty() { None } else { Some(out.into_iter().collect::<BTreeSet<_>>().into_iter().collect()) }
    }

    fn ret(&mut self, ins: &Ins, st: &State) {
        let pop = ins.ops.first().map_or(0, |o| o.imm as I);
        if self.s.pop.is_none() {
            self.s.pop = Some(pop);
        }
        if st.esp != 0 {
            self.warn(&format!("{} is entry{} at this ret: stack tracking failed (an indirect call's cleanup was guessed \
                                wrong? use --pop VA=BYTES)", self.sp, sgn(st.esp)), Some(ins.address));
            self.s.bad_stack = true;
        }
        let v = st.r(self.ax);
        self.xuse(&v, ins.address);
        match v {
            Some(V::P(k, _)) => { self.s.returned.insert(k); }
            Some(V::D(k, _)) => self.s.dpassed.entry(k).or_default().push((ins.address, None, "returned".into())),
            _ => {}
        }
    }

    fn call(&mut self, ins: &Ins, st: &mut State, tail: bool) {
        if self.x64 {
            return self.call64(ins, st, tail);
        }
        let (site, op) = (ins.address, &ins.ops[0]);
        let target = if op.typ == x::OP_IMM { Some(op.imm) } else { None };
        let mut text = match target { Some(t) => hx(t as I), None => ins.op_str.replace("dword ptr ", "") };
        if op.typ == x::OP_MEM && op.base == 0 && op.index == 0 {
            if let Some(n) = self.exe.imports.get(&((op.disp as I & M32) as i64)) {
                text = n.clone();
            }
        }
        let base = st.esp + if tail { 4 } else { 0 };
        if let Some(t) = target {
            if self.exe.read(t as I, 6) == b"\x51\x3d\x00\x10\x00\x00" {
                match st.r("eax") {
                    Some(V::C(c)) => st.esp -= c,
                    _ => {
                        self.warn("alloca of a variable size: stack tracking stops being exact", Some(site));
                        self.s.bad_stack = true;
                    }
                }
                st.setr("eax", None);
                st.pend = 0;
                return;
            }
            if self.exe.is_cookie_check(t as I) || self.an.pure.contains(&t) {
                self.s.calls.push((site, target, text, "pure"));
                for r in ["eax", "ecx", "edx"] {
                    st.setr(r, None);
                }
                return;
            }
        }
        let mut ecx_in: bool;
        let mut edx_in = false;
        let peek = self.exe.ins((site + ins.size) as I);
        let mut addesp = None;
        if let Some(p) = &peek {
            if p.id == x::ADD && p.ops[0].typ == x::OP_REG && p.ops[0].reg_n == "esp" && p.ops[1].typ == x::OP_IMM {
                addesp = Some(p.ops[1].imm as I);
            }
        }
        let n: I;
        let mut pop: I = 0;
        if tail {
            if let Some(t) = target {
                let q = self.exe.quick(t);
                ecx_in = q.1;
                edx_in = q.2;
                if q.0.is_some_and(|p| p != 0) {
                    n = q.0.unwrap().div_euclid(4);
                } else {
                    let sub = if self.level <= self.an.depth + 1 { self.an.summarize(t, None, None, self.level + 1) } else { None };
                    n = sub.as_ref().map_or(0, |s| s.nstack as I);
                    if sub.is_none() {
                        self.warn(&format!("tail jump to {} not followed: its arguments were not checked", hx(t as I)), Some(site));
                    }
                }
                if self.s.pop.is_none() {
                    self.s.pop = Some(q.0.unwrap_or(0));
                }
                self.maxarg = self.maxarg.max(4 * n);
            } else {
                ecx_in = true;
                n = 24;
            }
        } else if let Some(t) = target {
            let q = self.exe.quick(t);
            ecx_in = q.1;
            edx_in = q.2;
            n = if q.0.is_some_and(|p| p != 0) { q.0.unwrap().div_euclid(4) } else { st.pend };
            pop = q.0.unwrap_or(0);
            if q.0.is_none() {
                if let Some(p) = self.an.pops.get(&site) {
                    pop = *p;
                } else if addesp.is_none() {
                    pop = 4 * n;
                    self.guessed.insert(site);
                }
            }
        } else {
            ecx_in = true;
            if op.typ == x::OP_MEM && op.base == 0 && op.index == 0 {
                if let Some(imp) = self.exe.imports.get(&((op.disp as I & M32) as i64)) {
                    if !imp.rsplit_once('!').map_or(imp.as_str(), |x| x.1).starts_with('?') {
                        ecx_in = false;
                    }
                }
            }
            n = st.pend;
            if let Some(p) = self.an.pops.get(&site) {
                pop = *p;
            } else if addesp.is_some() {
                pop = 0;
            } else {
                pop = 4 * n;
                self.guessed.insert(site);
            }
        }
        let mut argl: Vec<(String, i64, Option<V>)> = vec![];
        if ecx_in {
            argl.push(("ecx".into(), 0, st.r("ecx")));
        }
        if ecx_in && edx_in {
            argl.push(("edx".into(), 1, st.r("edx")));
        }
        for k in 0..n.max(0) {
            argl.push(("stack".into(), k as i64, st.s(base + 4 * k)));
        }
        let nreg = ecx_in as i64 + (ecx_in && edx_in) as i64;
        let mut inner = None;
        let mut kind = "unknown";
        if target == Some(self.va) {
            kind = "self";
        } else if let Some(t) = target.filter(|t| self.an.in_tu(*t) && self.level < self.an.depth) {
            inner = self.an.summarize(t, None, None, self.level + 1);
            kind = if inner.is_some() { "tu" } else { "self" };
        }
        self.s.calls.push((site, target, text.clone(), kind));
        for (wh, k, v) in argl {
            let pos = if wh != "stack" { k } else { nreg + k };
            let weak = wh == "ecx" && target.is_none();
            let Some(v) = v else { continue };
            self.arg(st, &v, site, target, if wh != "stack" { wh } else { format!("arg{}", k) }, pos, weak, &inner, kind);
        }
        self.inner_effects(&inner, site, target, &text);
        self.clobber_escaped(st, site, target, kind);
        for r in ["eax", "ecx", "edx"] {
            st.setr(r, None);
        }
        if !tail {
            st.esp += pop;
            st.pend = (st.pend - pop.div_euclid(4)).max(0);
            let esp = st.esp;
            st.slots.retain(|o, _| *o >= esp);
        } else if st.esp != 0 {
            self.warn(&format!("tail jump with esp at entry{}", sgn(st.esp)), Some(site));
            self.s.bad_stack = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn arg(&mut self, st: &mut State, v: &V, site: i64, target: Option<i64>, wh: String, pos: i64, weak: bool,
           inner: &Option<Rc<Summary>>, kind: &str) {
        match v {
            V::Sp(Some(o)) => {
                self.s.localargs.push((site, target, wh, *o, pos));
                st.esc.insert(*o);
            }
            V::P(k, _) => {
                self.s.touched.insert(*k);
                if let Some(inn) = inner {
                    self.merge_inner(inn, pos, *k, 0, site, target);
                } else if kind != "self" {
                    self.s.passed.entry(*k).or_default().push((site, target, pos, weak));
                }
            }
            V::D(k, d) => {
                if let Some(inn) = inner {
                    self.merge_inner(inn, pos, *k, *d, site, target);
                } else if kind != "self" {
                    self.s.dpassed.entry(*k).or_default().push((site, target, "passed".into()));
                }
            }
            _ => {}
        }
    }

    fn call64(&mut self, ins: &Ins, st: &mut State, tail: bool) {
        let (site, op) = (ins.address, &ins.ops[0]);
        let target = if op.typ == x::OP_IMM { Some(op.imm) } else { None };
        let mut text = match target { Some(t) => hx(t as I), None => ins.op_str.replace("qword ptr ", "") };
        if op.typ == x::OP_MEM {
            let a = self.addr(st, ins, op);
            if let Some(A::Abs(g)) = a {
                if op.base == x::REG_RIP || (op.base == 0 && op.index == 0) {
                    text = self.exe.imports.get(&(g as i64)).cloned().unwrap_or_else(|| format!("[{}]", hx(g)));
                }
            }
        }
        if let Some(t) = target {
            if self.exe.is_chkstk64(t as I) {
                st.setr("r10", None);
                st.setr("r11", None);
                return;
            }
            if self.exe.is_cookie_check(t as I) || self.an.pure.contains(&t) {
                self.s.calls.push((site, target, text, "pure"));
                for r in CALLER_SAVED64 {
                    st.setr(r, None);
                }
                st.awr.clear();
                st.awo.clear();
                return;
            }
        }
        let q = target.map(|t| self.exe.quick64(t, 0));
        let reliable = q.as_ref().is_some_and(|q| q.2);
        let (nreg, mut nstk): (i64, I);
        if reliable {
            let q = q.as_ref().unwrap();
            nreg = q.0.iter().max().map_or(0, |m| m + 1);
            nstk = q.1;
        } else {
            nreg = 4;
            nstk = 0;
            loop {
                let off = (if tail { 8 } else { 0 }) + HOME64 + 8 * nstk;
                let c1 = st.awo.contains(&off);
                let c2 = tail && matches!(st.slots.get(&(8 + HOME64 + 8 * nstk)), Some(V::P(..)));
                if !(c1 || c2) {
                    break;
                }
                nstk += 1;
                if nstk > 24 {
                    break;
                }
            }
        }
        if tail && target.is_none() && !reliable {
            nstk = 24;
        }
        if tail && self.s.pop.is_none() {
            self.s.pop = Some(0);
        }
        let base = st.esp + if tail { 8 } else { 0 } + HOME64;
        let mut argl: Vec<(String, i64, Option<V>)> = vec![];
        for k in 0..(nreg.min(4)) {
            argl.push((ARGREGS64[k as usize].into(), k, st.r(ARGREGS64[k as usize])));
        }
        for k in 0..nstk.max(0) {
            argl.push(("stack".into(), k as i64, st.s(base + 8 * k)));
        }
        let mut inner = None;
        let mut kind = "unknown";
        if target == Some(self.va) {
            kind = "self";
        } else if let Some(t) = target.filter(|t| self.an.in_tu(*t) && self.level < self.an.depth) {
            inner = self.an.summarize(t, None, None, self.level + 1);
            kind = if inner.is_some() { "tu" } else { "self" };
        }
        self.s.calls.push((site, target, text.clone(), kind));
        for (wh, k, v) in argl {
            let pos = if wh != "stack" { k } else { 4 + k };
            let weak = wh != "stack" && !reliable && !st.awr.contains(wh.as_str());
            if v.is_none() {
                continue;
            }
            self.xuse(&v, site);
            let v = v.unwrap();
            self.arg(st, &v, site, target, if wh != "stack" { wh } else { format!("arg{}", 4 + k) }, pos, weak, &inner, kind);
        }
        self.inner_effects(&inner, site, target, &text);
        self.clobber_escaped(st, site, target, kind);
        for r in CALLER_SAVED64 {
            st.setr(r, None);
        }
        st.awr.clear();
        st.awo.clear();
        if !tail {
            let (lo, hi) = (st.esp, base + 8 * nstk.max(0));
            st.slots.retain(|o, _| !(lo <= *o && *o < hi));
        } else if st.esp != 0 {
            self.warn(&format!("tail jump with rsp at entry{}", sgn(st.esp)), Some(site));
            self.s.bad_stack = true;
        }
    }

    fn inner_effects(&mut self, inner: &Option<Rc<Summary>>, site: i64, target: Option<i64>, text: &str) {
        let Some(inner) = inner else { return };
        let t = target.unwrap();
        for a in inner.grd.keys() {
            self.s.grd.entry(*a).or_default().insert(site);
        }
        for a in inner.gwr.keys() {
            self.s.gwr.entry(*a).or_default().insert(site);
        }
        if !inner.unk_rd.is_empty() {
            self.s.unk_rd.push(site);
        }
        if !inner.unk_wr.is_empty() {
            self.s.unk_wr.push(site);
        }
        for c in &inner.calls {
            if c.3 == "unknown" {
                self.s.calls.push((site, c.1, format!("{} (via {})", c.2, hx(t as I)), "unknown"));
            }
        }
        if inner.bad_stack {
            self.warn(&format!("callee {} could not be analysed reliably", hx(t as I)), Some(site));
            self.s.calls.push((site, target, format!("{} (unreliable)", text), "unknown"));
        }
    }

    fn clobber_escaped(&mut self, st: &mut State, site: i64, target: Option<i64>, kind: &str) {
        if st.esc.is_empty() {
            return;
        }
        let mut bounds = self.direct.clone();
        bounds.insert(0);
        for a in st.esc.clone() {
            let hi = bounds.range(a + 1..).next().copied().unwrap_or(a + self.w);
            let ks: Vec<I> = st.slots.range(a..hi).map(|(o, _)| *o).collect();
            for o in ks {
                let v = st.s(o);
                match &v {
                    Some(V::P(k, _)) => {
                        if self.homes.contains(&o) {
                            self.s.shared.entry(*k).or_default().insert(site);
                        } else if kind == "unknown" {
                            self.s.passed.entry(*k).or_default().push((site, target, -1, false));
                        }
                        self.lose(&v, site, "kept in a local whose address a callee has");
                    }
                    Some(V::D(k, _)) if kind == "unknown" => {
                        self.s.dpassed.entry(*k).or_default().push((site, target, "inside a local object".into()));
                    }
                    _ => self.xuse(&v, site),
                }
                if !matches!(v, Some(V::Init(_))) {
                    st.slots.remove(&o);
                }
            }
        }
    }

    fn merge_inner(&mut self, inner: &Summary, pos: i64, i: i64, deep: i64, site: i64, target: Option<i64>) {
        let t = target.unwrap();
        let s = &mut self.s;
        let has = |m: &BTreeMap<i64, BTreeSet<i64>>| m.get(&pos).is_some_and(|x| !x.is_empty());
        if deep == 0 {
            if inner.rd.get(&pos).is_some_and(|x| !x.is_empty()) {
                s.rd.entry(i).or_default().insert((None, 0));
            }
            if inner.wr.get(&pos).is_some_and(|x| !x.is_empty()) {
                s.wr.entry(i).or_default().insert((None, 0));
            }
            if has(&inner.drd) || inner.dpassed.get(&pos).is_some_and(|l| l.iter().any(|x| x.2.starts_with("passed") || x.2.starts_with("inside"))) {
                s.drd.entry(i).or_default().insert(site);
            }
            if has(&inner.dwr) {
                s.dwr.entry(i).or_default().insert(site);
            }
            for x in inner.passed.get(&pos).into_iter().flatten() {
                s.passed.entry(i).or_default().push((site, x.1, x.2, x.3));
            }
            for x in inner.stored.get(&pos).into_iter().flatten() {
                s.stored.entry(i).or_default().push((site, format!("{} (in {})", x.1, hx(t as I))));
            }
            if inner.lost.contains_key(&pos) {
                s.lost.entry(i).or_default().insert(format!("{} lost inside {}", hx(site as I), hx(t as I)));
            }
        } else {
            if inner.rd.get(&pos).is_some_and(|x| !x.is_empty()) || has(&inner.drd) {
                s.drd.entry(i).or_default().insert(site);
            }
            if inner.wr.get(&pos).is_some_and(|x| !x.is_empty()) || has(&inner.dwr) {
                s.dwr.entry(i).or_default().insert(site);
            }
            if inner.passed.get(&pos).is_some_and(|x| !x.is_empty()) || inner.stored.get(&pos).is_some_and(|x| !x.is_empty())
                || inner.dpassed.get(&pos).is_some_and(|x| !x.is_empty()) {
                s.dpassed.entry(i).or_default().push((site, target, "passed on".into()));
            }
        }
    }

    fn prologue_end(&self) -> i64 {
        let (mut a, mut end) = (self.va, self.va);
        if self.x64 {
            return end;
        }
        for _ in 0..24 {
            let Some(i) = self.exe.ins(a as I) else { break };
            let ops = &i.ops;
            let nx = self.exe.ins((a + i.size) as I);
            let fs_mem = |i: &Ins| i.ops.iter().any(|o| o.typ == x::OP_MEM && o.segment == x::REG_FS);
            let mut setup = false;
            if i.id == x::PUSH {
                if ops[0].typ == x::OP_REG {
                    setup = true;
                } else if ops[0].typ == x::OP_IMM && ops[0].imm == -1 && nx.as_ref().is_some_and(|n| n.id == x::PUSH
                    && n.ops[0].typ == x::OP_IMM && self.exe.in_text((n.ops[0].imm as I & M32) as i64)) {
                    setup = true;
                } else if ops[0].typ == x::OP_IMM && self.exe.in_text((ops[0].imm as I & M32) as i64) && a > self.va {
                    setup = self.exe.read(a as I - 2, 2) == b"\x6a\xff";
                }
            } else if (i.id == x::SUB || i.id == x::AND) && ops[0].typ == x::OP_REG && ops[0].reg_n == "esp" {
                setup = true;
            } else if i.id == x::MOV && ops[0].typ == x::OP_REG && ops[1].typ == x::OP_REG && {
                let (p, q) = (ops[0].reg_n.as_str(), ops[1].reg_n.as_str());
                (p == "ebp" && q == "esp") || (p == "esp" && q == "ebp")
            } {
                setup = true;
            } else if i.id == x::MOV && fs_mem(&i) {
                setup = true;
            } else if i.id == x::MOV && ops[0].typ == x::OP_REG && ops[0].reg_n == "eax" && ops[1].typ == x::OP_MEM
                && ops[1].base == 0 && ops[1].index == 0 {
                setup = nx.as_ref().is_some_and(|n| n.id == x::XOR);
            } else if i.id == x::XOR && ops[1].typ == x::OP_REG && (ops[1].reg_n == "esp" || ops[1].reg_n == "ebp") {
                setup = true;
            } else if i.id == x::LEA && ops[0].reg_n == "eax" && (ops[1].base_n == "esp" || ops[1].base_n == "ebp") {
                setup = nx.as_ref().is_some_and(|n| n.id == x::MOV && fs_mem(n));
            }
            if !setup {
                break;
            }
            a += i.size;
            if i.id != x::LEA {
                end = a;
            }
        }
        end
    }

    // ---- fixpoint -------------------------------------------------------------------------------------------------
    fn entry_state(&self) -> State {
        let mut st = State::default();
        if self.x64 {
            for r in GPR64 {
                st.setr(r, Some(V::Init(r)));
            }
            for (k, r) in ARGREGS64.iter().enumerate() {
                st.setr(r, Some(V::P(k as i64, Some(0))));
            }
            for k in 0..self.want_nstack.map_or(20, |n| n - 4) {
                st.sets(8 + HOME64 + 8 * k as I, Some(V::P(4 + k, Some(0))));
            }
            return st;
        }
        for r in GPR {
            st.setr(r, Some(V::Init(r)));
        }
        let nreg = self.s.nreg;
        if let Some(regs) = &self.regs {
            for (k, r) in regs.iter().enumerate() {
                let r: &'static str = GPR.iter().find(|g| **g == r.as_str()).copied()
                    .unwrap_or_else(|| Box::leak(r.clone().into_boxed_str()));
                st.setr(r, Some(V::P(k as i64, Some(0))));
            }
        } else if nreg >= 1 {
            st.setr("ecx", Some(V::P(0, Some(0))));
        }
        if nreg >= 2 && self.regs.is_none() {
            st.setr("edx", Some(V::P(1, Some(0))));
        }
        for k in 0..self.want_nstack.unwrap_or(24) {
            st.sets(4 + 4 * k as I, Some(V::P(nreg + k, Some(0))));
        }
        st
    }

    fn join(&mut self, a: &mut State, b: &State, site: i64) -> bool {
        let mut ch = false;
        if a.esp != b.esp {
            if !self.s.bad_stack {
                self.warn(&format!("paths reach here with different stack depths ({}, {})", a.esp, b.esp), Some(site));
            }
            self.s.bad_stack = true;
        }
        if b.pend != a.pend {
            let m = a.pend.min(b.pend);
            ch |= m != a.pend;
            a.pend = m;
        }
        if !b.esc.is_subset(&a.esc) {
            a.esc.extend(b.esc.iter().copied());
            ch = true;
        }
        if !b.awr.is_subset(&a.awr) || !b.awo.is_subset(&a.awo) {
            a.awr.extend(b.awr.iter().copied());
            a.awo.extend(b.awo.iter().copied());
            ch = true;
        }
        if self.x64 {
            return self.join64(a, b) || ch;
        }
        fn merge<K: Ord + Clone>(f: &mut Func, d: &mut BTreeMap<K, V>, e: &BTreeMap<K, V>, site: i64) -> bool {
            let mut ch = false;
            let keys: Vec<K> = d.keys().cloned().collect();
            for k in keys {
                let v = d.get(&k).cloned();
                let w = e.get(&k).cloned();
                if v == w || v.is_none() {
                    continue;
                }
                let n = match (&v, &w) {
                    (Some(V::P(a, _)), Some(V::P(b, _))) if a == b => Some(V::P(*a, None)),
                    (Some(V::Sp(_)), Some(V::Sp(_))) => Some(V::Sp(None)),
                    (Some(V::D(a, x)), Some(V::D(b, y))) if a == b => Some(V::D(*a, *x.max(y))),
                    _ => {
                        f.lose(&v, site, "merged with another value");
                        f.lose(&w, site, "merged with another value");
                        None
                    }
                };
                if n != v {
                    match n {
                        Some(n) => { d.insert(k, n); }
                        None => { d.remove(&k); }
                    }
                    ch = true;
                }
            }
            ch
        }
        let c1 = merge(self, &mut a.regs, &b.regs, site);
        let c2 = merge(self, &mut a.slots, &b.slots, site);
        ch || c1 || c2
    }

    fn join64(&mut self, a: &mut State, b: &State) -> bool {
        fn tags(v: &Option<V>) -> BTreeSet<i64> {
            match v {
                Some(V::P(k, _)) => [*k].into(),
                Some(V::X(s)) => s.clone(),
                _ => BTreeSet::new(),
            }
        }
        fn merge<K: Ord + Clone>(d: &mut BTreeMap<K, V>, e: &BTreeMap<K, V>) -> bool {
            let mut ch = false;
            let keys: BTreeSet<K> = d.keys().chain(e.keys()).cloned().collect();
            for k in keys {
                let (v, w) = (d.get(&k).cloned(), e.get(&k).cloned());
                if v == w {
                    continue;
                }
                let n = match (&v, &w) {
                    (Some(V::P(a, _)), Some(V::P(b, _))) if a == b => Some(V::P(*a, None)),
                    (Some(V::Sp(_)), Some(V::Sp(_))) => Some(V::Sp(None)),
                    (Some(V::D(a, x)), Some(V::D(b, y))) if a == b => Some(V::D(*a, *x.max(y))),
                    _ => {
                        let mut t = tags(&v);
                        t.extend(tags(&w));
                        if t.is_empty() { None } else { Some(V::X(t)) }
                    }
                };
                if n != v {
                    match n {
                        Some(n) => { d.insert(k, n); }
                        None => { d.remove(&k); }
                    }
                    ch = true;
                }
            }
            ch
        }
        let c1 = merge(&mut a.regs, &b.regs);
        let c2 = merge(&mut a.slots, &b.slots);
        c1 || c2
    }

    fn run(&mut self) {
        self.s = Summary { va: self.va, conv: self.conv.clone(), ..Default::default() };
        self.s.nreg = match self.conv.as_str() { "thiscall" => 1, "fastcall" => 2, _ => 0 };
        if let Some(r) = &self.regs {
            self.s.nreg = r.len() as i64;
            self.s.regs = Some(r.clone());
        }
        let mut states: BTreeMap<i64, State> = BTreeMap::new();
        states.insert(self.va, self.entry_state());
        let prolog = self.prologue_end();
        let (mut work, mut steps) = (vec![self.va], 0u64);
        while let Some(mut a) = work.pop() {
            let mut st = states[&a].clone();
            loop {
                steps += 1;
                if steps > 400000 {
                    self.warn("analysis did not settle", None);
                    self.s.bad_stack = true;
                    work.clear();
                    break;
                }
                let ins = self.exe.ins(a as I);
                let Some(ins) = ins.filter(|_| self.exe.in_text(a)) else {
                    self.warn("undecodable code", Some(a));
                    self.s.bad_stack = true;
                    break;
                };
                let succ = self.step(&ins, &mut st);
                if a < prolog {
                    st.pend = 0;
                }
                if succ.len() == 1 && !states.contains_key(&succ[0]) {
                    a = succ[0];
                    states.insert(a, st.clone());
                    continue;
                }
                for t in succ {
                    if let Some(old) = states.get_mut(&t) {
                        let mut tmp = std::mem::take(old);
                        let changed = self.join(&mut tmp, &st, t);
                        *states.get_mut(&t).unwrap() = tmp;
                        if changed {
                            work.push(t);
                        }
                    } else {
                        states.insert(t, st.clone());
                        work.push(t);
                    }
                }
                break;
            }
        }
        let s = &mut self.s;
        if s.pop.is_none() {
            s.pop = Some(0);
            self.warn("no ret reached (the function ends in a jump to code that was not followed)", None);
        }
        let s = &mut self.s;
        if self.x64 {
            let n = match self.want_nstack {
                Some(n) => n,
                None => {
                    let q = self.exe.quick64(self.va, 0);
                    let mut c: Vec<i64> = q.0.iter().map(|k| k + 1).collect();
                    c.push(if q.1 != 0 { 4 + q.1 as i64 } else { 0 });
                    c.push(if self.maxarg != 0 { 4 + (self.maxarg - 8 - HOME64).div_euclid(8) as i64 + 1 } else { 0 });
                    *c.iter().max().unwrap()
                }
            };
            s.nreg = n.min(4);
            s.nstack = (n - 4).max(0);
        } else if let Some(n) = self.want_nstack {
            s.nstack = n;
        } else if self.conv == "cdecl" {
            s.nstack = self.maxarg.div_euclid(4) as i64;
        } else {
            s.nstack = s.pop.unwrap().div_euclid(4) as i64;
        }
        let n = s.nparams();
        s.rd.retain(|k, _| *k < n);
        s.wr.retain(|k, _| *k < n);
        s.drd.retain(|k, _| *k < n);
        s.dwr.retain(|k, _| *k < n);
        s.passed.retain(|k, _| *k < n);
        s.dpassed.retain(|k, _| *k < n);
        s.stored.retain(|k, _| *k < n);
        s.lost.retain(|k, _| *k < n);
        s.shared.retain(|k, _| *k < n);
        let ns = |o: Option<i64>| o.map_or("None".to_string(), |t| t.to_string());
        for l in s.passed.values_mut() {
            dedup(l);
            l.sort_by_key(|x| (x.0.to_string(), ns(x.1), x.2.to_string(), if x.3 { "True" } else { "False" }));
        }
        for l in s.dpassed.values_mut() {
            dedup(l);
            l.sort_by_key(|x| (x.0.to_string(), ns(x.1), x.2.clone()));
        }
        for l in s.stored.values_mut() {
            dedup(l);
            l.sort_by_key(|x| (x.0.to_string(), x.1.clone()));
        }
        // ponytail: ties of (site, pos) keep first-seen order; Python's set order there depends on the hash seed
        dedup(&mut s.localargs);
        s.localargs.sort_by_key(|x| (x.0, x.4));
        dedup(&mut s.calls);
        s.calls.sort_by_key(|c| c.0);
        s.unk_rd = s.unk_rd.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        s.unk_wr = s.unk_wr.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
        s.touched.retain(|k| *k < n);
        s.returned.retain(|k| *k < n);
        s.states = states;
    }
}

fn dedup<T: PartialEq + Clone>(l: &mut Vec<T>) {
    let mut out: Vec<T> = vec![];
    for x in l.drain(..) {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    *l = out;
}

// ---- reporting ------------------------------------------------------------------------------------------------
fn offs(acc: &BTreeSet<(Option<I>, u8)>) -> String {
    let o: BTreeSet<I> = acc.iter().filter_map(|a| a.0).collect();
    let o: Vec<I> = o.into_iter().collect();
    let mut t = o.iter().take(6).map(|x| sgn(*x)).collect::<Vec<_>>().join(",") + if o.len() > 6 { ",.." } else { "" };
    if acc.iter().any(|a| a.0.is_none()) {
        t = if t.is_empty() { "+var".into() } else { t + ",+var" };
    }
    t
}

fn verdicts(s: &Summary, i: i64) -> [&'static str; 5] {
    let lost = s.lost.get(&i).is_some_and(|x| !x.is_empty());
    let passed = s.passed.get(&i).is_some_and(|x| !x.is_empty());
    let nz = |m: &BTreeMap<i64, BTreeSet<(Option<I>, u8)>>| m.get(&i).is_some_and(|x| !x.is_empty());
    let nz2 = |m: &BTreeMap<i64, BTreeSet<i64>>| m.get(&i).is_some_and(|x| !x.is_empty());
    let rd = if nz(&s.rd) || passed { "yes" } else if lost && !s.unk_rd.is_empty() { "unknown" } else { "no" };
    let wr = if nz(&s.wr) || passed { "yes" } else if lost && !s.unk_wr.is_empty() { "unknown" } else { "no" };
    let esc = if s.stored.get(&i).is_some_and(|x| !x.is_empty()) || passed || (s.returned.contains(&i) && s.returns == Some(true)) {
        "yes"
    } else if lost && !s.unk_wr.is_empty() { "unknown" } else { "no" };
    let dp = s.dpassed.get(&i).is_some_and(|l| l.iter().any(|x| x.2.starts_with("passed") || x.2.starts_with("inside")));
    let drd = if nz2(&s.drd) || dp || passed { "yes" } else { "no" };
    let dwr = if nz2(&s.dwr) || dp || passed { "yes" } else { "no" };
    [rd, wr, esc, drd, dwr]
}

fn rw_cls(rd: &str, wr: &str) -> &'static str {
    match (rd, wr) {
        ("yes", "no") => "reads only",
        ("no", "yes") => "writes only",
        ("yes", "yes") => "reads+writes",
        _ => panic!("KeyError: ('{}', '{}')", rd, wr),
    }
}

fn describe(s: &Summary, i: i64, verbose: bool) -> (String, [&'static str; 5], Vec<String>) {
    let v = verdicts(s, i);
    let [rd, wr, esc, _, _] = v;
    let mut notes = vec![];
    if let Some(r) = s.rd.get(&i).filter(|x| !x.is_empty()) {
        notes.push(format!("loads [p{}]", offs(r)));
    }
    if let Some(r) = s.wr.get(&i).filter(|x| !x.is_empty()) {
        notes.push(format!("stores [p{}]", offs(r)));
    }
    let weaktext = if s.conv == "x64" {
        " (still in its register since the entry or the last call: an argument, or a stale register)"
    } else {
        " (in ecx: `this`, or a stale register)"
    };
    for (site, target, pos, weak) in s.passed.get(&i).into_iter().flatten().take(4) {
        notes.push(format!("{} to {} at {}{}", if *pos < 0 { "in a local object passed" } else { "passed" },
                           target.map_or("an indirect call".to_string(), |t| hx(t as I)), hx(*site as I), if *weak { weaktext } else { "" }));
    }
    for (site, wh) in s.stored.get(&i).into_iter().flatten().take(3) {
        notes.push(format!("pointer stored to {} at {}", wh, hx(*site as I)));
    }
    if s.returned.contains(&i) && s.returns != Some(false) {
        notes.push(if s.returns == Some(true) { "returned".into() } else {
            format!("in {} at a ret: returned, if the function returns a value", if s.conv == "x64" { "rax" } else { "eax" })
        });
    }
    let drd = s.drd.get(&i).is_some_and(|x| !x.is_empty());
    let dwr = s.dwr.get(&i).is_some_and(|x| !x.is_empty());
    if drd || dwr {
        let parts: Vec<&str> = [("reads", drd), ("writes", dwr)].iter().filter(|x| x.1).map(|x| x.0).collect();
        notes.push(format!("through the loaded pointer: {}", parts.join("+")));
    }
    let empty = vec![];
    let dp = s.dpassed.get(&i).unwrap_or(&empty);
    let kinds: BTreeSet<&String> = dp.iter().map(|x| &x.2).collect();
    for kt in kinds {
        let xs: Vec<&DPassed> = dp.iter().filter(|x| &x.2 == kt).collect();
        notes.push(format!("a value loaded from it is {}{} ({} site(s), first {})", kt,
                           xs[0].1.map_or(String::new(), |t| format!(" to {}", hx(t as I))), xs.len(), hx(xs[0].0 as I)));
    }
    if let Some(site) = s.shared.get(&i).and_then(|x| x.iter().next()) {
        notes.push(format!("its spill slot is reused for a local whose address is passed at {} (ignored: the value is \
                            dead there if the slot is shared; a real escape if the source stores it into that local)", hx(*site as I)));
    }
    if verbose || [rd, wr, esc].contains(&"unknown") {
        for x in s.lost.get(&i).into_iter().flatten().take(4) {
            notes.push(format!("flow lost: {}", x));
        }
    }
    let stored = s.stored.get(&i).is_some_and(|x| !x.is_empty());
    let passed = s.passed.get(&i).is_some_and(|x| !x.is_empty());
    let cls = if !s.touched.contains(&i) && notes.is_empty() {
        "unused".to_string()
    } else if rd == "unknown" || wr == "unknown" {
        "UNKNOWN".to_string()
    } else if rd == "no" && wr == "no" {
        format!("not dereferenced{}", if esc == "yes" { ", escapes" } else { "" })
    } else if esc == "yes" && !stored && !passed {
        format!("{}, returned (not kept: it escapes only if the caller keeps the result)", rw_cls(rd, wr))
    } else {
        let mut c = rw_cls(rd, wr).to_string();
        let rdn = s.rd.get(&i).is_some_and(|x| !x.is_empty());
        let wrn = s.wr.get(&i).is_some_and(|x| !x.is_empty());
        if passed && !rdn && !wrn {
            c = "handed to another function (c2: reads+writes+kept)".into();
        } else if esc == "yes" {
            c += ", escapes";
        }
        c
    };
    (cls, v, notes)
}

fn show(v: &Option<V>, names: &BTreeMap<i64, (String, String)>) -> String {
    let nm = |k: &i64| names.get(k).map_or(format!("param{}", k), |n| n.0.clone());
    match v {
        None => "?".into(),
        Some(V::P(k, o)) => nm(k) + &match o { Some(0) => String::new(), None => "+var".into(), Some(o) => sgn(*o) },
        Some(V::D(k, d)) => format!("{}[{}]", "*".repeat(*d as usize), nm(k)),
        Some(V::Sp(o)) => format!("&stack[{}]", o.map_or("var".to_string(), sgn)),
        Some(V::Init(r)) => format!("entry {}", r),
        Some(V::G(g)) => format!("&global {}", hx(*g)),
        Some(V::C(c)) => format!("0x{:x}", c),
        Some(V::X(_)) => "?".into(),
    }
}

fn trace(exe: &Exe, s: &Summary, proto: Option<&Proto>, out: &mut String) {
    let names = param_names(s, proto);
    let sp = if exe.x64 { "rsp" } else { "esp" };
    let full = |n: &str| if exe.x64 { full64(n) } else { full32(n) };
    for (a, st) in &s.states {
        let Some(ins) = exe.ins(*a as I) else { continue };
        let mut notes: Vec<String> = vec![];
        for (k, op) in ins.ops.iter().enumerate() {
            if k == 0 && op.typ == x::OP_REG && [x::MOV, x::LEA, x::MOVZX, x::MOVSX, x::POP].contains(&ins.id) {
                continue;
            }
            let regs: Vec<(u32, &String)> = match op.typ {
                x::OP_REG => vec![(op.reg, &op.reg_n)],
                x::OP_MEM => vec![(op.base, &op.base_n), (op.index, &op.index_n)],
                _ => vec![],
            };
            for (r, n) in regs {
                let name = if r != 0 { full(n) } else { None };
                let v = match name { Some(nm) if nm != sp => st.r(nm), _ => None };
                if matches!(v, Some(V::P(..) | V::D(..) | V::Sp(_) | V::G(_))) {
                    let t = format!("{}={}", name.unwrap(), show(&v, &names));
                    if !notes.contains(&t) {
                        notes.push(t);
                    }
                }
            }
            if op.typ == x::OP_MEM && op.base != 0 && op.base_n == sp && op.index == 0 {
                let off = st.esp + op.disp as I;
                let v = st.s(off);
                notes.push(format!("[{}{}]=stack[{}]{}", sp, sgn(op.disp as I), sgn(off),
                                   if v.is_some() { format!(" holds {}", show(&v, &names)) } else { String::new() }));
            }
        }
        let ops: String = ins.op_str.chars().take(34).collect();
        let _ = writeln!(out, "{}  {}{:<+5} {:<8} {:<34} {}", hx(*a as I), sp, st.esp, ins.mnemonic, ops,
                         if notes.is_empty() { String::new() } else { format!("; {}", notes.join(", ")) });
    }
}

pub struct Proto {
    pub(crate) ret: String,
    pub(crate) name: String,
    pub(crate) cls: Option<String>,
    pub(crate) conv: String,
    pub(crate) params: Vec<(String, String, i64)>,
    pub(crate) member: bool,
}

fn rs(t: &str) -> &str {
    t.trim_end_matches(trace::py_space)
}

pub(crate) fn parse_proto(proto: &str) -> Result<Proto, String> {
    let p = il2c::py_split(il2c::py_strip(proto).trim_end_matches(';'), None).join(" ");
    let p = il2c::re!(r"__declspec\s*\(\s*\w+\s*\)\s*").replace_all(&p, "").into_owned();
    let Some(m) = il2c::re!(r"^(.*?)([A-Za-z_~][\w:~]*)\s*\((.*)\)\s*(const)?\s*(throw\s*\(\s*\))?$").captures(&p) else {
        return Err(format!("cannot parse --proto: {}", proto));
    };
    let mut head = il2c::py_strip(&m[1]).to_string();
    let (name, plist) = (m[2].to_string(), il2c::py_strip(&m[3]).to_string());
    let mut conv = None;
    for c in ["thiscall", "stdcall", "fastcall", "cdecl"] {
        let k = format!("__{}", c);
        if head.contains(&k) {
            conv = Some(c.to_string());
            head = il2c::py_strip(&head.replace(&k, "")).to_string();
        }
    }
    let stat = il2c::re!(r"\bstatic\b").is_match(&head);
    let head = il2c::py_strip(&il2c::re!(r"\b(static|virtual|inline|extern)\b|__declspec\s*\(\s*\w+\s*\)|__forceinline").replace_all(&head, ""))
        .to_string();
    let cls = name.rsplit_once("::").map(|x| x.0.to_string());
    let conv = conv.unwrap_or_else(|| if cls.is_some() && !stat { "thiscall".into() } else { "cdecl".into() });
    let (mut params, mut depth, mut cur) = (vec![], 0i64, String::new());
    for ch in plist.chars() {
        if ch == ',' && depth == 0 {
            params.push(il2c::py_strip(&cur).to_string());
            cur.clear();
        } else {
            depth += "(<[".contains(ch) as i64;
            depth -= ")>]".contains(ch) as i64;
            cur.push(ch);
        }
    }
    let c = il2c::py_strip(&cur);
    if !c.is_empty() && c != "void" {
        params.push(c.to_string());
    }
    let mut out = vec![];
    for (k, t) in params.iter().enumerate() {
        if t == "..." {
            continue;
        }
        let t = il2c::py_strip(t.split('=').next().unwrap()).to_string();
        let mm = il2c::re!(r"^(.*?[\s\*&])([A-Za-z_]\w*)$").captures(&t);
        let (ty, nm) = match mm {
            Some(mm) if !["int", "char", "short", "long", "float", "double", "unsigned", "signed", "bool", "void", "const"].contains(&&mm[2]) =>
                (il2c::py_strip(&mm[1]).to_string(), mm[2].to_string()),
            _ => (t.clone(), format!("a{}", k)),
        };
        let ptr = ty.contains('*') || ty.contains('&');
        let slots = if !ptr && il2c::re!(r"\b(double|__int64|long long)\b").is_match(&ty) { 2 } else { 1 };
        out.push((ty, nm, slots));
    }
    Ok(Proto { ret: if head.is_empty() { "void".into() } else { head }, member: cls.is_some() && !stat, name, cls, conv, params: out })
}

fn param_names(s: &Summary, proto: Option<&Proto>) -> BTreeMap<i64, (String, String)> {
    let mut names = BTreeMap::new();
    let cls_t = |p: &Proto| format!("{}*", p.cls.clone().unwrap_or("?".into()));
    if s.conv == "x64" {
        let mut allp: Vec<(String, String)> = vec![];
        if let Some(p) = proto {
            if p.member {
                allp.push(("this".into(), cls_t(p)));
            }
            allp.extend(p.params.iter().map(|(t, n, _)| (n.clone(), t.clone())));
        }
        for i in 0..s.nparams().max(allp.len() as i64) {
            let v = if (i as usize) < allp.len() { allp[i as usize].clone() } else {
                (if i < 4 { ARGREGS64[i as usize].to_string() } else { format!("arg{}", i) }, "?".into())
            };
            names.insert(i, v);
        }
        return names;
    }
    if let (Some(p), Some(_)) = (proto, &s.regs) {
        // custom register convention: the first len(regs) parameters (this first) are the registers, in order
        let mut allp: Vec<(String, String)> = vec![];
        if p.conv == "thiscall" {
            allp.push(("this".into(), cls_t(p)));
        }
        allp.extend(p.params.iter().map(|(t, n, _)| (n.clone(), t.clone())));
        let mut stack = s.nreg;
        for (k, x) in allp.into_iter().enumerate() {
            if (k as i64) < s.nreg {
                names.insert(k as i64, x);
            } else {
                names.insert(stack, x);
                stack += 1;
            }
        }
    } else if let Some(p) = proto {
        let mut k = 0;
        if p.conv == "thiscall" {
            names.insert(0, ("this".into(), cls_t(p)));
            k = 1;
        }
        let _ = k;
        let mut regs_left = if p.conv == "fastcall" { 2 } else { 0 };
        let mut stack = s.nreg;
        for (ty, nm, slots) in &p.params {
            if regs_left != 0 && *slots == 1 {
                names.insert(2 - regs_left, (nm.clone(), ty.clone()));
                regs_left -= 1;
            } else {
                names.insert(stack, (nm.clone(), ty.clone()));
                for extra in 1..*slots {
                    names.insert(stack + extra, (format!("{} (high half)", nm), ty.clone()));
                }
                stack += slots;
            }
        }
    }
    for i in 0..s.nparams() {
        names.entry(i).or_insert_with(|| {
            let reg = if i < s.nreg {
                Some(match &s.regs { Some(r) => r[i as usize].clone(), None => ["ecx", "edx"][i as usize].to_string() })
            } else { None };
            (match reg { Some(r) => if s.conv == "thiscall" { "this".to_string() } else { r }, None => format!("arg{}", i - s.nreg) },
             "?".into())
        });
    }
    names
}

fn pad(s: &str, n: usize) -> String {
    format!("{:<w$}", s, w = n)
}

fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn report(exe: &Exe, s: &Summary, proto: Option<&Proto>, out: &mut String, verbose: bool) {
    let names = param_names(s, proto);
    let pn = proto.map_or(String::new(), |p| format!("  [{}]", p.name));
    if s.conv == "x64" {
        let _ = writeln!(out, "callee {}  x64, {} parameter(s) ({} in registers, {} on the stack){}", hx(s.va as I), s.nparams(), s.nreg, s.nstack, pn);
    } else {
        let _ = writeln!(out, "callee {}  {}, {} stack parameter(s), ret {}{}", hx(s.va as I), s.conv, s.nstack, s.pop.unwrap_or(0), pn);
    }
    if let Some(p) = proto {
        if s.conv == "x64" {
            let q = exe.quick64(s.va, 0);
            if let Some(m) = q.0.iter().max() {
                if m + 1 > s.nparams() {
                    let regs: Vec<&str> = q.0.iter().filter(|k| **k >= s.nparams()).map(|k| ARGREGS64[*k as usize]).collect();
                    let _ = writeln!(out, "  WARNING: the code reads parameter register(s) {} but --proto has {} parameter(s): check the \
                                           prototype (hidden return pointer? `this`?)", regs.join(", "), s.nparams());
                }
            }
        } else {
            let want: i64 = p.params.iter().map(|x| x.2).sum::<i64>() - if p.conv == "fastcall" { 2.min(p.params.len() as i64) } else { 0 };
            if p.conv != "cdecl" && want as I * 4 != s.pop.unwrap_or(0) {
                let _ = writeln!(out, "  WARNING: --proto has {} stack slot(s) but the code pops {} bytes: check the prototype \
                                       (struct by value? hidden return pointer?)", want, s.pop.unwrap_or(0));
            }
        }
    }
    let _ = writeln!(out, "  {} {} {} {} {} {} summary", pad("#", 3), pad("name", 12), pad("type", 22), pad("reads", 7), pad("writes", 7), pad("escapes", 7));
    for i in 0..s.nparams() {
        let (cls, v, notes) = describe(s, i, verbose);
        let (nm, ty) = &names[&i];
        let _ = writeln!(out, "  {:<3} {} {} {} {} {} {}", i, pad(&head(nm, 12), 12), pad(&head(ty, 22), 22), pad(v[0], 7), pad(v[1], 7), pad(v[2], 7), cls);
        for n in notes {
            let _ = writeln!(out, "        - {}", n);
        }
    }
    let unknown = s.calls.iter().filter(|c| c.3 == "unknown").count();
    let _ = writeln!(out, "  calls: {} ({} to code c2 has no summary for)", s.calls.len(), unknown);
    let mut seen: HashSet<(String, &str)> = HashSet::new();
    for (site, _, text, kind) in &s.calls {
        if !seen.insert((text.clone(), kind)) {
            continue;
        }
        let k = match *kind {
            "unknown" => "no summary: may read/write any global and anything that escaped",
            "tu" => "inside --tu: its summary is merged",
            "pure" => "compiler helper",
            _ => "recursive: no summary yet",
        };
        let _ = writeln!(out, "        {}  {} {}", hx(*site as I), pad(text, 28), k);
    }
    if !s.gwr.is_empty() || !s.grd.is_empty() {
        let gw: Vec<String> = s.gwr.keys().map(|a| hx(*a)).collect();
        let gr: Vec<String> = s.grd.keys().take(24).map(|a| hx(*a)).collect();
        let _ = writeln!(out, "  globals written: {}", if gw.is_empty() { "none".into() } else { gw.join(" ") });
        let _ = write!(out, "  globals read:    {}\n{}", if gr.is_empty() { "none".into() } else { gr.join(" ") },
                       if s.grd.len() > 24 { " .." } else { "" });
    }
    if !s.unk_wr.is_empty() || !s.unk_rd.is_empty() {
        let _ = writeln!(out, "  through pointers of unknown origin (globals' contents, call results): {} store(s), {} load(s)",
                         s.unk_wr.len(), s.unk_rd.len());
    }
    for t in &s.warn {
        let _ = writeln!(out, "  WARNING: {}", t);
    }
    if s.bad_stack {
        out.push_str("  UNRELIABLE: stack tracking failed; every 'no' above may be wrong.\n");
    }
}

fn sp_(n: i64) -> String {
    " ".repeat(n.max(1) as usize)
}

pub(crate) fn stub(s: &Summary, proto: Option<&Proto>, out: &mut String) {
    let names = param_names(s, proto);
    let unknown_call = s.calls.iter().any(|c| c.3 == "unknown");
    let (mut lines, mut notes, mut need): (Vec<String>, Vec<String>, BTreeSet<&str>) = (vec![], vec![], BTreeSet::new());
    let mut reads = false;
    let nz = |m: &BTreeMap<i64, BTreeSet<(Option<I>, u8)>>, i: i64| m.get(&i).is_some_and(|x| !x.is_empty());
    for i in 0..s.nparams() {
        let (cls, v, _) = describe(s, i, false);
        let [mut rd, mut wr, _, drd, dwr] = v;
        let nm = names[&i].0.clone();
        if nm.contains("high half") {
            continue;
        }
        let ty = names[&i].1.clone();
        let passed = s.passed.get(&i).is_some_and(|x| !x.is_empty());
        let stored = s.stored.get(&i).is_some_and(|x| !x.is_empty());
        if ty != "?" && !ty.contains('*') && !ty.contains('&') && !(nz(&s.rd, i) || nz(&s.wr, i) || passed) {
            continue;
        }
        let e = if ty != "?" && ty.contains('&') && !ty.rsplit('&').next().unwrap().contains('*') { format!("&{}", nm) } else { nm.clone() };
        let el = e.chars().count() as i64;
        let tag = format!("{}: {}", nm, cls);
        if rd == "unknown" || wr == "unknown" {
            notes.push(format!("{} is UNKNOWN (data flow lost): the stub treats it as read+written; also try it read-only", nm));
            rd = "yes";
            wr = "yes";
        }
        if passed && !(nz(&s.rd, i) || nz(&s.wr, i) || stored) {
            need.insert("pass");
            lines.push(format!("    calleesum_pass((void*){});{}// {}", e, sp_(22 - el), tag));
            continue;
        }
        if rd == "yes" && wr == "yes" {
            lines.push(format!("    *(char*){} += 1;{}// {}", e, sp_(29 - el), tag));
        } else if rd == "yes" {
            reads = true;
            lines.push(format!("    @V@ += *(char*){};{}// {}", e, sp_(28 - el), tag));
        } else if wr == "yes" {
            lines.push(format!("    *(char*){} = (char)@V@;{}// {}", e, sp_(24 - el), tag));
        }
        if (drd == "yes" || dwr == "yes") && !unknown_call && !passed {
            if dwr == "yes" {
                lines.push(format!("    **(char**){} = (char)@V@;{}// {}: writes memory reached through it", e, sp_(21 - el), nm));
            } else {
                reads = true;
                lines.push(format!("    @V@ += **(char**){};{}// {}: reads memory reached through it", e, sp_(26 - el), nm));
            }
        }
        if passed {
            need.insert("pass");
            lines.push(format!("    calleesum_pass((void*){});{}// {}: also handed to another function", e, sp_(22 - el), nm));
        } else if stored {
            need.insert("keep");
            lines.push(format!("    calleesum_keep = (void*){};{}// {}: the pointer is stored (escapes)", e, sp_(20 - el), nm));
        }
    }
    let ret = proto.map_or("void".to_string(), |p| p.ret.clone());
    let mut retv: Option<String> = None;
    let simple = |r: &str| il2c::re!(r"^(?:(unsigned |signed )?(int|long|short|char|bool|float|double))$").is_match(r);
    if unknown_call {
        need.insert("ext");
        lines.push("    calleesum_ext(@V@);                // calls code c2 has no summary for".into());
    } else {
        if !s.unk_wr.is_empty() {
            need.insert("keep");
            lines.push("    *(char*)calleesum_keep = (char)@V@;  // stores through a pointer of unknown origin".into());
        }
        if !s.unk_rd.is_empty() {
            need.insert("keep");
            reads = true;
            lines.push("    @V@ += *(char*)calleesum_keep;     // loads through a pointer of unknown origin".into());
        }
        if !s.gwr.is_empty() || !s.grd.is_empty() {
            let gw: Vec<String> = s.gwr.keys().map(|a| hx(*a)).collect();
            let gr: Vec<String> = s.grd.keys().take(8).map(|a| hx(*a)).collect();
            notes.push(format!("no unknown call: c2 has the exact lists of globals this callee writes ({}) and reads ({}). \
                                If the caller uses one of them around the call, add the same access to the stub.",
                               if gw.is_empty() { "none".into() } else { gw.join(" ") }, if gr.is_empty() { "none".into() } else { gr.join(" ") }));
        }
        let wrote = lines.iter().any(|l| l.contains("= (char)@V@") || l.contains("+= 1"));
        if ret != "void" && il2c::re!(r"^(?:(unsigned |signed )?(int|long|short|char|bool|float|double)|.*\*)$").is_match(&ret) {
            retv = Some(if !ret.contains('*') { format!("({})@V@", ret) } else { format!("({})(void*)@V@", ret) });
        } else if reads && !wrote {
            need.insert("sink");
            lines.push("    calleesum_sink = @V@;              // keeps the reads alive (adds one global write)".into());
        }
    }
    if retv.is_none() && ret != "void" {
        let r = if simple(&ret) { format!("({})@V@", ret) } else if ret.contains('*') { format!("({})(void*)@V@", ret) } else {
            format!("calleesum_ret<{} >()", ret)
        };
        if r.contains("calleesum_ret") {
            need.insert("ret");
        }
        retv = Some(r);
    }
    if ret != "void" {
        for i in &s.returned {
            let n0 = &names[i].0;
            notes.push(format!("{} is returned by the real callee (c2 then treats the result as that pointer)", n0));
            if ret.contains('*') {
                retv = Some(format!("({}){}", ret, n0));
            } else if rs(&ret).ends_with('&') {
                let r = rs(&ret);
                retv = Some(format!("*({}*)(void*){}", il2c::py_strip(&r[..r.len() - 1].replace("const ", "")), n0));
                need.remove("ret");
            }
        }
    }
    let _ = writeln!(out, "// ---- calleesum stub for {}: same read/write/escape pattern, not a decompilation ----", hx(s.va as I));
    for n in &notes {
        let _ = writeln!(out, "// NOTE: {}", n);
    }
    if s.bad_stack {
        out.push_str("// UNRELIABLE: the analysis lost track of the stack; check the table by hand.\n");
    }
    for (k, d) in [("ext", "void calleesum_ext(int);"), ("pass", "void calleesum_pass(void*);"), ("keep", "extern void* calleesum_keep;"),
                   ("sink", "extern int calleesum_sink;"), ("ret", "template <class T> T calleesum_ret();")] {
        if need.contains(k) {
            let _ = writeln!(out, "{}", d);
        }
    }
    let plist = |p: &Proto| p.params.iter().map(|(t, n, _)| format!("{} {}", t, n)).collect::<Vec<_>>().join(", ");
    let sig = match proto {
        Some(p) if s.conv == "x64" => format!("{} {}({})", p.ret, p.name, plist(p)),
        None if s.conv == "x64" => format!("void FUN_{}({})", hx(s.va as I),
                                           (0..s.nparams()).map(|i| format!("void* {}", names[&i].0)).collect::<Vec<_>>().join(", ")),
        Some(p) => {
            let conv = if ["stdcall", "fastcall", "cdecl"].contains(&p.conv.as_str()) && p.cls.is_none() && p.conv != "cdecl" {
                format!(" __{}", p.conv)
            } else { String::new() };
            format!("{}{} {}({})", p.ret, conv, p.name, plist(p))
        }
        None => {
            let conv = match s.conv.as_str() { "stdcall" => " __stdcall", "fastcall" => " __fastcall", _ => "" };
            let ps: Vec<String> = ((if s.conv == "thiscall" { 1 } else { 0 })..s.nparams()).map(|i| format!("void* {}", names[&i].0)).collect();
            format!("void{} {}FUN_{}({})", conv, if s.conv == "thiscall" { "CLASS::" } else { "" }, hx(s.va as I), ps.join(", "))
        }
    };
    let mut acc = "cs".to_string();
    while names.values().any(|n| n.0 == acc) {
        acc.push('_');
    }
    let _ = write!(out, "__declspec(noinline) {}\n{{\n    int {} = 0;\n", sig, acc);
    for l in &lines {
        let (code, com) = match l.find("//") { Some(p) => (&l[..p], &l[p + 2..]), None => (l.as_str(), "") };
        let t = format!("{}// {}", pad(&rs(code).replace("@V@", &acc), 44), il2c::py_strip(com));
        let _ = writeln!(out, "{}", rs(&t));
    }
    if let Some(r) = retv {
        let _ = writeln!(out, "    return {};", r.replace("@V@", &acc));
    }
    out.push_str("}\n");
}

fn caller_mode(exe: &Exe, an: &mut Analyzer, va: i64, out: &mut String) {
    let s = an.summarize(va, None, None, 0).unwrap();
    if s.conv == "x64" {
        let _ = writeln!(out, "caller {}  x64", hx(va as I));
    } else {
        let _ = writeln!(out, "caller {}  {}, ret {}", hx(va as I), s.conv, s.pop.unwrap_or(0));
    }
    for t in &s.warn {
        let _ = writeln!(out, "  WARNING: {}", t);
    }
    if s.bad_stack {
        out.push_str("  UNRELIABLE: stack tracking failed in the caller.\n");
    }
    let mut bysite: BTreeMap<(i64, Option<i64>), Vec<(String, I, i64)>> = BTreeMap::new();
    for (site, target, wh, off, pos) in &s.localargs {
        bysite.entry((*site, *target)).or_default().push((wh.clone(), *off, *pos));
    }
    if bysite.is_empty() {
        out.push_str("  no call receives the address of a local: the callee-summary rule cannot change this function's locals\n  \
                      (it can still matter for globals and for memory the caller reads through pointers around a call).\n");
    }
    let mut texts: HashMap<i64, String> = HashMap::new();
    for c in &s.calls {
        texts.insert(c.0, c.2.clone());
    }
    for ((site, target), lst) in &bysite {
        let _ = writeln!(out, "  {}  call {}", hx(*site as I), texts.get(site).map_or("?", |t| t.as_str()));
        let mut inner = None;
        match target {
            None => out.push_str("        indirect: c2 never has a summary for it (every argument counts as read+written+kept)\n"),
            Some(t) => {
                let mut sub = Analyzer::new(exe, an.tu, an.depth, an.pops.clone(), an.pure.clone());
                inner = sub.summarize(*t, None, None, 0);
            }
        }
        let mut lst = lst.clone();
        lst.sort_by_key(|x| x.2);
        for (wh, off, pos) in lst {
            let mut t = format!("        {} = &{}[entry {}{}]", pad(&wh, 5), if off < 0 { "local" } else { "param home" },
                                if s.conv == "x64" { "rsp" } else { "esp" }, sgn(off));
            if let Some(inn) = &inner {
                if pos < inn.nparams() {
                    let (cls, _, _) = describe(inn, pos, false);
                    let _ = write!(t, "   callee #{}: {}", pos, cls);
                }
            }
            let _ = writeln!(out, "{}", t);
        }
        if let Some(inn) = &inner {
            let t = hx(target.unwrap() as I);
            if inn.bad_stack {
                let _ = writeln!(out, "        (callee analysis unreliable: run calleesum on {} by itself)", t);
            }
            let _ = writeln!(out, "        -> if {} is in the caller's translation unit, its body (or a stub: calleesum.py EXE {} \
                                   --proto ...) belongs in the unit", t, t);
        }
    }
    let ks: HashSet<i64> = bysite.keys().map(|k| k.0).collect();
    let others: BTreeSet<&String> = s.calls.iter().filter(|c| !ks.contains(&c.0) && c.3 != "pure").map(|c| &c.2).collect();
    if !others.is_empty() {
        let j = others.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(" ");
        let _ = writeln!(out, "  other calls (no local's address passed): {}", head(&j, 400));
    }
}

const HELP: &str = r#"usage: calleesum.py [-h] [--caller CALLER] [--proto PROTO]
                    [--conv {thiscall,stdcall,cdecl,fastcall}]
                    [--nparams NPARAMS] [--tu TU] [--depth DEPTH] [--pop POP]
                    [--pure PURE] [--no-stub] [-v] [--trace]
                    exe [va]

calleesum: what a real callee does through each pointer parameter, as the stub a decompiled caller needs.

positional arguments:
  exe
  va

options:
  -h, --help            show this help message and exit
  --caller CALLER
  --proto PROTO
  --conv {thiscall,stdcall,cdecl,fastcall}
  --nparams NPARAMS
  --tu TU
  --depth DEPTH
  --pop POP
  --pure PURE
  --no-stub
  -v
  --trace

usage:
  calleesum.py EXE VA [--proto 'void __thiscall C::f(T** a, U* b)'] [--conv C] [--nparams N]
                      [--tu LO-HI] [--depth N] [--pop VA=BYTES] [--pure VA,VA] [--no-stub] [-v]
      table per parameter + calls + globals + a C++ stub with the same summary.
  calleesum.py EXE --caller VA [--tu LO-HI] [...]
      the caller's calls that receive addresses of its locals (where the rule can matter), each direct callee
      summarised.

  --proto    the callee's declaration as it stands in the caller's unit.  Gives names, the convention
             (`__thiscall`/`__stdcall`/`__fastcall`/`__cdecl`, or `C::f` = thiscall) and the stub's signature.
  --conv     thiscall|stdcall|cdecl|fastcall when there is no --proto (default: detected from ecx/edx use and
             the `ret N`).   --nparams N: stack parameters for cdecl (default: highest argument slot read).
  --tu LO-HI VA range to treat as the callee's translation unit.  A parameter handed on to a direct call inside
             the range gets that function's summary (recursively, --depth, default 3), as c2 does.  Outside it,
             and by default, handing a pointer to a call counts as read + written + kept, which is what c2
             assumes for a callee it has no body for.
  --pop      stack bytes an indirect call at VA pops, when the guess (all pushes since the last call) is wrong.
  --pure     direct call targets that are compiler helpers (__ftol2, _allmul ...), not calls in the source.
  --trace    print every instruction reached with the tracked stack depth and what its registers hold
             (param names, `*[p]` = a value loaded through p, `&stack[off]`): the evidence for the table.
  -v         also list where a parameter's value was lost.

x64 (PE32+, machine 0x8664): detected from the header.  One convention: parameters 1..4 in rcx, rdx, r8, r9
(xmm0..3 for floating point), 5+ at [rsp+0x28], [rsp+0x30] ... at entry; spills into the home area [rsp+8..0x20]
are followed like any stack slot.  Parameter numbers are positions (0 = rcx = `this` of a member).  --conv is
ignored; --proto gives names and the count (`this` first for a non-static member, calling-convention keywords
ignored); --nparams N is the total number of parameters.  Without either, the count is the highest parameter
register or stack slot read before it is written (also by a direct callee it is handed to).  A call's arguments
are the registers (and stack slots above its home area) the direct callee reads; for an indirect call or an
unanalysable target, all four registers, an argument register not written since the entry or the last call
reported as possibly stale.

Honest limits: values are followed through registers, stack slots and pointer arithmetic; when a parameter's
value is lost (merged with something else at a join, pushed through arithmetic the tool does not model, kept
in a local whose address escapes) and the function also stores through pointers of unknown origin, the
parameter is reported `unknown`, not guessed.  The tool reads machine code after optimisation, c2 summarises
the IL before it: an access that the optimiser removed (`if (0) *p = 1`, a dead read) is in c2's summary and
not in the code.
"#;

fn usage_err(msg: &str) -> ! {
    let u: String = HELP.split_inclusive('\n').take(5).collect();
    eprint!("{}calleesum.py: error: {}\n", u, msg);
    std::process::exit(2)
}

fn traceback(kind: &str, msg: String) -> ! {
    eprintln!("Traceback (most recent call last):\n{}: {}", kind, msg);
    std::process::exit(1)
}

fn int16(v: &str) -> i64 {
    trace::py_hex(v).unwrap_or_else(|| traceback("ValueError", format!("invalid literal for int() with base 16: {}", il2c::py_repr(v))))
}

/// `c2scope calleesum ARGS` = tools/calleesum.py ARGS
pub fn run(argv: Vec<String>) -> i32 {
    use il2c::argp::*;
    let p = Parser {
        prog: "calleesum.py",
        usage: HELP.split_inclusive('\n').take(5).collect(),
        help: HELP.to_string(),
        args: vec![
            pos("exe"), pos_opt("va"), opt(&["--caller"], "caller"), opt(&["--proto"], "proto"),
            opt(&["--conv"], "conv").choices(&["thiscall", "stdcall", "cdecl", "fastcall"]), opt(&["--nparams"], "nparams").int(None),
            opt(&["--tu"], "tu"), opt(&["--depth"], "depth").int(Some(3)), opt(&["--pop"], "pop").append(), opt(&["--pure"], "pure").dflt(""),
            flag(&["--no-stub"], "no_stub"), flag(&["-v"], "v"), flag(&["--trace"], "trace"),
        ],
    };
    let a = p.parse(&argv);
    let path = a.get("exe").unwrap().to_string();
    if !std::path::Path::new(&path).exists() {
        eprintln!("no such file: {}", path);
        return 1;
    }
    let exe = Exe::new(&path);
    let tu = a.get("tu").map(|t| {
        let parts: Vec<&str> = t.split('-').collect();
        if parts.len() != 2 {
            traceback("ValueError", format!("{} values to unpack (expected 2{})",
                                            if parts.len() > 2 { "too many" } else { "not enough" },
                                            if parts.len() > 2 { String::new() } else { format!(", got {}", parts.len()) }));
        }
        (int16(parts[0]), int16(parts[1]))
    });
    let mut pops = HashMap::new();
    for p in a.list("pop") {
        let parts: Vec<&str> = p.split('=').collect();
        if parts.len() != 2 {
            traceback("ValueError", format!("{} values to unpack (expected 2{})",
                                            if parts.len() > 2 { "too many" } else { "not enough" },
                                            if parts.len() > 2 { String::new() } else { format!(", got {}", parts.len()) }));
        }
        let k = int16(parts[0]);
        let v = lift2il::py::int0(parts[1])
            .unwrap_or_else(|| traceback("ValueError", format!("invalid literal for int() with base 0: {}", il2c::py_repr(parts[1]))));
        pops.insert(k, v as I);
    }
    let pure: HashSet<i64> = a.get("pure").unwrap_or("").split(',').filter(|x| !x.is_empty()).map(int16).collect();
    let verbose = a.flag("v");
    let mut an = Analyzer::new(&exe, tu, a.int("depth"), pops, pure);
    let mut out = String::new();
    if let Some(c) = a.get("caller") {
        caller_mode(&exe, &mut an, int16(c), &mut out);
        print!("{}", out);
        return 0;
    }
    let Some(vs) = a.get("va") else { usage_err("give a callee VA or --caller VA") };
    let va = int16(vs);
    let proto = match a.get("proto").map(parse_proto) {
        Some(Err(e)) => {
            eprintln!("{}", e);
            return 1;
        }
        Some(Ok(p)) => Some(p),
        None => None,
    };
    let nparams_arg = a.get("nparams").map(|_| a.int("nparams"));
    let s = if exe.x64 {
        if a.get("conv").is_some() {
            eprintln!("note: --conv is ignored on x64 (one calling convention)");
        }
        if proto.is_some() && il2c::re!(r"__(thiscall|stdcall|fastcall|cdecl)\b").is_match(a.get("proto").unwrap()) {
            eprintln!("note: calling-convention keywords in --proto are ignored on x64");
        }
        let nparams = nparams_arg.or_else(|| proto.as_ref().map(|p| p.params.len() as i64 + p.member as i64));
        an.summarize(va, None, nparams, 0).unwrap()
    } else {
        let conv = a.get("conv").map(String::from).or_else(|| proto.as_ref().map(|p| p.conv.clone()));
        let nparams = nparams_arg.or_else(|| proto.as_ref().map(|p| {
            p.params.iter().map(|x| x.2).sum::<i64>() - if conv.as_deref() == Some("fastcall") { 2.min(p.params.len() as i64) } else { 0 }
        }));
        an.summarize(va, conv.as_deref(), nparams, 0).unwrap()
    };
    // s.returns is set on the cached summary in Python (the same object): mutate through a copy of the Rc's value
    let mut s = Rc::try_unwrap(s).unwrap_or_else(|rc| clone_summary(&rc));
    s.returns = proto.as_ref().map(|p| p.ret != "void");
    if a.flag("trace") {
        trace(&exe, &s, proto.as_ref(), &mut out);
        out.push('\n');
    }
    report(&exe, &s, proto.as_ref(), &mut out, verbose);
    if !a.flag("no_stub") {
        out.push('\n');
        stub(&s, proto.as_ref(), &mut out);
    }
    print!("{}", out);
    0
}

pub(crate) fn clone_summary(s: &Summary) -> Summary {
    Summary {
        va: s.va, nreg: s.nreg, nstack: s.nstack, pop: s.pop, conv: s.conv.clone(), rd: s.rd.clone(), wr: s.wr.clone(),
        drd: s.drd.clone(), dwr: s.dwr.clone(), passed: s.passed.clone(), dpassed: s.dpassed.clone(), stored: s.stored.clone(),
        returned: s.returned.clone(), touched: s.touched.clone(), lost: s.lost.clone(), shared: s.shared.clone(),
        grd: s.grd.clone(), gwr: s.gwr.clone(), unk_rd: s.unk_rd.clone(), unk_wr: s.unk_wr.clone(), calls: s.calls.clone(),
        localargs: s.localargs.clone(), warn: s.warn.clone(), bad_stack: s.bad_stack, returns: s.returns, states: s.states.clone(),
        regs: s.regs.clone(), direct: s.direct.clone(),
    }
}
