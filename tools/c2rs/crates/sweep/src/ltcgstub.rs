//! tools/ltcgstub.py: what an /LTCG caller's code depends on in its callees (kill set, entry registers, convention),
//! read from the original executable, as /GL stubs; `cmp` builds the target with them (c2ltcg's build) and compares.
//! docs/c2/ltcg.md. Same output as the Python tool.
//!
//!   c2scope ltcgstub facts EXE VA [VA..] | callees EXE VA | stub EXE VA --proto DECL [--regs ..] [--std] [--vary]
//!                    | stubs EXE --protos FILE [--out F] [--prelude F] [--vary] | cmp EXE VA TARGET.cpp --func NAME ..
//!
//! Every path but `cmp` reads machine code only (x86 and x64 images); `cmp` compiles, so on this machine only its
//! x64 (cl 17.00) path is tested.

use crate::calleesum::{self as cs, Exe, Ins};
use c2core::capstone::{CsDetInsn, Disassembler};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::rc::Rc;

type I = i128;

const VOL: [&str; 3] = ["eax", "ecx", "edx"];
const XMM: [&str; 8] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"];
const SAVED: [&str; 4] = ["ebx", "esi", "edi", "ebp"];
const VOL64: [&str; 7] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
const XMM64: [&str; 6] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5"];
const SAVED64: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
const ARGS64: [&str; 4] = ["rcx", "rdx", "r8", "r9"];

// capstone 5.0.7 ids
const RET: u32 = 633;
const RETF: u32 = 351;
const INT3: u32 = 240;
const CALL: u32 = 62;
const JMP: u32 = 172;
const PUSH: u32 = 609;
const OR: u32 = 512;
const AND: u32 = 24;
const MOV: u32 = 460;
const MOVAPS: u32 = 463;
const MOVDQA: u32 = 468;
const SELF_XOR: [u32; 6] = [1503, 715, 652, 1505, 1504, 456]; // XOR SUB SBB XORPS XORPD PXOR
const OP_REG: u32 = 1;
const OP_IMM: u32 = 2;
const OP_MEM: u32 = 3;
const REG_RSP: u32 = 44;
const REG_RBP: u32 = 36;
const REG_RIP: u32 = 41;
const GRP_JUMP: u8 = 1;

/// A Python traceback's last line, stdout flushed first (the tool crashed there too).
fn crash(msg: &str) -> ! {
    let _ = std::io::stdout().flush();
    eprintln!("Traceback (most recent call last):\n{}", msg);
    std::process::exit(1)
}

fn sysexit(msg: &str) -> ! {
    let _ = std::io::stdout().flush();
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn int16(v: &str) -> i64 {
    trace::py_hex(v).unwrap_or_else(|| crash(&format!("ValueError: invalid literal for int() with base 16: {}", il2c::py_repr(v))))
}

/// a Python set of register names, ordered for output by regkey
type Regs = BTreeSet<String>;

fn regkey(r: &str) -> usize {
    VOL.iter().chain(XMM.iter()).chain(VOL64.iter()).position(|x| *x == r).unwrap_or(99)
}

fn by_key(s: &Regs) -> Vec<String> {
    let mut v: Vec<String> = s.iter().cloned().collect();
    v.sort_by_key(|r| regkey(r));
    v
}

pub struct Facts {
    kill: Vec<String>,
    inputs: Vec<String>,
    pop: i64,
    conv: String,
    calls: BTreeMap<i64, i64>,
    indirect: Vec<i64>,
}

struct Walk {
    seen: BTreeSet<i64>,
    calls: Vec<(i64, i64)>,
    ind: Vec<i64>,
    tails: Vec<Option<i64>>,
    rets: BTreeSet<i64>,
}

/// Facts about functions of one PE image (an original executable, or our LTCG DLL).
pub struct Code {
    pub exe: Exe,
    span: i64,
    memo: RefCell<HashMap<i64, Regs>>,
    pub x64: bool,
    mask: i64,
    jt: RefCell<HashMap<i64, Vec<i64>>>,
    pstarts: Vec<i64>,
}

impl Code {
    pub fn new(exe: Exe) -> Code {
        let x64 = exe.x64;
        let mut pstarts = vec![];
        if x64 {
            // .pdata (RUNTIME_FUNCTION BeginAddress) from data directory 3
            let lfanew = exe.u32((exe.base + 0x3c) as I).unwrap_or(0) as i64;
            let opt = exe.base + lfanew + 24;
            let magic = exe.read(opt as I, 2);
            let dd = opt + if magic == [0x0b, 0x02] { 112 } else { 96 } + 3 * 8;
            if let (Some(rva), Some(size)) = (exe.u32(dd as I), exe.u32((dd + 4) as I)) {
                let set: BTreeSet<i64> = (0..size / 12).filter_map(|k| exe.u32(exe.base as I + rva + 12 * k).map(|b| exe.base + b as i64)).collect();
                pstarts = set.into_iter().collect();
            }
        }
        Code { exe, span: 0x8000, memo: RefCell::new(HashMap::new()), x64, mask: if x64 { -1 } else { 0xffff_ffff },
               jt: RefCell::new(HashMap::new()), pstarts }
    }

    fn all(&self) -> Vec<&'static str> {
        if self.x64 { VOL64.iter().chain(XMM64.iter()).copied().collect() } else { VOL.iter().chain(XMM.iter()).copied().collect() }
    }
    fn vol(&self) -> &'static [&'static str] {
        if self.x64 { &VOL64 } else { &VOL }
    }
    fn saved(&self) -> &'static [&'static str] {
        if self.x64 { &SAVED64 } else { &SAVED }
    }
    fn ret_reg(&self) -> &'static str {
        if self.x64 { "rax" } else { "eax" }
    }

    fn m(&self, v: i64) -> i64 {
        if self.x64 { v } else { v & self.mask }
    }

    fn full(&self, name: &str) -> Option<String> {
        let f = if self.x64 { cs::full64(name) } else { cs::full32(name) };
        f.map(String::from).or_else(|| name.starts_with("xmm").then(|| name.to_string()))
    }

    fn limit(&self, va: i64) -> i64 {
        let k = self.pstarts.partition_point(|&p| p <= va);
        if k < self.pstarts.len() { (va + self.span).min(self.pstarts[k]) } else { va + self.span }
    }

    fn ins(&self, va: i64) -> Option<Rc<Ins>> {
        self.exe.ins(va as I)
    }

    fn table(&self, ins: &Ins, va: i64, recent: &[Rc<Ins>]) -> Vec<i64> {
        let mut out = vec![];
        if self.x64 {
            return self.table64(ins, va, recent);
        }
        let op = &ins.ops[0];
        if op.typ != OP_MEM || op.scale != 4 || op.base != 0 {
            return out;
        }
        let t = op.disp & 0xffff_ffff;
        for k in 0..256 {
            match self.exe.u32((t + 4 * k) as I) {
                Some(v) if va as I <= v && v < (va + self.span) as I && self.exe.in_text(v as i64) => out.push(v as i64),
                _ => break,
            }
        }
        out
    }

    fn table64(&self, ins: &Ins, va: i64, recent: &[Rc<Ins>]) -> Vec<i64> {
        match ins.ops.first() {
            Some(op) if op.typ == OP_REG => {}
            _ => return vec![],
        }
        let lo = recent.len().saturating_sub(12);
        for j in recent[lo..].iter().rev() {
            if j.id == MOV && j.ops.len() == 2 && j.ops[1].typ == OP_MEM && j.ops[1].scale == 4 && j.ops[1].base != 0 && j.ops[1].size == 4 {
                let t = self.exe.base + (j.ops[1].disp & 0xffff_ffff);
                let mut out = vec![];
                for k in 0..256 {
                    let Some(v) = self.exe.u32((t + 4 * k) as I) else { break };
                    let v = v as i64 + self.exe.base;
                    if !(va <= v && v < va + self.span) || !self.exe.in_text(v) {
                        break;
                    }
                    out.push(v);
                }
                return out;
            }
        }
        vec![]
    }

    /// (instruction VAs, direct calls {site: target}, indirect call sites, tail-jump targets, ret imms)
    fn walk(&self, va: i64) -> Walk {
        let (mut seen, mut work) = (BTreeSet::new(), vec![va]);
        let (mut calls, mut ind, mut tails, mut rets): (Vec<(i64, i64)>, Vec<i64>, Vec<Option<i64>>, BTreeSet<i64>) = (vec![], vec![], vec![], BTreeSet::new());
        let lim = self.limit(va);
        let addt = |tails: &mut Vec<Option<i64>>, t: Option<i64>| if !tails.contains(&t) { tails.push(t) };
        while let Some(mut a) = work.pop() {
            let mut recent: Vec<Rc<Ins>> = vec![];
            while !seen.contains(&a) && self.exe.in_text(a) && seen.len() < 20000 {
                let Some(i) = self.ins(a) else { break };
                seen.insert(a);
                recent.push(i.clone());
                if i.id == RET || i.id == RETF {
                    rets.insert(i.ops.first().map(|o| o.imm).unwrap_or(0));
                    break;
                }
                if i.id == INT3 {
                    break;
                }
                if i.id == CALL {
                    let op = &i.ops[0];
                    if op.typ == OP_IMM {
                        let t = self.m(op.imm);
                        match calls.iter_mut().find(|c| c.0 == a) { Some(c) => c.1 = t, None => calls.push((a, t)) }
                    } else {
                        ind.push(a);
                    }
                } else if i.id == JMP {
                    let op = &i.ops[0];
                    if op.typ == OP_IMM {
                        let t = self.m(op.imm);
                        if va <= t && t < lim {
                            a = t;
                            continue;
                        }
                        addt(&mut tails, Some(t));
                        break;
                    }
                    let tbl = self.table(&i, va, &recent);
                    self.jt.borrow_mut().insert(a, tbl.clone());
                    if !tbl.is_empty() {
                        work.extend(tbl);
                    } else {
                        addt(&mut tails, None);
                    }
                    break;
                } else if i.group(GRP_JUMP) && i.ops.first().is_some_and(|o| o.typ == OP_IMM) {
                    work.push(self.m(i.ops[0].imm));
                }
                a += i.size;
            }
        }
        Walk { seen, calls, ind, tails, rets }
    }

    /// Volatile registers the function writes, through its calls and tail jumps (CGNODE+0x60).
    fn written(&self, va: i64, active: &mut HashSet<i64>) -> Regs {
        if let Some(w) = self.memo.borrow().get(&va) {
            return w.clone();
        }
        let all: Regs = self.all().iter().map(|s| s.to_string()).collect();
        if active.contains(&va) {
            return all;
        }
        active.insert(va);
        let wk = self.walk(va);
        let mut w = Regs::new();
        for &a in &wk.seen {
            let i = self.ins(a).unwrap();
            if i.id == CALL {
                continue;
            }
            for r in &i.wr {
                if let Some(f) = self.full(r).filter(|f| all.contains(f)) {
                    w.insert(f);
                }
            }
        }
        if !wk.ind.is_empty() || wk.tails.contains(&None) {
            w.extend(all.iter().cloned());
        }
        // ponytail: tail jumps in first-seen order; Python iterates a set (hash order), which only matters for
        // recursion cycles through tail jumps (the memo then depends on the visit order)
        let mut ts: Vec<i64> = wk.calls.iter().map(|c| c.1).collect();
        ts.extend(wk.tails.iter().flatten());
        for t in ts {
            if wk.seen.contains(&t) {
                continue;
            }
            if self.exe.in_text(t) && self.exe.ins(t as I).is_some() {
                let x = self.written(t, active);
                w.extend(x);
            } else {
                w.extend(all.iter().cloned());
            }
        }
        active.remove(&va);
        self.memo.borrow_mut().insert(va, w.clone());
        w
    }

    /// Registers read on some path from the entry before any write: the register arguments.
    fn inputs(&self, va: i64, active: &mut HashSet<i64>) -> Vec<String> {
        if active.contains(&va) {
            return vec![];
        }
        active.insert(va);
        let wk = self.walk(va);
        let seen = &wk.seen;
        let mut succ: HashMap<i64, Vec<i64>> = HashMap::new();
        for &a in seen {
            let i = self.ins(a).unwrap();
            let mut nxt = vec![];
            if i.id == RET || i.id == RETF || i.id == INT3 {
            } else if i.id == JMP {
                let op = &i.ops[0];
                if op.typ == OP_IMM && seen.contains(&self.m(op.imm)) {
                    nxt = vec![self.m(op.imm)];
                } else if op.typ == OP_MEM || self.x64 {
                    nxt = self.jt.borrow().get(&a).cloned().unwrap_or_default().into_iter().filter(|t| seen.contains(t)).collect();
                }
            } else {
                if i.group(GRP_JUMP) && i.ops.first().is_some_and(|o| o.typ == OP_IMM) {
                    nxt.push(self.m(i.ops[0].imm));
                }
                nxt.push(a + i.size);
            }
            succ.insert(a, nxt.into_iter().filter(|t| seen.contains(t)).collect());
        }
        let gpr: HashSet<String> = if self.x64 {
            cs::GPR64.iter().chain(XMM64.iter()).map(|s| s.to_string()).collect()
        } else {
            cs::GPR.iter().map(|s| s.to_string()).collect()
        };
        let mut inn: HashMap<i64, HashSet<String>> = HashMap::new();
        inn.insert(va, HashSet::new());
        let mut work = vec![va];
        let mut reads: HashSet<String> = HashSet::new();
        let argx: HashSet<String> = ARGS64.iter().chain(XMM64[..4].iter()).map(|s| s.to_string()).collect();
        while let Some(a) = work.pop() {
            let mut d = inn[&a].clone();
            let i = self.ins(a).unwrap_or_else(|| crash("AttributeError: 'NoneType' object has no attribute 'regs_access'"));
            let mut rd: HashSet<String> = i.rd.iter().filter_map(|r| self.full(r)).filter(|r| gpr.contains(r)).collect();
            let mut wr: HashSet<String> = i.wr.iter().filter_map(|r| self.full(r)).filter(|r| gpr.contains(r)).collect();
            let ops = &i.ops;
            if SELF_XOR.contains(&i.id) && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                rd.clear();
            }
            if i.id == PUSH && ops[0].typ == OP_REG && self.full(&ops[0].reg_n).is_some_and(|f| self.saved().contains(&f.as_str())) {
                rd.clear();
            }
            if (i.id == OR || i.id == AND) && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_IMM
                && (ops[1].imm & 0xffff_ffff) == if i.id == OR { 0xffff_ffff } else { 0 } {
                rd.clear();
            }
            if self.x64 && [MOV, MOVAPS, MOVDQA].contains(&i.id) && ops.len() == 2 && ops[0].typ == OP_MEM && ops[1].typ == OP_REG
                && (ops[0].base == REG_RSP || ops[0].base == REG_RBP)
                && (self.full(&ops[1].reg_n).is_some_and(|f| self.saved().contains(&f.as_str()))
                    || (6..16).any(|k| ops[1].reg_n == format!("xmm{}", k))) {
                rd.clear();
            }
            if !self.x64 && i.id == PUSH && ops[0].typ == OP_REG && cs::full32(&ops[0].reg_n) == Some("ecx") && !d.contains("ecx") && a == va {
                rd.clear();
            }
            if self.x64 && (i.id == CALL || i.id == JMP) && ops.first().is_some_and(|o| o.typ == OP_IMM) {
                let t = self.m(ops[0].imm);
                if !seen.contains(&t) && self.exe.in_text(t) {
                    for r in self.inputs(t, active) {
                        if argx.contains(&r) {
                            rd.insert(r);
                        }
                    }
                }
            }
            for r in &rd {
                if !d.contains(r) {
                    reads.insert(r.clone());
                }
            }
            if i.id == CALL {
                if self.x64 {
                    let op = &ops[0];
                    let t = if op.typ == OP_IMM { Some(self.m(op.imm)) } else { None };
                    match t {
                        Some(t) if self.exe.in_text(t) => wr.extend(self.written(t, &mut HashSet::new())),
                        _ => wr.extend(self.all().iter().map(|s| s.to_string())),
                    }
                } else {
                    wr.extend(VOL.iter().map(|s| s.to_string()));
                }
            }
            d.extend(wr);
            for &t in succ.get(&a).map(|v| v.as_slice()).unwrap_or(&[]) {
                match inn.get_mut(&t) {
                    None => {
                        inn.insert(t, d.clone());
                        work.push(t);
                    }
                    Some(x) if !x.is_subset(&d) => {
                        x.retain(|r| d.contains(r));
                        work.push(t);
                    }
                    _ => {}
                }
            }
        }
        let order: Vec<String> = if self.x64 {
            ARGS64.iter().chain(["rax", "r10", "r11"].iter()).chain(SAVED64.iter()).map(|s| s.to_string())
                .chain((0..16).map(|k| format!("xmm{}", k))).collect()
        } else {
            ["eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"].iter().map(|s| s.to_string()).collect()
        };
        order.into_iter().filter(|r| reads.contains(r)).collect()
    }

    fn end(&self, va: i64) -> i64 {
        let wk = self.walk(va);
        let last = *wk.seen.iter().next_back().unwrap_or_else(|| crash("ValueError: max() iterable argument is empty"));
        last + self.ins(last).unwrap().size
    }

    pub fn facts(&self, va: i64) -> Facts {
        let wk = self.walk(va);
        let inp = self.inputs(va, &mut HashSet::new());
        let pop = wk.rets.iter().next_back().copied().unwrap_or(0);
        let conv = if self.x64 { classify64(&inp) } else { classify(&inp, pop) };
        let kill = by_key(&self.written(va, &mut HashSet::new()));
        let _ = self.end(va);
        Facts { kill, inputs: inp, pop, conv, calls: wk.calls.iter().copied().collect(), indirect: wk.ind }
    }
}

fn classify64(inp: &[String]) -> String {
    let other: Vec<&str> = inp.iter().map(|s| s.as_str()).filter(|r| !ARGS64.contains(r) && !XMM64[..4].contains(r)).collect();
    if other.is_empty() {
        return "win64".into();
    }
    format!("win64, also reads {} at entry (not an argument register; 17.00 LTCG makes no custom conventions)", other.join(","))
}

fn classify(inp: &[String], pop: i64) -> String {
    let s: BTreeSet<&str> = inp.iter().map(|s| s.as_str()).collect();
    if s.is_empty() {
        return if pop != 0 { "stdcall".into() } else { "cdecl".into() };
    }
    if s == BTreeSet::from(["ecx"]) {
        return "thiscall (or custom ecx)".into();
    }
    if s == BTreeSet::from(["ecx", "edx"]) {
        return "fastcall (or custom ecx, edx)".into();
    }
    format!("custom (/LTCG register arguments: {})", inp.join(", "))
}

fn or_dash(v: &[String], dash: &str) -> String {
    if v.is_empty() { dash.into() } else { v.join(",") }
}

fn show_facts(code: &Code, va: i64, out: &mut String) -> Facts {
    let f = code.facts(va);
    out.push_str(&format!("{:08x}  conv {:<40} ret {:<3} entry regs {:<16} kill {}\n", va, f.conv, f.pop, or_dash(&f.inputs, "-"),
                          or_dash(&f.kill, "none")));
    f
}

/// Volatile registers the caller reads after the call at `site` before writing them: values it keeps across.
fn live_across(code: &Code, site: i64) -> Vec<String> {
    let i = code.ins(site).unwrap();
    let (mut a, mut keep, mut done) = (site + i.size, Regs::new(), HashSet::<String>::new());
    for _ in 0..64 {
        let Some(j) = code.ins(a) else { break };
        let mut rd: HashSet<String> = j.rd.iter().filter_map(|r| code.full(r)).collect();
        let wr: HashSet<String> = j.wr.iter().filter_map(|r| code.full(r)).collect();
        if SELF_XOR.contains(&j.id) && j.ops.len() == 2 && j.ops[0].typ == OP_REG && j.ops[1].typ == OP_REG && j.ops[0].reg == j.ops[1].reg {
            rd.clear();
        }
        let mut vol: Vec<&str> = code.vol().to_vec();
        if code.x64 {
            vol.extend(XMM64.iter().filter(|x| **x != "xmm0"));
        }
        for r in vol {
            if rd.contains(r) && !done.contains(r) && r != code.ret_reg() {
                keep.insert(r.to_string());
            }
            if wr.contains(r) {
                done.insert(r.to_string());
            }
        }
        if j.id == CALL || j.id == RET || j.id == JMP || j.group(GRP_JUMP) {
            break;
        }
        a += j.size;
    }
    by_key(&keep)
}

// ---- stubs ------------------------------------------------------------------------------------------------------
const KILL_DECL: &str = "    volatile int ltcgstub_k[2];";
const KILL_EDX: &str = "    ltcgstub_k[0] = ltcgstub_k[0] / ltcgstub_k[1];   // kill set: idiv writes eax, edx";
const KILL_ECX: &str = "    ltcgstub_k[0] = ltcgstub_k[0] << ltcgstub_k[1];  // kill set: shl r, cl writes ecx (and eax)";
const KILL_EAX: &str = "    ltcgstub_k[0] = ltcgstub_k[1];                   // kill set: a load into eax";
const EXPORT: &str = "#pragma comment(linker, \"/EXPORT:\" __FUNCDNAME__)   // standard convention: referenced from outside the /GL set";

fn spaces(n: i64) -> String {
    " ".repeat(n.max(1) as usize)
}

fn parse_proto(text: &str) -> cs::Proto {
    cs::parse_proto(text).unwrap_or_else(|e| sysexit(&e))
}

fn summary_text(code: &Code, va: i64, conv: Option<&str>, nparams: Option<i64>, regs: Option<&[String]>, tu: Option<(i64, i64)>,
                proto: &cs::Proto) -> (cs::Summary, String) {
    let exe = &code.exe;
    let tu = tu.unwrap_or((exe.base, exe.base + exe.size));
    let mut an = cs::Analyzer::new(exe, Some(tu), 3, HashMap::new(), HashSet::new());
    let s = an.summarize_regs(va, conv, nparams, 0, regs).unwrap();
    let mut s = cs::clone_summary(&s);
    s.returns = Some(proto.ret != "void");
    let mut text = String::new();
    cs::stub(&s, Some(proto), &mut text);
    (s, text)
}

fn vary_line(proto: &cs::Proto) -> Option<String> {
    let re = il2c::re!(r"^(?:(const\s+)?(unsigned\s+|signed\s+)?(int|long|short|char|bool|float|double|\w+\s*\*+))$");
    if proto.cls.is_some() || !proto.params.iter().all(|(t, _, _)| re.is_match(il2c::py_strip(t))) {
        return None;
    }
    let n = il2c::re!(r"\W").replace_all(&proto.name, "_").into_owned();
    Some(format!("extern \"C\" __declspec(dllexport) void ltcgstub_vary_{}(void) {{ volatile int v = 0; {}({}); }}", n, proto.name,
                 proto.params.iter().map(|(t, _, _)| format!("({})v", t)).collect::<Vec<_>>().join(", ")))
}

/// calleesum's memory-pattern stub, plus the kill set and the convention of the original at va.
#[allow(clippy::too_many_arguments)]
fn make_stub(code: &Code, va: i64, proto_text: &str, regs: Option<Vec<String>>, std: Option<bool>, out: &mut String, vary: bool,
             tu: Option<(i64, i64)>) {
    if code.x64 {
        return make_stub64(code, va, proto_text, regs, std, out, vary, tu);
    }
    let f = code.facts(va);
    let proto = parse_proto(proto_text);
    let conv = proto.conv.clone();
    let this_reg: Vec<String> = if conv == "thiscall" { vec!["ecx".into()] } else { vec![] };
    let custom = f.conv.starts_with("custom") || regs.as_ref().is_some_and(|r| !r.is_empty() && *r != this_reg);
    let regs = if regs.is_none() && f.conv.starts_with("custom") { Some(f.inputs.clone()) } else { regs };
    let std = std.unwrap_or(!custom);
    let npar = proto.params.len() as i64;
    let mut nparams = proto.params.iter().map(|p| p.2).sum::<i64>() - if conv == "fastcall" { 2.min(npar) } else { 0 };
    let (s, mut text) = match &regs {
        Some(r) if custom && !r.is_empty() => {
            nparams = 0.max(npar + (conv == "thiscall") as i64 - r.len() as i64);
            summary_text(code, va, Some("cdecl"), Some(nparams), Some(r), tu, &proto)
        }
        _ => summary_text(code, va, Some(&conv), Some(nparams), None, tu, &proto),
    };
    let kill: Vec<&String> = f.kill.iter().filter(|r| VOL.contains(&r.as_str())).collect();
    let mut want: BTreeSet<&str> = kill.iter().map(|s| s.as_str()).collect();
    if text.contains("calleesum_ext(") || text.contains("calleesum_pass(") {
        want.clear();
    }
    let mut lines: Vec<&str> = vec![];
    if want.contains("edx") {
        lines.push(KILL_EDX);
    }
    if want.contains("ecx") {
        lines.push(KILL_ECX);
    }
    if want == BTreeSet::from(["eax"]) && proto.ret == "void" {
        lines.push(KILL_EAX);
    }
    let mut fold: Vec<&str> = vec![];
    if proto.ret != "void" && !lines.is_empty() {
        fold = lines.iter().map(|l| if l.contains("<<") { "<<" } else { "/" }).collect();
        lines.clear();
    }
    let xmm: Vec<&String> = f.kill.iter().filter(|r| r.starts_with("xmm")).collect();
    let mut head = vec![format!("// ---- ltcgstub for {:08x}: kill set {}; convention {} (ret {}) ----", va, or_dash(&f.kill, "none"), f.conv, f.pop)];
    if !xmm.is_empty() {
        head.push(format!("// NOTE: the original also writes {}; a stub does that only with a float computation under /arch:SSE (not generated)",
                          xmm.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")));
    }
    if custom {
        head.push(format!("// custom convention: register arguments {} (in the declaration's parameter order, `this` first); \
                           the stub must not be exported or have its address taken", regs.clone().unwrap_or_default().join(",")));
    }
    if kill.is_empty() {
        head.push("// NOTE: the original writes no volatile register; a stub that loads a stack parameter or returns a value writes \
                   eax: check with `cmp --check-stubs`".into());
    }
    if !s.grd.is_empty() && proto.ret != "void" && s.returned.is_empty() {
        text = il2c::re!(r"(?m)^(\s+return \(([^;]*)\))(?:\(void\*\))?cs;$")
            .replace_all(&text, |c: &regex::Captures| format!("{}(void*)ltcgstub_gread;   // a value read from a global, as the original", &c[1]))
            .into_owned();
        if text.contains("ltcgstub_gread") {
            head.push("extern void* ltcgstub_gread;".into());
        }
    }
    if !fold.is_empty() {
        text = il2c::re!(r"(?m)^    return \(([^()]*)\)(.*?);(?:\s*//.*)?$").replacen(&text, 1, |c: &regex::Captures| {
            let (ty, e) = (&c[1], &c[2]);
            let mut v = format!("(int)({})", e);
            for op in &fold {
                v = format!("({} {} ltcgstub_k[1])", v, op);
            }
            format!("    return ({}){}{};   // kill set: the returned value goes through {}", ty, if ty.contains('*') { "(void*)" } else { "" }, v,
                    fold.iter().map(|o| if *o == "<<" { "shl r, cl (ecx)" } else { "idiv (edx)" }).collect::<Vec<_>>().join(" and "))
        }).into_owned();
    }
    let mut uses: Vec<String> = vec![];
    if custom {
        let mut allp: Vec<String> = if conv == "thiscall" { vec!["this".into()] } else { vec![] };
        allp.extend(proto.params.iter().map(|p| p.1.clone()));
        let rot = ["eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"];
        // reg_of: a dict by parameter name (a repeated name keeps its first position, the last register)
        let mut reg_of: Vec<(String, String)> = vec![];
        for (k, r) in regs.clone().unwrap_or_default().iter().enumerate() {
            if k < allp.len() {
                match reg_of.iter_mut().find(|x| x.0 == allp[k]) { Some(x) => x.1 = r.clone(), None => reg_of.push((allp[k].clone(), r.clone())) }
            }
        }
        let mut sorted = reg_of.clone();
        sorted.sort_by_key(|(_, r)| rot.iter().position(|x| x == r).unwrap_or(9));
        for (nm, r) in &sorted {
            uses.push(format!("    ltcgstub_k[0] = (int){};{}// {} arrives in {}", nm, spaces(22 - nm.len() as i64), nm, r));
        }
        for (k, nm) in allp.iter().skip(reg_of.len()).enumerate() {
            if s.direct.contains(&(4 + 4 * k as I)) {
                uses.push(format!("    ltcgstub_k[1] = (int){};{}// stack parameter the original reads (not dead)", nm, spaces(22 - nm.len() as i64)));
            } else {
                head.push(format!("// NOTE: {} is never read by the original: c2 removes it (dead parameter, the callers do not pass it); \
                                   the stub does not use it either", nm));
            }
        }
    }
    let mut body: Vec<String> = vec![];
    for ln in text.lines() {
        body.push(ln.to_string());
        if ln == "{" {
            if std {
                body.push(EXPORT.into());
            }
            if !lines.is_empty() || !uses.is_empty() || !fold.is_empty() {
                body.push(KILL_DECL.into());
            }
            body.extend(uses.iter().cloned());
            body.extend(lines.iter().map(|s| s.to_string()));
            lines.clear();
        }
    }
    let mut out_lines: Vec<String> = vec![];
    for ln in body {
        if ln.starts_with("    return ") || ln == "}" {
            out_lines.extend(lines.iter().map(|s| s.to_string()));
            lines.clear();
        }
        out_lines.push(ln);
    }
    if vary {
        out_lines.extend(vary_line(&proto));
    }
    head.extend(out_lines);
    out.push_str(&(head.join("\n") + "\n"));
}

fn is_float(t: &str) -> bool {
    il2c::re!(r"^(const\s+)?(float|double|long\s+double)$").is_match(t)
}

/// x64 (cl 17.00): calleesum's stub, every parameter the original reads kept live, the kill set made by live values.
#[allow(clippy::too_many_arguments)]
fn make_stub64(code: &Code, va: i64, proto_text: &str, regs: Option<Vec<String>>, std: Option<bool>, out: &mut String, vary: bool,
               tu: Option<(i64, i64)>) {
    if regs.as_ref().is_some_and(|r| !r.is_empty()) {
        sysexit("ltcgstub: --regs / regs= do not apply on x64: cl 17.00 makes no custom conventions under /LTCG");
    }
    let f = code.facts(va);
    let proto = parse_proto(proto_text);
    let member = proto.conv == "thiscall";
    let mut allp: Vec<(String, String)> = if member { vec![("void*".into(), "this".into())] } else { vec![] };
    allp.extend(proto.params.iter().map(|p| (p.0.clone(), p.1.clone())));
    let (_s, text) = summary_text(code, va, Some("x64"), Some(allp.len() as i64), None, tu, &proto);
    let q = code.exe.quick64(va, 0);
    let used: BTreeSet<i64> = q.0.iter().copied().chain(4..4 + q.1 as i64).collect();
    let mut want: Vec<&str> = VOL64.iter().copied().filter(|r| f.kill.iter().any(|k| k == r)).collect();
    let mut wantx: Vec<&str> = XMM64.iter().copied().filter(|r| f.kill.iter().any(|k| k == r)).collect();
    let (mut held, mut early, mut late): (HashSet<String>, Vec<String>, Vec<String>) = (HashSet::new(), vec![], vec![]);
    for (k, (ty, nm)) in allp.iter().enumerate() {
        if !used.contains(&(k as i64)) {
            continue;
        }
        let fl = is_float(il2c::py_strip(ty));
        let reg = if k < 4 { Some(if fl { format!("xmm{}", k) } else { ARGS64[k].to_string() }) } else { None };
        let ln = if fl {
            format!("    ltcgstub_kd[0] = {};{}// read by the original: stays a parameter", nm, spaces(22 - nm.len() as i64))
        } else {
            format!("    ltcgstub_k[0] = (int){}{};{}// read by the original: stays a parameter", if ty.contains('*') { "(__int64)" } else { "" },
                    nm, spaces(18 - nm.len() as i64))
        };
        match reg {
            Some(r) if !want.contains(&r.as_str()) && !wantx.contains(&r.as_str()) => {
                held.insert(r);
                late.push(ln);
            }
            _ => early.push(ln),
        }
    }
    let unused: Vec<&String> = allp.iter().enumerate().filter(|(k, _)| !used.contains(&(*k as i64))).map(|(_, p)| &p.1).collect();
    let ret = il2c::py_strip(&proto.ret).to_string();
    let retx = is_float(&ret);
    if text.contains("calleesum_ext(") || text.contains("calleesum_pass(") {
        want.clear();
        wantx.clear();
    }
    let free: Vec<&str> = VOL64.iter().copied().filter(|r| !held.contains(*r)).collect();
    let freex: Vec<&str> = XMM64.iter().copied().filter(|r| !held.contains(*r) && !(retx && *r == "xmm0")).collect();
    let mut n = want.iter().filter_map(|r| free.iter().position(|x| x == r).map(|p| p + 1)).max().unwrap_or(0);
    let nx = wantx.iter().filter_map(|r| freex.iter().position(|x| x == r).map(|p| p + 1)).max().unwrap_or(0);
    if ret != "void" && !retx && n == 1 && free.first() == Some(&"rax") {
        n = 0;
    }
    let mut made: BTreeSet<&str> = free[..n].iter().chain(freex[..nx].iter()).copied().collect();
    if retx {
        made.insert("xmm0");
    } else if ret != "void" {
        made.insert("rax");
    }
    let mut lines: Vec<String> = vec![];
    if n > 0 {
        lines.push(format!("    {{ int {};   // kill set: {} ints live at once take {}",
                           (0..n).map(|j| format!("k{} = ltcgstub_k[{}]", j, j % 8)).collect::<Vec<_>>().join(", "), n, free[..n].join(",")));
        lines.push(format!("      {} }}", (0..n).map(|j| format!("ltcgstub_k[{}] = k{};", j % 8, j)).collect::<Vec<_>>().join(" ")));
    }
    if nx > 0 {
        lines.push(format!("    {{ double {};   // kill set: {} doubles live at once take {}",
                           (0..nx).map(|j| format!("d{} = ltcgstub_kd[{}]", j, j % 8)).collect::<Vec<_>>().join(", "), nx, freex[..nx].join(",")));
        lines.push(format!("      {} }}", (0..nx).map(|j| format!("ltcgstub_kd[{}] = d{};", j % 8, j)).collect::<Vec<_>>().join(" ")));
    }
    let mut head = vec![format!("// ---- ltcgstub for {:x}: kill set {}; convention win64 ----", va, or_dash(&f.kill, "none"))];
    let wantall: BTreeSet<&str> = want.iter().chain(wantx.iter()).copied().collect();
    let exact = made == wantall && !(retx && nx > 0);
    if !exact {
        let mut m: Vec<String> = made.iter().map(|s| s.to_string()).collect();
        m.sort_by_key(|r| regkey(r));
        head.push(format!("// NOTE: this stub writes {}, the original {} (registers are taken in order, a parameter register is not \
                           rewritten): check with `cmp --check-stubs`", or_dash(&m, "none"), or_dash(&f.kill, "none")));
    }
    for nm in unused {
        head.push(format!("// NOTE: {} is never read by the original: c2 removes it (dead parameter, the callers do not pass it); \
                           the stub does not use it either", nm));
    }
    let std = std.unwrap_or(false);
    if std {
        head.push("// exported: the callers then treat it as killing every volatile register (17.00 does not use an exported \
                   callee's kill set)".into());
    }
    let mut body: Vec<String> = vec![];
    for ln in text.lines() {
        if ln.starts_with("    return ") || ln == "}" {
            body.append(&mut late);
        }
        body.push(ln.to_string());
        if ln == "{" {
            if std {
                body.push(EXPORT.into());
            }
            body.push("    volatile int ltcgstub_k[8]; volatile double ltcgstub_kd[8];".into());
            body.extend(early.iter().cloned());
            body.extend(lines.iter().cloned());
        }
    }
    if vary {
        body.extend(vary_line(&proto));
    }
    head.extend(body);
    out.push_str(&(head.join("\n") + "\n"));
}

/// Lines `VA  DECL  [regs=eax,ecx] [std|custom]` (# comments).
type ProtoLine = (i64, String, Option<Vec<String>>, Option<bool>);

fn read_protos(path: &str) -> Vec<ProtoLine> {
    let text = std::fs::read(path).map(|b| trace::driver::read_cp1252(&b))
        .unwrap_or_else(|_| crash(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", il2c::py_repr(path))));
    let re = il2c::re!(r"^([0-9a-fA-Fx]+)\s+(.*?)(?:\s+regs=([\w,]+))?(?:\s+(std|custom))?\s*$");
    let mut out = vec![];
    for ln in text.lines() {
        let ln = il2c::py_strip(ln.split('#').next().unwrap());
        if ln.is_empty() {
            continue;
        }
        let Some(m) = re.captures(ln) else { sysexit(&format!("bad line in {}: {}", path, ln)) };
        out.push((int16(&m[1]), m[2].to_string(), m.get(3).map(|x| x.as_str().split(',').map(String::from).collect()),
                  m.get(4).map(|x| x.as_str() == "std")));
    }
    out
}

// ---- compare ----------------------------------------------------------------------------------------------------
fn disasm(code: &Code, va: i64, n: i64) -> (Vec<u8>, Vec<CsDetInsn>) {
    let b = code.exe.read(va as I, n.max(0) as usize);
    let md = Disassembler::new(code.x64).unwrap_or_else(|e| c2core::die(&e));
    let ins = md.disasm_detail(&b, va as u64, 0);
    (b, ins)
}

fn le(b: &[u8], o: usize) -> I {
    let s = &b[o.min(b.len())..(o + 4).min(b.len())];
    s.iter().rev().fold(0, |a, &x| (a << 8) | x as I)
}

/// (bytes, mask offsets) of [va, va+n): in-image absolute operands and rel32 targets leaving the range.
fn masked(code: &Code, va: i64, n: i64) -> (Vec<u8>, HashSet<i64>) {
    let exe = &code.exe;
    let x64 = code.x64;
    let (b, ins) = disasm(code, va, n);
    let mut m = HashSet::new();
    for i in &ins {
        let o = i.address as i64 - va;
        for (at, size) in [(i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)] {
            if at != 0 && size == 4 {
                let v = le(&b, (o + at as i64) as usize);
                if exe.in_image(v) {
                    m.extend(o + at as i64..o + at as i64 + 4);
                }
            }
        }
        if x64 && i.disp_offset != 0 && i.disp_size == 4 && i.ops.iter().any(|op| op.typ == OP_MEM && op.base == REG_RIP) {
            m.extend(o + i.disp_offset as i64..o + i.disp_offset as i64 + 4);
        }
        if i.id == CALL || i.id == JMP || i.groups.contains(&GRP_JUMP) {
            if i.ops.first().is_some_and(|op| op.typ == OP_IMM) && i.size >= 5 {
                let t = if x64 { i.ops[0].imm } else { i.ops[0].imm & 0xffff_ffff };
                if !(va <= t && t < va + n) {
                    m.extend(o + i.size as i64 - 4..o + i.size as i64);
                }
            }
        }
    }
    let img = |o: i64| o + 4 <= n && exe.in_image(le(&b, o as usize) + if x64 { exe.base as I } else { 0 });
    let mut o = (-va).rem_euclid(4);
    while o + 8 <= n {
        if img(o) && img(o + 4) {
            while img(o) {
                m.extend(o..o + 4);
                o += 4;
            }
        } else {
            o += 4;
        }
    }
    (b, m)
}

fn instrs(code: &Code, va: i64, n: i64) -> Vec<(i64, i64, String, String)> {
    disasm(code, va, n).1.into_iter().map(|i| (i.address as i64 - va, i.size as i64, i.mnemonic, i.op_str)).collect()
}

fn byte(b: &[u8], k: i64) -> u8 {
    *b.get(k as usize).unwrap_or_else(|| crash("IndexError: index out of range"))
}

/// Byte and register comparison of our function at uva (our DLL) with the original at ova: exact?
fn compare(orig: &Code, ova: i64, ours: &Code, uva: i64, show: bool) -> bool {
    // `import tsweep`: a partial build (17.00) notes its missing 'regs' / 'scratch' hooks on stderr
    let b = c2core::Build::select(None);
    if b.table.as_ref().and_then(|t| t.get("partial")).and_then(|v| v.as_bool()).unwrap_or(false) {
        let _ = c2core::c2build::hooks(&b, "regs", true);
        let _ = c2core::c2build::hooks(&b, "scratch", true);
    }
    let on = orig.end(ova) - ova;
    let un = ours.end(uva) - uva;
    let (ob, om) = masked(orig, ova, on);
    let (ub, um) = masked(ours, uva, un);
    let (oi, ui) = (instrs(orig, ova, on), instrs(ours, uva, un));
    let x64b = c2core::Build::select(None).get("arch").and_then(|v| v.as_str()) == Some("x64");
    let ours_l = c2core::listing::Instrs { raw: ui.iter().map(|x| (x.2.clone(), x.3.clone())).collect(), ..Default::default() };
    let rd = c2core::tsweep::regdiff(&ours_l, &oi.iter().map(|x| (x.2.clone(), x.3.clone())).collect::<Vec<_>>(), x64b);
    let nb = (0..on.min(un)).filter(|k| !om.contains(k) && !um.contains(k) && byte(&ob, *k) != byte(&ub, *k)).count() as i64 + (on - un).abs();
    let exact = on == un && nb == 0;
    let mut lines = vec![];
    for k in 0..oi.len().max(ui.len()) {
        let (x, y) = (oi.get(k), ui.get(k));
        let same = match (x, y) {
            (Some(x), Some(y)) => x.0 == y.0 && x.1 == y.1
                && (0..x.1).all(|j| byte(&ob, x.0 + j) == byte(&ub, y.0 + j) || om.contains(&(x.0 + j)) || um.contains(&(y.0 + j))),
            _ => false,
        };
        if !same {
            let at = x.map(|x| x.0).unwrap_or_else(|| y.unwrap().0);
            let xs = x.map(|x| format!("{} {}", x.2, x.3).chars().take(34).collect::<String>()).unwrap_or("-".into());
            let ys = y.map(|y| format!("{} {}", y.2, y.3)).unwrap_or("-".into());
            lines.push(format!("  {:04x}  orig {:<34} ours {}", at, xs, ys));
        }
    }
    print!("compare: original {:08x} {} bytes, ours {} bytes; {}; {} bytes differ (masked), {} of {} instructions differ positionally; \
            regdiff {}\n", ova, on, un, if exact { "BYTE-EXACT (relocations masked)" } else { "not exact" }, nb, lines.len(), oi.len(), rd);
    if show {
        for l in lines.iter().take(40) {
            println!("{}", l);
        }
    }
    exact
}

fn new_code(path: &str) -> Code {
    if !std::path::Path::new(path).exists() {
        // calleesum.Exe opens the file with pefile, whose mmap open reports the Windows error on Windows
        let why = if cfg!(windows) { "[WinError 2] The system cannot find the file specified" } else { "[Errno 2] No such file or directory" };
        crash(&format!("FileNotFoundError: {}: {}", why, il2c::py_repr(path)));
    }
    Code::new(Exe::new(path))
}

fn tu_arg(t: Option<&str>) -> Option<(i64, i64)> {
    // Python: tuple(int(x, 16) for x in a.tu.split("-")); calleesum reads tu[0] and tu[1] only (extra parts ignored)
    // ponytail: one part raises IndexError here, Python only when the analyzer first checks a callee against --tu
    t.filter(|t| !t.is_empty()).map(|t| {
        let p: Vec<i64> = t.split('-').map(int16).collect();
        if p.len() < 2 {
            crash("IndexError: tuple index out of range");
        }
        (p[0], p[1])
    })
}

/// `c2scope ltcgstub ...` = tools/ltcgstub.py
pub fn run(mut argv: Vec<String>) -> i32 {
    use il2c::argp::*;
    c2core::take_c2(&mut argv);
    let mut cl: Vec<String> = vec![];
    if let Some(k) = argv.iter().position(|a| a == "--") {
        cl = argv[k + 1..].to_vec();
        argv.truncate(k);
    }
    if argv.is_empty() || !["facts", "callees", "stub", "stubs", "cmp"].contains(&argv[0].as_str()) {
        sysexit(&format!("{}\n", DOC));
    }
    let sub = argv.remove(0);
    let prog: &'static str = Box::leak(format!("ltcgstub.py {}", sub).into_boxed_str());
    let help = match sub.as_str() { "facts" => H_FACTS, "callees" => H_CALLEES, "stub" => H_STUB, "stubs" => H_STUBS, _ => H_CMP };
    let mut args = vec![pos("exe")];
    match sub.as_str() {
        "facts" => args.push(Arg { optional: false, ..pos_many("va") }),
        "callees" | "stub" => args.push(pos("va")),
        "stubs" => {}
        _ => {
            args.extend([pos("va"), pos("target"), opt(&["--func"], "func").req(), opt(&["--with"], "more").dflt(""),
                         opt(&["--export"], "export").dflt(""), opt(&["--keep"], "keep"), opt(&["--check-stubs"], "check_stubs"),
                         flag(&["--quiet"], "quiet"), flag(&["--no-gl"], "no_gl")]);
        }
    }
    if sub == "stub" || sub == "stubs" {
        args.extend([flag(&["--vary"], "vary"), opt(&["--tu"], "tu")]);
    }
    args.extend([opt(&["--proto"], "proto"), opt(&["--regs"], "regs"), flag(&["--std"], "std"), opt(&["--protos"], "protos"),
                 opt(&["--out"], "out"), opt(&["--prelude"], "prelude")]);
    let usage: String = help.split("\n\n").next().unwrap().to_string() + "\n";
    let p = Parser { prog, usage: usage.clone(), help: help.to_string(), args };
    let a = p.parse(&argv);
    if sub == "facts" && a.list("va").is_empty() {
        eprint!("{}", usage);
        eprintln!("{}: error: the following arguments are required: va", prog);
        return 2;
    }
    let code = new_code(a.get("exe").unwrap());
    let mut out = String::new();
    match sub.as_str() {
        "facts" => {
            for v in a.list("va") {
                show_facts(&code, int16(&v), &mut out);
                print!("{}", out);
                out.clear();
            }
            0
        }
        "callees" => {
            let va = int16(a.get("va").unwrap());
            let f = show_facts(&code, va, &mut out);
            print!("{}", out);
            out.clear();
            for (&site, &t) in &f.calls {
                let keep = live_across(&code, site);
                print!("  {:08x} call {:08x}  keeps {:<10} | ", site, t, or_dash(&keep, "-"));
                let g = show_facts(&code, t, &mut out);
                print!("{}", out);
                out.clear();
                let bad: Vec<&String> = keep.iter().filter(|r| g.kill.contains(r)).collect();
                if !bad.is_empty() {
                    println!("      ! the caller reads {} after the call, which the callee writes: a return value, or the facts are wrong",
                             bad.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","));
                }
            }
            for site in &f.indirect {
                println!("  {:08x} indirect call: every volatile register is killed", site);
            }
            0
        }
        "stub" => {
            let Some(proto) = a.get("proto") else { sysexit("stub needs --proto") };
            make_stub(&code, int16(a.get("va").unwrap()), proto, a.get("regs").map(|r| r.split(',').map(String::from).collect()),
                      if a.flag("std") { Some(true) } else { None }, &mut out, a.flag("vary"), tu_arg(a.get("tu")));
            print!("{}", out);
            0
        }
        "stubs" => {
            let Some(protos) = a.get("protos") else { sysexit("stubs needs --protos FILE") };
            let base = |p: &str| std::path::Path::new(p).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            out.push_str(&format!("// generated by tools/ltcgstub.py stubs {} --protos {}: compile-only, /GL, not decompilations\n",
                                  base(a.get("exe").unwrap()), base(protos)));
            if let Some(pre) = a.get("prelude") {
                let t = std::fs::read(pre).map(|b| trace::driver::read_cp1252(&b))
                    .unwrap_or_else(|_| crash(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", il2c::py_repr(pre))));
                out.push_str(&(t + "\n"));
            }
            let tu = tu_arg(a.get("tu"));
            for (va, proto, regs, std) in read_protos(protos) {
                make_stub(&code, va, &proto, regs, std, &mut out, a.flag("vary"), tu);
                out.push('\n');
            }
            if let Some(o) = a.get("out") {
                let t = if cfg!(windows) { out.replace('\n', "\r\n") } else { out.clone() };
                std::fs::write(o, t.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>()).unwrap_or_else(|e| c2core::die(&e.to_string()));
                println!("wrote {}", o);
            } else {
                print!("{}", out);
            }
            0
        }
        _ => cmp(&a, &code, &cl),
    }
}

fn cmp(a: &il2c::argp::Ns, code: &Code, cl: &[String]) -> i32 {
    if !trace::ltcg::x64() {
        // user's choice 2026-12-05: x86 compiles (cl 13.10 / 14.00 / 15.00) cannot run on this machine, so stay in Python
        sysexit("ltcgstub cmp: not ported: x86 path (build with --c2 17.00, or use tools/ltcgstub.py)");
    }
    let split = |s: &str| s.split(',').filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>();
    let exports = split(a.get("export").unwrap_or(""));
    let more = split(a.get("more").unwrap_or(""));
    std::env::set_var("CCACHE", "0");
    let d = match a.get("keep") {
        Some(k) => trace::ccache::abspath(k),
        None => trace::mkdtemp(&std::env::temp_dir(), "ltcgstub_"),
    };
    let _ = std::fs::create_dir_all(&d);
    let mut srcs = vec![trace::ccache::abspath(a.get("target").unwrap())];
    srcs.extend(more.iter().map(|m| trace::ccache::abspath(m)));
    let mut cla: Vec<String> = vec!["/nologo".into(), "/c".into(), "/O2".into()];
    cla.extend(cl.iter().cloned());
    let (_rc, text, dll) = trace::ltcg::build(&srcs, &cla, std::path::Path::new(&d), &exports, false, &[], None, !a.flag("no_gl"));
    let Some(dll) = dll else {
        trace::driver::write_out(&text);
        sysexit("build failed");
    };
    let funcs = trace::ltcg::read_map(&dll.with_extension("map"));
    let func = a.get("func").unwrap();
    let Some((name, uva)) = funcs.iter().find(|(n, _, _)| c2core::func_match(func, n)).map(|(n, v, _)| (n.clone(), *v as i64)) else {
        let all: String = funcs.iter().map(|f| f.0.as_str()).collect::<Vec<_>>().join(" ").chars().take(600).collect();
        sysexit(&format!("no function matching {} in the map: {}", il2c::py_repr(func), all));
    };
    let ours = Code::new(Exe::new(&dll.to_string_lossy()));
    println!("ours: {} at {:08x} ({})", name, uva, dll.parent().map(|p| p.display().to_string()).unwrap_or_default());
    let ova = int16(a.get("va").unwrap());
    let exact = compare(code, ova, &ours, uva, !a.flag("quiet"));
    let (of, uf) = (code.facts(ova), ours.facts(uva));
    let (oc, uc): (Vec<(i64, i64)>, Vec<(i64, i64)>) = (of.calls.into_iter().collect(), uf.calls.into_iter().collect());
    let byaddr: HashMap<i64, &str> = funcs.iter().map(|(n, v, _)| (*v as i64, n.as_str())).collect();
    for k in 0..oc.len().max(uc.len()) {
        let (o, u) = (oc.get(k), uc.get(k));
        let og = o.map(|o| code.facts(o.1));
        let ug = u.filter(|u| byaddr.contains_key(&u.1)).map(|u| ours.facts(u.1));
        let ours_name = u.map(|u| byaddr.get(&u.1).map(|s| s.to_string()).unwrap_or(format!("{:08x}", u.1)).chars().take(40).collect::<String>())
            .unwrap_or("-".into());
        println!("  call {}: orig {} kill {:<12} entry {:<10} | ours {} kill {:<12} entry {}", k + 1,
                 o.map(|o| format!("{:08x}", o.1)).unwrap_or("-".into()),
                 og.as_ref().map(|g| g.kill.join(",")).unwrap_or("-".into()), og.as_ref().map(|g| g.inputs.join(",")).unwrap_or("-".into()),
                 ours_name, ug.as_ref().map(|g| g.kill.join(",")).unwrap_or("(no body: all)".into()),
                 ug.as_ref().map(|g| g.inputs.join(",")).unwrap_or("-".into()));
    }
    if let Some(cs_) = a.get("check_stubs") {
        for (va, proto, _regs, _std) in read_protos(cs_) {
            let full = parse_proto(&proto).name;
            let nm = full.rsplit("::").next().unwrap().to_string();
            let re = regex::Regex::new(&format!(r"(^|[?_@]){}(@|$)", regex::escape(&nm))).unwrap();
            let Some(mine) = funcs.iter().find(|(n, _, _)| re.is_match(n)) else {
                println!("  stub {:08x} {}: not in the image (inlined? add noinline)", va, nm);
                continue;
            };
            let (g, h) = (code.facts(va), ours.facts(mine.1 as i64));
            let vol: Vec<&str> = if code.x64 { VOL64.iter().chain(XMM64.iter()).copied().collect() } else { VOL.to_vec() };
            let ks = |f: &Facts| vol.iter().filter(|r| f.kill.iter().any(|k| k == *r)).map(|s| s.to_string()).collect::<Vec<_>>();
            let kk = |f: &Facts| f.kill.iter().filter(|x| vol.contains(&x.as_str())).cloned().collect::<Vec<_>>().join(",");
            let ok = ks(&g) == ks(&h) && g.inputs == h.inputs && g.pop == h.pop;
            println!("  stub {:08x} {:<28} orig kill {:<10} entry {:<8} ret {} | stub kill {:<10} entry {:<8} ret {}  {}", va,
                     nm.chars().take(28).collect::<String>(), kk(&g), or_dash(&g.inputs, "-"), g.pop, kk(&h), or_dash(&h.inputs, "-"), h.pop,
                     if ok { "ok" } else { "DIFFERS" });
        }
    }
    if exact { 0 } else { 1 }
}

// ---- texts (generated from tools/ltcgstub.py: its __doc__ and argparse -h per subcommand) ----
const DOC: &str = r##"ltcgstub: what an /LTCG caller's code depends on in its callees, read from the original executable, as /GL stubs.

Doc: docs/c2/ltcg.md. Under link /LTCG c2 generates every function seeing all /GL objects. A caller's code then
depends on its own body, the bodies of callees that get inlined, and, for callees that stay calls, only:
  1. the memory summary (callee.md: which pointer parameters / globals are read or written, escapes),
  2. the register kill set: the volatile registers the callee's final code writes (MscCollectUsedRegs ->
     CGNODE+0x60 -> LoAddCallScratchRegs: kill = volatile & used), transitively through its own calls,
  3. the calling convention: standard, or the custom one c2 gives a function nothing outside the /GL set reaches
     (MdmFlexParams: a parameter its own entry block loads into a register arrives in that register).
This tool reads 2 and 3 from the original machine code (1 through tools/calleesum.py), writes stubs that give c2
the same three facts, builds a target with them under /LTCG (tools/c2ltcg.py) and compares the result.

usage:
  ltcgstub.py facts EXE VA [VA...]                    kill set, entry registers, ret N, convention of each callee
  ltcgstub.py callees EXE VA                          the direct callees of a caller, with their facts, and the
                                                      registers the caller keeps across each call
  ltcgstub.py stub EXE VA --proto 'DECL' [--regs eax,ecx] [--std] [--vary]
                                                      one stub (calleesum's memory pattern + kill set + convention)
  ltcgstub.py stubs EXE --protos FILE [--out stubs.cpp] [--prelude FILE] [--vary]
                                                      every stub of FILE (lines `VA  DECL  [regs=eax,ecx] [std]`)
  ltcgstub.py cmp EXE VA TARGET.cpp --func NAME [--with a.cpp,b.cpp] [--export SYM,...] [--keep DIR]
                  [--check-stubs FILE] [--no-gl] [--quiet] [-- <cl args>]
                                                      /GL-compile, link /LTCG, compare NAME with the original at VA

Stub properties and what c2 reads from them (docs/c2/ltcg.md section 5):
  noinline                       the callee stays a call (Inline)
  calleesum lines                memory summary, ItfSummarizeFuncInterf (callee.md)
  ltcgstub_k lines               kill set: dst registers of the stub's final IL (a volatile local's `/` writes
                                 eax+edx, `<<` writes eax+ecx; a return value writes eax)
  #pragma comment(linker, "/EXPORT:" __FUNCDNAME__)
                                 standard convention: the linker reports the symbol as referenced from outside,
                                 LtcgMarkExtRefSyms sets SSR+0x20 |= 0x2000 and MdmAllowFlexParams refuses
  no export, --regs              custom convention: the stub's entry block uses its register parameters first, in
                                 the order given, so its own allocation loads them into the registers c2 then
                                 makes the convention (checked by `cmp --check-stubs`)

x64 images (PE32+, cl 17.00 `--c2 17.00`; docs/c2/ltcg.md 12): the volatile set is rax rcx rdx r8-r11 and xmm0-5,
capstone decodes 64-bit, function extents come from .pdata, jump tables hold RVAs. 17.00 has no custom
conventions (no MdmFlexParams: arguments stay in rcx rdx r8 r9 / xmm0-3 and on the stack), but it does remove dead
parameters at the callers, fold constant arguments (WPA) and use the callee's kill set -- except for an exported
callee, whose callers assume every volatile register is killed. So an x64 stub is not exported (unless --std / std),
keeps every parameter the original reads, and makes its kill set with values that are live at the same time (n ints
take the first n free registers of rax rcx rdx r8 r9 r10 r11, n doubles xmm0, xmm1 ..). --regs does not apply."##;
const H_FACTS: &str = r##"usage: ltcgstub.py facts [-h] [--proto PROTO] [--regs REGS] [--std]
                         [--protos PROTOS] [--out OUT] [--prelude PRELUDE]
                         exe va [va ...]

positional arguments:
  exe
  va

options:
  -h, --help         show this help message and exit
  --proto PROTO
  --regs REGS
  --std
  --protos PROTOS
  --out OUT
  --prelude PRELUDE
"##;
const H_CALLEES: &str = r##"usage: ltcgstub.py callees [-h] [--proto PROTO] [--regs REGS] [--std]
                           [--protos PROTOS] [--out OUT] [--prelude PRELUDE]
                           exe va

positional arguments:
  exe
  va

options:
  -h, --help         show this help message and exit
  --proto PROTO
  --regs REGS
  --std
  --protos PROTOS
  --out OUT
  --prelude PRELUDE
"##;
const H_STUB: &str = r##"usage: ltcgstub.py stub [-h] [--vary] [--tu TU] [--proto PROTO] [--regs REGS]
                        [--std] [--protos PROTOS] [--out OUT]
                        [--prelude PRELUDE]
                        exe va

positional arguments:
  exe
  va

options:
  -h, --help         show this help message and exit
  --vary             add an exported caller with unknown arguments (cl 14.00 /
                     15.00: keeps WPA from folding a constant argument into
                     the stub)
  --tu TU            LO-HI: the VA range of the /GL code (direct callees there
                     count as summarised); default the whole image
  --proto PROTO
  --regs REGS
  --std
  --protos PROTOS
  --out OUT
  --prelude PRELUDE
"##;
const H_STUBS: &str = r##"usage: ltcgstub.py stubs [-h] [--vary] [--tu TU] [--proto PROTO] [--regs REGS]
                         [--std] [--protos PROTOS] [--out OUT]
                         [--prelude PRELUDE]
                         exe

positional arguments:
  exe

options:
  -h, --help         show this help message and exit
  --vary             add an exported caller with unknown arguments (cl 14.00 /
                     15.00: keeps WPA from folding a constant argument into
                     the stub)
  --tu TU            LO-HI: the VA range of the /GL code (direct callees there
                     count as summarised); default the whole image
  --proto PROTO
  --regs REGS
  --std
  --protos PROTOS
  --out OUT
  --prelude PRELUDE
"##;
const H_CMP: &str = r##"usage: ltcgstub.py cmp [-h] --func FUNC [--with MORE] [--export EXPORT]
                       [--keep KEEP] [--check-stubs CHECK_STUBS] [--quiet]
                       [--no-gl] [--proto PROTO] [--regs REGS] [--std]
                       [--protos PROTOS] [--out OUT] [--prelude PRELUDE]
                       exe va target

positional arguments:
  exe
  va
  target

options:
  -h, --help            show this help message and exit
  --func FUNC
  --with MORE
  --export EXPORT
  --keep KEEP
  --check-stubs CHECK_STUBS
                        the protos file of the stubs: compare each stub's
                        facts with the original's
  --quiet
  --no-gl               baseline: ordinary objects, no /GL and no /LTCG
  --proto PROTO
  --regs REGS
  --std
  --protos PROTOS
  --out OUT
  --prelude PRELUDE
"##;
