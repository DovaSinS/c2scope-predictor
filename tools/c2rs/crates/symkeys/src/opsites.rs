//! tools/opsites.py: wanted commutative operand orders read off the original's code (docs/c2/symkeys.md section 13;
//! the method is DovaSinS's c2scope-predictor, MIT: a register-independent value graph over both listings, see the
//! Python module's docstring). `symkeys levers|sites --asm-vs ORIG.s --asm-ours BUNDLE.json` (prepare, from cmd.rs)
//! and `c2scope opsites orig SRC --func F --out ORIG.s [-- cl]` (our compile's listing in the ORIG.s format).
//! `--asm-vs` with <src> traces here (trace_bundle: symkeys' events + sort pointers + IL dumps + our listing).
//! TODO(port): a gzip bundle (.json.gz, the test fixtures) needs an inflater.
use crate::cmd::Args;
use crate::engine::Model;
use crate::model::Func;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

fn rx(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

// ------------------------------------------------------------------------------------------------- operand text

fn regs() -> &'static HashMap<String, (String, i64)> {
    static R: OnceLock<HashMap<String, (String, i64)>> = OnceLock::new();
    R.get_or_init(|| {
        let mut m = HashMap::new();
        let r64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        let r8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
        for (i, n) in r64.iter().enumerate() {
            m.insert(n.to_string(), (n.to_string(), 8));
            m.insert(format!("e{}", &n[1..]), (n.to_string(), 4));
            m.insert(n[1..].to_string(), (n.to_string(), 2));
            m.insert(r8[i].to_string(), (n.to_string(), 1));
        }
        for n in ["ah", "ch", "dh", "bh"] {
            m.insert(n.to_string(), (format!("r{}x", &n[..1]), 0));
        }
        for i in 8..16 {
            let n = format!("r{}", i);
            m.insert(n.clone(), (n.clone(), 8));
            m.insert(format!("{}d", n), (n.clone(), 4));
            m.insert(format!("{}w", n), (n.clone(), 2));
            m.insert(format!("{}b", n), (n.clone(), 1));
        }
        for i in 0..16 {
            m.insert(format!("xmm{}", i), (format!("xmm{}", i), 16));
            m.insert(format!("ymm{}", i), (format!("xmm{}", i), 32));
        }
        for i in 0..8 {
            m.insert(format!("mm{}", i), (format!("mm{}", i), 8));
            m.insert(format!("st({})", i), (format!("st{}", i), 10));
        }
        m.insert("st".into(), ("st0".into(), 10));
        m
    })
}

fn size_of(s: &str) -> i64 {
    match s { "byte" => 1, "word" => 2, "dword" => 4, "qword" => 8, "xmmword" => 16, "ymmword" => 32, "tbyte" => 10,
              "fword" => 6, "mmword" => 8, "oword" => 16, _ => 0 }
}

/// Python int(t, 0) on an ASCII token (whitespace and one sign allowed; no underscores).
fn py_int0(t: &str) -> Option<i128> {
    let t = t.trim();
    let (neg, t) = match t.as_bytes().first() { Some(b'-') => (true, &t[1..]), Some(b'+') => (false, &t[1..]), _ => (false, t) };
    let l = t.to_ascii_lowercase();
    let radix = |d: &str, r: u32| if !d.is_empty() && d.chars().all(|c| c.is_digit(r)) { i128::from_str_radix(d, r).ok() } else { None };
    let v = if let Some(h) = l.strip_prefix("0x") { radix(h, 16)? }
            else if let Some(o) = l.strip_prefix("0o") { radix(o, 8)? }
            else if let Some(b) = l.strip_prefix("0b") { radix(b, 2)? }
            else {
                if l.is_empty() || !l.bytes().all(|c| c.is_ascii_digit()) || (l.len() > 1 && l.starts_with('0') && l.bytes().any(|c| c != b'0')) {
                    return None;
                }
                l.parse().ok()?
            };
    Some(if neg { -v } else { v })
}

pub fn num(t: &str) -> Option<i128> {
    static H: OnceLock<Regex> = OnceLock::new();
    let t = t.trim().to_lowercase();
    let neg = t.starts_with('-');
    let t = t.trim_start_matches(['+', '-']);
    let v = if t.ends_with('h') && rx(&H, r"^[0-9][0-9a-f]*h$").is_match(t) { i128::from_str_radix(&t[..t.len() - 1], 16).ok() } else { py_int0(t) }?;
    Some(if neg { -v } else { v })
}

pub fn split_ops(ops: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        if ch == ',' && depth == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
            continue;
        }
        depth += (ch == '[') as i32;
        depth -= (ch == ']') as i32;
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
enum K { Reg, Mem, Imm, Txt }

#[derive(Clone, Debug)]
struct POp {
    k: K,
    r: String,
    w: i64,
    size: i64,
    isrip: bool,
    rip: Option<String>,
    disp: i128,
    base: Option<String>,
    index: Option<String>,
    scale: i128,
    seg: Option<String>,
    v: i128,
    t: String,
    a: usize,
}

impl POp {
    fn new(k: K) -> POp {
        POp { k, r: String::new(), w: 0, size: 0, isrip: false, rip: None, disp: 0, base: None, index: None, scale: 1, seg: None,
              v: 0, t: String::new(), a: 0 }
    }
    fn txt(s: &str) -> POp {
        POp { t: s.to_string(), ..POp::new(K::Txt) }
    }
}

/// One capstone operand -> reg / mem / imm / txt.
fn parse_op(t: &str) -> POp {
    static M: OnceLock<Regex> = OnceLock::new();
    static NM: OnceLock<Regex> = OnceLock::new();
    static D: OnceLock<Regex> = OnceLock::new();
    static TOK: OnceLock<Regex> = OnceLock::new();
    let s = t.trim().to_lowercase();
    if let Some((r, w)) = regs().get(&s) {
        return POp { r: r.clone(), w: *w, ..POp::new(K::Reg) };
    }
    if let Some(m) = rx(&M, r"^(?:(\w+) ptr )?(?:(\w\w):)?\[(.*)\]$").captures(&s) {
        let size = size_of(m.get(1).map_or("", |x| x.as_str()));
        let inner = m[3].trim();
        if inner.starts_with("rip") {
            let nm = rx(&NM, r"->\s*(.+)$").captures(inner);
            let d = rx(&D, r"rip\s*([+-])\s*(0x[0-9a-f]+|\d+)").captures(inner);
            return POp { size, isrip: true, rip: nm.map(|x| x[1].trim().to_string()),
                         disp: d.map_or(0, |d| num(&d[2]).unwrap_or(0) * if &d[1] == "-" { -1 } else { 1 }), ..POp::new(K::Mem) };
        }
        let (mut base, mut index, mut scale, mut disp) = (None::<String>, None::<String>, 1i128, 0i128);
        for c in rx(&TOK, r"(^|[+-])\s*([^+-]+)").captures_iter(inner) {
            let tok = c[2].trim();
            let sg = if &c[1] == "-" { -1 } else { 1 };
            if let Some((a, b)) = tok.split_once('*') {
                if let Some((r, _)) = regs().get(a.trim()) {
                    index = Some(r.clone());
                    scale = num(b).filter(|&x| x != 0).unwrap_or(1);
                    continue;
                }
            }
            if let Some((r, _)) = regs().get(tok) {
                if base.is_none() { base = Some(r.clone()) } else { index = Some(r.clone()) }
                continue;
            }
            match num(tok) {
                None => return POp::txt(&s),
                Some(v) => disp += sg * v,
            }
        }
        return POp { size, disp, base, index, scale, seg: m.get(2).map(|x| x.as_str().to_string()), ..POp::new(K::Mem) };
    }
    if let Some(v) = num(&s) {
        return POp { v, ..POp::new(K::Imm) };
    }
    POp::txt(&s)
}

/// (mnemonic, operands); a prefix (`rep`, `lock`) is dropped.
fn split_ins(mn: &str, ops: &str) -> (String, Vec<POp>) {
    let mut mn = mn.to_lowercase();
    let mut ops = ops.to_string();
    if matches!(mn.as_str(), "rep" | "repe" | "repne" | "repz" | "repnz" | "lock" | "notrack" | "bnd") && !ops.trim().is_empty() {
        let t = ops.trim_start().to_string();
        let (a, b) = match t.find(char::is_whitespace) { Some(i) => (t[..i].to_string(), t[i..].trim_start().to_string()), None => (t.clone(), String::new()) };
        mn = a.to_lowercase();
        ops = b;
    }
    let p = split_ops(&ops).iter().map(|o| parse_op(o)).collect();
    (mn, p)
}

// ------------------------------------------------------------------------------------------------- the value table

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum A { S(String), I(i128), V(usize), Vs(Vec<Option<usize>>) }

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum N { C(i64), Sum(i128, Vec<(usize, i128)>), Comm(String, Vec<usize>), X(&'static str, Vec<A>) }

/// Hash-consed symbolic values shared by both columns: equal nodes are one id.
/// ponytail: i128 (wrapping) where Python's ints are unbounded; a chain of multiplications past 2^127 would differ.
#[derive(Default)]
struct Vals { ids: HashMap<N, usize>, node: Vec<N> }

impl Vals {
    fn mk(&mut self, t: N) -> usize {
        if let Some(&i) = self.ids.get(&t) {
            return i;
        }
        let i = self.node.len();
        self.ids.insert(t.clone(), i);
        self.node.push(t);
        i
    }
    fn x(&mut self, tag: &'static str, a: Vec<A>) -> usize {
        self.mk(N::X(tag, a))
    }
    fn c(&mut self, k: i128) -> usize {
        self.mk(N::C(k as i64))
    }
    fn cval(&self, v: usize) -> Option<i64> {
        match self.node[v] { N::C(k) => Some(k), _ => None }
    }
    fn lin(&mut self, terms: &[(usize, i128)], c0: i128) -> usize {
        let mut c0 = c0;
        let mut acc: Vec<(usize, i128)> = vec![];
        let add = |acc: &mut Vec<(usize, i128)>, v: usize, k: i128| match acc.iter_mut().find(|x| x.0 == v) {
            Some(x) => x.1 = x.1.wrapping_add(k),
            None => acc.push((v, k)),
        };
        for &(v, k) in terms {
            match &self.node[v] {
                N::C(c) => c0 = c0.wrapping_add(k.wrapping_mul(*c as i128)),
                N::Sum(c, ts) => {
                    c0 = c0.wrapping_add(k.wrapping_mul(*c));
                    for &(v2, k2) in ts.clone().iter() {
                        add(&mut acc, v2, k.wrapping_mul(k2));
                    }
                }
                _ => add(&mut acc, v, k),
            }
        }
        let mut ts: Vec<(usize, i128)> = acc.into_iter().filter(|x| x.1 != 0).collect();
        ts.sort();
        if ts.is_empty() {
            return self.c(c0);
        }
        if c0 == 0 && ts.len() == 1 && ts[0].1 == 1 {
            return ts[0].0;
        }
        self.mk(N::Sum(c0, ts))
    }
    fn comm(&mut self, fam: &str, vs: &[usize]) -> usize {
        let mut flat = vec![];
        for &v in vs {
            match &self.node[v] {
                N::Comm(f, xs) if f == fam => flat.extend(xs.iter().copied()),
                _ => flat.push(v),
            }
        }
        if fam == "mul" {
            let (mut k, mut rest) = (1i128, vec![]);
            for v in flat {
                match self.cval(v) { Some(c) => k = k.wrapping_mul(c as i128), None => rest.push(v) }
            }
            if rest.is_empty() || k == 0 {
                return self.c(k);
            }
            if rest.len() == 1 {
                return self.lin(&[(rest[0], k)], 0);
            }
            flat = rest;
            if k != 1 {
                let c = self.c(k);
                flat.push(c);
            }
        } else if fam == "xor" {
            let mut cnt: Vec<(usize, usize)> = vec![];
            for v in flat {
                match cnt.iter_mut().find(|x| x.0 == v) { Some(x) => x.1 += 1, None => cnt.push((v, 1)) }
            }
            flat = cnt.into_iter().filter(|x| x.1 & 1 == 1).map(|x| x.0).collect();
        } else {
            let s: HashSet<usize> = flat.into_iter().collect();
            flat = s.into_iter().collect();
        }
        if flat.is_empty() {
            return self.c(0);
        }
        if flat.len() == 1 {
            return flat[0];
        }
        flat.sort();
        self.mk(N::Comm(fam.to_string(), flat))
    }
}

// ------------------------------------------------------------------------------------------------- one column

fn int_fam(mn: &str) -> Option<&'static str> {
    Some(match mn { "add" => "add", "and" | "test" => "and", "or" => "or", "xor" => "xor", "imul" => "mul", "cmp" => "cmp", _ => return None })
}

fn sse_fam(mn: &str) -> Option<&'static str> {
    Some(match mn {
        "addss" | "addsd" | "addps" | "addpd" | "paddb" | "paddw" | "paddd" | "paddq" | "paddsb" | "paddsw" | "paddusb" | "paddusw" => "add",
        "mulss" | "mulsd" | "mulps" | "mulpd" | "pmullw" | "pmulld" | "pmulhw" | "pmulhuw" | "pmuludq" | "pmuldq" | "pmaddwd" => "mul",
        "andps" | "andpd" | "pand" => "and",
        "orps" | "orpd" | "por" => "or",
        "xorps" | "xorpd" | "pxor" => "xor",
        "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "pcmpeqq" | "cmpeqps" | "cmpeqpd" | "cmpneqps" | "cmpneqpd" | "cmpordps" | "cmpordpd"
        | "cmpunordps" | "cmpunordpd" => "cmp",
        "pminub" | "pminsw" | "pminsd" | "pminud" => "min",
        "pmaxub" | "pmaxsw" | "pmaxsd" | "pmaxud" => "max",
        "pavgb" | "pavgw" => "avg",
        _ => return None,
    })
}

const COPY: [&str; 16] = ["mov", "movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movq", "movd", "movss", "movsd",
                          "movlps", "movlpd", "movhps", "movhpd"];
const NOWRITE: [&str; 17] = ["cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "ptest", "bt", "nop", "ret", "jmp", "int3", "npad",
                             "db", "push", "fnstsw", "fstsw"];

#[derive(Clone, Debug)]
pub struct Site {
    pub k: usize,
    pub kind: &'static str,
    pub fam: String,
    pub w: i64,
    pub ops: (usize, usize),
    pub mem: bool,
    pub text: String,
    pub hide: Option<String>,
}

fn is_frame(v: &Vals, a: usize, sp: usize) -> bool {
    a == sp || matches!(&v.node[a], N::Sum(_, ts) if ts.iter().any(|x| x.0 == sp))
}

/// A column row: (mnemonic, operand text, global identity per operand or None).
type Row = (String, String, Option<Vec<Option<String>>>);

/// Indices of the instructions that start a basic block: after a jump or return, and every jump target.
fn block_starts(ins: &[Row], addrs: Option<&[i64]>) -> HashSet<usize> {
    let mut tgt = HashSet::new();
    for (mn, ops, _) in ins {
        let l = mn.to_lowercase();
        if l.starts_with('j') || l.starts_with("loop") {
            if let Some(v) = ops.split_whitespace().last().and_then(num) {
                tgt.insert(v);
            }
        }
    }
    let mut out = HashSet::from([0]);
    for k in 0..ins.len() {
        if k > 0 {
            let p = ins[k - 1].0.to_lowercase();
            if p.starts_with('j') || p.starts_with("loop") || p.starts_with("ret") {
                out.insert(k);
            }
        }
        if let Some(a) = addrs {
            if k < a.len() && tgt.contains(&(a[k] as i128)) {
                out.insert(k);
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
struct E { v: usize, b: i64, u: bool }

/// A stack entry held by reference (top-relative depth) or a fresh one (a memory operand).
enum Ref { At(usize), Fresh(E) }

struct Col<'v> {
    v: &'v mut Vals,
    x64: bool,
    col: usize,
    glob: HashMap<String, usize>,
    reg: HashMap<String, usize>,
    mem: HashMap<usize, (usize, i64)>,
    sites: Vec<Site>,
    blk: usize,
    sp: usize,
    ncall: usize,
    fst: Vec<E>,
}

impl<'v> Col<'v> {
    fn raw(&mut self, r: &str) -> usize {
        match self.reg.get(r) { Some(&v) => v, None => self.v.x("in", vec![A::S(r.into())]) }
    }
    fn rd(&mut self, o: &POp) -> usize {
        let r = self.raw(&o.r);
        if matches!(o.w, 0 | 1 | 2) { self.v.x("lo", vec![A::I(o.w as i128), A::V(r)]) } else { r }
    }
    fn gid(&mut self, ident: &str) -> usize {
        let n = self.glob.len();
        let d = *self.glob.entry(ident.to_string()).or_insert(n);
        self.v.x("g", vec![A::I(d as i128)])
    }
    fn addr(&mut self, o: &POp, g: Option<&str>) -> usize {
        let mut terms = vec![];
        if let Some(b) = &o.base {
            terms.push((self.raw(b), 1));
        }
        if let Some(x) = &o.index {
            terms.push((self.raw(x), o.scale));
        }
        if let Some(g) = g {
            if g.starts_with("rip#") {
                return self.v.x("rip1", vec![A::S(g.into()), A::I(self.col as i128)]);
            }
            terms.push((self.gid(g), 1));
            return self.v.lin(&terms, 0);
        }
        if let Some(s) = &o.seg {
            let l = self.v.lin(&terms, o.disp);
            return self.v.x("seg", vec![A::S(s.clone()), A::V(l)]);
        }
        self.v.lin(&terms, o.disp)
    }
    fn load(&mut self, o: &POp, a: usize) -> usize {
        if let Some(&(v, sz)) = self.mem.get(&a) {
            if sz == o.size || o.size == 0 {
                return v;
            }
        }
        self.v.x("ld", vec![A::I(o.size as i128), A::V(a)])
    }
    fn write(&mut self, o: &POp, v: usize) {
        match o.k {
            K::Reg => {
                let mut v = v;
                if matches!(o.w, 0 | 1 | 2) && o.r != "st0" {
                    let r = self.raw(&o.r);
                    v = self.v.x("ins", vec![A::I(o.w as i128), A::V(r), A::V(v)]);
                }
                self.reg.insert(o.r.clone(), v);
            }
            K::Mem => {
                self.mem.insert(o.a, (v, o.size));
            }
            _ => {}
        }
    }
    fn val(&mut self, o: &POp) -> usize {
        match o.k {
            K::Reg => self.rd(o),
            K::Mem => self.load(o, o.a),
            K::Imm => self.v.c(o.v),
            K::Txt => self.v.x("txt", vec![A::S(o.t.clone())]),
        }
    }
    fn op1(&mut self, mn: &str, vs: Vec<Option<usize>>) -> usize {
        self.v.x("op", vec![A::S(mn.into()), A::Vs(vs)])
    }
    // the x87 stack, top last
    fn ent(&mut self, i: usize) -> usize {
        while i >= self.fst.len() {
            let n = self.fst.len();
            let v = self.v.x("st?", vec![A::I(self.ncall as i128), A::I(n as i128)]);
            self.fst.insert(0, E { v, b: -1, u: true });
        }
        self.fst.len() - 1 - i
    }
    fn st_set(&mut self, i: usize, e: E) {
        let p = self.ent(i);
        self.fst[p] = e;
    }
    fn get(&self, r: &Ref) -> E {
        match r { Ref::At(i) => self.fst[self.fst.len() - 1 - i], Ref::Fresh(e) => *e }
    }

    /// One x87 instruction; false when it is not one this model knows (then the generic rule applies).
    fn x87(&mut self, mn: &str, p: &[POp], k: usize, mn0: &str, ops: &str) -> bool {
        let n = p.len();
        let sti = |o: &POp| if o.k == K::Reg && o.r.starts_with("st") { o.r[2..].parse::<usize>().ok() } else { None };
        let base = mn.strip_suffix('p').unwrap_or(mn);
        let pop = mn.ends_with('p') && !matches!(mn, "fcomp" | "fucomp" | "ficomp") || matches!(mn, "fcompp" | "fucompp");
        let k_ = k as i64;
        if matches!(mn, "fld" | "fild" | "fbld") {
            if n == 1 && sti(&p[0]).is_some() {
                let i = self.ent(sti(&p[0]).unwrap());
                self.fst[i].u = true;
                let v = self.fst[i].v;
                self.fst.push(E { v, b: k_, u: false });
            } else if n == 1 && p[0].k == K::Mem {
                let v = self.load(&p[0], p[0].a);
                let v = if mn == "fld" { v } else { self.op1(mn, vec![Some(v)]) };
                self.fst.push(E { v, b: k_, u: false });
            } else {
                return false;
            }
            return true;
        }
        if matches!(mn, "fld1" | "fldz" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2") {
            let v = self.v.x("fc", vec![A::S(mn.into())]);
            self.fst.push(E { v, b: k_, u: false });
            return true;
        }
        if matches!(mn, "fst" | "fstp" | "fist" | "fistp" | "fisttp" | "fbstp") {
            let top = self.ent(0);
            let e = self.fst[top];
            let mut detached = false;
            if n == 1 && sti(&p[0]).is_some() {
                let i = sti(&p[0]).unwrap();
                self.st_set(i, e);
                detached = i == 0;              // Python: e (the old top object) is no longer on the stack
            } else if n == 1 && p[0].k == K::Mem {
                let v = if mn.starts_with("fst") { e.v } else { self.op1(mn.trim_end_matches('p'), vec![Some(e.v)]) };
                self.mem.insert(p[0].a, (v, p[0].size));
            } else {
                return false;
            }
            if !detached {
                let t = self.fst.len() - 1;
                self.fst[t].u = true;
            }
            if mn.ends_with('p') && !self.fst.is_empty() {
                self.fst.pop();
            }
            return true;
        }
        if mn == "fxch" {
            let i = if n == 1 { match sti(&p[0]) { Some(i) => i, None => return false } } else { 1 };
            self.ent(0);
            self.ent(i);                                // (inserts below: physical indices from the top after both)
            let t = self.fst.len() - 1;
            self.fst.swap(t, t - i);
            return true;
        }
        if matches!(mn, "fchs" | "fabs" | "fsqrt" | "fsin" | "fcos" | "frndint" | "f2xm1" | "fscale" | "fxtract" | "fprem" | "fprem1") {
            let t = self.ent(0);
            let s0 = self.fst[t].v;
            let v = self.op1(mn, vec![Some(s0)]);
            self.st_set(0, E { v, b: k_, u: false });
            return true;
        }
        if matches!(base, "fadd" | "fmul" | "fsub" | "fsubr" | "fdiv" | "fdivr" | "fiadd" | "fimul" | "fisub" | "fisubr" | "fidiv" | "fidivr") {
            let (d, se): (usize, Ref);
            if n == 1 && p[0].k == K::Mem {
                let mut v = self.load(&p[0], p[0].a);
                if base.starts_with("fi") {
                    v = self.op1("fild", vec![Some(v)]);
                }
                d = 0;
                se = Ref::Fresh(E { v, b: k_, u: false });
            } else if n == 0 {
                self.ent(0);
                d = 1;
                se = Ref::At(0);
            } else if n == 1 && sti(&p[0]).is_some() {
                let i = sti(&p[0]).unwrap();
                if pop {
                    self.ent(0);
                    d = i;
                    se = Ref::At(0);
                } else {
                    self.ent(i);
                    d = 0;
                    se = Ref::At(i);
                }
            } else if n == 2 && sti(&p[0]).is_some() && sti(&p[1]).is_some() {
                let j = sti(&p[1]).unwrap();
                self.ent(j);
                d = sti(&p[0]).unwrap();
                se = Ref::At(j);
            } else {
                return false;
            }
            self.ent(d);
            let de = self.get(&Ref::At(d));
            let sev = self.get(&se);
            let (dv, src) = (de.v, sev.v);
            let op = if base.starts_with("fi") { base.replacen("fi", "f", 1) } else { base.to_string() };
            let res;
            if op == "fadd" || op == "fmul" {
                res = self.v.x("n2", vec![A::S(op.clone()), A::V(dv.min(src)), A::V(dv.max(src))]);
                if dv != src {
                    let kept = n >= 1 && p[n - 1].k == K::Reg && !pop;
                    let hide = if kept {
                        Some(format!("an x87 operand stays on the stack (`{}`): its place does not follow the sort", mn0))
                    } else if de.u || sev.u {
                        Some("an x87 operand was used before (copied or stored: a value held for later)".to_string())
                    } else if de.b.min(sev.b) < self.blk as i64 {
                        Some("an x87 operand was on the stack before this block (held across a branch)".to_string())
                    } else {
                        None
                    };
                    self.sites.push(Site { k, kind: "x87", fam: if op == "fadd" { "add" } else { "mul" }.into(), w: 10,
                                           ops: if de.b <= sev.b { (dv, src) } else { (src, dv) }, mem: false,
                                           text: format!("{} {}", mn0, ops), hide });
                }
            } else if let Some(o) = op.strip_suffix('r') {
                res = self.op1(o, vec![Some(src), Some(dv)]);
            } else {
                res = self.op1(&op, vec![Some(dv), Some(src)]);
            }
            if !pop && n >= 1 && p[n - 1].k == K::Reg {
                if let Ref::At(i) = se {
                    let t = self.fst.len() - 1 - i;
                    self.fst[t].u = true;
                }
            }
            self.st_set(d, E { v: res, b: k_, u: false });
            if pop && !self.fst.is_empty() {
                self.fst.pop();
            }
            return true;
        }
        if matches!(base, "fcom" | "fucom" | "fcomi" | "fucomi" | "ficom" | "ftst" | "fxam") || matches!(mn, "fcompp" | "fucompp" | "fcomip" | "fucomip") {
            for o in p {
                if o.k == K::Mem {
                    self.load(o, o.a);
                }
            }
            let npop = if matches!(mn, "fcompp" | "fucompp") { 2 } else if mn.ends_with('p') || matches!(mn, "fcomip" | "fucomip") { 1 } else { 0 };
            for _ in 0..npop {
                self.fst.pop();
            }
            return true;
        }
        if matches!(mn, "fnstsw" | "fstsw" | "fnstcw" | "fldcw" | "fstcw" | "fwait" | "fnclex" | "fninit" | "ffree" | "fincstp" | "fdecstp") {
            if matches!(mn, "fnstsw" | "fstsw") && n == 1 && p[0].k == K::Reg {
                let v = self.v.x("fsw", vec![A::I(k as i128)]);
                self.write(&p[0], v);
            }
            return true;
        }
        false
    }

    fn run(&mut self, ins: &[Row], starts: &HashSet<usize>) {
        let (wsz, volatile): (i128, Vec<String>) = if self.x64 {
            (8, ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].iter().map(|s| s.to_string()).chain((0..6).map(|i| format!("xmm{}", i))).collect())
        } else {
            (4, ["rax", "rcx", "rdx"].iter().map(|s| s.to_string()).chain((0..8).map(|i| format!("xmm{}", i))).collect())
        };
        for (k, (mn0, ops, gl)) in ins.iter().enumerate() {
            if starts.contains(&k) {
                self.blk = k;
            }
            let (mn, mut p) = split_ins(mn0, ops);
            if mn.is_empty() || mn == "nop" || mn == "npad" {
                continue;
            }
            let mut gl: Vec<Option<String>> = gl.clone().unwrap_or_default();
            gl.extend(std::iter::repeat(None).take(p.len()));
            for j in 0..p.len() {
                if p[j].k != K::Mem {
                    continue;
                }
                if gl[j].is_none() {
                    let o = &p[j];
                    if o.isrip {
                        gl[j] = Some(match &o.rip { Some(r) => format!("rip:{}", r), None => format!("rip#{}", k) });
                    } else if o.seg.is_none() && o.disp.abs() >= 0x100000
                        || (o.seg.is_none() && o.base.is_none() && o.index.is_none() && o.disp.abs() >= 0x10000) {
                        gl[j] = Some(if o.disp < 0 { format!("abs:-{:x}", -o.disp) } else { format!("abs:{:x}", o.disp) });
                    }
                }
                if gl[j].is_some() {
                    p[j].disp = 0;
                }
                let o = p[j].clone();
                p[j].a = self.addr(&o, gl[j].as_deref());
            }
            // addresses [base + index] (scale 1): which register is the base is the order of an OPADD
            for o in p.clone().iter() {
                if o.k == K::Mem && o.base.is_some() && o.index.is_some() && o.scale == 1 && o.base != o.index
                    && o.base.as_deref() != Some("rip") && o.seg.is_none() {
                    let a = self.raw(o.base.as_deref().unwrap());
                    let b = self.raw(o.index.as_deref().unwrap());
                    if a != b {
                        self.sites.push(Site { k, kind: "sib", fam: "add".into(), w: if mn == "lea" { -1 } else { o.size }, ops: (a, b),
                                               mem: false, text: format!("{} {}", mn0, ops), hide: None });
                    }
                }
            }
            let n = p.len();
            let fam_i = int_fam(&mn);
            let fam_s = sse_fam(&mn);
            let avx = fam_s.is_none() && mn.starts_with('v') && sse_fam(&mn[1..]).is_some() && n == 3;
            let same_reg = |x: &POp, y: &POp| x.k == K::Reg && y.k == K::Reg && x.r == y.r;
            if COPY.contains(&mn.as_str()) && n == 2 {
                let v = self.val(&p[1]);
                self.write(&p[0], v);
            } else if matches!(mn.as_str(), "movzx" | "movsx" | "movsxd") && n == 2 {
                let w = if p[1].k == K::Reg { p[1].w } else { p[1].size };
                let v = self.val(&p[1]);
                let x = self.v.x("ext", vec![A::S(mn.clone()), A::I(w as i128), A::V(v)]);
                self.write(&p[0], x);
            } else if mn == "lea" && n == 2 && p[1].k == K::Mem {
                let a = p[1].a;
                self.write(&p[0], a);
            } else if fam_i.is_some() && n == 2 {
                let fam = fam_i.unwrap();
                let same = same_reg(&p[0], &p[1]);
                if same && (mn == "xor" || mn == "sub") {
                    let z = self.v.c(0);
                    self.write(&p[0], z);
                    continue;
                }
                let (a, b) = (self.val(&p[0]), self.val(&p[1]));
                let res = if mn == "add" { Some(self.v.lin(&[(a, 1), (b, 1)], 0)) } else if mn == "cmp" || mn == "test" { None } else { Some(self.v.comm(fam, &[a, b])) };
                if !same && matches!(p[1].k, K::Reg | K::Mem) && matches!(p[0].k, K::Reg | K::Mem) {
                    self.sites.push(Site { k, kind: "int", fam: fam.into(), w: if p[0].k == K::Reg { p[0].w } else { p[0].size }, ops: (a, b),
                                           mem: p[0].k == K::Mem || p[1].k == K::Mem, text: format!("{} {}", mn0, ops), hide: None });
                }
                if let Some(r) = res {
                    self.write(&p[0], r);
                }
            } else if mn == "sub" && n == 2 {
                let v = if same_reg(&p[0], &p[1]) { self.v.c(0) } else { let (a, b) = (self.val(&p[0]), self.val(&p[1])); self.v.lin(&[(a, 1), (b, -1)], 0) };
                self.write(&p[0], v);
            } else if mn == "imul" && n == 3 && p[2].k == K::Imm {
                let a = self.val(&p[1]);
                let v = self.v.lin(&[(a, p[2].v)], 0);
                self.write(&p[0], v);
            } else if (mn == "inc" || mn == "dec") && n == 1 {
                let a = self.val(&p[0]);
                let v = self.v.lin(&[(a, 1)], if mn == "inc" { 1 } else { -1 });
                self.write(&p[0], v);
            } else if mn == "neg" && n == 1 {
                let a = self.val(&p[0]);
                let v = self.v.lin(&[(a, -1)], 0);
                self.write(&p[0], v);
            } else if (mn == "shl" || mn == "sal") && n == 2 && p[1].k == K::Imm && (0..64).contains(&p[1].v) {
                let a = self.val(&p[0]);
                let v = self.v.lin(&[(a, 1i128 << p[1].v)], 0);
                self.write(&p[0], v);
            } else if (fam_s.is_some() || avx) && n >= 2 {
                let fam = fam_s.or_else(|| sse_fam(&mn[1..])).unwrap();
                let (x, y) = if avx { (1, 2) } else { (0, 1) };
                let same = same_reg(&p[x], &p[y]);
                if same && fam == "xor" {
                    let z = self.v.c(0);
                    self.write(&p[0], z);
                    continue;
                }
                let (a, b) = (self.val(&p[x]), self.val(&p[y]));
                let res = if matches!(fam, "and" | "or" | "xor") { self.v.comm(&format!("v{}", fam), &[a, b]) } else {
                    self.v.x("n2", vec![A::S(mn.trim_start_matches('v').into()), A::V(a.min(b)), A::V(a.max(b))])
                };
                if !same && matches!(p[y].k, K::Reg | K::Mem) {
                    let w = if mn.ends_with("ps") || mn.ends_with("pd") || mn.starts_with('p') || mn.starts_with("vp") { 16 } else if mn.ends_with("ss") { 4 } else { 8 };
                    self.sites.push(Site { k, kind: "sse", fam: fam.into(), w, ops: (a, b), mem: p[x].k == K::Mem || p[y].k == K::Mem,
                                           text: format!("{} {}", mn0, ops), hide: None });
                }
                self.write(&p[0], res);
            } else if mn.starts_with('f') && mn != "fs" && mn != "fwait" && self.x87(&mn, &p, k, mn0, ops) {
            } else if mn == "push" && n == 1 {
                let r = self.raw("rsp");
                let sp = self.v.lin(&[(r, 1)], -wsz);
                self.reg.insert("rsp".into(), sp);
                let v = self.val(&p[0]);
                self.mem.insert(sp, (v, wsz as i64));
            } else if mn == "pop" && n == 1 {
                let a = self.raw("rsp");
                let v = match self.mem.get(&a) { Some(&(v, _)) => v, None => self.v.x("ld", vec![A::I(wsz), A::V(a)]) };
                self.write(&p[0], v);
                let r = self.raw("rsp");
                let sp = self.v.lin(&[(r, 1)], wsz);
                self.reg.insert("rsp".into(), sp);
            } else if mn == "leave" {
                let bp = self.raw("rbp");
                self.reg.insert("rsp".into(), bp);
                let a = self.raw("rsp");
                let v = match self.mem.get(&a) { Some(&(v, _)) => v, None => self.v.x("ld", vec![A::I(4), A::V(a)]) };
                self.reg.insert("rbp".into(), v);
                let sp = self.v.lin(&[(a, 1)], 4);
                self.reg.insert("rsp".into(), sp);
            } else if mn == "call" {
                for o in &p {
                    if matches!(o.k, K::Reg | K::Mem) {
                        self.val(o);
                    }
                }
                self.ncall += 1;
                self.fst.clear();
                let v = self.v.x("ret", vec![A::I(self.ncall as i128), A::S("st0".into())]);
                self.fst.push(E { v, b: k as i64, u: false });
                for r in &volatile {
                    let v = self.v.x(if r == "rax" { "ret" } else { "clob" }, vec![A::I(self.ncall as i128), A::S(r.clone())]);
                    self.reg.insert(r.clone(), v);
                }
                let (v, sp) = (&*self.v, self.sp);
                self.mem.retain(|&a, _| is_frame(v, a, sp));
            } else if mn == "xchg" && n == 2 && p[0].k == K::Reg && p[1].k == K::Reg {
                let (a, b) = (self.val(&p[0]), self.val(&p[1]));
                self.write(&p[0], b);
                self.write(&p[1], a);
            } else if matches!(mn.as_str(), "cdqe" | "cwde" | "cdq" | "cqo" | "cwd") {
                let a = self.raw("rax");
                if mn == "cdqe" || mn == "cwde" {
                    let v = self.v.x("ext", vec![A::S(mn.clone()), A::I(0), A::V(a)]);
                    self.reg.insert("rax".into(), v);
                } else {
                    let v = self.op1(&mn, vec![Some(a)]);
                    self.reg.insert("rdx".into(), v);
                }
            } else if matches!(mn.as_str(), "div" | "idiv" | "mul") || (mn == "imul" && n == 1) {
                let (a, d) = (self.raw("rax"), self.raw("rdx"));
                let x = if n > 0 { Some(self.val(&p[0])) } else { None };
                let va = self.op1(&format!("{}.a", mn), vec![Some(a), Some(d), x]);
                let vd = self.op1(&format!("{}.d", mn), vec![Some(a), Some(d), x]);
                self.reg.insert("rax".into(), va);
                self.reg.insert("rdx".into(), vd);
            } else if mn.starts_with("rep") || (matches!(mn.as_str(), "movsb" | "movsd" | "movsw" | "movsq" | "stosb" | "stosd" | "stosw" | "stosq") && n == 0) {
                for r in ["rcx", "rdi", "rsi"] {
                    let v = self.v.x("clob", vec![A::I(k as i128), A::S(r.into())]);
                    self.reg.insert(r.into(), v);
                }
            } else if NOWRITE.contains(&mn.as_str()) || mn.starts_with('j') {
                for o in &p {
                    if matches!(o.k, K::Reg | K::Mem) && mn != "push" {
                        self.val(o);
                    }
                }
            } else if n >= 1 && matches!(p[0].k, K::Reg | K::Mem) {
                let vs: Vec<Option<usize>> = p.iter().map(|o| Some(self.val(o))).collect();
                let v = self.op1(&mn, vs);
                self.write(&p[0], v);
            }
        }
    }
}

fn run_column(v: &mut Vals, x64: bool, col: usize, ins: &[Row], starts: &HashSet<usize>) -> Vec<Site> {
    let sp = v.x("in", vec![A::S("rsp".into())]);
    let mut c = Col { v, x64, col, glob: HashMap::new(), reg: HashMap::new(), mem: HashMap::new(), sites: vec![], blk: 0, sp,
                      ncall: 0, fst: vec![] };
    c.run(ins, starts);
    c.sites
}

// ------------------------------------------------------------------------------------------------- the two columns

/// Global identities of our relocated operands, from the listing text, in operand order; None for an operand
/// without one (and no list at all for an instruction without a relocation).
fn globals_of_listing(text_ops: &str, ir: bool, mr: bool) -> Option<Vec<Option<String>>> {
    static PTR: OnceLock<Regex> = OnceLock::new();
    static SEG: OnceLock<Regex> = OnceLock::new();
    static OFS: OnceLock<Regex> = OnceLock::new();
    static NAME: OnceLock<Regex> = OnceLock::new();
    static TMP: OnceLock<Regex> = OnceLock::new();
    static BR: OnceLock<Regex> = OnceLock::new();
    static WS: OnceLock<Regex> = OnceLock::new();
    if !(mr || ir) {
        return None;
    }
    let mut out = vec![];
    for o in split_ops(text_ops) {
        let o2 = rx(&PTR, r"\b(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+").replace_all(o.trim(), "").into_owned();
        let o2 = rx(&SEG, r"^[cdefgs]s:").replacen(&o2, 1, "").into_owned();
        let o2 = rx(&OFS, r"^(?:OFFSET\s+)?(?:FLAT:)?").replacen(&o2, 1, "").into_owned();
        let m = rx(&NAME, r"^([A-Za-z_?@$.][\w?@$.]*)((?:\s*[+-]\s*\d+)?)").captures(&o2);
        match m {
            Some(m) if !rx(&TMP, r"^\w+\$(?:\d+\$)?$").is_match(&m[1]) && !regs().contains_key(&m[1].to_lowercase()) && !m[1].contains('[') => {
                let end = m.get(0).unwrap().end();
                if rx(&BR, r"^\s*\[").is_match(&o2[end..]) && m[1].ends_with('$') {
                    out.push(None);
                    continue;
                }
                out.push(Some(format!("{}{}", &m[1], rx(&WS, r"\s").replace_all(&m[2], ""))));
            }
            _ => out.push(None),
        }
    }
    Some(out)
}

/// A row of our listing as the bundle has it: [offset, mnemonic, capstone operands, listing operands, imm_reloc, mem_reloc].
#[derive(Clone, Debug)]
pub struct LRow { pub off: i64, pub mn: String, pub ops: String, pub lops: String, pub ir: bool, pub mr: bool }

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(false, |x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub fn lrows(v: &Value) -> Vec<LRow> {
    v.as_array().map(|a| a.iter().map(|r| {
        let s = |i: usize| r.get(i).and_then(|x| x.as_str()).unwrap_or("").to_string();
        LRow { off: r.get(0).and_then(|x| x.as_i64()).unwrap_or(0), mn: s(1), ops: s(2), lops: s(3),
               ir: r.get(4).map_or(false, truthy), mr: r.get(5).map_or(false, truthy) }
    }).collect()).unwrap_or_default()
}

// ------------------------------------------------------------------------------------------------- our sorts

const WRITEBACK: [&str; 7] = ["addps", "mulps", "addpd", "mulpd", "andps", "orps", "xorps"];

fn sort_fam(op: &str) -> &'static [&'static str] {
    match op {
        "OPADD" => &["add"], "OPMUL" => &["mul"], "OPAND" => &["and"], "OPOR" => &["or"], "OPXOR" => &["xor"],
        "OPEQ" | "OPNE" => &["cmp"], "OPINTRINSIC" => &["add", "mul", "and", "or", "xor", "cmp", "min", "max", "avg"],
        _ => &[],
    }
}

/// [(tuple pointer, mnemonic, text)] of the I lines of an IL dump.
fn il_instrs(lines: &[String]) -> Vec<(i64, String, String)> {
    lines.iter().filter(|l| l.starts_with("I ")).map(|l| {
        let p: Vec<&str> = l.split_whitespace().collect();
        let h = p.get(1).copied().unwrap_or("0");
        (i64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).unwrap_or(0), p.get(2).copied().unwrap_or("").to_lowercase(), l.clone())
    }).collect()
}

fn body_of(t: &str) -> &str {
    let b = t.split_once('|').map_or(t, |x| x.1);
    b.split(';').next().unwrap_or("")
}

/// {listing index: final IL index} by mnemonic (pseudo-ops `_x` and pads left out).
fn align_final(final_: &[(i64, String, String)], listing: &[LRow]) -> BTreeMap<usize, usize> {
    static D: OnceLock<Regex> = OnceLock::new();
    let fi: Vec<(usize, &str)> = final_.iter().enumerate().filter(|(_, x)| !x.1.starts_with('_')).map(|(j, x)| (j, x.1.as_str())).collect();
    let lmn: Vec<String> = listing.iter().map(|r| r.mn.to_lowercase()).collect();
    let li: Vec<(usize, &str)> = lmn.iter().enumerate().filter(|(_, m)| m.as_str() != "npad" && m.as_str() != "db").map(|(k, m)| (k, m.as_str())).collect();
    let key = |m: &str| -> String { match m { "repe" | "repne" | "repz" | "repnz" => "rep".into(), _ => m.into() } };
    let fdst = |t: &str| -> String {
        let body = t.split_once('|').map_or(t, |x| x.1).split(';').next().unwrap_or("");
        if !body.contains("<-") {
            return String::new();
        }
        let lhs = body.split("<-").next().unwrap_or("");
        match rx(&D, r"^\s*(\w+)=").captures(lhs) {
            Some(d) => regs().get(&d[1]).map(|x| x.0.clone()).unwrap_or_default(),
            None => String::new(),
        }
    };
    let ldst = |row: &LRow| -> String {
        let o = row.ops.split(',').next().unwrap_or("").trim().to_lowercase();
        regs().get(&o).map(|x| x.0.clone()).unwrap_or_default()
    };
    let run = |fk: &[(String, String)], lk: &[(String, String)]| -> BTreeMap<usize, usize> {
        let mut out = BTreeMap::new();
        for m in c2core::listing::matching_blocks(fk, lk) {
            for t in 0..m.size {
                out.insert(li[m.b + t].0, fi[m.a + t].0);
            }
        }
        out
    };
    let out = run(&fi.iter().map(|x| (key(x.1), String::new())).collect::<Vec<_>>(), &li.iter().map(|x| (key(x.1), String::new())).collect::<Vec<_>>());
    const WR: [&str; 19] = ["mov", "lea", "movzx", "movsx", "add", "sub", "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec",
                            "neg", "not", "adc", "sbb"];
    let fk: Vec<(String, String)> = fi.iter().map(|&(j, m)| (key(m), if WR.contains(&m) { fdst(&final_[j].2) } else { String::new() })).collect();
    let lk: Vec<(String, String)> = li.iter().map(|&(k, m)| (key(m), if WR.contains(&m) { ldst(&listing[k]) } else { String::new() })).collect();
    let fine = run(&fk, &lk);
    if fine.len() >= out.len() { fine } else { out }
}

fn il_name() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"(?:^|\s)(?:[\w.()]+=)?([^\s\[\]:=()]+):[0-9a-f]+")
}

fn no_mem(s: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    rx(&R, r"\[[^\]]*\]:[0-9a-f]+").replace_all(s, " ").into_owned()
}

fn names(s: &str) -> Vec<String> {
    il_name().captures_iter(s).map(|c| c[1].to_string()).collect()
}

/// The first destination name of an IL line (`t76`, `a$1`), or None.
fn il_dst(line: Option<&str>) -> Option<String> {
    let line = line.filter(|l| !l.is_empty() && l.contains('|'))?;
    let body = body_of(line);
    let (d, _) = body.split_once("<-")?;
    names(&no_mem(d)).into_iter().next()
}

/// Source names of an IL line (memory operands left out).
fn il_srcs(line: Option<&str>) -> Vec<String> {
    let Some(line) = line.filter(|l| !l.is_empty() && l.contains('|')) else { return vec![] };
    match body_of(line).split_once("<-") { Some((_, s)) => names(&no_mem(s)), None => vec![] }
}

/// `x = x op y` in the codegen IL: the destination is one of the operands.
fn forced(line: Option<&str>) -> bool {
    let Some(line) = line.filter(|l| !l.is_empty() && l.contains('|')) else { return false };
    let Some((d, s)) = body_of(line).split_once("<-") else { return false };
    let dn = names(d);
    let sn = names(&no_mem(s));
    dn.first().map_or(false, |x| sn.contains(x))
}

fn is_tmp(s: &str) -> bool {
    s.len() > 1 && s.starts_with('t') && s[1..].bytes().all(|c| c.is_ascii_digit())
}

fn set(r: &mut Rec, st: &str, why: String) {
    r.status = st.into();
    r.why = why;
}

fn nonconst(e: &crate::model::Sort) -> Vec<usize> {
    (0..e.ops.len()).filter(|&i| !matches!(e.ops[i].kind, 7 | 8 | 9)).collect()
}

// ------------------------------------------------------------------------------------------------- analysis

/// {event index: ([our site index], how)} for the pass-2 OPADD sorts folded into an address (opsites.fold_addresses).
#[allow(clippy::too_many_arguments)]
fn fold_addresses(f: &Func, ptrs: &[Option<i64>], cgl: &[(i64, String, String)], final_: &[(i64, String, String)],
                  al: &BTreeMap<usize, usize>, by_k: &HashMap<usize, Vec<usize>>, sites: &[Site]) -> HashMap<usize, (Vec<usize>, String)> {
    static ADDR2: OnceLock<Regex> = OnceLock::new();
    let in_cg: HashSet<i64> = cgl.iter().map(|x| x.0).collect();
    let mut want: indexmap::IndexMap<i64, Vec<usize>> = indexmap::IndexMap::new();
    for (si, e) in f.sorts.iter().enumerate() {
        let p = ptrs[si];
        if e.pass == 2 && e.opn == "OPADD" && nonconst(e) == [0, 1] && e.ops.len() <= 3 && !p.map_or(false, |p| in_cg.contains(&p)) {
            want.entry(e.line).or_default().push(f.sort_ev[si]);
        }
    }
    let mut out = HashMap::new();
    if want.is_empty() {
        return out;
    }
    let mut have: HashMap<Option<i64>, Vec<(i64, String, String, i64)>> = HashMap::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    for (q, _m, t) in cgl {
        let ln: Vec<&str> = t.split_whitespace().collect();
        let line = ln.get(3).filter(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse().ok());
        let body = t.split_once('|').map_or(t.as_str(), |x| x.1).split(';').next().unwrap_or("");
        for m in rx(&ADDR2, r"\[(\w+):[0-9a-f]+\+(\w+):[0-9a-f]+\*(\d+)\+(-?\w+)\]").captures_iter(body) {
            let key = (m[1].to_string(), m[2].to_string(), m[3].to_string());
            if !seen.insert(key) {
                continue;
            }
            have.entry(line).or_default().push((*q, m[1].to_string(), m[2].to_string(), m[3].parse().unwrap_or(0)));
        }
    }
    let empty = vec![];
    let none: Vec<usize> = vec![];
    for (line, idx) in &want {
        let adds = have.get(&Some(*line)).unwrap_or(&empty);
        if adds.len() != idx.len() {
            for &i in idx {
                out.insert(i, (vec![], format!("its tuple is no instruction of the final code (folded into an address, or removed): \
                    line {} has {} such sort(s) and {} two-register address(es), not paired", line, idx.len(), adds.len())));
            }
            continue;
        }
        for (&i, (q, a, b, sc)) in idx.iter().zip(adds) {
            if *sc != 1 {
                out.insert(i, (vec![], format!("folded into the scaled address `[{} + {}*{}]`: codegen puts the scaled operand in the \
                    index whatever the sort", a, b, sc)));
                continue;
            }
            let pat = Regex::new(&format!(r"\[(\w+)={}:[0-9a-f]+\+(\w+)={}:[0-9a-f]+\*1\+", regex::escape(a), regex::escape(b))).unwrap();
            let mut got: Vec<usize> = vec![];
            for (&k, &j) in al {
                let Some(fm) = pat.captures(&final_[j].2) else { continue };
                let sib = Regex::new(&format!(r"\[{} \+ {}\b", &fm[1], &fm[2])).unwrap();
                for &x in by_k.get(&k).unwrap_or(&none) {
                    if sites[x].kind == "sib" && sib.is_match(&sites[x].text) {
                        got.push(x);
                    }
                }
            }
            let distinct: HashSet<(usize, usize)> = got.iter().map(|&x| sites[x].ops).collect();
            if distinct.len() == 1 {
                got.truncate(1);           // one address used twice
            }
            if got.len() != 1 {
                out.insert(i, (vec![], format!("folded into the address `[{} + {}]` (codegen tuple {:x}): {} sites in our final code", a, b, q, got.len())));
                continue;
            }
            let how = format!(" (folded into the address `{}`: the base is its first operand)", sites[got[0]].text);
            out.insert(i, (got, how));
        }
    }
    out
}

/// One pass-2 sort's verdict.
#[derive(Clone, Debug)]
pub struct Rec {
    pub si: usize,
    pub idx: usize,
    pub ptr: Option<i64>,
    pub status: String,
    pub why: String,
    pub want: Option<Vec<usize>>,
    pub ours: Option<usize>,
    pub theirs: Option<usize>,
}

/// The original's listing as opsites reads it: rows (mnemonic, operands) and their addresses.
pub struct Orig { pub rows: Vec<(String, String)>, pub addrs: Option<Vec<i64>> }

pub struct Analysis { pub recs: Vec<Rec>, pub ours: Vec<Site>, pub theirs: Vec<Site> }

pub fn analyse(m: &Model, bf: &Value, orig: &Orig, x64: bool) -> Analysis {
    let f = m.f;
    let lines = |k: &str| -> Vec<String> { bf.get(k).and_then(|v| v.as_array()).map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default() };
    let listing = lrows(&bf["listing"]);
    let final_ = il_instrs(&lines("final"));
    let cgl = il_instrs(&lines("codegen"));
    let codegen: HashMap<i64, String> = cgl.iter().map(|x| (x.0, x.2.clone())).collect();
    let cg_op: HashMap<i64, String> = cgl.iter().map(|x| (x.0, x.2.split_whitespace().nth(2).unwrap_or("").to_string())).collect();
    let mut cg_def: HashMap<String, i64> = HashMap::new();
    for (p, _m, t) in &cgl {
        if let Some(d) = il_dst(Some(t)).filter(|d| is_tmp(d)) {
            cg_def.entry(d).or_insert(*p);
        }
    }
    let low = il_instrs(&lines("lowered"));
    let low_text: HashMap<i64, String> = low.iter().map(|x| (x.0, body_of(&x.2).trim().to_string())).collect();
    let mut low_w: HashMap<String, Vec<(i64, String, String)>> = HashMap::new();
    for x in &low {
        if let Some(d) = il_dst(Some(&x.2)) {
            low_w.entry(d).or_default().push(x.clone());
        }
    }
    let lowered_op = |name: &str| -> Option<i64> {
        let mut name = name.to_string();
        for _ in 0..8 {
            let ws = low_w.get(&name).cloned().unwrap_or_default();
            let ops: Vec<&(i64, String, String)> = ws.iter().filter(|w| !COPY.contains(&w.1.as_str())).collect();
            if ops.len() == 1 {
                return Some(ops[0].0);
            }
            if !ops.is_empty() || ws.len() != 1 || ws[0].2.split_once("<-").map_or(ws[0].2.as_str(), |x| x.1).contains('[') {
                return None;
            }
            let ss = il_srcs(Some(&ws[0].2));
            if ss.len() != 1 {
                return None;
            }
            name = ss[0].clone();
        }
        None
    };
    let mut cg_asg: HashMap<String, Vec<String>> = HashMap::new();     // temp -> variables assigned from it
    for (_p, _m, t) in &cgl {
        let (d, ss) = (il_dst(Some(t)), il_srcs(Some(t)));
        if t.split_whitespace().nth(2) == Some("OPASSIGN") {
            if let Some(d) = d.filter(|d| !is_tmp(d)) {
                if ss.len() == 1 && !t.split_once('|').map_or("", |x| x.1).split("<-").next().unwrap_or("").contains('[') {
                    cg_asg.entry(ss[0].clone()).or_default().push(d);
                }
            }
        }
    }
    let writeback = |p: Option<i64>, dn: Option<&str>| -> Option<String> {
        let mut leaves = HashSet::new();
        for x in il_srcs(p.and_then(|p| codegen.get(&p)).map(|s| s.as_str())) {
            if let Some(q) = cg_def.get(&x) {
                if cg_op.get(q).map(|s| s.as_str()) == Some("OPARG") {
                    leaves.extend(il_srcs(codegen.get(q).map(|s| s.as_str())).into_iter().filter(|y| !is_tmp(y)));
                }
            }
        }
        dn.and_then(|dn| cg_asg.get(dn)).and_then(|v| v.iter().find(|v| leaves.contains(*v)).cloned())
    };
    let ptrs: Vec<Option<i64>> = bf["ptrs"].as_array().map(|a| a.iter().map(|x| x.as_i64()).collect()).unwrap_or_default();
    if ptrs.len() != f.sorts.len() {
        eprintln!("opsites: {} sort pointers traced for {} sorts of {}", ptrs.len(), f.sorts.len(), f.name.as_deref().unwrap_or("None"));
        std::process::exit(1);
    }
    let mut v = Vals::default();
    let oc_: Vec<Row> = listing.iter().map(|r| (r.mn.clone(), r.ops.clone(), globals_of_listing(&r.lops, r.ir, r.mr))).collect();
    // past a jump table inside the function (tsweep cuts its addresses there) is data, not code
    let taddr = orig.addrs.as_deref();
    let cut = match taddr { Some(t) if t.len() < orig.rows.len() => t.len(), _ => orig.rows.len() };
    let tc_: Vec<Row> = orig.rows[..cut].iter().map(|(m, o)| (m.clone(), o.clone(), None)).collect();
    let oaddr: Vec<i64> = listing.iter().map(|r| r.off).collect();
    let ours = run_column(&mut v, x64, 0, &oc_, &block_starts(&oc_, Some(&oaddr)));
    let theirs = run_column(&mut v, x64, 1, &tc_, &block_starts(&tc_, taddr));
    let al = align_final(&final_, &listing);
    let mut by_k: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, s) in ours.iter().enumerate() {
        by_k.entry(s.k).or_default().push(i);
    }
    type SKey = (&'static str, String, i64, (usize, usize));
    let sorted = |o: (usize, usize)| if o.0 <= o.1 { o } else { (o.1, o.0) };
    let skey = |s: &Site| -> SKey { (s.kind, s.fam.clone(), s.w, sorted(s.ops)) };
    let lkey = |s: &Site| -> (String, (usize, usize)) { (s.fam.clone(), sorted(s.ops)) };
    let (mut oc, mut tc): (HashMap<SKey, Vec<usize>>, HashMap<SKey, Vec<usize>>) = Default::default();
    let (mut olc, mut tlc): (HashMap<(String, (usize, usize)), Vec<usize>>, HashMap<(String, (usize, usize)), Vec<usize>>) = Default::default();
    for (i, s) in ours.iter().enumerate() {
        oc.entry(skey(s)).or_default().push(i);
        olc.entry(lkey(s)).or_default().push(i);
    }
    for (i, s) in theirs.iter().enumerate() {
        tc.entry(skey(s)).or_default().push(i);
        tlc.entry(lkey(s)).or_default().push(i);
    }
    let partner = |si: usize| -> (Option<usize>, String) {
        let s = &ours[si];
        let empty = vec![];
        let a = oc.get(&skey(s)).unwrap_or(&empty);
        let b = tc.get(&skey(s)).unwrap_or(&empty);
        if !a.is_empty() && a.len() == b.len() {
            return (Some(b[a.iter().position(|&x| x == si).unwrap()]), String::new());
        }
        let ol = olc.get(&lkey(s)).unwrap_or(&empty);
        let tl = tlc.get(&lkey(s)).unwrap_or(&empty);
        if ol.len() == 1 && tl.len() == 1 {
            return (Some(tl[0]), format!(" (paired by values alone: {} in the original)", theirs[tl[0]].kind));
        }
        if b.is_empty() && tl.is_empty() {
            return (None, "no site in the original with these operand values".into());
        }
        (None, format!("the original has {} such sites, ours {}", if b.is_empty() { tl.len() } else { b.len() },
                       if !b.is_empty() { a.len() } else { ol.len() }))
    };
    let folded = fold_addresses(f, &ptrs, &cgl, &final_, &al, &by_k, &ours);
    let fin_at = |k: usize| -> &(i64, String, String) { &final_[al[&k]] };
    let sites_at = |ks: &[usize], fams: &[&str]| -> Vec<usize> {
        ks.iter().flat_map(|k| by_k.get(k).cloned().unwrap_or_default()).filter(|&x| fams.contains(&ours[x].fam.as_str())).collect()
    };
    let lrow = |k: usize| format!("{} {}", listing[k].mn, listing[k].ops);
    let mut recs: Vec<Rec> = vec![];
    for (si, e) in f.sorts.iter().enumerate() {
        let (i, p) = (f.sort_ev[si], ptrs[si]);
        if e.pass != 2 {
            continue;
        }
        let mut r = Rec { si, idx: i, ptr: p, status: "?".into(), why: String::new(), want: None, ours: None, theirs: None };
        let nc = nonconst(e);
        if e.ops.len() < 2 {
            set(&mut r, "fixed", "one operand".into());
            recs.push(r);
            continue;
        }
        if nc.len() < 2 {
            set(&mut r, "fixed", "a constant operand sorts last".into());
            recs.push(r);
            continue;
        }
        if e.ops.len() > 2 && !folded.get(&i).map_or(false, |x| !x.0.is_empty()) {
            let extra = folded.get(&i).map(|x| format!("; {}", x.1)).unwrap_or_default();
            set(&mut r, "n-ary", format!("{} operands: chains are not read{}", e.ops.len(), extra));
            recs.push(r);
            continue;
        }
        let cgp = p.and_then(|p| codegen.get(&p)).map(|s| s.as_str());
        if forced(cgp) {
            set(&mut r, "forced", "the codegen IL writes one of the operands (`x = x op y`): `op x, y` whatever the order".into());
            recs.push(r);
            continue;
        }
        let fams = sort_fam(&e.opn);
        let ks_of = |q: Option<i64>| -> Vec<usize> { al.keys().copied().filter(|&k| Some(fin_at(k).0) == q).collect() };
        let mut cand = sites_at(&ks_of(p), fams);
        let mut how = String::new();
        let dn = il_dst(cgp);
        let intr_low = e.opn == "OPINTRINSIC" && !low.is_empty();
        if cand.is_empty() && intr_low {
            // an intrinsic is lowered into new tuples made in the memory of freed ones: the instruction that computes
            // its result R in the lowered IL, found through the copies
            let q = dn.as_deref().and_then(|d| lowered_op(d));
            let js = if q.is_some() { ks_of(q) } else { vec![] };
            cand = sites_at(&js, fams);
            if cand.is_empty() {
                let why = if !js.is_empty() {
                    format!("its lowered instruction `{}` is `{}` in the final code, no site", low_text[&q.unwrap()], lrow(js[0]))
                } else if let Some(q) = q {
                    format!("its lowered instruction `{}` is no instruction of the final code", low_text[&q])
                } else {
                    format!("no single lowered instruction computes its result {}", dn.as_deref().unwrap_or("None"))
                };
                set(&mut r, "gone", why);
                recs.push(r);
                continue;
            }
            how = " (its lowered instruction)".into();
        }
        if cand.is_empty() && dn.as_deref().map_or(false, is_tmp) && !intr_low {
            // lowered into a new tuple (an intrinsic): the final instruction that writes the sort's result temp
            let ks: Vec<usize> = al.keys().copied().filter(|&k| il_dst(Some(&fin_at(k).2)) == dn).collect();
            cand = sites_at(&ks, fams);
            how = format!(" (found by its result {})", dn.as_deref().unwrap());
        }
        if cand.is_empty() && cgp.map_or(false, |s| !s.is_empty()) {
            // x87: `fmul m` takes the tuple of the load it folds (through conversions and copies)
            let mut dps: HashSet<i64> = HashSet::new();
            let mut todo: Vec<(String, usize)> = il_srcs(cgp).into_iter().map(|x| (x, 0)).collect();
            while let Some((x, d)) = todo.pop() {
                let Some(&q) = cg_def.get(&x) else { continue };
                if !matches!(cg_op.get(&q).map(|s| s.as_str()), Some("OPCONVERT" | "OPPAREN" | "OPASSIGN")) || dps.contains(&q) {
                    continue;
                }
                dps.insert(q);
                if d < 4 {
                    todo.extend(il_srcs(codegen.get(&q).map(|s| s.as_str())).into_iter().take(1).map(|y| (y, d + 1)));
                }
            }
            let ks: Vec<usize> = al.keys().copied().filter(|&k| dps.contains(&fin_at(k).0)).collect();
            cand = sites_at(&ks, fams);
            how = if cand.is_empty() { String::new() } else { " (found by the tuple of a source's definition)".into() };
        }
        if cand.is_empty() {
            if let Some((c, h)) = folded.get(&i) {
                // an OPADD folded into an address (`[base + index]`): its first operand is the base
                cand = c.clone();
                how = h.clone();
                if cand.is_empty() {
                    set(&mut r, "gone", how);
                    recs.push(r);
                    continue;
                }
            }
        }
        if cand.is_empty() {
            let js = ks_of(p);
            let why = if !js.is_empty() { format!("its tuple is `{}` in the final code, no {} site", lrow(js[0]), e.opn) } else {
                "its tuple is no instruction of the final code (folded into an address, or removed)".to_string()
            };
            set(&mut r, "gone", why);
            recs.push(r);
            continue;
        }
        if cand.len() > 1 {
            let nosib: Vec<usize> = cand.iter().copied().filter(|&x| ours[x].kind != "sib").collect();
            if !nosib.is_empty() {
                cand = nosib;
            }
        }
        if cand.len() > 1 {
            set(&mut r, "ambiguous", format!("{} sites in its instruction", cand.len()));
            recs.push(r);
            continue;
        }
        let s = &ours[cand[0]];
        r.ours = Some(cand[0]);
        r.why = how;
        if s.ops.0 == s.ops.1 {
            set(&mut r, "equal", "both operands hold the same value".into());
            recs.push(r);
            continue;
        }
        let wb = if e.opn == "OPINTRINSIC" { writeback(p, dn.as_deref()) } else { None };
        if let Some(wb) = wb {
            if WRITEBACK.contains(&split_ins(&listing[s.k].mn, "").0.trim_start_matches('v')) {
                set(&mut r, "hidden", format!("`{} = ... {} ...`: {} keeps {} in the destination whatever the sort", wb, wb, listing[s.k].mn, wb));
                recs.push(r);
                continue;
            }
        }
        if x64 && e.opn == "OPADD" && (s.kind == "int" || s.kind == "sib")
            && nc.iter().take(2).filter(|&&i| e.ops[i].kind == 6 && e.ops[i].mem.is_some()).count() == 1 {
            let nm: Vec<String> = nc.iter().take(2).filter(|&&i| e.ops[i].kind == 6).map(|&i| m.opname(&e.ops[i])).collect();
            set(&mut r, "memory", format!("a load operand ({}): placed by codegen, not by the sort", nm.join(", ")));
            recs.push(r);
            continue;
        }
        let (t, why) = partner(cand[0]);
        let Some(t) = t else {
            set(&mut r, "unpaired", why);
            recs.push(r);
            continue;
        };
        r.theirs = Some(t);
        let ts = &theirs[t];
        if let Some(h) = s.hide.as_ref().or(ts.hide.as_ref()) {
            set(&mut r, "hidden", format!("{}{}", h, why));
            recs.push(r);
            continue;
        }
        if s.mem || ts.mem {
            set(&mut r, "memory", format!("a memory operand ({}): the encoding is the same whichever operand comes first",
                                          if s.mem && !ts.mem { "ours" } else if ts.mem && !s.mem { "the original's" } else { "both" }));
            recs.push(r);
            continue;
        }
        if ts.ops == s.ops {
            r.status = "same".into();
            r.want = Some(vec![nc[0], nc[1]]);
        } else if ts.ops == (s.ops.1, s.ops.0) {
            r.status = "swap".into();
            r.want = Some(vec![nc[1], nc[0]]);
        } else {
            set(&mut r, "unpaired", "operand values differ".into());
        }
        r.why += &why;
        recs.push(r);
    }
    // one instruction read for two sorts (a lowered tuple found through a shared source): neither is trusted
    let mut claim: indexmap::IndexMap<usize, Vec<usize>> = indexmap::IndexMap::new();
    for (j, r) in recs.iter().enumerate() {
        if let Some(o) = r.ours {
            claim.entry(o).or_default().push(j);
        }
    }
    for rs in claim.values() {
        let ps: HashSet<Option<i64>> = rs.iter().map(|&j| recs[j].ptr).collect();
        if ps.len() > 1 {
            for &j in rs {
                let r = &mut recs[j];
                if r.want.is_some() || matches!(r.status.as_str(), "memory" | "unpaired" | "equal") {
                    r.status = "ambiguous".into();
                    r.want = None;
                    r.why = format!("its instruction is also the one found for {} other sort(s)", rs.len() - 1);
                }
            }
        }
    }
    Analysis { recs, ours, theirs }
}

/// `LINE:A>B` per verdict (same and swap); a spec that also selects a sort with the other wanted order (same line,
/// same operand names) is dropped, with both sorts marked ambiguous. -> [(spec, rec indices)]
pub fn site_specs(m: &Model, recs: &mut [Rec]) -> Vec<(String, Vec<usize>)> {
    let f = m.f;
    let mut by_spec: indexmap::IndexMap<String, Vec<usize>> = indexmap::IndexMap::new();
    for j in 0..recs.len() {
        let Some(w) = recs[j].want.clone() else { continue };
        let e = &f.sorts[recs[j].si];
        let (a, b) = (m.opname(&e.ops[w[0]]), m.opname(&e.ops[w[1]]));
        if a == b || a.contains('>') {
            let r = &mut recs[j];
            r.status = "ambiguous".into();
            r.why = format!("the two operands print alike ({}): no --site names them", a);
            r.want = None;
            continue;
        }
        by_spec.entry(format!("{}:{}>{}", e.line, a, b)).or_default().push(j);
    }
    let want_of: HashMap<usize, Vec<usize>> = recs.iter().filter_map(|r| r.want.clone().map(|w| (r.idx, w))).collect();
    let mut specs = vec![];
    for (sp, rs) in by_spec {
        let st = crate::cmd::parse_site(&sp);
        let mut bad = vec![];
        for (si, ia, ib) in crate::cmd::site_events(m, &st, 2) {
            let idx = f.sort_ev[si];
            if let Some(w) = want_of.get(&idx) {
                if *w != [ia, ib] && *w == [ib, ia] {
                    bad.push(idx);
                }
            }
        }
        if !bad.is_empty() {
            for &j in &rs {
                let r = &mut recs[j];
                r.status = "ambiguous".into();
                r.why = format!("{} also selects a sort that wants the other order", sp);
                r.want = None;
            }
            for r in recs.iter_mut() {
                if bad.contains(&r.idx) && r.want.is_some() {
                    r.status = "ambiguous".into();
                    r.why = format!("{} selects it too, with the other order", sp);
                    r.want = None;
                }
            }
            continue;
        }
        specs.push((sp, rs));
    }
    specs.into_iter().filter(|(_, rs)| rs.iter().all(|&j| recs[j].want.is_some())).collect()
}

pub fn report(m: &Model, an: &Analysis, nspecs: usize, listing: &[LRow], orig: &Orig, show_all: bool) {
    let f = m.f;
    let name = f.name.as_deref().unwrap_or("None");
    let mut cnt: indexmap::IndexMap<&str, usize> = indexmap::IndexMap::new();
    for r in &an.recs {
        *cnt.entry(r.status.as_str()).or_insert(0) += 1;
    }
    let g = |k: &str| cnt.get(k).copied().unwrap_or(0);
    let mut mc: Vec<(&str, usize)> = cnt.iter().map(|(k, v)| (*k, *v)).collect();
    mc.sort_by(|a, b| b.1.cmp(&a.1));
    let rest: Vec<String> = mc.iter().filter(|(k, _)| *k != "same" && *k != "swap").map(|(k, n)| format!("{} {}", n, k)).collect();
    let taddr: Vec<i64> = match &orig.addrs { Some(a) if !a.is_empty() => a.clone(), _ => (0..orig.rows.len() as i64).collect() };
    let mut w = String::new();
    w += &format!("#### {}: wanted operand orders read off the original's code (opsites; DovaSinS's value pairing)\n", name);
    w += &format!("# {} pass-2 sorts: {} same, {} swap (wanted orders: {} --site specs); not read: {}\n", an.recs.len(), g("same"), g("swap"),
                  nspecs, if rest.is_empty() { "none".to_string() } else { rest.join(", ") });
    w += &format!("# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based): a `swap` row is `swap {} K`\n", name);
    let ordk = crate::extra::sort_ordinals(f);
    for r in &an.recs {
        if !show_all && r.status != "same" && r.status != "swap" {
            continue;
        }
        let e = &f.sorts[r.si];
        let names: Vec<String> = e.ops.iter().map(|o| m.opname(o)).collect();
        w += &format!("K {:>4} line {:>4} {:<11} {:<9} ours: {}", ordk.get(&r.idx).map_or("?".to_string(), |k| k.to_string()), e.line, e.opn,
                      r.status, names.join(", "));
        if let Some(want) = &r.want {
            let order: Vec<usize> = want.iter().copied().chain((0..names.len()).filter(|j| !want.contains(j))).collect();
            w += &format!("   want: {}", order.iter().map(|&i| names[i].as_str()).collect::<Vec<_>>().join(", "));
        }
        w += "\n";
        if let Some(o) = r.ours {
            let s = &an.ours[o];
            w += &format!("{:34} ours +0x{:x} {}\n", "", listing[s.k].off, s.text);
        }
        if let Some(t) = r.theirs {
            let s = &an.theirs[t];
            let ta = if s.k < taddr.len() { format!("0x{:x}", taddr[s.k]) } else { format!("#{}", s.k) };
            w += &format!("{:34} orig {} {}\n", "", ta, s.text);
        }
        if !r.why.is_empty() && r.status != "same" && r.status != "swap" {
            w += &format!("{:34} ({})\n", "", r.why.trim());
        }
    }
    print!("{}", w);
}

// ------------------------------------------------------------------------------------------------- the traced bundle

/// il_passes: (codegen pass, lowered pass, final pass) hook names of this build's IL dump.
fn il_passes(b: &c2core::Build) -> (Option<String>, Option<String>, String) {
    let names = c2core::c2build::hook_list(b, "il_default", trace::c2il::DEFAULT14);
    let fin = names.iter().find(|n| n.contains("EncEmitFunc")).or(names.last()).cloned().unwrap_or_default();
    let cg = names.iter().find(|n| n.contains("dop2_Codegen@")).cloned();
    let low = names.iter().find(|n| n.contains("dop2_PostLower")).cloned();
    (cg, low, fin)
}

/// opsites.trace_bundle: one traced compile -> the bundle (version, build, src, cl, export, funcs: per function the
/// sort pointers, the IL at codegen / lowered / the encoder, our listing). `func`: only the functions it matches.
pub fn trace_bundle(src: &str, cl: &[String], keep: Option<&str>, func: &str, b: &c2core::Build, x64: bool) -> trace::pyjson::J {
    use trace::pyjson::J;
    let tp = crate::traced::P::new(b);
    // _node_reg: the register that holds the sorted node at the sort hook's exit
    let sort = tp.hooks.get("sort").cloned().unwrap_or_default();
    let x = sort.split_once("/x").map(|p| p.1).unwrap_or("");
    let reg: String = Regex::new(r"^[a-z]{3}").unwrap().find(x).map(|m| m.as_str().to_string())
        .unwrap_or_else(|| exit_msg("AttributeError: 'NoneType' object has no attribute 'group'"));
    let (cg, low, fin) = il_passes(b);
    let ils: Vec<String> = [cg.clone(), low.clone(), Some(fin.clone())].into_iter().flatten().collect();
    let spec = sched::front::il_spec(b);
    let extra: Vec<String> = ils.iter().map(|p| format!("{}{}", p, spec)).collect();
    let keep = keep.map(|k| k.to_string());
    // no progress lines: opsites imports a second symkeys module, whose SHOW_PROGRESS is off (Python quirk kept)
    let t = crate::traced::trace(&tp, src, cl, false, func, false, true, &extra, Some(&reg), keep.as_deref());
    let si = t.roles.iter().position(|r| r == "sort").unwrap_or(0);
    let (ptrs, il) = parse_extra(&t.text, t.img.base as i64, si, &t.roles, &ils, &tp);
    let stem = std::path::Path::new(src).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let asm = std::path::Path::new(&t.dir).join(format!("{}.asm", stem));
    let mut fj = J::obj();
    for f in &t.funcs {
        let Some(name) = f.name.as_deref().filter(|n| !n.is_empty()) else { continue };
        let lst = match listing_rows(&asm, name, x64) {
            Ok(rows) => J::List(rows.iter().map(|r| J::List(vec![J::Int(r.off as i64), J::Str(r.mn.clone()), J::Str(r.ops.clone()),
                                                               J::Str(r.lops.clone()), J::Bool(r.ir), J::Bool(r.mr)])).collect()),
            Err(_) => J::Null,
        };
        let d = il.get(name);
        let pass = |p: &str| J::List(d.and_then(|d| d.get(p)).map(|l| l.iter().map(|x| J::Str(x.clone())).collect()).unwrap_or_default());
        let mut e = J::obj();
        e.set("ptrs", J::List(ptrs.get(&f.order).map(|l| l.iter().map(|x| x.map(J::Int).unwrap_or(J::Null)).collect()).unwrap_or_default()));
        e.set("codegen", cg.as_deref().map(pass).unwrap_or(J::List(vec![])));
        e.set("final", pass(&fin));
        e.set("listing", lst);
        if let Some(lw) = &low {
            e.set("lowered", pass(lw));
        }
        fj.set(name, e);
    }
    if t.own {
        // Python keeps its mkdtemp (opsites_*); the Rust port removes it
        let _ = std::fs::remove_dir_all(&t.dir);
    }
    let srcabs = std::path::absolute(src).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| src.to_string());
    let mut bj = J::obj();
    bj.set("version", J::Int(1));
    bj.set("build", J::Str(b.name.clone()));
    bj.set("src", J::Str(srcabs));
    bj.set("cl", J::List(cl.iter().map(|x| J::Str(x.clone())).collect()));
    bj.set("export", crate::traced::to_json(&t.funcs));
    bj.set("funcs", fj);
    bj
}

/// _parse_extra: per function (keyed by its SymInit line) the sorted node of every counted operand sort, and per
/// function name the IL dumps (the last of a pass compiled twice).
#[allow(clippy::type_complexity)]
fn parse_extra(text: &str, img_base: i64, si: usize, roles: &[String], ilnames: &[String], tp: &crate::traced::P)
               -> (HashMap<usize, Vec<Option<i64>>>, HashMap<String, HashMap<String, Vec<String>>>) {
    let lines = trace::driver::py_splitlines(text);
    let mut groups: indexmap::IndexMap<String, Vec<(usize, &str)>> = indexmap::IndexMap::new();
    let (mut thr, mut delta) = ("0".to_string(), 0i64);
    for (i, ln) in lines.iter().enumerate() {
        if ln.starts_with("# thread ") {
            thr = ln.split_whitespace().nth(2).unwrap_or("").to_string();
        } else if ln.starts_with("# c2trace base ") {
            delta = trace::py_hex(ln.split_whitespace().nth(3).unwrap_or("0")).unwrap_or(0) - img_base;
        } else {
            groups.entry(thr.clone()).or_default().push((i, *ln));
        }
    }
    let init = roles.iter().position(|r| r == "init").unwrap_or(0);
    let nroles = roles.len();
    let mut ptrs: HashMap<usize, Vec<Option<i64>>> = HashMap::new();
    let mut il: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();
    for (_t, g) in groups {
        let mut cur: Option<usize> = None;
        let mut st: Vec<i64> = vec![];
        let mut ilcur: Option<(String, String)> = None;
        for (i, ln) in g {
            if let Some(rest) = ln.strip_prefix("T ") {
                if let Some((n, p)) = &ilcur {
                    il.get_mut(n).unwrap().get_mut(p).unwrap().push(rest.to_string());
                }
                continue;
            }
            if !(ln.starts_with("E ") || ln.starts_with("X ")) {
                continue;
            }
            if ln.starts_with("E ") {
                ilcur = None;
            }
            let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
            let hd: Vec<&str> = head.split_whitespace().collect();
            let Some(hk) = hd.get(3).and_then(|x| x.parse::<usize>().ok()) else { continue };
            let ent = hd[0] == "E";
            if hk == init && ent {
                ptrs.entry(i).or_default();
                cur = Some(i);
            } else if hk == si {
                let v: Vec<&str> = rest.split_whitespace().collect();
                if ent {
                    st.push(match v.first() { Some(x) if *x != "?" => (trace::py_hex(x).unwrap_or(0) - delta) & 0xffffffff, _ => 0 });
                } else if let Some(top) = st.pop() {
                    if top == tp.sort_ret() {
                        if let Some(c) = cur {
                            ptrs.get_mut(&c).unwrap().push(match v.last() { Some(x) if *x != "?" => trace::py_hex(x), _ => None });
                        }
                    }
                }
            } else if hk >= nroles && ent && rest.contains('"') {
                let name = rest.split('"').nth(1).unwrap_or("").to_string();
                let pass = ilnames.get(hk - nroles).cloned().unwrap_or_default();
                let l = il.entry(name.clone()).or_default().entry(pass.clone()).or_default();
                l.clear();
                ilcur = Some((name, pass));
            }
        }
    }
    (ptrs, il)
}

// ------------------------------------------------------------------------------------------------- symkeys entry

fn exit_msg(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn load_bundle(path: &str) -> String {
    if path.ends_with(".gz") {
        // TODO(port): gzip (Python's load_json reads the .json.gz test fixtures); no inflater in the workspace
        exit_msg(&format!("{}: a gzip bundle; the Rust port reads plain JSON (gunzip it first)", path));
    }
    let b = std::fs::read(path).unwrap_or_else(|e| exit_msg(&format!("{}: {}", path, e)));
    String::from_utf8_lossy(&b).into_owned()
}

/// symkeys `levers` / `sites` with --asm-vs (opsites.prepare): load --asm-ours, read the wanted orders, print them; for
/// levers add them to a.site and return the export's functions to run levers on. None: the command is done.
pub fn prepare(a: &mut Args, build: &c2core::Build, p: &crate::engine::Params) -> Option<Vec<Func>> {
    let x64 = build.get("arch").and_then(|v| v.as_str()) == Some("x64");
    let text = if let Some(ours) = a.asm_ours.clone() {
        load_bundle(&ours)
    } else if a.from.is_some() {
        exit_msg("--asm-vs needs our compile's IL and listing: give <src> (traced here) or --asm-ours BUNDLE.json (written by --asm-save), not --from")
    } else {
        if a.edits.is_empty() {
            exit_msg("need <src> or --asm-ours");
        }
        if a.trim {
            exit_msg("c2scope symkeys --trim: cheapunit's trimmed unit is not ported; run without --trim or tools/symkeys.py");
        }
        // --asm-save keeps every function (a saved bundle may be read again with another --func)
        let func = if a.asm_save.is_some() { String::new() } else { a.func.clone() };
        trace::pyjson::dumps(&trace_bundle(&a.edits[0].clone(), &a.cl, a.keep.as_deref(), &func, build, x64), None)
    };
    let b: Value = serde_json::from_str(&text).unwrap_or_else(|e| exit_msg(&format!("{}: {}", a.asm_ours.as_deref().unwrap_or(""), e)));
    if let Some(save) = &a.asm_save {
        let j = trace::pyjson::parse(&text).unwrap_or_else(|e| exit_msg(&e));
        std::fs::write(save, trace::pyjson::dumps(&j, None)).unwrap_or_else(|e| exit_msg(&format!("{}: {}", save, e)));
        println!("# wrote {}", save);
    }
    let funcs = crate::model::load(&b["export"]);
    let mut sel: Vec<usize> = (0..funcs.len()).filter(|&i| funcs[i].name.as_deref().map_or(false, |n| !n.is_empty() && c2core::func_match(&a.func, n))).collect();
    if sel.is_empty() {
        exit_msg(&format!("no function matching {}", if a.func.is_empty() { "None" } else { &a.func }));
    }
    if sel.len() > 1 {
        let exact: Vec<usize> = sel.iter().copied().filter(|&i| funcs[i].name.as_deref() == Some(a.func.as_str())).collect();
        if !exact.is_empty() {
            sel = exact;
        }
        if sel.len() > 1 {
            exit_msg(&format!("--asm-vs: --func {} selects {} functions ({}); name one", a.func, sel.len(),
                              sel.iter().map(|&i| funcs[i].name.clone().unwrap_or_default()).collect::<Vec<_>>().join(", ")));
        }
    }
    let f = &funcs[sel[0]];
    let fname = f.name.clone().unwrap_or_default();
    let bf = &b["funcs"][&fname];
    if !truthy(bf) || !truthy(&bf["listing"]) {
        exit_msg(&format!("--asm-vs: no listing of {} in our compile", fname));
    }
    let asm_vs = a.asm_vs.clone().unwrap();
    let oi = c2core::listing::orig_instrs(std::path::Path::new(&asm_vs), x64).unwrap_or_else(|e| exit_msg(&e));
    let orig = Orig { rows: oi.raw.clone(), addrs: oi.addrs.clone() };
    let m = Model::new(f, p.clone());
    let mut an = analyse(&m, bf, &orig, x64);
    let specs = site_specs(&m, &mut an.recs);
    let listing = lrows(&bf["listing"]);
    report(&m, &an, specs.len(), &listing, &orig, a.cmd == "sites" || a.asm_all);
    if a.cmd == "sites" {
        return None;
    }
    let want: Vec<&(String, Vec<usize>)> = specs.iter().filter(|(_, rs)| a.asm_keep || rs.iter().any(|&j| an.recs[j].status == "swap")).collect();
    a.site.extend(want.iter().map(|x| x.0.clone()));
    println!("# {} --site specs from the original's code ({}): {}", want.len(),
             if a.asm_keep { "every order read, kept ones included".to_string() } else {
                 format!("the orders to change; --asm-keep also holds the {} read as already right", specs.len() - want.len()) },
             want.iter().map(|x| format!("'{}'", x.0)).collect::<Vec<_>>().join(" "));
    if a.site.is_empty() && a.sites_file.is_none() {
        println!("# nothing to search for: no wanted order read");
        return None;
    }
    if !a.edits.is_empty() {
        a.edits.remove(0);          // <src> (Python: a.src = None)
    }
    a.func = fname;
    Some(crate::model::load(&b["export"]))
}

// ------------------------------------------------------------------------------------------------- CLI (tests)

/// Our listing rows as an ORIG.s ('+0xOFF  mnemonic  operands'), relocated operands written as the original's
/// disassembly names them (`[rip -> NAME]` on x64, an address per symbol on x86; calls to `NAME`).
pub fn write_orig(rows: &[LRow], path: &str, name: &str, x64: bool) -> std::io::Result<()> {
    static RIP: OnceLock<Regex> = OnceLock::new();
    static BR: OnceLock<Regex> = OnceLock::new();
    static TAIL: OnceLock<Regex> = OnceLock::new();
    static TWO: OnceLock<Regex> = OnceLock::new();
    let mut addr: indexmap::IndexMap<String, i64> = indexmap::IndexMap::new();
    let mut out = format!("{}  (from our listing: opsites.py orig)\n", name);
    for r in rows {
        let g = globals_of_listing(&r.lops, r.ir, r.mr).unwrap_or_default();
        let pp = split_ops(&r.ops);
        let mut ops = r.ops.clone();
        if r.mn == "call" && g.first().map_or(false, |x| x.is_some()) {
            ops = g[0].clone().unwrap();
        } else if r.mn.starts_with('j') || r.mn.starts_with("loop") {
            // a label in the function: its offset, as capstone has it
        } else if r.mr || r.ir {
            let mut q = vec![];
            for (j, o) in pp.iter().enumerate() {
                let mut o = o.clone();
                let nm = g.get(j).cloned().flatten();
                if let Some(nm) = nm.as_ref().filter(|_| o.contains('[') && o.contains("rip")) {
                    o = rx(&RIP, r"\[rip(?: [+-] (?:0x[0-9a-f]+|\d+))?\]").replace_all(&o, regex::NoExpand(&format!("[rip -> {}]", nm))).into_owned();
                } else if let Some(nm) = nm.as_ref().filter(|_| !x64) {
                    let n = addr.len() as i64;
                    let va = *addr.entry(nm.clone()).or_insert(0x10000000 + 0x100 * n);
                    if o.contains('[') {
                        o = rx(&BR, r"\[(.*?)\]").replace_all(&o, |c: &regex::Captures| {
                            if rx(&TWO, r"[a-z]{2}").is_match(&c[1]) {
                                format!("[{} + 0x{:x}]", rx(&TAIL, r"\s*[+-]\s*(0x[0-9a-f]+|\d+)$").replace(&c[1], ""), va)
                            } else {
                                format!("[0x{:x}]", va)
                            }
                        }).into_owned();
                    } else {
                        o = format!("0x{:x}", va);
                    }
                }
                q.push(o);
            }
            ops = q.join(", ");
        }
        out += &format!("+0x{:x}  {}  {}\n", r.off, r.mn, ops);
    }
    // Python writes the file in text mode
    std::fs::write(path, if cfg!(windows) { out.replace('\n', "\r\n") } else { out })
}

/// listing_rows: our listing of `name` as bundle rows.
pub fn listing_rows(asm: &std::path::Path, name: &str, x64: bool) -> Result<Vec<LRow>, String> {
    let l = c2core::listing::listing_instrs(asm, name, x64)?;
    let cs = c2core::listing::cs_text(&l, x64);
    let addrs = l.addrs.clone().unwrap_or_default();
    Ok(l.raw.iter().zip(&cs).zip(&addrs).enumerate().map(|(k, ((x, c), &ad))| {
        let d = l.decoded.as_ref().and_then(|d| d.get(k));
        LRow { off: ad, mn: c.0.clone(), ops: c.1.clone(), lops: x.1.clone(), ir: d.map_or(false, |d| d.imm_sym), mr: d.map_or(false, |d| d.mem_sym) }
    }).collect())
}

const USAGE: &str = "usage: opsites.py orig <src> --func F --out ORIG.s [--keep DIR] [-- <cl args>]";

/// `c2scope opsites orig SRC --func F --out ORIG.s [--keep DIR] [-- cl]`
pub fn run(argv: Vec<String>) -> i32 {
    let mut argv = argv;
    sched::front::take_c2(&mut argv);
    let (argv, cl) = match argv.iter().position(|x| x == "--") { Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()), None => (argv, vec![]) };
    let (mut pos, mut func, mut out, mut keep) = (vec![], None::<String>, None::<String>, None::<String>);
    let mut i = 0;
    while i < argv.len() {
        let s = &argv[i];
        let (k, inline) = match s.split_once('=') { Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())), _ => (s.clone(), None) };
        if matches!(k.as_str(), "--func" | "--out" | "--keep") {
            let v = match inline { Some(v) => v, None => { i += 1; argv.get(i).cloned().unwrap_or_else(|| {
                eprintln!("{}\nopsites.py: error: argument {}: expected one argument", USAGE, k); std::process::exit(2) }) } };
            match k.as_str() { "--func" => func = Some(v), "--out" => out = Some(v), _ => keep = Some(v) }
        } else if s == "-h" || s == "--help" {
            println!("{}", USAGE);
            return 0;
        } else if s.starts_with('-') && s.len() > 1 {
            eprintln!("{}\nopsites.py: error: unrecognized arguments: {}", USAGE, s);
            return 2;
        } else {
            pos.push(s.clone());
        }
        i += 1;
    }
    if pos.first().map(|s| s.as_str()) != Some("orig") {
        eprintln!("{}\nopsites.py: error: argument cmd: invalid choice: '{}' (choose from 'orig')", USAGE, pos.first().cloned().unwrap_or_default());
        return 2;
    }
    let (Some(src), Some(func), Some(out)) = (pos.get(1).cloned(), func, out) else {
        eprintln!("{}\nopsites.py: error: the following arguments are required: src, --func, --out", USAGE);
        return 2;
    };
    let build = c2core::Build::try_select(None).unwrap_or_else(|e| c2core::die(&e));
    let x64 = build.get("arch").and_then(|v| v.as_str()) == Some("x64");
    // Python keeps its mkdtemp; here a temporary directory is removed (the --keep one stays)
    let t = match sched::front::trace_compile(&src, &[], &cl, keep.as_deref(), None, &func, None, true, "opsites_") {
        Ok(t) => t,
        Err(e) => c2core::die(&e),
    };
    if t.rc != 0 {
        print!("{}", t.out);
    }
    let stem = std::path::Path::new(&src).file_stem().and_then(|s| s.to_str()).unwrap_or("src").to_string();
    let asm = t.dir.join(format!("{}.asm", stem));
    let rows = listing_rows(&asm, &func, x64).unwrap_or_else(|e| c2core::die(&e));
    write_orig(&rows, &out, &func, x64).unwrap_or_else(|e| c2core::die(&format!("{}: {}", out, e)));
    println!("wrote {}", out);
    0
}
