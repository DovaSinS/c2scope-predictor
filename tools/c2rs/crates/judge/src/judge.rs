//! Port of tools/judge.py: the static equivalence judge (x86). Expressions are Python tuples (pyv::V) built the way
//! judge.py builds them (the same objects shared, so `is` and the id()-keyed memo behave alike); its exceptions are
//! pyv::PyExc panics caught where the Python catches them. Known deviation: the induction check walks a node's
//! incoming edges in insertion order where judge.py iterates a set (its order depends on the hash seed).

use crate::pyv::*;
use crate::tp;
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::OnceLock;

pub const M32: i128 = 0xffffffff;

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap()
}
macro_rules! rx {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| re($p))
    }};
}

pub fn fam(r: &str) -> Option<&'static str> {
    Some(match r {
        "eax" | "ax" | "al" | "ah" => "eax",
        "ecx" | "cx" | "cl" | "ch" => "ecx",
        "edx" | "dx" | "dl" | "dh" => "edx",
        "ebx" | "bx" | "bl" | "bh" => "ebx",
        "esi" | "si" => "esi",
        "edi" | "di" => "edi",
        "ebp" | "bp" => "ebp",
        "esp" | "sp" => "esp",
        _ => return None,
    })
}
fn in_fam(r: &str) -> bool {
    fam(r).is_some()
}
fn fam_k(r: &str) -> &'static str {
    fam(r).unwrap_or_else(|| crash("KeyError", &py_str_repr(r)))
}
fn regbits(r: &str) -> i128 {
    let n = r.chars().count();
    if n == 2 && (r.ends_with('l') || r.ends_with('h')) {
        8
    } else if n == 2 {
        16
    } else {
        32
    }
}
const CALLEE_SAVED: [&str; 4] = ["ebx", "esi", "edi", "ebp"];
fn cc_neg(c: &str) -> Option<&'static str> {
    Some(match c {
        "e" => "ne", "ne" => "e", "l" => "ge", "ge" => "l", "le" => "g", "g" => "le", "b" => "ae", "ae" => "b",
        "be" => "a", "a" => "be", "s" => "ns", "ns" => "s", "p" => "np", "np" => "p", "o" => "no", "no" => "o",
        _ => return None,
    })
}
fn cc_swap(c: &str) -> Option<&'static str> {
    Some(match c {
        "e" => "e", "ne" => "ne", "l" => "g", "g" => "l", "le" => "ge", "ge" => "le", "b" => "a", "a" => "b",
        "be" => "ae", "ae" => "be",
        _ => return None,
    })
}
fn cc_alias(c: &str) -> &str {
    match c {
        "z" => "e", "nz" => "ne", "nge" => "l", "nl" => "ge", "ng" => "le", "nle" => "g", "c" => "b", "nae" => "b",
        "nb" => "ae", "nc" => "ae", "na" => "be", "nbe" => "a", "pe" => "p", "po" => "np",
        _ => c,
    }
}

fn unknown(m: String) -> ! {
    raise(PyExc::Unknown(m))
}
fn verdict(k: &str, m: String) -> ! {
    raise(PyExc::Verdict(k.into(), m))
}

// ---------------------------------------------------------------------------------------------------- expressions

pub fn cc(k: i128) -> V {
    tp![s("c"), i(k & M32)]
}
pub fn is_c(e: &V) -> bool {
    e.tag() == "c"
}
pub type Terms = IndexMap<V, i128>;

pub fn lin(e: &V) -> (i128, Terms) {
    match e.tag() {
        "c" => (e.at(1).int(), Terms::new()),
        "sum" => {
            let mut m = Terms::new();
            for p in e.at(2).t() {
                m.insert(p.at(1).clone(), p.at(0).int());
            }
            (e.at(1).int(), m)
        }
        _ => {
            let mut m = Terms::new();
            m.insert(e.clone(), 1);
            (0, m)
        }
    }
}

fn sort_by_shape(v: Vec<V>) -> Vec<V> {
    let mut k: Vec<(V, V)> = v.into_iter().map(|x| (shape(&x), x)).collect();
    k.sort_by(|a, b| py_cmp(&a.0, &b.0));
    k.into_iter().map(|x| x.1).collect()
}

pub fn mk_sum(konst: i128, terms: Terms) -> V {
    let terms: Vec<(V, i128)> = terms.into_iter().filter(|(_, c)| c & M32 != 0).map(|(t, c)| (t, c & M32)).collect();
    let konst = konst & M32;
    if terms.is_empty() {
        return tp![s("c"), i(konst)];
    }
    if konst == 0 && terms.len() == 1 && terms[0].1 == 1 {
        return terms[0].0.clone();
    }
    let mut k: Vec<(i128, V, V)> = terms.into_iter().map(|(t, c)| (c, shape(&t), t)).collect();
    k.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| py_cmp(&a.1, &b.1)));
    tp![s("sum"), i(konst), tup(k.into_iter().map(|(c, _, t)| tp![i(c), t]).collect())]
}

pub fn add(es: &[&V]) -> V {
    let mut konst = 0i128;
    let mut terms = Terms::new();
    for e in es {
        let (c, ts) = lin(e);
        konst += c;
        for (t, k) in ts {
            let cur = terms.get(&t).copied().unwrap_or(0);
            terms.insert(t, (cur + k) & M32);
        }
    }
    mk_sum(konst, terms)
}

pub fn scale(e: &V, k: i128) -> V {
    let (c, ts) = lin(e);
    mk_sum(c * k, ts.into_iter().map(|(t, v)| (t, v * k)).collect())
}

pub fn neg(e: &V) -> V {
    scale(e, -1)
}

fn commutative(n: &str) -> bool {
    matches!(n, "and" | "or" | "xor" | "mul" | "fadd" | "fmul")
}

pub fn op(name: &str, args: Vec<V>) -> V {
    let _f = Frame::enter(1);
    if matches!(name, "and" | "or" | "xor" | "mul") {
        let mut flat: Vec<V> = Vec::new();
        for a in &args {
            if a.tag() == "op" && a.tk(1) == name {
                flat.extend(a.t()[2..].iter().cloned());
            } else {
                flat.push(a.clone());
            }
        }
        let consts: Vec<i128> = flat.iter().filter(|a| is_c(a)).map(|a| a.at(1).int()).collect();
        let mut rest: Vec<V> = flat.iter().filter(|a| !is_c(a)).cloned().collect();
        if name == "mul" && rest.len() <= 1 {
            let mut k = 1i128;
            for c in &consts {
                k = (k * c) & M32;
            }
            return if let Some(r) = rest.first() { scale(r, k) } else { cc(k) };
        }
        if !consts.is_empty() {
            let mut k = consts[0];
            for c in &consts[1..] {
                k = match name {
                    "and" => k & c,
                    "or" => k | c,
                    "xor" => k ^ c,
                    _ => (k * c) & M32,
                };
            }
            k &= M32;
            if name == "and" && k == M32 || matches!(name, "or" | "xor") && k == 0 {
            } else if name == "and" && k == 0 {
                return cc(0);
            } else {
                rest.push(cc(k));
            }
        }
        if name == "xor" {
            let mut cnt: IndexMap<V, usize> = IndexMap::new();
            for a in rest {
                *cnt.entry(a).or_insert(0) += 1;
            }
            rest = cnt.into_iter().flat_map(|(a, n)| std::iter::repeat(a).take(n % 2)).collect();
        }
        if matches!(name, "and" | "or") {
            let set: IndexSet<V> = rest.into_iter().collect();
            rest = set.into_iter().collect();
        }
        if rest.is_empty() {
            return if matches!(name, "xor" | "or") { cc(0) } else { cc(M32) };
        }
        if rest.len() == 1 {
            return rest.pop().unwrap();
        }
        let mut v = vec![s("op"), s(name)];
        v.extend(sort_by_shape(rest));
        return tup(v);
    }
    if commutative(name) {
        let mut v = vec![s("op"), s(name)];
        v.extend(sort_by_shape(args));
        return tup(v);
    }
    if name == "shl" && is_c(&args[1]) {
        return scale(&args[0], 1i128 << (args[1].at(1).int() & 31));
    }
    if matches!(name, "shr" | "sar") && is_c(&args[0]) && is_c(&args[1]) {
        let (x, k) = (args[0].at(1).int(), args[1].at(1).int() & 31);
        if name == "shr" {
            return cc(x >> k);
        }
        return cc((if x & 0x80000000 != 0 { x - (1i128 << 32) } else { x }) >> k);
    }
    if name == "trunc" {
        if args.len() != 2 {
            crash("ValueError", "too many values to unpack");
        }
        let bits = args[0].int();
        let x = &args[1];
        if is_c(x) {
            return cc(x.at(1).int() & ((1i128 << bits) - 1));
        }
        if x.tag() == "op" && matches!(x.tk(1), "zext" | "sext") && *x.at(2) == i(bits) {
            return x.at(3).clone();
        }
        if x.tag() == "op" && x.tk(1) == "trunc" && py_cmp(x.at(2), &i(bits)) != std::cmp::Ordering::Less {
            return op("trunc", vec![i(bits), x.at(3).clone()]);
        }
        if x.tag() == "op" && x.tk(1) == "merge" && *x.at(2) == i(bits) && x.at(3).eqs("lo") {
            return x.at(5).clone();
        }
    }
    if name == "merge" && args[1].eqs("lo") && is_c(&args[2]) && args[2].at(1).int() == 0 {
        return op("zext", vec![args[0].clone(), args[3].clone()]);
    }
    if matches!(name, "zext" | "sext") && is_c(&args[1]) {
        let bits = args[0].int();
        let mut x = args[1].at(1).int();
        x &= (1i128 << bits) - 1;
        if name == "sext" && x & (1i128 << (bits - 1)) != 0 {
            x -= 1i128 << bits;
        }
        return cc(x);
    }
    let mut v = vec![s("op"), s(name)];
    v.extend(args);
    tup(v)
}

pub fn shape(e: &V) -> V {
    let _f = Frame::enter(2);
    match e.tag() {
        "c" => tp![s("c"), e.at(1).clone()],
        "a" => tp![s("a"), e.at(1).clone()],
        "sum" => tp![s("sum"), e.at(1).clone(), tup(e.at(2).t().iter().map(|p| tp![p.at(0).clone(), shape(p.at(1))]).collect())],
        _ => tup(e.t().iter().map(|x| if x.is_t() { shape(x) } else { x.clone() }).collect()),
    }
}

pub fn show(e: &V, depth: usize) -> String {
    if !e.is_t() {
        return e.pstr();
    }
    if depth > 4 {
        return "…".into();
    }
    let t = e.t();
    match e.tag() {
        "c" => {
            let v = e.at(1).int();
            if v > 9 {
                hx(v)
            } else {
                v.to_string()
            }
        }
        "chain" => format!("{} effects", t.len() - 1),
        "mem" => format!("mem@{}", show(e.at(2), depth + 1)),
        "a" => {
            let k = e.at(2);
            let inner = if k.is_t() { k.t().iter().map(|x| x.pstr()).collect::<Vec<_>>().join(",") } else { k.pstr() };
            format!("{}({})", e.at(1).pstr(), inner)
        }
        "sum" => {
            let mut parts: Vec<String> = e
                .at(2)
                .t()
                .iter()
                .map(|p| {
                    let c = p.at(0).int();
                    let pre = if c != 1 && c != M32 { format!("{}*", hx(c)) } else if c == M32 { "-".into() } else { String::new() };
                    pre + &show(p.at(1), depth + 1)
                })
                .collect();
            let k = e.at(1).int();
            if k != 0 {
                parts.push(if k < 0x80000000 { hx(k) } else { format!("-{}", hx((1i128 << 32) - k)) });
            }
            format!("({})", parts.join(" + "))
        }
        "op" => format!("{}({})", e.at(1).pstr(), t[2..].iter().map(|x| show(x, depth + 1)).collect::<Vec<_>>().join(", ")),
        _ => format!("{}({})", t[0].pstr(), t[1..].iter().map(|x| show(x, depth + 1)).collect::<Vec<_>>().join(", ")),
    }
}

// --------------------------------------------------------------------------------------------------- instructions

pub fn split_ops(s_: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut d = 0i32;
    let mut cur = String::new();
    for ch in s_.chars() {
        if ch == '[' {
            d += 1;
        }
        if ch == ']' {
            d -= 1;
        }
        if ch == ',' && d == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn size_of(w: &str) -> Option<i128> {
    Some(match w {
        "byte" => 8,
        "word" => 16,
        "dword" => 32,
        "qword" => 64,
        "tbyte" => 80,
        "xmmword" => 128,
        _ => return None,
    })
}

#[derive(Clone, Debug)]
pub struct Ins {
    pub addr: i128,
    pub mn: String,
    pub ops: String,
    /// (symbol, imm_sym, mem_sym)
    pub sym: Option<(V, bool, bool)>,
    pub text: String,
}

pub fn num(t: &str) -> i128 {
    let t = t.trim().to_lowercase();
    let neg_ = t.starts_with('-');
    let t = t.trim_start_matches(['+', '-']).trim();
    let v = if t.starts_with("0x") { py_int(t, 16) } else { py_int(t, 10) };
    (if neg_ { -v } else { v }) & M32
}

pub fn listing_symbol(ops: &str) -> Option<String> {
    for o in split_ops(ops) {
        let o = rx!(r"^(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD)\s+PTR\s+").replace(o.trim(), "").into_owned();
        let o = rx!(r"^(?:FLAT:|[cdefgs]s:)").replace(&o, "").into_owned();
        let Some(m) = rx!(r"^(?:OFFSET\s+(?:FLAT:)?)?([?@$_A-Za-z][\w?@$.]*)\s*(\[[^\]]*\])?").captures(&o) else { continue };
        let name = m.get(1).unwrap().as_str();
        if in_fam(&name.to_lowercase()) || rx!(r"(?i)^(?:st|xmm\d|SHORT|NEAR|\$LN\w*|\$L\w*)$").is_match(name) {
            continue;
        }
        if let Some(g2) = m.get(2) {
            if rx!(r"^\[\s*e[sb]p\b").is_match(g2.as_str()) && name.ends_with('$') {
                continue;
            }
            if name.ends_with('$') {
                continue;
            }
        }
        return Some(name.to_string());
    }
    None
}

fn frame_text() -> &'static Regex {
    rx!(r"([?@$_A-Za-z][\w?@$]*\$)\[([^\]]*)\]")
}

pub fn listing_frame(texts: &[String]) -> IndexMap<String, i128> {
    let off = |t: &str| -> i128 {
        let mut c = 0i128;
        for m in rx!(r"([+-]?)\s*([^+-]+)").captures_iter(t) {
            let x = m.get(2).unwrap().as_str().trim();
            if !x.is_empty() && !in_fam(x) {
                let v = if x.to_lowercase().starts_with("0x") { py_int(x, 16) } else { py_int(x, 10) };
                c += if m.get(1).unwrap().as_str() == "-" { -v } else { v };
            }
        }
        c
    };
    let mut out = IndexMap::new();
    for t_ in texts {
        for m in frame_text().captures_iter(t_) {
            let name = m.get(1).unwrap().as_str().to_string();
            let v = off(m.get(2).unwrap().as_str());
            out.entry(name).or_insert(v);
        }
    }
    out
}

pub type Frame4 = Vec<(String, i128, i128, bool)>;

/// frame_objects(asm, func): [(name, value, size, escaped)]
pub fn frame_objects(asm: &str, func: &str) -> Frame4 {
    let text = match std::fs::read(asm) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => crash("FileNotFoundError", &format!("[Errno 2] No such file or directory: {}", py_str_repr(asm))),
    };
    let (i0, j0) = match c2core::listing::listing_proc(&text, func) {
        Ok(x) => x,
        Err(e) => crash("KeyError", &py_str_repr(&e)),
    };
    let head_all: Vec<&str> = crate::splitlines(&text[..i0]);
    let head = &head_all[head_all.len().saturating_sub(400)..];
    let mut decls: Vec<(String, i128, i128)> = Vec::new();
    for ln in head.iter().rev() {
        if let Some(m) = rx!(r"^([$\w?@]+\$\d*)\s*=\s*(-?\d+)(?:\s*;\s*size\s*=\s*(\d+))?").captures(ln.trim()) {
            decls.push((m[1].to_string(), py_int(&m[2], 10), m.get(3).map(|x| py_int(x.as_str(), 10)).unwrap_or(4)));
        } else if rx!(r"\bSEGMENT\b|\bENDP\b").is_match(ln) {
            break;
        }
    }
    let body = &text[i0..j0];
    if !decls.is_empty() && !decls.iter().any(|(n, _, _)| re(&format!(r"\b{}\[", regex::escape(n))).is_match(body)) {
        decls.clear();
    }
    let lines: Vec<String> = crate::splitlines(body).into_iter().map(String::from).collect();
    let names = listing_frame(&lines);
    let list: Vec<(String, i128, i128)> = if decls.is_empty() { names.iter().map(|(n, v)| (n.clone(), *v, 4)).collect() } else { decls };
    list.into_iter()
        .map(|(name, v, size)| {
            let esc = re(&format!(r"\blea\b[^\n]*\b{}\[", regex::escape(&name))).is_match(body);
            (name, v, size, esc)
        })
        .collect()
}

/// ours_instrs(lst)
pub fn ours_instrs(lst: &c2core::listing::Instrs) -> Vec<Ins> {
    let Some(dec) = lst.decoded.as_ref() else { unknown("our listing has no code bytes (/FAsc needed)".into()) };
    let addrs = lst.addrs.as_ref().unwrap();
    let main = (1..addrs.len()).find(|&k| addrs[k] < addrs[k - 1]).unwrap_or(addrs.len());
    let mut out = Vec::new();
    for k in 0..main {
        let d = &dec[k];
        if d.mn == "npad" {
            continue;
        }
        if d.mn == "db" {
            unknown("data in our procedure (a jump table)".into());
        }
        let mut sym = if d.imm_sym || d.mem_sym || d.mn == "call" { listing_symbol(&lst.raw[k].1) } else { None };
        if d.mn == "call" && sym.is_none() && rx!(r"^\s*(?:0x)?[0-9a-f]+\s*$").is_match(&d.ops) {
            sym = Some(format!("?unnamed@{}", d.ops.trim()));
        }
        out.push(Ins {
            addr: addrs[k] as i128,
            mn: d.mn.clone(),
            ops: d.ops.clone(),
            sym: sym.map(|x| (s(&x), d.imm_sym, d.mem_sym)),
            text: format!("{} {}", lst.raw[k].0, lst.raw[k].1),
        });
    }
    out
}

pub fn orig_instrs(lst: &c2core::listing::Instrs) -> Vec<Ins> {
    let mut out = Vec::new();
    let addrs = lst.addrs.as_ref().unwrap_or_else(|| crash("TypeError", "'NoneType' object is not subscriptable"));
    for (k, (mn, ops)) in lst.raw.iter().enumerate() {
        if mn == "npad" {
            continue;
        }
        if k >= addrs.len() {
            crash("IndexError", "list index out of range");
        }
        out.push(Ins { addr: addrs[k] as i128, mn: mn.clone(), ops: ops.clone(), sym: None, text: format!("{} {}", mn, ops) });
    }
    out
}

// ------------------------------------------------------------------------------------------------------- CFG

pub fn is_jcc(mn: &str) -> bool {
    mn.starts_with('j') && mn != "jmp" && !mn.starts_with("jecxz")
}

pub fn target(i: &Ins) -> Option<i128> {
    rx!(r"^\s*(0x[0-9a-f]+|\d+)\s*$").captures(&i.ops).map(|m| num(&m[1]))
}

type Blocks = IndexMap<i128, Rc<Vec<Ins>>>;

fn blocks_of(ins: &[Ins]) -> (Blocks, i128) {
    if ins.is_empty() {
        unknown("empty function".into());
    }
    let addrs: Vec<i128> = ins.iter().map(|i| i.addr).collect();
    let at: HashSet<i128> = addrs.iter().copied().collect();
    let mut lead: HashSet<i128> = HashSet::new();
    lead.insert(addrs[0]);
    for (k, i) in ins.iter().enumerate() {
        if is_jcc(&i.mn) || i.mn == "jmp" {
            let Some(t) = target(i) else { unknown(format!("indirect jump (a jump table): {}", i.text)) };
            if !at.contains(&t) {
                unknown(format!("jump outside the function: {}", i.text));
            }
            lead.insert(t);
            if k + 1 < ins.len() {
                lead.insert(addrs[k + 1]);
            }
        } else if i.mn.starts_with("ret") && k + 1 < ins.len() {
            lead.insert(addrs[k + 1]);
        }
    }
    let mut out: IndexMap<i128, Vec<Ins>> = IndexMap::new();
    let mut cur = addrs[0];
    for i in ins {
        if lead.contains(&i.addr) {
            cur = i.addr;
            out.insert(cur, Vec::new());
        }
        out.get_mut(&cur).unwrap().push(i.clone());
    }
    (out.into_iter().map(|(k, v)| (k, Rc::new(v))).collect(), addrs[0])
}

// --------------------------------------------------------------------------------------------- symbolic execution

pub struct Side {
    pub name: &'static str,
    pub listing: bool,
    pub blocks: Blocks,
    pub entry: i128,
    pub order: Vec<i128>,
    pub image: Option<(i128, i128)>,
    pub escaped: bool,
    pub regions: Option<Vec<(i128, i128, i128)>>,
    pub escapes: RefCell<BTreeSet<i128>>,
    pub fsyms: IndexMap<String, i128>,
    pub fcands: RefCell<Vec<i128>>,
    pub cuts: HashSet<i128>,
}

impl Side {
    pub fn new(name: &'static str, ins: &[Ins], image: Option<(i128, i128)>, listing: bool) -> Side {
        let (blocks, entry) = blocks_of(ins);
        let mut order: Vec<i128> = blocks.keys().copied().collect();
        order.sort();
        let escaped = ins.iter().any(|i| {
            (i.mn == "lea" && rx!(r"\[\s*e[sb]p\b").is_match(&i.ops)) || (i.mn == "mov" && mov_esp_copy(&i.ops))
        });
        let mut sd = Side {
            name, listing, blocks, entry, order, image, escaped, regions: None, escapes: RefCell::new(BTreeSet::new()),
            fsyms: IndexMap::new(), fcands: RefCell::new(Vec::new()), cuts: HashSet::new(),
        };
        for a in sd.order.clone() {
            let _ = sd.static_succ(a);       // npred (unused by the judge; next_addr's ValueError kept)
        }
        sd.cuts = sd.loop_heads();
        sd
    }

    fn loop_heads(&self) -> HashSet<i128> {
        let mut heads = HashSet::new();
        let mut state: HashMap<i128, u8> = HashMap::new();
        state.insert(self.entry, 1);
        let mut stack: Vec<(i128, Vec<Option<i128>>, usize)> = vec![(self.entry, self.static_succ(self.entry), 0)];
        while let Some(top) = stack.last_mut() {
            let n = top.0;
            let mut pushed = None;
            while top.2 < top.1.len() {
                let t = top.1[top.2];
                top.2 += 1;
                let Some(t) = t else { continue };
                if !self.blocks.contains_key(&t) {
                    continue;
                }
                match state.get(&t) {
                    Some(1) => {
                        heads.insert(t);
                    }
                    None => {
                        state.insert(t, 1);
                        pushed = Some(t);
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(t) = pushed {
                let ss = self.static_succ(t);
                stack.push((t, ss, 0));
            } else {
                state.insert(n, 2);
                stack.pop();
            }
        }
        heads
    }

    pub fn static_succ(&self, a: i128) -> Vec<Option<i128>> {
        let last = self.blocks[&a].last().unwrap();
        let nxt = self.next_addr(a);
        if is_jcc(&last.mn) {
            return vec![self.succ(target(last)), self.succ(nxt)];
        }
        if last.mn == "jmp" {
            return vec![self.succ(target(last))];
        }
        if last.mn.starts_with("ret") {
            return vec![];
        }
        if nxt.is_some() {
            vec![self.succ(nxt)]
        } else {
            vec![]
        }
    }

    fn region_of(&self, off: i128) -> Option<(i128, i128, i128)> {
        let mut best: Option<(i128, i128, i128)> = None;
        for &(b, n, k) in self.regions.iter().flatten() {
            if b <= off && off < b + n && best.map_or(true, |x| (n, k) < (x.1, x.2)) {
                best = Some((b, n, k));
            }
        }
        best
    }

    pub fn succ(&self, a: Option<i128>) -> Option<i128> {
        let mut a = a;
        let mut seen = HashSet::new();
        while let Some(x) = a {
            match self.blocks.get(&x) {
                Some(b) if b.len() == 1 && b[0].mn == "jmp" && !seen.contains(&x) => {
                    seen.insert(x);
                    a = target(&b[0]);
                }
                _ => break,
            }
        }
        a
    }

    pub fn next_addr(&self, a: i128) -> Option<i128> {
        let k = self.order.iter().position(|&x| x == a).unwrap_or_else(|| crash("ValueError", &format!("{} is not in list", a)));
        self.order.get(k + 1).copied()
    }

    pub fn block(&self, a: Option<i128>) -> Rc<Vec<Ins>> {
        match a.and_then(|x| self.blocks.get(&x)) {
            Some(b) => b.clone(),
            None => crash("KeyError", &a.map_or("None".into(), |x| x.to_string())),
        }
    }
}

fn mov_esp_copy(ops: &str) -> bool {
    // re.match(r"\s*e(?!sp|bp)\w\w\s*,\s*esp\s*$", ops)
    let t = ops.trim_start_matches(|c: char| c.is_whitespace());
    let Some(r) = t.strip_prefix('e') else { return false };
    let cs: Vec<char> = r.chars().take(2).collect();
    if cs.len() < 2 || !cs.iter().all(|c| c.is_alphanumeric() || *c == '_') {
        return false;
    }
    let two: String = cs.iter().collect();
    if two == "sp" || two == "bp" {
        return false;
    }
    let rest = &r[cs.iter().map(|c| c.len_utf8()).sum::<usize>()..];
    rx!(r"^\s*,\s*esp\s*\n?$").is_match(rest)
}

pub type SRef = Rc<RefCell<State>>;

pub struct State {
    pub side: &'static str,
    pub blk: Option<i128>,
    pub node: V,
    pub parent: Option<SRef>,
    pub regs: HashMap<String, V>,
    pub slots: HashMap<i128, V>,
    pub depth: i128,
    pub entry: bool,
    pub fst: Vec<V>,
    pub fst_under: i128,
    pub flags: Option<V>,
    pub fsw: Option<V>,
    pub effects: Vec<V>,
    pub eff_atoms: Vec<V>,
    pub pushes: Vec<V>,
    pub pushed: HashSet<i128>,
    pub calls: Vec<(String, i128)>,
    pub inh: Vec<(V, V)>,
    pub fst_ret: Option<V>,
    pub absorbed: Vec<Option<i128>>,
}

pub fn new_state(side: &'static str, blk: Option<i128>, depth: i128, entry: bool, parent: Option<SRef>, node: V) -> SRef {
    let mut st = State {
        side, blk, node, parent: parent.clone(), regs: HashMap::new(), slots: HashMap::new(), depth, entry, fst: vec![],
        fst_under: 0, flags: None, fsw: None, effects: vec![], eff_atoms: vec![], pushes: vec![], pushed: HashSet::new(),
        calls: vec![], inh: vec![], fst_ret: None, absorbed: vec![],
    };
    if let Some(p) = parent {
        let p = p.borrow();
        st.fst = p.fst.clone();
        st.fst_under = p.fst_under;
        st.flags = p.flags.clone();
        st.fsw = p.fsw.clone();
        st.pushes = p.pushes.clone();
        st.pushed = p.pushed.clone();
        st.inh = p.inh.clone();
        st.inh.extend(p.effects.iter().cloned().zip(p.eff_atoms.iter().cloned()));
        if p.fst_ret.is_some() {
            st.fst_ret = p.fst_ret.clone();
        }
    }
    Rc::new(RefCell::new(st))
}

pub fn phi(st: &SRef, key: &V) -> V {
    let (parent, entry, side, node) = {
        let b = st.borrow();
        (b.parent.clone(), b.entry, b.side, b.node.clone())
    };
    if let Some(p) = parent {
        if key.eqs("mem") {
            return phi(&p, key);
        }
        if key.is_t() && key.tag() == "s" {
            return slot(&p, key.at(1).int());
        }
        if key.is_t() && key.tag() == "st" {
            return tp![s("a"), s("phi"), tp![s(side), node, key.clone()]];
        }
        return get(&p, key.sv());
    }
    if entry {
        return tp![s("a"), s("init"), key.clone()];
    }
    tp![s("a"), s("phi"), tp![s(side), node, key.clone()]]
}

pub fn get(st: &SRef, r: &str) -> V {
    if let Some(v) = st.borrow().regs.get(r) {
        return v.clone();
    }
    let v = phi(st, &s(r));
    st.borrow_mut().regs.insert(r.to_string(), v.clone());
    v
}

pub fn slot(st: &SRef, off: i128) -> V {
    let v = phi(st, &tp![s("s"), i(off)]);
    st.borrow_mut().slots.entry(off).or_insert(v).clone()
}

pub fn mem_alias(a1: &V, s1: i128, a2: &V, s2: i128) -> bool {
    let (c1, t1) = lin(a1);
    let (c2, t2) = lin(a2);
    if t1 == t2 {
        let mut d = (c1 - c2) & M32;
        if d & 0x80000000 != 0 {
            d -= 1i128 << 32;
        }
        return -(s1.div_euclid(8)) < d && d < s2.div_euclid(8);
    }
    let fa = |t: &Terms| t.keys().any(|x| x.tag() == "a" && matches!(x.tk(1), "fa" | "fobj"));
    let sy = |t: &Terms| t.keys().any(|x| x.tag() == "a" && x.tk(1) == "sym") && t.len() == 1;
    let (f1, f2) = (fa(&t1), fa(&t2));
    let (s1_, s2_) = (sy(&t1), sy(&t2));
    if s1_ && s2_ && t1 != t2 {
        return false;
    }
    if f1 && f2 && t1 != t2 {
        return false;
    }
    true
}

pub enum Term {
    Jcc(V, Option<i128>, Option<i128>),
    Jmp(Option<i128>),
    Ret(i128),
    NoRet,
}
impl Term {
    fn kind(&self) -> &'static str {
        match self {
            Term::Jcc(..) => "jcc",
            Term::Jmp(_) => "jmp",
            Term::Ret(_) => "ret",
            Term::NoRet => "noret",
        }
    }
}

pub struct Exec<'a> {
    pub side: &'a Side,
    pub st: SRef,
    pub cleanups: Option<Vec<(String, i128)>>,
    pub next_ins: Option<Ins>,
}

impl<'a> Exec<'a> {
    fn st(&self) -> std::cell::RefMut<'_, State> {
        self.st.borrow_mut()
    }

    fn addr_of(&self, o: &str, ins: &Ins) -> V {
        let mut extra = 0i128;
        let mut o = o.to_string();
        if self.side.listing && !self.side.fsyms.is_empty() {
            if let Some(m) = frame_text().captures(&o) {
                let name = m[1].to_string();
                if let Some(&v) = self.side.fsyms.get(&name) {
                    extra = v;
                    // re.sub(re.escape(name) + r"\s*(?=\[)", "", o, count=1)
                    let mut at = 0;
                    while let Some(p) = o[at..].find(&name) {
                        let st = at + p;
                        let after = &o[st + name.len()..];
                        let sp = after.len() - after.trim_start().len();
                        if after[sp..].starts_with('[') {
                            o = format!("{}{}", &o[..st], &o[st + name.len() + sp..]);
                            break;
                        }
                        at = st + name.chars().next().map_or(1, |c| c.len_utf8());
                    }
                }
            }
        }
        let c = rx!(r"(?i)^(\w+)\s+ptr\s+").replace(o.trim(), "").into_owned();
        let Some(m) = rx!(r"(?i)^(?:(\w+)\s+ptr\s+)?(?:[cdefgs]s:)?(?:[$\w?@]+\$)?\[(.*)\](?:\s*\[\s*(?:e?[a-d]x|[abcd][lh]|e?[sd]i|e?[sb]p)\s*\])?$").captures(&c) else {
            unknown(format!("operand {}", py_str_repr(&o)))
        };
        let mut parts: Vec<V> = Vec::new();
        for pm in rx!(r"([+-]?)\s*([^+-]+)").captures_iter(m.get(2).unwrap().as_str()) {
            let t = pm[2].trim();
            if t.is_empty() {
                continue;
            }
            let k: i128 = if &pm[1] == "-" { -1 } else { 1 };
            if t.contains('*') {
                let sp: Vec<&str> = t.split('*').collect();
                if sp.len() != 2 {
                    crash("ValueError", "too many values to unpack (expected 2)");
                }
                parts.push(scale(&self.reg(sp[0].trim()), py_int(sp[1], 10) * k));
            } else if in_fam(t) {
                parts.push(scale(&self.reg(t), k));
            } else {
                parts.push(cc(num(t) * k));
            }
        }
        let refs: Vec<&V> = parts.iter().collect();
        let mut a = add(&refs);
        if extra != 0 {
            a = add(&[&a, &cc(extra)]);
        }
        if !self.side.fsyms.is_empty() && !self.side.listing {
            if let Some(mm) = rx!(r"([$\w?@]+\$\d*)\[").captures(&ins.text) {
                if let Some(&dv) = self.side.fsyms.get(&mm[1]) {
                    if let Some(off) = self.frame_off(&a) {
                        self.side.fcands.borrow_mut().push(off - dv);
                    }
                }
            }
        }
        if let Some((name, _, true)) = &ins.sym {
            let (c, mut ts) = lin(&a);
            ts.insert(tp![s("a"), s("sym"), name.clone()], 1);
            a = mk_sum(c, ts);
        } else if let Some((lo, hi)) = self.side.image {
            let (c, mut ts) = lin(&a);
            if lo <= c && c < hi {
                ts.insert(tp![s("a"), s("sym"), i(c)], 1);
                a = mk_sum(0, ts);
            }
        }
        a
    }

    fn frame_off(&self, a: &V) -> Option<i128> {
        let (c, ts) = lin(a);
        if ts.len() == 1 {
            let (t, k) = ts.iter().next().unwrap();
            if *t == tp![s("a"), s("init"), s("esp")] && *k == 1 {
                return Some(if c & 0x80000000 != 0 { c - (1i128 << 32) } else { c });
            }
        }
        None
    }

    fn fa(&self, off: i128) -> V {
        tp![s("a"), s("fa"), i(off)]
    }

    fn frame_value(&self, a: V) -> V {
        let Some(off) = self.frame_off(&a) else { return a };
        if self.side.regions.is_some() {
            if let Some(r) = self.side.region_of(off) {
                return add(&[&tp![s("a"), s("fobj"), i(r.2)], &cc(off - r.0)]);
            }
            return if off <= 0 { self.fa(off) } else { a };
        }
        if off <= 0 {
            self.side.escapes.borrow_mut().insert(off);
            return self.fa(off);
        }
        a
    }

    fn frame_mem(&self, off: i128) -> Option<V> {
        if self.st.borrow().pushed.contains(&off) {
            return None;
        }
        if self.side.regions.is_some() {
            return self.side.region_of(off).map(|r| add(&[&tp![s("a"), s("fobj"), i(r.2)], &cc(off - r.0)]));
        }
        if off > 0 || !self.side.escaped {
            return None;
        }
        Some(self.fa(off))
    }

    fn size(&self, o: &str, default: i128) -> i128 {
        match rx!(r"^\s*(\w+)\s+ptr\b").captures(o) {
            Some(m) => size_of(&m[1]).unwrap_or(default),
            None => default,
        }
    }

    fn reg(&self, r: &str) -> V {
        let f = fam_k(r);
        let v = if f != "esp" {
            get(&self.st, f)
        } else {
            let d = self.st.borrow().depth;
            add(&[&tp![s("a"), s("init"), s("esp")], &cc(-d)])
        };
        let b = regbits(r);
        if b == 32 {
            return v;
        }
        if r.ends_with('h') && r.len() == 2 {
            return op("trunc", vec![i(8), op("shr", vec![v, cc(8)])]);
        }
        op("trunc", vec![i(b), v])
    }

    fn set_reg(&self, r: &str, v: V) {
        let f = fam_k(r);
        if f == "esp" {
            let Some(off) = self.frame_off(&v) else { unknown(format!("esp set to {}", show(&v, 0))) };
            self.st().depth = -off;
            return;
        }
        let b = regbits(r);
        if b == 32 {
            self.st().regs.insert(f.into(), v);
        } else if r.ends_with('h') && r.len() == 2 {
            let old = get(&self.st, f);
            let x = op("merge", vec![i(8), s("hi"), old, v]);
            self.st().regs.insert(f.into(), x);
        } else {
            let old = get(&self.st, f);
            let x = op("merge", vec![i(b), s("lo"), old, v]);
            self.st().regs.insert(f.into(), x);
        }
    }

    fn load(&self, a: V, bits: i128) -> V {
        let off = self.frame_off(&a);
        let fm = off.and_then(|o| self.frame_mem(o));
        if let (Some(off), None) = (off, &fm) {
            if bits != 32 {
                let v = if off.rem_euclid(4) == 0 { Some(slot(&self.st, off & !3)) } else { None };
                let Some(v) = v else { unknown("unaligned frame access".into()) };
                return op("trunc", vec![i(bits), v]);
            }
            return slot(&self.st, off);
        }
        let a = fm.unwrap_or(a);
        let mut chain = vec![s("chain")];
        {
            let st = self.st.borrow();
            for (e, t) in st.inh.iter().chain(st.effects.iter().zip(st.eff_atoms.iter()).map(|(x, y)| (x.clone(), y.clone())).collect::<Vec<_>>().iter()) {
                if may_alias(e, &a, bits) {
                    chain.push(t.clone());
                }
            }
        }
        let m = phi(&self.st, &s("mem"));
        tp![s("ld"), i(bits), a, tp![s("mem"), m, tup(chain)]]
    }

    fn effect(&self, e: V) {
        let mut st = self.st();
        st.effects.push(e);
        let n = st.effects.len() as i128;
        let blk = st.blk.map_or(V::N, i);
        st.eff_atoms.push(tp![s("a"), s("eff"), tp![s(self.side.name), blk, i(n)]]);
    }

    fn store(&self, a: V, v: V, bits: i128) {
        let off = self.frame_off(&a);
        let fm = off.and_then(|o| self.frame_mem(o));
        if let (Some(off), None) = (off, &fm) {
            if bits != 32 {
                if off.rem_euclid(4) != 0 {
                    unknown("unaligned frame store".into());
                }
                let old = slot(&self.st, off);
                let x = op("merge", vec![i(bits), s("lo"), old, v]);
                self.st().slots.insert(off, x);
            } else {
                self.st().slots.insert(off, v);
            }
            return;
        }
        let a = fm.unwrap_or(a);
        self.effect(tp![s("st"), a, v, i(bits)]);
    }

    fn val(&self, o: &str, ins: &Ins, bits: Option<i128>) -> V {
        let o = o.trim();
        if in_fam(o) {
            return self.reg(o);
        }
        if o.contains('[') {
            let a = self.addr_of(o, ins);
            return self.load(a, self.size(o, bits.filter(|&b| b != 0).unwrap_or(32)));
        }
        if rx!(r"^-?(?:0x[0-9a-f]+|\d+)$").is_match(o) {
            let v = num(o);
            if let Some((name, true, _)) = &ins.sym {
                let mut t = Terms::new();
                t.insert(tp![s("a"), s("sym"), name.clone()], 1);
                return mk_sum(v, t);
            }
            if let Some((lo, hi)) = self.side.image {
                if lo <= v && v < hi {
                    return tp![s("a"), s("sym"), i(v)];
                }
            }
            return cc(v);
        }
        unknown(format!("operand {} in {}", py_str_repr(o), ins.text))
    }

    fn write(&self, o: &str, v: V, ins: &Ins) {
        let o = o.trim();
        if in_fam(o) {
            self.set_reg(o, v);
        } else if o.contains('[') {
            let a = self.addr_of(o, ins);
            self.store(a, v, self.size(o, 32));
        } else {
            unknown(format!("destination {}", py_str_repr(o)));
        }
    }

    fn bits(&self, o: &str) -> i128 {
        let o = o.trim();
        if in_fam(o) {
            regbits(o)
        } else {
            self.size(o, 32)
        }
    }

    fn cond(&self, cc_: &str) -> V {
        let c = cc_alias(cc_);
        let f = self.st.borrow().flags.clone();
        let Some(f) = f else { unknown("a branch on flags set before the block".into()) };
        match f.tag() {
            "cmp" => canon_cond(c, f.at(1).clone(), f.at(2).clone()),
            "test" => {
                let (a, b) = (f.at(1).clone(), f.at(2).clone());
                if a == b && matches!(c, "e" | "ne" | "s" | "ns" | "le" | "g" | "l" | "ge") {
                    return canon_cond(c, a, cc(0));
                }
                tp![s("cond"), s(c), s("test"), a, b]
            }
            "res" => {
                let r = f.at(1).clone();
                if matches!(c, "e" | "ne" | "s" | "ns") {
                    return canon_cond(c, r, cc(0));
                }
                tp![s("cond"), s(c), s("res"), f.at(2).clone(), r]
            }
            "fcmp" => tp![s("cond"), s(c), s("fcmp"), f.at(1).clone(), f.at(2).clone()],
            k => unknown(format!("flags {}", k)),
        }
    }

    fn step(&mut self, i0: &Ins) {
        let mut mn = i0.mn.clone();
        let mut ins = i0.clone();
        if matches!(mn.as_str(), "rep" | "repe" | "repne" | "repz" | "repnz") && !ins.ops.trim().is_empty() {
            let w = ins.ops.split_whitespace().next().unwrap().to_string();
            mn = format!("{} {}", mn, w);
            ins = Ins { addr: ins.addr, mn: mn.clone(), ops: String::new(), sym: ins.sym.clone(), text: ins.text.clone() };
        }
        let mut ops = split_ops(&ins.ops);
        let mn = mn.replace("lock ", "");
        if self.side.listing && matches!(mn.as_str(), "offset" | "fword" | "tbyte" | "xmmword") && ops.len() == 2 {
            ins = Ins { ops: ops[1].clone(), ..ins };
            ops = vec![ops[1].clone()];
        }
        let i = &ins;
        let o = |k: usize| -> &str {
            ops.get(k).map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range"))
        };
        if matches!(mn.as_str(), "nop" | "npad" | "int3" | "fwait" | "wait") || (mn == "mov" && ops.len() == 2 && ops[0] == ops[1] && in_fam(&ops[0])) {
            return;
        }
        if mn == "lea" && ops.len() == 2 && ops[1].contains('[') && in_fam(&ops[0]) {
            let a = self.addr_of(&ops[1], i);
            if ops[0] == "esp" {
                self.set_reg("esp", a);
            } else {
                let v = if fam_k(&ops[0]) != "ebp" { self.frame_value(a) } else { a };
                self.set_reg(&ops[0], v);
            }
            return;
        }
        if mn == "mov" {
            let b = self.bits(o(0));
            let v = self.val(o(1), i, Some(b));
            if ops[0] == "esp" || ops[0] == "ebp" && ops[1] == "esp" {
                self.set_reg(&ops[0], v);
                return;
            }
            let v = if ops[0] != "ebp" { self.frame_value(v) } else { v };
            self.write(&ops[0], v, i);
            return;
        }
        if mn == "movzx" || mn == "movsx" {
            let b = self.bits(o(1));
            let v = self.val(&ops[1], i, Some(b));
            self.write(o(0), op(if mn == "movzx" { "zext" } else { "sext" }, vec![self::i(b), v]), i);
            return;
        }
        if mn == "push" {
            let v = if self.side.listing && in_fam(o(0)) { self.reg(&ops[0]) } else {
                let x = self.val(&ops[0], i, None);
                self.frame_value(x)
            };
            let mut st = self.st();
            st.depth += 4;
            let d = st.depth;
            st.slots.insert(-d, v.clone());
            st.pushed.insert(-d);
            let save = v.tag() == "a" && matches!(v.tk(1), "init" | "phi" | "clob") && {
                let k = v.at(2);
                CALLEE_SAVED.contains(&k.sv()) && k.sv() != "" || (k.is_t() && k.tag() == "reg" && CALLEE_SAVED.contains(&k.tk(1)))
            };
            if !save {
                st.pushes.push(v);
            }
            return;
        }
        if mn == "pop" {
            let d = self.st.borrow().depth;
            let v = slot(&self.st, -d);
            self.st().depth -= 4;
            self.write(o(0), v, i);
            return;
        }
        if mn == "xchg" {
            let a = self.val(o(0), i, None);
            let b = self.val(o(1), i, None);
            self.write(&ops[0], b, i);
            self.write(&ops[1], a, i);
            return;
        }
        if matches!(mn.as_str(), "add" | "sub" | "adc" | "sbb" | "and" | "or" | "xor" | "imul" | "shl" | "sal" | "shr" | "sar" | "inc" | "dec" | "neg" | "not" | "rol" | "ror")
            && !(mn == "imul" && ops.len() == 1)
        {
            return self.arith(&mn, &ops, i);
        }
        if mn == "cmp" || mn == "test" {
            let b = self.bits(o(0));
            let a = self.val(&ops[0], i, Some(b));
            let c = self.val(o(1), i, Some(b));
            self.st().flags = Some(tp![s(&mn), a, c]);
            return;
        }
        if mn == "cdq" {
            let x = op("sar", vec![self.reg("eax"), cc(31)]);
            self.st().regs.insert("edx".into(), x);
            return;
        }
        if matches!(mn.as_str(), "idiv" | "div" | "mul") || (mn == "imul" && ops.len() == 1) {
            let d = self.val(o(0), i, None);
            let hi = self.reg("edx");
            let lo = self.reg("eax");
            let (a, b) = if mn == "idiv" || mn == "div" {
                (op("quot", vec![s(&mn), hi.clone(), lo.clone(), d.clone()]), op("rem", vec![s(&mn), hi, lo, d]))
            } else {
                (op("mul", vec![lo.clone(), d.clone()]), op("mulhi", vec![s(&mn), lo, d]))
            };
            let mut st = self.st();
            st.regs.insert("eax".into(), a);
            st.regs.insert("edx".into(), b);
            st.flags = None;
            return;
        }
        if let Some(c) = mn.strip_prefix("set") {
            let v = op("bool", vec![self.cond(c)]);
            self.write(o(0), v, i);
            return;
        }
        if let Some(c) = mn.strip_prefix("cmov") {
            let cnd = self.cond(c);
            let a = self.val(o(1), i, None);
            let b = self.val(&ops[0], i, None);
            self.write(&ops[0], op("sel", vec![cnd, a, b]), i);
            return;
        }
        if mn == "call" {
            return self.call(i, &ops);
        }
        let last = mn.split_whitespace().last().unwrap_or("").to_string();
        if mn.starts_with("rep") || (rx!(r"^(?:movs|stos|lods|scas|cmps)[bwd]$").is_match(&last) && (ops.is_empty() || i.ops.contains("es:"))) {
            let m2 = rx!(r"\s+").replace_all(&mn, " ").into_owned();
            return self.string(&m2);
        }
        if mn == "cld" || mn == "std" {
            return;
        }
        if mn == "leave" {
            let e = self.reg("ebp");
            self.set_reg("esp", e);
            let d = self.st.borrow().depth;
            let v = self.load(add(&[&tp![s("a"), s("init"), s("esp")], &cc(-d)]), 32);
            let mut st = self.st();
            st.depth -= 4;
            st.regs.insert("ebp".into(), v);
            return;
        }
        if mn.starts_with('f') || mn.ends_with("ss") || mn.ends_with("sd")
            || ["cvt", "ucomis", "comis", "xorp", "movap", "movup", "pxor", "movd", "movq"].iter().any(|p| mn.starts_with(p))
        {
            return self.flt(&mn, &ops, i);
        }
        if mn == "sahf" {
            let fsw = self.st.borrow().fsw.clone();
            let f = fsw.map(|w| {
                let mut v = vec![s("fcmp")];
                v.extend(w.t()[1..].iter().cloned());
                tup(v)
            });
            let none = f.is_none();
            self.st().flags = f;
            if none {
                unknown("sahf without fnstsw".into());
            }
            return;
        }
        unknown(format!("instruction {}", i.text))
    }

    fn arith(&mut self, mn: &str, ops: &[String], i: &Ins) {
        let o = |k: usize| -> &str { ops.get(k).map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range")) };
        let b = self.bits(o(0));
        if matches!(mn, "inc" | "dec" | "neg" | "not") {
            let x = self.val(&ops[0], i, Some(b));
            let mut r = match mn {
                "inc" => add(&[&x, &cc(1)]),
                "dec" => add(&[&x, &cc(-1)]),
                "neg" => neg(&x),
                _ => add(&[&neg(&x), &cc(-1)]),
            };
            if b != 32 {
                r = op("trunc", vec![self::i(b), r]);
            }
            self.write(&ops[0], r.clone(), i);
            if mn != "not" {
                self.st().flags = Some(tp![s("res"), r, s(mn)]);
            }
            return;
        }
        if mn == "imul" && ops.len() == 3 {
            let x = self.val(&ops[1], i, Some(b));
            let y = self.val(&ops[2], i, Some(b));
            let r = op("mul", vec![x, y]);
            self.write(&ops[0], r, i);
            self.st().flags = None;
            return;
        }
        let x = self.val(&ops[0], i, Some(b));
        let y = self.val(o(1), i, Some(b));
        let mut r = if mn == "xor" && ops[0] == ops[1] {
            cc(0)
        } else if mn == "sub" && ops[0] == ops[1] {
            cc(0)
        } else if mn == "add" {
            add(&[&x, &y])
        } else if mn == "sub" {
            add(&[&x, &neg(&y)])
        } else if matches!(mn, "and" | "or" | "xor") {
            op(mn, vec![x.clone(), y.clone()])
        } else if mn == "imul" {
            op("mul", vec![x.clone(), y.clone()])
        } else if mn == "shl" || mn == "sal" {
            op("shl", vec![x.clone(), y.clone()])
        } else if matches!(mn, "shr" | "sar" | "rol" | "ror") {
            op(mn, vec![x.clone(), y.clone()])
        } else if mn == "adc" || mn == "sbb" {
            let cf = op("bool", vec![self.cond("b")]);
            if mn == "adc" {
                add(&[&x, &y, &cf])
            } else {
                add(&[&x, &neg(&y), &neg(&cf)])
            }
        } else {
            unknown(mn.to_string())
        };
        if b != 32 {
            r = op("trunc", vec![self::i(b), r]);
        }
        self.write(&ops[0], r.clone(), i);
        let f = if mn == "sub" { tp![s("cmp"), x, y] } else { tp![s("res"), r, s(mn)] };
        self.st().flags = Some(f);
    }

    fn call(&mut self, i: &Ins, ops: &[String]) {
        let m = rx!(r"(?i)^\s*(?:near ptr\s+)?(0x[0-9a-f]+|[0-9a-f]*\d[0-9a-f]*)\s*$").captures(&i.ops);
        let name: Option<V> = i.sym.as_ref().map(|x| x.0.clone());
        let tgt = if let Some(m) = m {
            tp![s("a"), s("sym"), name.clone().unwrap_or_else(|| self::i(num(&m[1])))]
        } else {
            let o0 = ops.first().map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range"));
            self.val(o0, i, None)
        };
        let npush = self.st.borrow().pushes.len() as i128;
        let (mut conv, mut pop) = convention(name.as_ref().map(|x| x.pstr()).as_deref(), npush, tgt.tag() != "a");
        let mut own = false;
        if tgt.tag() != "a" && name.is_none() {
            let ts_ = if tgt.tag() == "ld" { lin(tgt.at(2)).1 } else { Terms::new() };
            let virtual_ = ts_.len() == 1 && ts_.keys().next().unwrap().tag() == "ld";
            if !virtual_ {
                let cdecl = self.next_ins.as_ref().map_or(false, |n| n.mn == "add" && rx!(r"^\s*esp\s*,").is_match(&n.ops));
                (conv, pop) = if cdecl { ("cdecl".into(), 0) } else { ("stdcall".into(), 4 * npush) };
                own = true;
            }
        }
        let k = self.st.borrow().calls.len();
        let nm = name.as_ref().map(|x| x.pstr()).unwrap_or_default();
        if matches!(nm.trim_start_matches('_'), "chkstk" | "alloca_probe" | "alloca_probe_16")
            || self.cleanups.as_ref().map_or(false, |c| k < c.len() && c[k].0 == "chkstk")
        {
            let size = self.reg("eax");
            if !is_c(&size) {
                unknown("a stack probe of a non-constant size".into());
            }
            let mut st = self.st();
            st.depth += size.at(1).int();
            st.calls.push(("chkstk".into(), 0));
            let n = st.effects.len() as i128;
            let blk = st.blk.map_or(V::N, self::i);
            st.regs.insert("eax".into(), tp![s("a"), s("clob"), tp![s(self.side.name), blk, self::i(n), s("chk")]]);
            return;
        }
        if let Some(cl) = &self.cleanups {
            if !own {
                if k >= cl.len() {
                    pop = if tgt.tag() != "a" { 4 * npush } else { 0 };
                } else {
                    (conv, pop) = cl[k].clone();
                }
            }
        }
        let mut args = vec![s("args")];
        args.extend(self.st.borrow().pushes.iter().rev().cloned());
        let mut regs = vec![s("regs")];
        if conv == "thiscall" || conv == "fastcall" {
            regs.push(self.reg("ecx"));
        }
        if conv == "fastcall" {
            regs.push(self.reg("edx"));
        }
        self.effect(tp![s("call"), tgt, tup(args), tup(regs)]);
        let mut st = self.st();
        st.calls.push((conv, pop));
        let n = st.effects.len() as i128;
        let blk = st.blk.map_or(V::N, self::i);
        let nm = s(self.side.name);
        st.regs.insert("eax".into(), tp![s("a"), s("ret"), tp![nm.clone(), blk.clone(), self::i(n)]]);
        st.regs.insert("edx".into(), tp![s("a"), s("ret2"), tp![nm.clone(), blk.clone(), self::i(n)]]);
        st.regs.insert("ecx".into(), tp![s("a"), s("clob"), tp![nm.clone(), blk.clone(), self::i(n)]]);
        st.depth -= pop;
        st.pushes.clear();
        st.flags = None;
        st.fst_ret = Some(tp![s("a"), s("fret"), tp![nm, blk, self::i(n)]]);
    }

    fn string(&mut self, mn: &str) {
        let e = tp![s("rep"), s(mn), self.reg("ecx"), if mn.contains("movs") { self.reg("esi") } else { self.reg("eax") }, self.reg("edi")];
        self.effect(e);
        let (n, blk) = {
            let st = self.st.borrow();
            (st.effects.len() as i128, st.blk.map_or(V::N, i))
        };
        let nm = s(self.side.name);
        let ecx = if mn.split_whitespace().next() == Some("rep") {
            cc(0)
        } else if mn.starts_with("rep") {
            tp![s("a"), s("strend"), tp![nm.clone(), blk.clone(), i(n), s("ecx")]]
        } else {
            get(&self.st, "ecx")
        };
        let mut st = self.st();
        st.regs.insert("ecx".into(), ecx);
        if mn.contains("cmps") || mn.contains("scas") {
            st.flags = Some(tp![s("res"), tp![s("a"), s("strend"), tp![nm.clone(), blk.clone(), i(n), s("flags")]], s(mn)]);
        }
        st.regs.insert("esi".into(), tp![s("a"), s("strend"), tp![nm.clone(), blk.clone(), i(n), s("esi")]]);
        st.regs.insert("edi".into(), tp![s("a"), s("strend"), tp![nm, blk, i(n), s("edi")]]);
    }

    // x87 and SSE scalar
    fn fpush(&self, v: V) {
        self.st().fst.push(v);
    }
    fn fpop(&self) -> V {
        let (empty, ret, under) = {
            let st = self.st.borrow();
            (st.fst.is_empty(), st.fst_ret.clone(), st.fst_under)
        };
        if empty {
            if ret.is_some() && under == 0 {
                self.st().fst_under += 1;
                return ret.unwrap();
            }
            self.st().fst_under += 1;
            let u = self.st.borrow().fst_under;
            return phi(&self.st, &tp![s("st"), i(u)]);
        }
        self.st().fst.pop().unwrap()
    }
    fn fget(&self, k: usize) -> V {
        loop {
            let n = self.st.borrow().fst.len();
            if n > k {
                break;
            }
            let v = phi(&self.st, &tp![s("st"), s("below"), i(n as i128)]);
            self.st().fst.insert(0, v);
        }
        let st = self.st.borrow();
        st.fst[st.fst.len() - 1 - k].clone()
    }
    fn fset(&self, k: usize, v: V) {
        self.fget(k);
        let mut st = self.st();
        let n = st.fst.len();
        st.fst[n - 1 - k] = v;
    }
    fn fsrc(&self, o: &str, i: &Ins, integer: bool) -> V {
        let o = o.trim();
        if let Some(m) = rx!(r"^st\((\d)\)$").captures(o) {
            return self.fget(m[1].parse().unwrap());
        }
        if o == "st" {
            return self.fget(0);
        }
        let a = self.addr_of(o, i);
        let v = self.load(a, self.size(o, 32));
        if integer {
            op("i2f", vec![v])
        } else {
            op("fext", vec![self::i(self.size(o, 32)), v])
        }
    }
    fn digits(x: &str, dflt: usize) -> usize {
        let d: String = x.chars().filter(|c| c.is_ascii_digit()).collect();
        if d.is_empty() {
            dflt
        } else {
            d.parse().unwrap()
        }
    }

    fn flt(&mut self, mn: &str, ops: &[String], i: &Ins) {
        let o0 = || -> &str { ops.first().map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range")) };
        if let Some(m) = rx!(r"^f(i?)ld$").captures(mn) {
            let v = self.fsrc(o0(), i, !m[1].is_empty());
            self.fpush(v);
            return;
        }
        if mn == "fldz" || mn == "fld1" {
            self.fpush(tp![s("fc"), s(if mn == "fldz" { "0" } else { "1" })]);
            return;
        }
        let m = rx!(r"^f(i?)(st|stp)$").captures(mn).or_else(|| rx!(r"^f(i)(sttp)$").captures(mn));
        if let Some(m) = m {
            let v = self.fget(0);
            let o = o0();
            if rx!(r"^(?:st\(\d\)|st)$").is_match(o.trim()) {
                self.fset(Self::digits(o, 0), v);
            } else {
                let bits = self.size(o, 32);
                let a = self.addr_of(o, i);
                let x = if !m[1].is_empty() { op("f2i", vec![self::i(bits), v]) } else { op("fround", vec![self::i(bits), v]) };
                self.store(a, x, bits);
            }
            if m[2].contains('p') {
                self.fpop();
            }
            return;
        }
        if let Some(m) = rx!(r"^f(i?)(add|sub|subr|mul|div|divr)(p?)$").captures(mn) {
            let integer = !m[1].is_empty();
            let mut o = m[2].to_string();
            let mut pop = !m[3].is_empty();
            let (d, mut a, mut b);
            if ops.len() == 2 {
                d = Self::digits(&ops[0], 0);
                let s_ = Self::digits(&ops[1], 0);
                a = self.fget(d);
                b = self.fget(s_);
            } else if ops.len() == 1 && rx!(r"^st\(\d\)$").is_match(ops[0].trim()) {
                let k = Self::digits(&ops[0], 0);
                if pop {
                    d = k;
                    a = self.fget(k);
                    b = self.fget(0);
                } else {
                    d = 0;
                    a = self.fget(0);
                    b = self.fget(k);
                }
            } else if ops.len() == 1 {
                d = 0;
                a = self.fget(0);
                b = self.fsrc(&ops[0], i, integer);
            } else {
                d = 1;
                a = self.fget(1);
                b = self.fget(0);
                pop = true;
            }
            if o.ends_with('r') {
                std::mem::swap(&mut a, &mut b);
                o.pop();
            }
            let r = op(&format!("f{}", o), vec![a, b]);
            self.fset(d, r);
            if pop {
                self.fpop();
            }
            return;
        }
        if matches!(mn, "fchs" | "fabs" | "fsqrt" | "fsin" | "fcos" | "frndint") {
            let v = op(mn, vec![self.fget(0)]);
            self.fset(0, v);
            return;
        }
        if mn == "fxch" {
            let k = if !ops.is_empty() { Self::digits(&ops[0], 1) } else { 1 };
            let a = self.fget(0);
            let b = self.fget(k);
            self.fset(0, b);
            self.fset(k, a);
            return;
        }
        if let Some(m) = rx!(r"^f(u?)com(i?)(p{0,2})$").captures(mn) {
            let last_st = |x: &String| rx!(r"^st\(\d\)$").is_match(x.trim());
            let mut b = if (!ops.is_empty() && !last_st(ops.last().unwrap())) || ops.is_empty() {
                let o = ops.last().map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range"));
                Some(self.fsrc(o, i, false))
            } else {
                None
            };
            if !ops.is_empty() && last_st(ops.last().unwrap()) {
                b = Some(self.fget(Self::digits(ops.last().unwrap(), 0)));
            } else if ops.is_empty() {
                b = Some(self.fget(1));
            }
            let a = self.fget(0);
            let bv = b.unwrap_or(V::N);
            if !m[2].is_empty() {
                self.st().flags = Some(tp![s("fcmp"), a, bv]);
            } else {
                self.st().fsw = Some(tp![s("fsw"), a, bv]);
            }
            for _ in 0..m[3].len() {
                self.fpop();
            }
            return;
        }
        if mn == "ftst" {
            let v = self.fget(0);
            self.st().fsw = Some(tp![s("fsw"), v, tp![s("fc"), s("0")]]);
            return;
        }
        if mn == "fnstsw" || mn == "fstsw" {
            let fsw = self.st.borrow().fsw.clone();
            let Some(w) = fsw else { unknown("fnstsw without a compare".into()) };
            self.set_reg("ax", op("fswbits", vec![w.at(1).clone(), w.at(2).clone()]));
            return;
        }
        if mn == "fstp" && ops.is_empty() {
            self.fpop();
            return;
        }
        if matches!(mn, "fnclex" | "fldcw" | "fnstcw") {
            unknown(format!("x87 control word ({})", mn));
        }
        if let Some(m) = rx!(r"^(add|sub|mul|div|min|max|sqrt)(ss|sd)$").captures(mn) {
            let a = self.xval(o0(), i);
            let b = self.xval(ops.get(1).map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range")), i);
            self.xset(&ops[0], op(&format!("f{}", &m[1]), vec![a, b]), i);
            return;
        }
        if matches!(mn, "movss" | "movsd" | "movaps" | "movups" | "movapd" | "movd" | "movq") && ops.len() == 2 {
            let v = self.xval(&ops[1], i);
            self.xset(&ops[0], v, i);
            return;
        }
        if matches!(mn, "xorps" | "xorpd" | "pxor") && ops.len() >= 2 && ops[0] == ops[1] {
            self.xset(&ops[0], tp![s("fc"), s("0")], i);
            return;
        }
        if matches!(mn, "xorps" | "xorpd" | "pxor") && ops.len() < 2 {
            crash("IndexError", "list index out of range");
        }
        if matches!(mn, "comiss" | "ucomiss" | "comisd" | "ucomisd") {
            let a = self.xval(o0(), i);
            let b = self.xval(ops.get(1).map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range")), i);
            self.st().flags = Some(tp![s("fcmp"), a, b]);
            return;
        }
        if mn.starts_with("cvt") {
            let v = op(mn, vec![self.xval(ops.get(1).map(|x| x.as_str()).unwrap_or_else(|| crash("IndexError", "list index out of range")), i)]);
            self.xset(o0(), v, i);
            return;
        }
        unknown(format!("float instruction {}", i.text))
    }

    fn xval(&self, o: &str, i: &Ins) -> V {
        let o = o.trim();
        if rx!(r"^xmm\d$").is_match(o) {
            return get(&self.st, o);
        }
        if in_fam(o) {
            return self.reg(o);
        }
        let a = self.addr_of(o, i);
        let v = self.load(a, self.size(o, 32));
        op("fext", vec![self::i(self.size(o, 32)), v])
    }

    fn xset(&self, o: &str, v: V, i: &Ins) {
        let o = o.trim();
        if rx!(r"^xmm\d$").is_match(o) {
            self.st().regs.insert(o.into(), v);
        } else if in_fam(o) {
            self.set_reg(o, v);
        } else {
            let a = self.addr_of(o, i);
            let sz = self.size(o, 32);
            self.store(a, op("fround", vec![self::i(sz), v]), sz);
        }
    }

    pub fn run(&mut self, insns0: Rc<Vec<Ins>>) -> Term {
        let mut blk = self.st.borrow().blk;
        let mut insns = insns0;
        self.st().absorbed.clear();
        loop {
            let mut term: Option<Term> = None;
            for q in 0..insns.len() {
                let i = &insns[q];
                self.next_ins = insns.get(q + 1).cloned();
                if is_jcc(&i.mn) {
                    let c = self.cond(&i.mn[1..]);
                    let t = target(i);
                    let n = self.side.next_addr(blk.unwrap_or_else(|| crash("ValueError", "None is not in list")));
                    term = Some(Term::Jcc(c, t, n));
                    break;
                }
                if i.mn == "jmp" {
                    term = Some(Term::Jmp(target(i)));
                    break;
                }
                if i.mn.starts_with("ret") {
                    return Term::Ret(if i.ops.trim().is_empty() { 0 } else { num(&i.ops) });
                }
                let i = i.clone();
                self.step(&i);
            }
            let term = match term {
                Some(t) => t,
                None => {
                    let nxt = self.side.next_addr(blk.unwrap_or_else(|| crash("ValueError", "None is not in list")));
                    if nxt.is_none() {
                        if insns.last().map_or(false, |x| x.mn == "call") {
                            return Term::NoRet;
                        }
                        unknown(format!(
                            "falls off the end of the function ({}'s disassembly ends without ret/jmp: truncated?)",
                            if self.side.name == "o" { "our listing" } else { "the original" }
                        ));
                    }
                    Term::Jmp(nxt)
                }
            };
            if let Term::Jmp(t0) = term {
                let t = self.side.succ(t0);
                let ok = {
                    let st = self.st.borrow();
                    t.map_or(true, |x| !self.side.cuts.contains(&x) && x != self.side.entry) && !st.absorbed.contains(&t) && t != st.blk
                };
                if ok {
                    self.st().absorbed.push(t);
                    blk = t;
                    insns = self.side.block(t);
                    continue;
                }
                return Term::Jmp(t);
            }
            return term;
        }
    }
}

fn may_alias(e: &V, a: &V, bits: i128) -> bool {
    if e.tag() == "st" {
        return mem_alias(e.at(1), e.at(3).int(), a, bits);
    }
    true
}

pub fn canon_cond(c: &str, a: V, b: V) -> V {
    let (mut a, mut b, mut c) = (a, b, c.to_string());
    if py_cmp(&shape(&a), &shape(&b)) == std::cmp::Ordering::Greater {
        if let Some(sw) = cc_swap(&c) {
            std::mem::swap(&mut a, &mut b);
            c = sw.into();
        }
    }
    tp![s("cond"), s(&c), s("cmp"), a, b]
}

pub fn negate(c: &V) -> V {
    let k = c.at(1).pstr();
    let mut v = vec![s("cond"), s(&cc_neg(&k).map(String::from).unwrap_or(format!("!{}", k)))];
    v.extend(c.t()[2..].iter().cloned());
    tup(v)
}

pub fn convention(name: Option<&str>, npush: i128, indirect: bool) -> (String, i128) {
    let Some(n) = name else {
        return if indirect { ("thiscall".into(), 4 * npush) } else { ("cdecl".into(), 0) };
    };
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    let nb = n.as_bytes();
    if n.starts_with('?') {
        let Some(k) = n.find("@@") else { return ("cdecl".into(), 0) };
        if k + 2 >= nb.len() {
            return ("cdecl".into(), 0);
        }
        let code = nb[k + 2] as char;
        let ccx = if code == 'Y' || "CDKLST".contains(code) {
            nb.get(k + 3).map_or('A', |&c| c as char)
        } else {
            nb.get(k + 4).map_or('A', |&c| c as char)
        };
        if "EF".contains(ccx) {
            return ("thiscall".into(), 4 * npush);
        }
        if "GH".contains(ccx) {
            return ("stdcall".into(), 4 * npush);
        }
        if "IJ".contains(ccx) {
            return ("fastcall".into(), 4 * npush);
        }
        return ("cdecl".into(), 0);
    }
    if let Some(m) = rx!(r"^_\w+@(\d+)$").captures(n) {
        return ("stdcall".into(), py_int(&m[1], 10));
    }
    if let Some(m) = rx!(r"^@\w+@(\d+)$").captures(n) {
        return ("fastcall".into(), py_int(&m[1], 10));
    }
    ("cdecl".into(), 0)
}

pub fn returns(name: Option<&str>) -> Option<&'static str> {
    let name = name?;
    if !name.starts_with('?') {
        return None;
    }
    let k = name.find("@@")?;
    let nb: Vec<char> = name.chars().collect();
    let kc = name[..k].chars().count();
    let code = *nb.get(kc + 2).unwrap_or_else(|| crash("IndexError", "string index out of range"));
    let mut j = if code == 'Y' || "CDKLST".contains(code) { kc + 3 } else { kc + 4 };
    j += 1;
    if j < nb.len() && nb[j] == '?' {
        j += 2;
    }
    let t: String = nb.iter().skip(j).take(2).collect();
    let t1: String = t.chars().take(1).collect();
    if t1 == "X" {
        return Some("void");
    }
    if "MNO".contains(t1.as_str()) {
        return Some("float");
    }
    if t == "_J" || t == "_K" {
        return Some("int64");
    }
    Some("int")
}

// ---------------------------------------------------------------------------------------------------- comparison

pub struct Pairing {
    pub fw: IndexMap<V, V>,
    pub bw: IndexMap<V, V>,
    pub trail: Vec<(u8, V, V)>,
    pub symoff: IndexMap<V, i128>,
    pub memo: HashMap<(usize, usize), (usize, V, V)>,
    pub consts: IndexMap<V, V>,
    pub known: IndexMap<String, i128>,
    pub steps: i64,
    pub budget: i64,
}

impl Pairing {
    pub fn new(budget: i64) -> Pairing {
        Pairing { fw: IndexMap::new(), bw: IndexMap::new(), trail: vec![], symoff: IndexMap::new(), memo: HashMap::new(),
                  consts: IndexMap::new(), known: IndexMap::new(), steps: 0, budget }
    }
    pub fn mark(&self) -> usize {
        self.trail.len()
    }
    pub fn undo(&mut self, m: usize) {
        if self.trail.len() > m {
            self.memo.retain(|_, v| v.0 <= m);
        }
        while self.trail.len() > m {
            let (kind, a, b) = self.trail.pop().unwrap();
            match kind {
                0 => {
                    self.fw.shift_remove(&a);
                    self.bw.shift_remove(&b);
                }
                1 => {
                    self.consts.shift_remove(&a);
                }
                _ => {
                    self.symoff.shift_remove(&a);
                }
            }
        }
    }
    pub fn constphi(&mut self, a: &V, c: &V) -> bool {
        if let Some(x) = self.consts.get(a) {
            return x == c;
        }
        if self.fw.contains_key(a) || self.bw.contains_key(a) {
            return false;
        }
        self.consts.insert(a.clone(), c.clone());
        self.trail.push((1, a.clone(), V::N));
        true
    }
    pub fn bind(&mut self, a: &V, b: &V) -> bool {
        if let Some(x) = self.fw.get(a) {
            return x == b;
        }
        if self.bw.contains_key(b) {
            return false;
        }
        let (ka, kb) = (a.tk(1), b.tk(1));
        if ka != kb && !(matches!(ka, "phi" | "init") && matches!(kb, "phi" | "init")) {
            return false;
        }
        if (matches!(ka, "init" | "fobj") || matches!(kb, "init" | "fobj")) && a != b {
            return false;
        }
        self.fw.insert(a.clone(), b.clone());
        self.bw.insert(b.clone(), a.clone());
        self.trail.push((0, a.clone(), b.clone()));
        true
    }
}

pub fn eq(x: &V, y: &V, p: &mut Pairing) -> bool {
    let _f = Frame::enter(2);
    let k = (x.ptr(), y.ptr());
    if p.memo.contains_key(&k) {
        return true;
    }
    p.steps += 1;
    if p.steps > p.budget {
        unknown(format!("comparison budget exhausted ({} steps)", p.budget));
    }
    let r = eq_(x, y, p);
    if r {
        p.memo.insert(k, (p.trail.len(), x.clone(), y.clone()));
    }
    r
}

fn eq_(x: &V, y: &V, p: &mut Pairing) -> bool {
    if x.is(y) {
        return true;
    }
    for (pp, cc_) in [(x, y), (y, x)] {
        if pp.tag() == "a" && pp.tk(1) == "phi" && cc_.tag() == "c" {
            return p.constphi(pp, cc_);
        }
    }
    let (tx, ty) = (x.at(0), y.at(0));
    if tx != ty {
        if x.tag() == "sum" || y.tag() == "sum" || x.tag() == "a" && x.tk(1) == "sym" || y.tag() == "a" && y.tk(1) == "sym" {
            return eq_sum(x, y, p);
        }
        return false;
    }
    let t = x.tag();
    if t == "c" {
        return x.at(1) == y.at(1);
    }
    if t == "a" {
        if x.tk(1) == "sym" && y.tk(1) == "sym" {
            return eq_sum(x, y, p);
        }
        return p.bind(x, y);
    }
    if t == "sum" {
        return eq_sum(x, y, p);
    }
    let (xs, ys) = (x.t(), y.t());
    if xs.len() != ys.len() {
        return false;
    }
    if t == "chain" {
        return eq_bag(&xs[1..], &ys[1..], p);
    }
    if t == "op" && commutative(x.tk(1)) {
        if xs[1] != ys[1] {
            return false;
        }
        return eq_bag(&xs[2..], &ys[2..], p);
    }
    if t == "cond" && matches!(x.tk(1), "e" | "ne") && x.tk(2) == "cmp" {
        let m = p.mark();
        if xs[1] == ys[1] && eq(&xs[3], &ys[3], p) && eq(&xs[4], &ys[4], p) {
            return true;
        }
        p.undo(m);
        return xs[1] == ys[1] && eq(&xs[3], &ys[4], p) && eq(&xs[4], &ys[3], p);
    }
    if t == "cond" && x.tk(2) == "cmp" && y.tk(2) == "cmp" && xs[1] != ys[1] && cc_swap(x.tk(1)).map_or(false, |c| ys[1].eqs(c)) {
        return eq(&xs[3], &ys[4], p) && eq(&xs[4], &ys[3], p);
    }
    for (a, b) in xs[1..].iter().zip(ys[1..].iter()) {
        if a.is_t() && b.is_t() {
            if !eq(a, b, p) {
                return false;
            }
        } else if a != b {
            return false;
        }
    }
    true
}

fn eq_bag(xs: &[V], ys: &[V], p: &mut Pairing) -> bool {
    let _f = Frame::enter(1);
    if xs.len() != ys.len() {
        return false;
    }
    if xs.is_empty() {
        return true;
    }
    let x = &xs[0];
    for k in 0..ys.len() {
        let y = &ys[k];
        if shape_compatible(x, y) {
            let m = p.mark();
            let mut rest: Vec<V> = ys[..k].to_vec();
            rest.extend(ys[k + 1..].iter().cloned());
            if eq(x, y, p) && eq_bag(&xs[1..], &rest, p) {
                return true;
            }
            p.undo(m);
        }
    }
    false
}

fn shape_compatible(x: &V, y: &V) -> bool {
    if x.at(0) != y.at(0) {
        return x.tag() == "a" || y.tag() == "a" || x.tag() == "sum" || y.tag() == "sum";
    }
    if x.tag() == "op" {
        return x.at(1) == y.at(1);
    }
    if x.tag() == "c" {
        return x == y;
    }
    true
}

fn eq_sum(x: &V, y: &V, p: &mut Pairing) -> bool {
    let _f = Frame::enter(1);
    let (cx, mut tx) = lin(x);
    let (mut cy, mut ty) = lin(y);
    let issym = |t: &V| t.tag() == "a" && t.tk(1) == "sym";
    let sx: Vec<V> = tx.keys().filter(|t| issym(t)).cloned().collect();
    let mut sy: Vec<V> = ty.keys().filter(|t| issym(t)).cloned().collect();
    let m = p.mark();
    if sx.is_empty() && sy.len() == 1 && sy[0].at(2).is_i() && ty[&sy[0]] == 1 {
        let k0 = sy[0].clone();
        ty.shift_remove(&k0);
        cy = (cy + k0.at(2).int()) & M32;
        sy.clear();
    }
    if !sx.is_empty() || !sy.is_empty() {
        if sx.len() != 1 || sy.len() != 1 || tx[&sx[0]] != 1 || ty[&sy[0]] != 1 {
            return false;
        }
        let (a, b) = (sx[0].at(2).clone(), sy[0].at(2).clone());
        if a.is_i() && b.is_i() {
            if (a.int() + cx - b.int() - cy) & M32 != 0 {
                return false;
            }
        } else {
            let base = if b.is_i() { Some((b.int() + cy - cx) & M32) } else { None };
            if let Some(&cur) = p.symoff.get(&a) {
                if Some(cur) != base {
                    return false;
                }
            } else if let Some(bs) = base {
                let known_bad = !p.known.is_empty() && a.is_t() == false && match &a {
                    V::S(n) => p.known.get(&**n).map_or(false, |&v| v != bs),
                    _ => false,
                };
                if p.symoff.values().any(|&v| v == bs) || known_bad {
                    p.undo(m);
                    return false;
                }
                p.symoff.insert(a.clone(), bs);
                p.trail.push((2, a.clone(), V::N));
            } else if a != b {
                return false;
            }
        }
        tx.shift_remove(&sx[0]);
        ty.shift_remove(&sy[0]);
    } else if cx != cy {
        return false;
    }
    if tx.len() != ty.len() {
        p.undo(m);
        return false;
    }
    if tx.is_empty() {
        return true;
    }
    let mut bx: Vec<(V, i128, V)> = tx.into_iter().map(|(t, c)| (shape(&t), c, t)).collect();
    bx.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| py_cmp(&a.0, &b.0)));
    let xs: Vec<(V, i128)> = bx.into_iter().map(|(_, c, t)| (t, c)).collect();
    let ys: Vec<(V, i128)> = ty.into_iter().collect();
    let ok = match_terms(&xs, &ys, p);
    if !ok {
        p.undo(m);
    }
    ok
}

fn match_terms(xs: &[(V, i128)], ys: &[(V, i128)], p: &mut Pairing) -> bool {
    let _f = Frame::enter(1);
    if xs.is_empty() {
        return ys.is_empty();
    }
    let (t, c) = &xs[0];
    for k in 0..ys.len() {
        let (u, d) = &ys[k];
        if c == d && shape_compatible(t, u) {
            let m = p.mark();
            let mut rest: Vec<(V, i128)> = ys[..k].to_vec();
            rest.extend(ys[k + 1..].iter().cloned());
            if eq(t, u, p) && match_terms(&xs[1..], &rest, p) {
                return true;
            }
            p.undo(m);
        }
    }
    false
}

fn store_key(e: &V) -> (String, i128, i128) {
    let (c, ts) = lin(e.at(1));
    let mut items: Vec<V> = ts
        .iter()
        .map(|(t, k)| tp![shape(t), if t.tag() == "a" && t.tk(1) == "sym" { t.at(2).clone() } else { i(0) }, i(*k)])
        .collect();
    items.sort_by(py_cmp);
    let r = format!("[{}]", items.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", "));
    (r, c, e.at(3).int())
}

pub fn canon_effects(effs: &[V]) -> Vec<usize> {
    let mut out: Vec<usize> = (0..effs.len()).collect();
    let mut k = 0;
    while k < out.len() {
        let mut j = k;
        while j < out.len()
            && effs[out[j]].tag() == "st"
            && (k..j).all(|q| !mem_alias(effs[out[j]].at(1), effs[out[j]].at(3).int(), effs[out[q]].at(1), effs[out[q]].at(3).int()))
        {
            j += 1;
        }
        if j - k > 1 {
            let mut seg: Vec<((String, i128, i128), usize)> = out[k..j].iter().map(|&x| (store_key(&effs[x]), x)).collect();
            seg.sort_by(|a, b| a.0.cmp(&b.0));
            for (q, (_, x)) in seg.into_iter().enumerate() {
                out[k + q] = x;
            }
        }
        k = std::cmp::max(j, k + 1);
    }
    out
}

// --------------------------------------------------------------------------------------------------- the judge

use trace::pyjson::J;

fn ji(v: i128) -> J {
    J::Int(v as i64)
}
fn js(v: &str) -> J {
    J::Str(v.to_string())
}

pub struct JudgeOpts<'a> {
    pub func: Option<&'a str>,
    pub image: Option<(i128, i128)>,
    pub show_pairs: bool,
    pub budget: i64,
    pub known: IndexMap<String, i128>,
    pub frame: Option<Frame4>,
    pub frame_objects: bool,
    pub listing: bool,
}

/// judge_pair: the result dict as JSON (judge.py's key order).
pub fn judge_pair(ours: &[Ins], orig: &[Ins], o: &JudgeOpts) -> J {
    let mut fsyms: IndexMap<String, i128> = IndexMap::new();
    for (n, v, _, _) in o.frame.iter().flatten() {
        fsyms.insert(n.clone(), *v);
    }
    let frame = if o.frame_objects { o.frame.clone() } else { None };
    if o.listing && fsyms.is_empty() {
        fsyms = listing_frame(&ours.iter().map(|x| x.text.clone()).collect::<Vec<_>>());
    }
    let (mut r1, x1) = judge_(ours, orig, o, None, true, Some(&fsyms));
    let keys = ["_fa", "_escaped", "_orig_escapes", "_our_escapes", "_F"];
    let strip = |r: &mut J| {
        for k in keys {
            r.remove(k);
        }
    };
    let verd = r1.get("verdict").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let Some(frame) = frame.filter(|f| !f.is_empty()) else {
        strip(&mut r1);
        return r1;
    };
    let Some(x1) = x1 else {
        strip(&mut r1);
        return r1;
    };
    if verd == "EQUIVALENT" || !x1.escaped || x1.f.is_none() {
        strip(&mut r1);
        return r1;
    }
    let f = x1.f.unwrap();
    let objs: Vec<(i128, i128, i128)> =
        frame.iter().enumerate().filter(|(_, x)| x.3).map(|(k, (_, v, n, _))| (v + f, *n, k as i128)).collect();
    let mut orig_regions = Vec::new();
    let mut fa_keys: Vec<i128> = x1.fa.keys().copied().collect();
    fa_keys.sort();
    for &(o_, n, k) in &objs {
        if o_ > 0 {
            orig_regions.push((o_, n, k));
            continue;
        }
        if let Some(e) = fa_keys.iter().find(|&&e| o_ <= e && e < o_ + n) {
            orig_regions.push((x1.fa[e] - (e - o_), n, k));
        }
    }
    let inside = |e: i128, rs: &[(i128, i128, i128)]| rs.iter().any(|&(b, n, _)| b <= e && e < b + n);
    let used: HashSet<i128> = objs.iter().filter(|(o_, n, _)| x1.our_escapes.iter().any(|&e| *o_ <= e && e < o_ + n)).map(|x| x.2).collect();
    let okk: HashSet<i128> = orig_regions.iter().map(|x| x.2).collect();
    if x1.orig_escapes.iter().any(|&e| !inside(e, &orig_regions)) || x1.our_escapes.iter().any(|&e| !inside(e, &objs)) || !used.is_subset(&okk) {
        let reason = r1.get("reason").and_then(|x| x.as_str()).unwrap_or("").to_string();
        r1.set("reason", js(&format!("{} (pass 2 not run: escaped frame objects that do not pair)", reason)));
        strip(&mut r1);
        return r1;
    }
    let (mut r2, _) = judge_(ours, orig, o, Some((objs.clone(), orig_regions)), false, None);
    strip(&mut r2);
    let h2 = r2.get("hints").cloned();
    let hints = match h2 {
        Some(h) if h.truthy() => h,
        _ => r1.get("hints").cloned().unwrap_or(J::Null),
    };
    r2.set("hints", hints);
    r2.set("frame", js("objects"));
    r2
}

pub struct Extra {
    pub escaped: bool,
    pub fa: IndexMap<i128, i128>,
    pub orig_escapes: Vec<i128>,
    pub our_escapes: Vec<i128>,
    pub f: Option<i128>,
}

fn opt_v(a: Option<i128>) -> V {
    a.map_or(V::N, i)
}

#[allow(clippy::type_complexity)]
fn judge_(ours: &[Ins], orig: &[Ins], o: &JudgeOpts, regions: Option<(Vec<(i128, i128, i128)>, Vec<(i128, i128, i128)>)>, collect: bool,
          fsyms: Option<&IndexMap<String, i128>>) -> (J, Option<Extra>) {
    let sides = catch(|| (Side::new("o", ours, None, o.listing), Side::new("r", orig, o.image, false)));
    let (mut a_, mut b_) = match sides {
        Ok(x) => x,
        Err(PyExc::Unknown(m)) => {
            let mut r = J::obj();
            r.set("verdict", js("UNKNOWN"));
            r.set("reason", js(&m));
            return (r, None);
        }
        Err(e) => raise(e),
    };
    if let Some((ra, rb)) = regions {
        a_.regions = Some(ra);
        b_.regions = Some(rb);
    }
    a_.fsyms = fsyms.cloned().unwrap_or_default();
    let (a_, b_) = (a_, b_);
    let mut p = Pairing::new(o.budget);
    p.known = o.known.clone();
    let ret = returns(o.func);
    let mut nodes: IndexMap<V, (i128, i128)> = IndexMap::new();
    let mut ends: HashMap<(&'static str, V), SRef> = HashMap::new();
    let mut edges: IndexSet<(V, V, V)> = IndexSet::new();
    let mut first: Vec<String> = Vec::new();

    let body = catch(|| {
        let p = &mut p;
        let mut work: VecDeque<(Option<i128>, Option<i128>, V, V)> = VecDeque::new();
        work.push_back((Some(a_.entry), Some(b_.entry), V::N, V::N));
        let new_st = |ends: &HashMap<(&'static str, V), SRef>, side: &Side, blk: Option<i128>, pred: &V, node: V| -> SRef {
            let not_cut = blk.map_or(true, |x| !side.cuts.contains(&x) && x != side.entry);
            if !pred.is_none() && not_cut {
                let pe = ends[&(side.name, pred.clone())].clone();
                let d = pe.borrow().depth;
                return new_state(side.name, blk, d, false, Some(pe), node);
            }
            let pe = if !pred.is_none() { Some(ends[&(side.name, pred.clone())].clone()) } else { None };
            let d = pe.as_ref().map_or(0, |x| x.borrow().depth);
            new_state(side.name, blk, d, pred.is_none(), None, node)
        };
        let fail = |first: &mut Vec<String>, msg: String| {
            if !collect {
                verdict("MISMATCH", msg);
            }
            if first.is_empty() {
                first.push(msg);
            }
        };
        let mut steps = 0i128;
        while let Some((a, b, po, pr)) = work.pop_front() {
            steps += 1;
            if steps > 20000 || nodes.len() > 4000 {
                unknown("too many block pairings".into());
            }
            let da = if !po.is_none() { ends[&("o", po.clone())].borrow().depth } else { 0 };
            let db = if !pr.is_none() { ends[&("r", pr.clone())].borrow().depth } else { 0 };
            let cut_a = a.map_or(false, |x| a_.cuts.contains(&x) || x == a_.entry);
            let cut_b = b.map_or(false, |x| b_.cuts.contains(&x) || x == b_.entry);
            if cut_a != cut_b {
                let (side, s_, blk, pred) = if !cut_a { ("o", &a_, a, po.clone()) } else { ("r", &b_, b, pr.clone()) };
                let st = new_st(&ends, s_, blk, &pred, tp![s("fwd"), opt_v(a), opt_v(b), i(steps)]);
                let t = Exec { side: s_, st: st.clone(), cleanups: None, next_ins: None }.run(s_.block(blk));
                let bad = !st.borrow().effects.is_empty() || match &t {
                    Term::Jmp(x) => s_.succ(*x).map_or(true, |y| !s_.cuts.contains(&y)),
                    _ => true,
                };
                if bad {
                    verdict("UNKNOWN", format!("loop structure differs at {} / {}", px(&opt_v(a)), px(&opt_v(b))));
                }
                let node = st.borrow().node.clone();
                ends.insert((side, node.clone()), st);
                let Term::Jmp(tt) = t else { unreachable!() };
                let nt = s_.succ(tt);
                work.push_front(if side == "o" { (nt, b, node, pr) } else { (a, nt, po, node) });
                continue;
            }
            let node = if cut_a { tp![opt_v(a), opt_v(b)] } else { tp![s("path"), opt_v(a), opt_v(b), i(steps)] };
            if let Some(&d) = nodes.get(&node) {
                if d != (da, db) {
                    verdict("UNKNOWN", format!("stack depth differs at block {} / {} on two paths", px(node.at(0)), px(node.at(1))));
                }
                edges.insert((po, pr, node));
                continue;
            }
            let sa = new_st(&ends, &a_, a, &po, node.clone());
            let sb = new_st(&ends, &b_, b, &pr, node.clone());
            let ta = Exec { side: &a_, st: sa.clone(), cleanups: None, next_ins: None }.run(a_.block(a));
            let calls = sa.borrow().calls.clone();
            let tb = Exec { side: &b_, st: sb.clone(), cleanups: Some(calls), next_ins: None }.run(b_.block(b));
            nodes.insert(node.clone(), (da, db));
            edges.insert((po.clone(), pr.clone(), node.clone()));
            ends.insert(("o", node.clone()), sa.clone());
            ends.insert(("r", node.clone()), sb.clone());
            // compare_effects
            {
                let (ea, eb) = (sa.borrow().effects.clone(), sb.borrow().effects.clone());
                let (aa, ab) = (sa.borrow().eff_atoms.clone(), sb.borrow().eff_atoms.clone());
                let (ia, ib) = (canon_effects(&ea), canon_effects(&eb));
                if ia.len() != ib.len() {
                    if collect {
                        let ka: Vec<String> = ia.iter().map(|&k| ea[k].tag().to_string()).collect();
                        let kb: Vec<String> = ib.iter().map(|&k| eb[k].tag().to_string()).collect();
                        for blk_ in c2core::listing::matching_blocks(&ka, &kb) {
                            for q in 0..blk_.size {
                                let m = p.mark();
                                if !eq(&ea[ia[blk_.a + q]], &eb[ib[blk_.b + q]], p) {
                                    p.undo(m);
                                }
                            }
                        }
                    }
                    verdict("MISMATCH", format!("block {} / {}: {} effects against {}: ours {}; original {}", px(&opt_v(a)), px(&opt_v(b)), ia.len(), ib.len(),
                        ia.iter().take(6).map(|&k| show(&ea[k], 0)).collect::<Vec<_>>().join("; "),
                        ib.iter().take(6).map(|&k| show(&eb[k], 0)).collect::<Vec<_>>().join("; ")));
                }
                for (&kx, &ky) in ia.iter().zip(ib.iter()) {
                    let (x, y) = (&ea[kx], &eb[ky]);
                    let m = p.mark();
                    if !eq(x, y, p) || !p.bind(&aa[kx], &ab[ky]) {
                        p.undo(m);
                        p.bind(&aa[kx], &ab[ky]);
                        fail(&mut first, format!("block {} / {}: ours {}; original {}", px(&opt_v(a)), px(&opt_v(b)), show(x, 0), show(y, 0)));
                    }
                }
            }
            if ta.kind() != tb.kind() {
                verdict("UNKNOWN", format!("block {} ends in {}, the original's {} in {}", px(&opt_v(a)), ta.kind(), px(&opt_v(b)), tb.kind()));
            }
            match (&ta, &tb) {
                (Term::NoRet, _) => continue,
                (Term::Ret(ra), Term::Ret(rb)) => {
                    let (dsa, dsb) = (sa.borrow().depth, sb.borrow().depth);
                    if dsa != 0 || dsb != 0 {
                        verdict("UNKNOWN", format!("stack depth at ret {} / {}", dsa, dsb));
                    }
                    if ra != rb {
                        verdict("MISMATCH", format!("ret {} against ret {}", ra, rb));
                    }
                    if matches!(ret, None | Some("int") | Some("int64")) {
                        let m = p.mark();
                        let (xa, xb) = (get(&sa, "eax"), get(&sb, "eax"));
                        if !eq(&xa, &xb, p) {
                            p.undo(m);
                            let why = format!("returns {}; original {}", show(&get(&sa, "eax"), 0), show(&get(&sb, "eax"), 0));
                            if ret.is_some() {
                                verdict("MISMATCH", why);
                            }
                            verdict("UNKNOWN", why + " (the return type is unknown: void?)");
                        }
                    }
                    if ret == Some("int64") && !eq(&get(&sa, "edx"), &get(&sb, "edx"), p) {
                        verdict("MISMATCH", format!("returns edx {}; original {}", show(&get(&sa, "edx"), 0), show(&get(&sb, "edx"), 0)));
                    }
                    if ret == Some("float") {
                        let fa_ = sa.borrow().fst.last().cloned();
                        let fb_ = sb.borrow().fst.last().cloned();
                        let ok = match (&fa_, &fb_) {
                            (Some(x), Some(y)) => eq(x, y, p),
                            _ => false,
                        };
                        if !ok {
                            let sh = |v: &Option<V>| v.as_ref().map_or("None".to_string(), |x| show(x, 0));
                            verdict("MISMATCH", format!("returns st(0) {}; original {}", sh(&fa_), sh(&fb_)));
                        }
                    }
                    continue;
                }
                (Term::Jmp(x), Term::Jmp(y)) => {
                    work.push_back((a_.succ(*x), b_.succ(*y), node.clone(), node.clone()));
                    continue;
                }
                (Term::Jcc(ca, ta2, ta3), Term::Jcc(cb, tb2, tb3)) => {
                    let (sa_t, sa_f) = (a_.succ(*ta2), a_.succ(*ta3));
                    let (sb_t, sb_f) = (b_.succ(*tb2), b_.succ(*tb3));
                    let m = p.mark();
                    let nxt = if eq(ca, cb, p) {
                        [(sa_t, sb_t), (sa_f, sb_f)]
                    } else {
                        p.undo(m);
                        if eq(ca, &negate(cb), p) {
                            [(sa_t, sb_f), (sa_f, sb_t)]
                        } else {
                            p.undo(m);
                            fail(&mut first, format!("block {} / {} branch: ours {}; original {}", px(&opt_v(a)), px(&opt_v(b)), show(ca, 0), show(cb, 0)));
                            [(sa_t, sb_t), (sa_f, sb_f)]
                        }
                    };
                    for (x, y) in nxt {
                        work.push_back((x, y, node.clone(), node.clone()));
                    }
                }
                _ => unreachable!(),
            }
        }
        // every edge into a product node: the node's entry pairings hold on it
        let mut into: HashMap<V, IndexSet<(V, V)>> = HashMap::new();
        for (po, pr, node) in edges.iter() {
            into.entry(node.clone()).or_default().insert((po.clone(), pr.clone()));
        }
        let empty = IndexSet::new();
        let mut checked: HashSet<(V, V)> = HashSet::new();
        let mut changed = true;
        while changed {
            changed = false;
            let cs: Vec<(V, V)> = p.consts.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
            for (x, c) in cs {
                let key = (s("const"), x.clone());
                if checked.contains(&key) {
                    continue;
                }
                checked.insert(key);
                changed = true;
                let x2 = x.at(2).t();
                let (side, node, key) = (x2[0].sv().to_string(), x2[1].clone(), x2[2].clone());
                let es = into.get(&node).unwrap_or(&empty);
                for (po, pr) in es {
                    let pp = if side == "o" { po } else { pr };
                    if pp.is_none() {
                        verdict("MISMATCH", format!("an entry value of the function is not {}", show(&c, 0)));
                    }
                    let sd: &'static str = if side == "o" { "o" } else { "r" };
                    let v = end_value(&ends[&(sd, pp.clone())], &key);
                    if v.tag() == "a" && v.tk(1) == "phi" {
                        if !p.constphi(&v, &c) {
                            verdict("MISMATCH", format!("entering {} / {}: {} is not {}", px(node.at(0)), px(node.at(1)), name_of(&key), show(&c, 0)));
                        }
                    } else if v != c {
                        verdict(if v.tag() == "c" { "MISMATCH" } else { "UNKNOWN" },
                                format!("entering {} / {}: {} is {}, not the constant {}", px(node.at(0)), px(node.at(1)), name_of(&key), show(&v, 0), show(&c, 0)));
                    }
                }
            }
            let fw: Vec<(V, V)> = p.fw.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
            for (x, y) in fw {
                if x.tk(1) != "phi" || checked.contains(&(x.clone(), y.clone())) {
                    continue;
                }
                checked.insert((x.clone(), y.clone()));
                changed = true;
                let (node, key_a) = (x.at(2).at(1).clone(), x.at(2).at(2).clone());
                let (node_b, key_b) = (y.at(2).at(1).clone(), y.at(2).at(2).clone());
                if node != node_b {
                    verdict("MISMATCH", format!("an entry value of {} / {} paired with one of {} / {}", px(node.at(0)), px(node.at(1)), px(node_b.at(0)), px(node_b.at(1))));
                }
                for (po, pr) in into.get(&node).unwrap_or(&empty).clone() {
                    if po.is_none() || pr.is_none() {
                        verdict("UNKNOWN", "an entry value of the function's first block".into());
                    }
                    let va = end_value(&ends[&("o", po.clone())], &key_a);
                    let vb = end_value(&ends[&("r", pr.clone())], &key_b);
                    if !eq(&va, &vb, p) {
                        verdict("MISMATCH", format!("entering {} / {}: our {} is {}; the original's {} is {}", px(node.at(0)), px(node.at(1)), name_of(&key_a), show(&va, 0), name_of(&key_b), show(&vb, 0)));
                    }
                }
            }
        }
        if !first.is_empty() {
            verdict("MISMATCH", first[0].clone());
        }
    });
    let n = nodes.len() as i128;
    let mut res = J::obj();
    match body {
        Ok(()) => {
            res.set("verdict", js("EQUIVALENT"));
            res.set("reason", js(&format!("{} paths and loop heads paired", n)));
            res.set("blocks", ji(n));
        }
        Err(PyExc::Verdict(k, m)) => {
            res.set("verdict", js(&k));
            res.set("reason", js(&m));
            res.set("blocks", ji(n));
        }
        Err(PyExc::Unknown(m)) => {
            res.set("verdict", js("UNKNOWN"));
            res.set("reason", js(&m));
            res.set("blocks", ji(n));
        }
        Err(PyExc::Recursion) => {
            res.set("verdict", js("UNKNOWN"));
            res.set("reason", js("expression too deep"));
            res.set("blocks", ji(n));
        }
        Err(e) => raise(e),
    }
    if !first.is_empty() && res.get("verdict").and_then(|x| x.as_str()) != Some("MISMATCH") {
        res = J::obj();
        res.set("verdict", js("MISMATCH"));
        res.set("reason", js(&first[0]));
        res.set("blocks", ji(n));
    }
    if o.show_pairs {
        let mut m = J::obj();
        for (a, b) in &p.symoff {
            m.set(&a.pstr(), js(&hx(*b)));
        }
        res.set("symbols", m);
    } else {
        res.set("symbols", ji(p.symoff.len() as i128));
    }
    let unanch = p.symoff.keys().filter(|a| !(matches!(a, V::S(n) if p.known.contains_key(&**n)))).count();
    res.set("unanchored", ji(unanch as i128));
    let escaped = a_.escaped || b_.escaped;
    let fa: IndexMap<i128, i128> = p.fw.iter().filter(|(x, _)| x.tk(1) == "fa").map(|(x, y)| (x.at(2).int(), y.at(2).int())).collect();
    let orig_escapes: Vec<i128> = b_.escapes.borrow().iter().copied().collect();
    let our_escapes: Vec<i128> = a_.escapes.borrow().iter().copied().collect();
    let f = a_.fcands.borrow().iter().min().copied();
    res.set("_escaped", J::Bool(escaped));
    res.set("_fa", J::obj());
    res.set("_orig_escapes", J::List(vec![]));
    res.set("_our_escapes", J::List(vec![]));
    res.set("_F", J::Null);
    res.set("hints", hints(&p, &b_));
    (res, Some(Extra { escaped, fa, orig_escapes, our_escapes, f }))
}

fn hname(key: &V) -> String {
    if key.is_t() && key.tag() == "s" {
        let v = key.at(1).int();
        return format!("esp{}{}", if v >= 0 { "+" } else { "-" }, hx(v.abs()));
    }
    if key.is_t() && key.tag() == "a" && key.tk(1) == "sym" {
        return rx!(r"[^\w?@$]").replace_all(&key.at(2).pstr(), "_").into_owned();
    }
    key.pstr()
}

fn hints(p: &Pairing, b: &Side) -> J {
    let mut at: IndexMap<String, (IndexMap<String, String>, IndexMap<String, String>)> = IndexMap::new();
    for (x, y) in &p.fw {
        if x.tk(1) != "phi" || y.tk(1) != "phi" {
            continue;
        }
        let node = x.at(2).at(1);
        if !node.is_t() || node.tag() == "path" {
            continue;
        }
        let (kx, ky) = (x.at(2).at(2), y.at(2).at(2));
        if kx.eqs("mem") || (kx.is_t() && kx.tag() == "st") {
            continue;
        }
        let n1 = node.at(1);
        let k = match n1 {
            V::I(a) if b.blocks.contains_key(a) => hx(b.blocks[a][0].addr),
            _ => node.pstr(),
        };
        let e = at.entry(k).or_default();
        let m = if kx.is_t() { &mut e.1 } else { &mut e.0 };
        m.insert(format!("ours:{}", hname(kx)), format!("orig:{}", hname(ky)));
    }
    let mut flat: [IndexMap<String, String>; 2] = [IndexMap::new(), IndexMap::new()];
    let mut clash: Vec<(usize, String)> = vec![];
    for (r, sl) in at.values() {
        for (kind, m) in [(0usize, r), (1usize, sl)] {
            for (a, b2) in m {
                if flat[kind].get(a).map_or(false, |x| x != b2) {
                    clash.push((kind, a.clone()));
                }
                flat[kind].insert(a.clone(), b2.clone());
            }
        }
    }
    for (kind, a) in clash {
        flat[kind].shift_remove(&a);
    }
    for (x, y) in &p.fw {
        if x.tk(1) == "fa" && y.tk(1) == "fa" {
            let k = format!("ours:{}", hname(&tp![s("s"), x.at(2).clone()]));
            let v = format!("orig:{}", hname(&tp![s("s"), y.at(2).clone()]));
            flat[1].entry(k).or_insert(v);
        }
    }
    let tomap = |m: &IndexMap<String, String>| {
        let mut o = J::obj();
        for (a, b) in m {
            o.set(a, js(b));
        }
        o
    };
    let mut glob = J::obj();
    for (a, b2) in &p.symoff {
        glob.set(&format!("ours:{}", a.pstr()), js(&format!("orig:{}", hx(*b2))));
    }
    let mut assumed: Vec<String> = p.symoff.keys().filter(|a| !(matches!(a, V::S(n) if p.known.contains_key(&**n)))).map(|a| format!("ours:{}", a.pstr())).collect();
    assumed.sort();
    let mut ats: Vec<(&String, &(IndexMap<String, String>, IndexMap<String, String>))> = at.iter().collect();
    ats.sort_by(|a, b| a.0.cmp(b.0));
    let mut atj = J::obj();
    for (k, (r, sl)) in ats {
        let mut o = J::obj();
        o.set("regs", tomap(r));
        o.set("slots", tomap(sl));
        atj.set(k, o);
    }
    let mut h = J::obj();
    h.set("regs", tomap(&flat[0]));
    h.set("slots", tomap(&flat[1]));
    h.set("globals", glob);
    h.set("assumed", J::List(assumed.into_iter().map(J::Str).collect()));
    h.set("at", atj);
    h
}

fn end_value(st: &SRef, key: &V) -> V {
    if key.eqs("mem") {
        let mut ch = vec![s("chain")];
        {
            let b = st.borrow();
            ch.extend(b.inh.iter().map(|x| x.1.clone()));
            ch.extend(b.eff_atoms.iter().cloned());
        }
        let m = phi(st, &s("mem"));
        return tp![s("memend"), tup(ch), m];
    }
    if key.is_t() && key.tag() == "s" {
        return slot(st, key.at(1).int());
    }
    if key.is_t() && key.tag() == "st" {
        unknown("x87 stack live across blocks".into());
    }
    get(st, key.sv())
}

fn name_of(key: &V) -> String {
    if key.is_t() && key.tag() == "s" {
        let v = key.at(1).int();
        return format!("slot {}{}", if v >= 0 { "+" } else { "-" }, v.abs());
    }
    key.pstr()
}
