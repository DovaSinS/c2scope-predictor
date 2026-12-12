//! C++ from the lifter's IL: il2c.Emitter / il2c.structure (tools/il2c.py, read with the default build: not x64) and
//! lift2il64.make_emitter's subclass E, plus il2c_lift.drop_dead / pure.

use crate::lifter::{LErr, LR};
use indexmap::IndexMap;
use regex::{Captures, Regex};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

macro_rules! re {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}
pub(crate) use re;

fn eu<T>(m: impl Into<String>) -> LR<T> {
    Err(LErr { kind: "EmitUnsupported".into(), msg: m.into() })
}

fn keyerr<T>(m: impl Into<String>) -> LR<T> {
    Err(LErr { kind: "KeyError".into(), msg: m.into() })
}

/// every match of `re` not preceded by a character `bad` accepts (Python's `(?<![...])` before the pattern)
pub fn find_lb<'t>(re: &Regex, s: &'t str, bad: impl Fn(char) -> bool) -> Vec<Captures<'t>> {
    let mut out = vec![];
    let mut pos = 0;
    while pos <= s.len() {
        let Some(c) = re.captures_at(s, pos) else { break };
        let m = c.get(0).unwrap();
        let prev = s[..m.start()].chars().next_back();
        if prev.map_or(false, &bad) {
            pos = m.start() + s[m.start()..].chars().next().map_or(1, |c| c.len_utf8());
            continue;
        }
        pos = if m.end() > m.start() { m.end() } else { m.end() + 1 };
        out.push(c);
    }
    out
}

pub fn wordish(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '?' || c == '@' || c == '$'
}

/// re.sub with a lookbehind guard
pub fn sub_lb(re: &Regex, s: &str, bad: impl Fn(char) -> bool, rep: impl Fn(&Captures) -> String) -> String {
    let mut out = String::new();
    let mut last = 0;
    for c in find_lb(re, s, bad) {
        let m = c.get(0).unwrap();
        out.push_str(&s[last..m.start()]);
        out.push_str(&rep(&c));
        last = m.end();
    }
    out.push_str(&s[last..]);
    out
}

pub fn ctype(t: &str) -> Option<&'static str> {
    Some(match t {
        "1001" => "signed char",
        "1002" => "short",
        "1004" => "int",
        "1008" => "__int64",
        "2001" => "unsigned char",
        "2002" => "unsigned short",
        "2004" => "unsigned int",
        "2008" => "unsigned __int64",
        "4004" | "5004" | "e004" => "float",
        "4008" | "5008" | "e008" => "double",
        "a016" => "__m128",
        "b016" => "__m128i",
        "c016" => "__m128d",
        _ => return None,
    })
}

fn ct_or(t: Option<&str>, d: &'static str) -> &'static str {
    t.and_then(ctype).unwrap_or(d)
}

fn binop(op: &str) -> Option<&'static str> {
    Some(match op {
        "add" | "OPADD" => "+",
        "sub" | "OPSUB" => "-",
        "and" | "OPAND" => "&",
        "or" | "OPOR" => "|",
        "xor" | "OPXOR" => "^",
        "imul" | "OPMUL" => "*",
        "OPDIV" => "/",
        "OPMOD" => "%",
        "shl" | "OPSHL" => "<<",
        "shr" | "sar" | "OPSHR" => ">>",
        _ => return None,
    })
}

fn unop(op: &str) -> Option<&'static str> {
    Some(match op {
        "neg" | "OPNEG" => "-",
        "not" | "OPNOT" => "~",
        _ => return None,
    })
}

pub fn cc_sym(cc: &str) -> Option<&'static str> {
    Some(match cc {
        "e" => "==",
        "ne" => "!=",
        "l" | "b" => "<",
        "le" | "be" => "<=",
        "g" | "a" => ">",
        "ge" | "ae" => ">=",
        _ => return None,
    })
}

fn neg_cc(cc: &str) -> &'static str {
    match cc {
        "e" => "ne",
        "ne" => "e",
        "l" => "ge",
        "ge" => "l",
        "le" => "g",
        "g" => "le",
        "b" => "ae",
        "ae" => "b",
        "be" => "a",
        _ => "be",
    }
}

fn unsigned_cc(cc: &str) -> bool {
    matches!(cc, "b" | "be" | "a" | "ae")
}

#[derive(Clone, Debug)]
pub struct Line {
    pub op: String,
    pub dsts: Vec<String>,
    pub srcs: Vec<String>,
    pub notes: Vec<(String, String)>,
    pub text: String,
}

impl Line {
    pub fn note(&self, k: &str) -> Option<&str> {
        self.notes.iter().find(|x| x.0 == k).map(|x| x.1.as_str())
    }
    fn label(&self) -> Option<String> {
        self.notes.iter().find(|x| x.1.starts_with('L')).map(|x| x.1.clone())
    }
}

pub fn split_ops(side: &str) -> Vec<String> {
    let mut out = vec![];
    let mut d = 0i32;
    let mut cur = String::new();
    for ch in side.chars() {
        d += (ch == '[') as i32;
        d -= (ch == ']') as i32;
        if ch == ' ' && d == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.into_iter().filter(|o| o != "->").collect()
}

fn py_split_ws(s: &str, max: usize) -> Vec<&str> {
    // str.split(None, max)
    let mut out = vec![];
    let mut rest = s.trim_start();
    while !rest.is_empty() {
        if out.len() == max {
            out.push(rest);
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(p) => {
                out.push(&rest[..p]);
                rest = rest[p..].trim_start();
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

/// il2c.parse_line (not x64)
pub fn parse_line(l: &str) -> Line {
    let f = py_split_ws(l, 5);
    let op = f.get(2).copied().unwrap_or("").to_string();
    let rest = if f.len() > 5 && f[5].contains('|') { f[5].split_once('|').unwrap().1 } else { "" };
    let (rest, nt) = match rest.find(" ; ") {
        Some(p) => (&rest[..p], &rest[p + 3..]),
        None => (rest, ""),
    };
    let (d, s) = match rest.find("<-") {
        Some(p) => (&rest[..p], &rest[p + 2..]),
        None => (rest, ""),
    };
    let mut notes: Vec<(String, String)> = vec![];
    for c in re!(r"(?:^| )(\w+)=(\S+)").captures_iter(nt) {
        let (k, v) = (c[1].to_string(), c[2].to_string());
        match notes.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 = v,
            None => notes.push((k, v)),
        }
    }
    let dsts = split_ops(d.trim());
    let mut srcs = split_ops(s.trim());
    let mut inner: HashMap<String, i64> = HashMap::new();
    for t in dsts.iter().chain(srcs.iter()) {
        if t.starts_with('[') {
            let head = t.split(']').next().unwrap();
            for c in re!(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+").captures_iter(head) {
                *inner.entry(c[1].to_string()).or_default() += 1;
            }
        }
    }
    while let Some(last) = srcs.last().cloned() {
        if last.starts_with('[') {
            break;
        }
        let n = re!(r"^(?:\w+=)?([^:\[]+)").captures(&last).map(|c| c[1].to_string());
        if re!(r"^pas\d+").is_match(&last) {
            let pas = srcs.pop().unwrap();
            if srcs.last().map_or(false, |x| !x.starts_with('[')) {
                continue;
            }
            srcs.push(pas);
            break;
        }
        match n {
            Some(n) if inner.get(&n).copied().unwrap_or(0) > 0 => {
                *inner.get_mut(&n).unwrap() -= 1;
                srcs.pop();
            }
            _ => break,
        }
    }
    Line { op, dsts, srcs, notes, text: l.to_string() }
}

pub fn strip_reg(t: &str) -> &str {
    if re!(r"^(e?[a-d]x|e?[sd]i|e?bp|[a-d][lh]|GF\d|ST\(\d\)|xmm\d)=").is_match(t) {
        t.split_once('=').unwrap().1
    } else {
        t
    }
}

fn base_of(t: &str) -> &str {
    t.rsplit_once(':').map_or(t, |x| x.0)
}

fn is_pas(t: &str) -> bool {
    re!(r"^pas\d+").is_match(t)
}

#[derive(Clone, Debug)]
pub enum It {
    Stmt(String),
    Label(String),
    Br(String, String, String),
    Goto(String),
}

impl It {
    fn target(&self) -> Option<&str> {
        match self {
            It::Br(_, _, l) | It::Goto(l) => Some(l),
            _ => None,
        }
    }
}

enum St {
    Nothing,
    Text(String),
    It(It),
    Switch(String, Vec<String>),
}

const UNDNAME_MISSING: &str = "llvm-undname not found (brew install llvm)";

pub struct Calls {
    pub sigs: BTreeSet<Vec<String>>,
    pub ret: Option<String>,
}

pub struct Emitter {
    raw: Vec<String>,
    params: Vec<String>,
    ret: String,
    pub decl: IndexMap<String, String>,
    flags: HashMap<String, (String, String, String, Line)>,
    args: HashMap<String, String>,
    pub prelude: Vec<String>,
    loads: HashMap<String, String>,
    argsrc: HashMap<String, String>,
    pub gl: BTreeSet<u64>,
    pub gl16: HashSet<u64>,
    pub calls: BTreeMap<u64, Calls>,
    argty: HashMap<String, Option<String>>,
    pub intrin: bool,
    pub tls: BTreeSet<u64>,
    pub mathh: bool,
    pub marks: bool,
    pub layout: Option<String>,
}

const HOLD16P: &str = "struct Hold16 { __int64 p; __int64 q; };\ninline Hold16 hold16(__int64 p) { Hold16 r; r.p = p; r.q = 0; return r; }\ninline __int64 hold16p(__int64 p) { return hold16(p).p; }\n";

impl Emitter {
    /// lift2il64.make_emitter(il, params, ret)
    pub fn new(il: &[String], params: Vec<String>, ret: &str) -> Emitter {
        let mut e = Emitter {
            raw: il.to_vec(), params, ret: ret.to_string(), decl: IndexMap::new(), flags: HashMap::new(),
            args: HashMap::new(), prelude: vec![], loads: HashMap::new(), argsrc: HashMap::new(), gl: BTreeSet::new(),
            gl16: HashSet::new(), calls: BTreeMap::new(), argty: HashMap::new(), intrin: false, tls: BTreeSet::new(),
            mathh: false, marks: false, layout: None,
        };
        for l in il {
            if let Some(n) = l.strip_prefix("F frame ") {
                let n: i64 = n.trim().parse().unwrap_or(0);
                e.decl.insert("lframe".into(), format!("struct {{ __int64 q[{}]; }}", (n + 7).div_euclid(8)));
            }
        }
        let rank = ["2001", "1001", "2002", "1002", "1004", "2004", "e004", "e008", "1008", "a016", "b016", "c016"];
        let rk = |t: &str| rank.iter().position(|x| *x == t);
        let mut wide: IndexMap<String, String> = IndexMap::new();
        let mut addr_only: IndexMap<String, String> = IndexMap::new();
        let tokre = re!(r"(t\d+|_l\d+v?\w?|_lh\d+(?:_\d+)?):([0-9a-f]{4})\b");
        for l in il {
            let amp = l.contains(" s0=&") || l.contains("; s0=&");
            let src = if amp && l.contains("<-") { l.split_once("<-").unwrap().1 } else { "" };
            for c in find_lb(tokre, l, wordish) {
                let (n, t) = (c[1].to_string(), c[2].to_string());
                if amp && n.starts_with("_l") {
                    let r = Regex::new(&format!("{}:", regex::escape(&n))).unwrap();
                    if !find_lb(&r, src, wordish).is_empty() {
                        addr_only.entry(n).or_insert(t);
                        continue;
                    }
                }
                if let Some(rt) = rk(&t) {
                    if wide.get(&n).map_or(true, |w| rt > rk(w).unwrap()) {
                        wide.insert(n, t);
                    }
                }
            }
        }
        for (n, t) in addr_only {
            wide.entry(n).or_insert(t);
        }
        for (n, t) in &wide {
            if re!(r"^t\d+$").is_match(n) && n[1..].parse::<u64>().map_or(false, |x| x < 1000) {
                continue;
            }
            let nm = e.name_of(n);
            e.decl.insert(nm, ctype(t).unwrap().to_string());
        }
        e
    }

    fn name_of(&self, n: &str) -> String {
        if n == "_this" {
            return "this".into();
        }
        if n.starts_with('_') && self.params.iter().any(|p| p == &n[1..]) {
            return n[1..].to_string();
        }
        if let Some(r) = n.strip_prefix('_') {
            return format!("v_{}", r);
        }
        n.to_string()
    }

    fn is_param(&self, n: &str) -> bool {
        n.starts_with('_') && self.params.iter().any(|p| p == &n[1..])
    }

    fn gva(n: &str) -> Option<u64> {
        re!(r"^\?g_([0-9a-f]+)@@3HA$").captures(n).map(|c| u64::from_str_radix(&c[1], 16).unwrap())
    }

    fn ty(tok: &str) -> Option<String> {
        re!(r":([0-9a-f]+)$").captures(strip_reg(tok)).map(|c| c[1].to_string())
    }

    fn var(&mut self, n: &str, ty: &str) -> LR<String> {
        if n == "_frame" {
            return Ok(format!("({})&lframe", ct_or(Some(ty), "__int64")));
        }
        if let Some(c) = re!(r"^\?gta_([0-9a-f]+)@@3HA$").captures(n) {
            self.tls.insert(u64::from_str_radix(&c[1], 16).unwrap());
            return Ok(format!("({})g_{}", ct_or(Some(ty), "__int64"), &c[1]));
        }
        if let Some(c) = re!(r"^\?gt_([0-9a-f]+)@@3HA$").captures(n) {
            let va = u64::from_str_radix(&c[1], 16).unwrap();
            self.tls.insert(va);
            let t = ct_or(Some(ty), "int");
            return Ok(format!("({})(*({}*)g_{:x})", t, t, va));
        }
        if let Some(c) = re!(r"^\?ga_([0-9a-f]+)@@3HA$").captures(n) {
            let va = u64::from_str_radix(&c[1], 16).unwrap();
            self.gl.insert(va);
            return Ok(format!("({})g_{:x}", ct_or(Some(ty), "__int64"), va));
        }
        if let Some(va) = Self::gva(n) {
            self.gl.insert(va);
            if matches!(ty, "a016" | "b016" | "c016") && va % 16 == 0 {
                self.gl16.insert(va);
            }
            let t = ct_or(Some(ty), "int");
            return Ok(format!("({})(*({}*)g_{:x})", t, t, va));
        }
        // il2c.Emitter.var
        if n.starts_with('?') || n.starts_with('@') {
            return eu(UNDNAME_MISSING);
        }
        let nm = self.name_of(n);
        if nm == "this" || self.is_param(n) {
            return Ok(format!("({})({})", ct_or(Some(ty), "int"), nm));
        }
        if let Some(c) = ctype(ty) {
            let have = self.decl.entry(nm.clone()).or_insert_with(|| c.to_string()).clone();
            if have != c {
                return Ok(format!("({})({})", c, nm));
            }
        }
        Ok(nm)
    }

    fn lvalue(&mut self, tok: &str) -> LR<String> {
        let t = strip_reg(tok).to_string();
        if let Some(c) = re!(r"^([^:\[]+):([0-9a-f]+)$").captures(&t) {
            let (n, ty) = (c[1].to_string(), c[2].to_string());
            if let Some(va) = Self::gva(&n) {
                self.gl.insert(va);
                if matches!(ty.as_str(), "a016" | "b016" | "c016") && va % 16 == 0 {
                    self.gl16.insert(va);
                }
                return Ok(format!("*({}*)g_{:x}", ct_or(Some(&ty), "int"), va));
            }
            if let Some(m) = re!(r"^\?gt_([0-9a-f]+)@@3HA$").captures(&n) {
                self.tls.insert(u64::from_str_radix(&m[1], 16).unwrap());
                return Ok(format!("*({}*)g_{}", ct_or(Some(&ty), "int"), &m[1]));
            }
            let nm = self.name_of(&n);
            if (n.starts_with("_a") && self.params.iter().any(|p| p == &n[1..])) || self.decl.contains_key(&nm) {
                return Ok(nm);
            }
        }
        // il2c.Emitter.lvalue
        if t.starts_with('[') {
            return self.mem(&t, false);
        }
        let Some(c) = re!(r"^([^:]+):([0-9a-f]+)$").captures(&t) else { return eu(format!("operand {}", t)) };
        let (n, ty) = (c[1].to_string(), c[2].to_string());
        let Some(ct) = ctype(&ty) else { return eu(format!("type {}", ty)) };
        if n.starts_with('?') || n.starts_with('@') {
            return eu(UNDNAME_MISSING);
        }
        let nm = self.name_of(&n);
        if nm == "this" {
            return eu("this assigned");
        }
        if self.is_param(&n) {
            return Ok(format!("*({}*)&({})", ct, nm));
        }
        let have = self.decl.entry(nm.clone()).or_insert_with(|| ct.to_string()).clone();
        Ok(if have == ct { nm } else { format!("*({}*)&({})", ct, nm) })
    }

    /// re.split(r"\+(?=[^+]*?(?:[\w?$@]|-))", inner)
    fn split_terms(inner: &str) -> Vec<String> {
        let b: Vec<char> = inner.chars().collect();
        let mut out = vec![];
        let mut cur = String::new();
        for (k, &c) in b.iter().enumerate() {
            if c == '+' {
                let ok = b[k + 1..].iter().take_while(|&&x| x != '+').any(|&x| wordish(x) || x == '-');
                if ok {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
            }
            cur.push(c);
        }
        out.push(cur);
        out
    }

    fn mem(&mut self, tok: &str, vol: bool) -> LR<String> {
        let Some(c) = re!(r"^\[(.*)\]:([0-9a-f]+)$").captures(tok) else { return eu(format!("memory {}", tok)) };
        let (inner, ty) = (c[1].to_string(), c[2].to_string());
        let mut parts: Vec<String> = vec![];
        for term in Self::split_terms(&inner) {
            let term = term.trim();
            if let Some(mm) = re!(r"^([^:*]+):([0-9a-f]+)(?:\*(\d+))?$").captures(term) {
                let e = self.var(&mm[1], "1008")?;
                parts.push(match mm.get(3) {
                    Some(s) => format!("({})*{}", e, s.as_str()),
                    None => e,
                });
            } else if re!(r"^-?\d+$").is_match(term) {
                if term != "0" && term != "-0" {
                    parts.push(term.to_string());
                }
            } else {
                return eu(format!("address term {}", term));
            }
        }
        let Some(ct) = ctype(&ty) else { return keyerr(format!("'{}'", ty)) };
        let base = parts.first().cloned().unwrap_or_else(|| "0".into());
        let rest: String = parts.iter().skip(1).map(|p| match p.strip_prefix('-') {
            Some(q) => format!(" - {}", q),
            None => format!(" + {}", p),
        }).collect();
        Ok(format!("*({}{}*)((char*)({}){})", if vol { "volatile " } else { "" }, ct, base, rest))
    }

    fn rvalue(&mut self, tok: &str, line: &Line, want: Option<&str>) -> LR<String> {
        let t = strip_reg(tok).to_string();
        let amp = line.note("s0") == Some("&");
        if amp && t.starts_with('[') {
            let m = self.mem(&t, false)?;
            return Ok(format!("({})&{}", ct_or(want, "__int64"), m));
        }
        if amp && t.starts_with("?g_") {
            let va = Self::gva(base_of(&t));
            let Some(va) = va else { return perr_type("%x format: an integer is required, not NoneType") };
            self.gl.insert(va);
            return Ok(format!("({})g_{:x}", ct_or(want, "__int64"), va));
        }
        if amp && re!(r"^_(?:a|l|lh)\d+(?:_\d+|v)?:").is_match(&t) {
            let n = base_of(&t).to_string();
            let nm = self.name_of(&n);
            if n.starts_with("_l") {
                self.decl.entry(nm.clone()).or_insert_with(|| "__int64".into());
            }
            return Ok(format!("({})&{}", ct_or(want, "__int64"), nm));
        }
        // il2c.Emitter.rvalue
        if t.starts_with('[') {
            let e = self.mem(&t, false)?;
            return Ok(match want.and_then(ctype) {
                Some(c) => format!("({}){}", c, e),
                None => e,
            });
        }
        let Some(c) = re!(r"^(.+):([0-9a-f]+)$").captures(&t) else { return eu(format!("operand {}", t)) };
        let (n, ty) = (c[1].to_string(), c[2].to_string());
        if let Some(a) = self.args.get(&n) {
            return Ok(a.clone());
        }
        if n == "fconst" {
            return eu("float constant");
        }
        if re!(r"^-?\d+$").is_match(&n) {
            let tt = ctype(want.unwrap_or(&ty)).unwrap_or("int");
            return Ok(format!("({}){}", tt, if n.starts_with('-') { format!("({})", n) } else { n }));
        }
        if re!(r"^s\d+$").is_match(&n) && line.note(&n).map_or(false, |v| v.starts_with('L')) {
            return eu("label operand");
        }
        if amp && line.op != "lea" {
            if n.starts_with('?') && !(n.starts_with("??_7") || n.starts_with("??_C") || n.starts_with("??_R")) {
                return eu(UNDNAME_MISSING);
            }
            if !(n.starts_with('_') || re!(r"^s\d+$").is_match(&n)) {
                return eu(format!("address of {}", if n.starts_with("??_7") { "a vtable".to_string() }
                    else if n.starts_with("??_C") { "a string literal".to_string() } else { n.clone() }));
            }
            if self.is_param(&n) {
                return Ok(format!("(int)&{}", &n[1..]));
            }
            return eu("address-taken local");
        }
        let e = self.var(&n, &ty)?;
        if let Some(w) = want {
            if w != ty {
                if let Some(c) = ctype(w) {
                    return Ok(format!("({})({})", c, e));
                }
            }
        }
        Ok(e)
    }

    fn arg_ctype(&self, tok: &str) -> &'static str {
        let base = base_of(strip_reg(tok));
        let t = self.argty.get(base).cloned().flatten().or_else(|| Self::ty(tok)).unwrap_or_else(|| "1008".into());
        match t.as_str() {
            "e004" => "float",
            "e008" => "double",
            "1008" => "__int64",
            "1004" => "int",
            "2004" => "unsigned int",
            "2001" => "unsigned char",
            "1001" => "signed char",
            "2002" => "unsigned short",
            "1002" => "short",
            _ => "__int64",
        }
    }

    fn call(&mut self, l: &Line) -> LR<String> {
        let d: Vec<String> = l.dsts.iter().filter(|t| !is_pas(t)).cloned().collect();
        let srcs: Vec<String> = l.srcs.iter().filter(|t| !is_pas(t)).cloned().collect();
        let Some(s0) = srcs.first() else { return perr_index() };
        let tgt = base_of(strip_reg(s0)).to_string();
        let rty = if let Some(d0) = d.first() { ct_or(Self::ty(d0).as_deref(), "__int64").to_string() } else { "void".into() };
        let mut argv = vec![];
        for a in &srcs[1..] {
            argv.push(self.rvalue(a, l, None)?);
        }
        let tys: Vec<&str> = srcs[1..].iter().map(|a| self.arg_ctype(a)).collect();
        let e;
        if let Some(c) = re!(r"^\?__lift_fn_(\w+)@@YAXXZ$").captures(&tgt) {
            self.intrin = true;
            let nm = c[1].to_string();
            if matches!(nm.as_str(), "fabs" | "fabsf" | "sqrtf" | "sqrt") {
                self.mathh = true;
            }
            let mut pc: Vec<(String, char)> = vec![];
            for x in l.note("pc").unwrap_or("").split(',') {
                if !x.is_empty() {
                    let ch = x.chars().last().unwrap();
                    let k = x[..x.len() - ch.len_utf8()].to_string();
                    match pc.iter_mut().find(|y| y.0 == k) {
                        Some(y) => y.1 = ch,
                        None => pc.push((k, ch)),
                    }
                }
            }
            let mut av = vec![];
            for (n, a) in argv.iter().enumerate() {
                let c = pc.iter().find(|y| y.0 == n.to_string()).and_then(|y| match y.1 {
                    'f' => Some("float*"),
                    'i' => Some("__m128i*"),
                    'm' => Some("__m128*"),
                    'd' => Some("double*"),
                    'b' => Some("unsigned char*"),
                    'w' => Some("unsigned short*"),
                    'l' => Some("unsigned long*"),
                    'q' => Some("unsigned __int64*"),
                    'Q' => Some("__int64*"),
                    _ => None,
                });
                av.push(match c {
                    Some(c) => format!("({})({})", c, a),
                    None => a.clone(),
                });
            }
            if let Some(m) = re!(r"^newsize(\d+)$").captures(&nm) {
                let s: u64 = m[1].parse().unwrap();
                if !self.prelude.iter().any(|p| p.contains(&format!("NewArr{} ", s))) {
                    self.prelude.push(format!("struct NewArr{s} {{ char b[{s}]; static void* operator new[](size_t sz) {{ return (void*)sz; }} }};\ninline __int64 newsize{s}(unsigned __int64 n) {{ return (__int64)new NewArr{s}[n]; }}\n"));
                }
            }
            if nm == "hold16p" && !self.prelude.iter().any(|p| p.contains("Hold16 ")) {
                self.prelude.push(HOLD16P.into());
            }
            if let Some(m) = re!(r"^nullcast_(down|up)(\d+)$").captures(&nm) {
                let k: u64 = m[2].parse().unwrap();
                if !self.prelude.iter().any(|p| p.contains(&format!("BaseAt{} ", k))) {
                    self.prelude.push(format!("struct PadTo{k} {{ char pad[{k}]; }};\nstruct BaseAt{k} {{ char b; }};\nstruct DerivedWithBaseAt{k} : PadTo{k}, BaseAt{k} {{ }};\ninline __int64 nullcast_down{k}(__int64 p) {{ return (__int64)static_cast<DerivedWithBaseAt{k}*>((BaseAt{k}*)p); }}\ninline __int64 nullcast_up{k}(__int64 p) {{ return (__int64)static_cast<BaseAt{k}*>((DerivedWithBaseAt{k}*)p); }}\n"));
                }
            }
            let e = format!("{}({})", nm, av.join(", "));
            if let Some(d0) = d.first() {
                let lv = self.lvalue(d0)?;
                if matches!(nm.as_str(), "_ReturnAddress" | "_AddressOfReturnAddress") {
                    return Ok(format!("{} = ({}){};", lv, rty, e));
                }
                return Ok(format!("{} = {};", lv, e));
            }
            return Ok(e + ";");
        }
        if let Some(c) = re!(r"^\?__lift_mm_(\w+)@@YAXXZ$").captures(&tgt) {
            self.intrin = true;
            return Ok(format!("_mm_{}();", &c[1]));
        }
        if let Some(c) = re!(r"^\?__lift_(Interlocked\w+)@@YAXXZ$").captures(&tgt) {
            self.intrin = true;
            let nm = c[1].to_string();
            let pt = if nm.ends_with("64") { "__int64" } else if nm.ends_with("16") { "short" } else if nm.ends_with('8') { "char" } else { "long" };
            let Some(a0) = argv.first() else { return perr_index() };
            let e = format!("_{}(({}*)({}){})", nm, pt, a0, argv[1..].iter().map(|x| format!(", ({})({})", pt, x)).collect::<String>());
            if let Some(d0) = d.first() {
                let lv = self.lvalue(d0)?;
                return Ok(format!("{} = ({}){};", lv, rty, e));
            }
            return Ok(e + ";");
        }
        if let Some(c) = re!(r"^\?FUN_([0-9a-f]+)@@YAXXZ$").captures(&tgt) {
            let va = u64::from_str_radix(&c[1], 16).unwrap();
            let cl = self.calls.entry(va).or_insert(Calls { sigs: BTreeSet::new(), ret: None });
            if let Some(v) = l.note("va") {
                let n: usize = v.parse().unwrap_or(0);
                let mut s: Vec<String> = tys[..n.min(tys.len())].iter().map(|x| x.to_string()).collect();
                s.push("...".into());
                cl.sigs.insert(s);
            } else {
                cl.sigs.insert(tys.iter().map(|x| x.to_string()).collect());
            }
            if !d.is_empty() {
                cl.ret = Some(if cl.ret.is_none() || cl.ret.as_deref() == Some(&rty) { rty.clone() } else { "__int64".into() });
            }
            e = format!("FUN_{:x}({})", va, tys.iter().zip(argv.iter()).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "));
        } else {
            let tk = strip_reg(s0).to_string();
            if let Some(mv) = re!(r"^\[(t\d+):1008\+?(\d*)\]:1008$").captures(&tk) {
                if !argv.is_empty() {
                    if let Some(vp_src) = self.loads.get(&mv[1]).cloned() {
                        let mo = re!(r"^\[([^+\]]+):1008\]:1008$").captures(&vp_src);
                        let a0 = base_of(strip_reg(&srcs[1])).to_string();
                        let a0 = self.argsrc.get(&a0).cloned().unwrap_or(a0);
                        let disp: u64 = if mv[2].is_empty() { 0 } else { mv[2].parse().unwrap() };
                        if let Some(mo) = mo {
                            if mo[1] == a0 && disp % 8 == 0 {
                                let slot = disp / 8;
                                let cls = format!("vc{}", self.prelude.len());
                                self.prelude.push(format!("struct {} {{\n{}    virtual {} s{}({});\n}};\n", cls,
                                    (0..slot).map(|q| format!("    virtual void s{}();\n", q)).collect::<String>(), rty, slot,
                                    tys[1..].join(", ")));
                                let e = format!("(({}*)({}))->s{}({})", cls, argv[0], slot,
                                    tys[1..].iter().zip(argv[1..].iter()).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "));
                                if let Some(d0) = d.first() {
                                    let lv = self.lvalue(d0)?;
                                    return Ok(format!("{} = ({}){};", lv, rty, e));
                                }
                                return Ok(e + ";");
                            }
                        }
                    }
                }
            }
            let fp = if tk.starts_with('[') { self.mem(&tk, false)? } else { self.rvalue(s0, l, Some("1008"))? };
            e = format!("(({} (*)({}))({}))({})", rty, if tys.is_empty() { "void".to_string() } else { tys.join(", ") }, fp,
                        tys.iter().zip(argv.iter()).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "));
        }
        if let Some(d0) = d.first() {
            let lv = self.lvalue(d0)?;
            return Ok(format!("{} = ({}){};", lv, rty, e));
        }
        Ok(e + ";")
    }

    fn stmt(&mut self, l: &Line) -> LR<St> {
        let op = l.op.as_str();
        // E.stmt
        if op == "OPARG" && !l.dsts.is_empty() && !l.srcs.is_empty() {
            self.argty.insert(base_of(strip_reg(&l.dsts[0])).to_string(), Self::ty(strip_reg(&l.srcs[0])));
        }
        if op == "OPBRANCH" {
            let f = l.srcs.iter().find(|t| t.ends_with(":9000"));
            let cc = l.note("cc");
            if let (Some(f), Some(cc)) = (f, cc) {
                if matches!(cc, "l" | "le" | "g" | "ge") {
                    let key = base_of(strip_reg(f)).to_string();
                    if let Some(x) = self.flags.get_mut(&key) {
                        if x.2.starts_with('2') {
                            x.2 = format!("1{}", &x.2[1..]);
                        }
                    }
                }
            }
        }
        if op == "OPSETCC" || op == "OPCMOV" {
            let f = base_of(strip_reg(&l.srcs[0])).to_string();
            let Some((a, b, ty, lc)) = self.flags.remove(&f) else { return keyerr(format!("'{}'", f)) };
            let Some(cc) = l.note("cc").map(|s| s.to_string()) else { return keyerr("'cc'") };
            let mut want = ty.clone();
            if ty.starts_with('1') && unsigned_cc(&cc) {
                want = format!("2{}", &ty[1..]);
            }
            if ty.starts_with('2') && matches!(cc.as_str(), "l" | "le" | "g" | "ge") {
                want = format!("1{}", &ty[1..]);
            }
            let Some(sym) = cc_sym(&cc) else { return keyerr(format!("'{}'", cc)) };
            let x = self.rvalue(&a, &lc, Some(&want))?;
            let y = self.rvalue(&b, &lc, Some(&want))?;
            let cond = format!("{} {} {}", x, sym, y);
            let dt = Self::ty(&l.dsts[0]);
            let lv = self.lvalue(&l.dsts[0])?;
            let ct = ct_or(dt.as_deref(), "int");
            if op == "OPSETCC" {
                return Ok(St::Text(format!("{} = ({})({});", lv, ct, cond)));
            }
            let p = self.rvalue(&l.srcs[1], l, dt.as_deref())?;
            let q = self.rvalue(&l.srcs[2], l, dt.as_deref())?;
            return Ok(St::Text(format!("{} = ({})(({}) ? {} : {});", lv, ct, cond, p, q)));
        }
        if op == "OPSWITCH" {
            let idx = self.rvalue(&l.srcs[0], l, Some("2004"))?;
            let Some(sw) = l.note("sw") else { return keyerr("'sw'") };
            let mut byt: IndexMap<String, Vec<i64>> = IndexMap::new();
            for c in sw.split(',') {
                let (v, lab) = c.split_once(':').unwrap();
                byt.entry(lab.to_string()).or_default().push(v.parse().unwrap());
            }
            let Some(def) = l.note("def") else { return keyerr("'def'") };
            let mut lines = vec![format!("switch ({}) {{", idx)];
            for (lab, vs) in &byt {
                let mut vs = vs.clone();
                vs.sort();
                lines.push(format!("{}goto {};", vs.iter().map(|v| format!("case {}: ", v)).collect::<String>(), lab));
            }
            lines.push(format!("default: goto {};", def));
            lines.push("}".into());
            let mut labs: BTreeSet<String> = byt.keys().cloned().collect();
            labs.insert(def.to_string());
            return Ok(St::Switch(lines.join(" "), labs.into_iter().collect()));
        }
        // il2c.Emitter.stmt
        let d = &l.dsts;
        let s: Vec<String> = l.srcs.iter().filter(|t| !is_pas(t)).cloned().collect();
        if op == "OPARG" {
            let n = base_of(strip_reg(&d[0])).to_string();
            let v = self.rvalue(&s[0], l, None)?;
            self.args.insert(n.clone(), v);
            self.argsrc.insert(n, base_of(strip_reg(&s[0])).to_string());
            return Ok(St::Nothing);
        }
        if (op == "OPASSIGN" || op == "mov") && !d.is_empty() && !s.is_empty() && strip_reg(&s[0]).starts_with('[')
            && re!(r"^[ts]\d+:").is_match(strip_reg(&d[0])) {
            self.loads.insert(base_of(strip_reg(&d[0])).to_string(), strip_reg(&s[0]).to_string());
        }
        if op == "OPCALL" {
            return Ok(St::Text(self.call(l)?));
        }
        if op == "OPCMP" {
            let ty = Self::ty(&s[0]).unwrap_or_else(|| "1004".into());
            self.flags.insert(base_of(strip_reg(&d[0])).to_string(), (s[0].clone(), s[1].clone(), ty, l.clone()));
            return Ok(St::Nothing);
        }
        if op == "OPBRANCH" {
            let f = s.iter().find(|t| t.ends_with(":9000") || t.ends_with(":8000")).cloned();
            let lab = l.label();
            let cc = l.note("cc").map(|x| x.to_string());
            let (Some(f), Some(lab), Some(cc)) = (f, lab, cc.clone().filter(|c| cc_sym(c).is_some())) else {
                return eu(format!("branch (cc {})", cc.unwrap_or_else(|| "None".into())));
            };
            let key = base_of(strip_reg(&f)).to_string();
            let Some((a, b, ty, lc)) = self.flags.remove(&key) else { return keyerr(format!("'{}'", key)) };
            let mut want = ty.clone();
            if ty.starts_with('1') && unsigned_cc(&cc) {
                want = format!("2{}", &ty[1..]);
            }
            let x = self.rvalue(&a, &lc, Some(&want))?;
            let y = self.rvalue(&b, &lc, Some(&want))?;
            let cond = format!("{} {} {}", x, cc_sym(&cc).unwrap(), y);
            let neg = if !matches!(ct_or(Some(&ty), "int"), "float" | "double") {
                format!("{} {} {}", x, cc_sym(neg_cc(&cc)).unwrap(), y)
            } else {
                format!("!({})", cond)
            };
            return Ok(St::It(It::Br(cond, neg, lab)));
        }
        if op == "OPGOTO" {
            return Ok(St::It(It::Goto(l.label().unwrap_or_else(|| "None".into()))));
        }
        if op == "OPRET" {
            if s.is_empty() {
                return Ok(St::Text("return;".into()));
            }
            let v = self.rvalue(&s[0], l, None)?;
            return Ok(St::Text(format!("return ({})({});", self.ret, v)));
        }
        if matches!(op, "OPASSIGN" | "mov" | "movzx" | "movsx" | "OPPAREN" | "OPCONVERT") {
            let dt = Self::ty(&d[0]);
            let lhs = self.lvalue(&d[0])?;
            let rhs = self.rvalue(&s[0], l, None)?;
            return Ok(St::Text(format!("{} = ({})({});", lhs, ct_or(dt.as_deref(), "int"), rhs)));
        }
        if let Some(bo) = binop(op) {
            if !d.is_empty() && strip_reg(&d[0]).starts_with('[') && !s.is_empty() && strip_reg(&s[0]) == strip_reg(&d[0])
                && s.len() > 1 {
                let dt = Self::ty(&d[0]);
                let m = self.mem(strip_reg(&d[0]), false)?;
                let r = if bo == "<<" || bo == ">>" { self.rvalue(&s[1], l, None)? } else { self.rvalue(&s[1], l, dt.as_deref())? };
                return Ok(St::Text(format!("{} {}= {};", m, bo, r)));
            }
            let dt = Self::ty(&d[0]).unwrap_or_default();
            let mut want = dt.clone();
            if op == "shr" && dt.starts_with('1') {
                want = format!("2{}", &dt[1..]);
            }
            if op == "sar" && dt.starts_with('2') {
                want = format!("1{}", &dt[1..]);
            }
            let a = self.rvalue(&s[0], l, Some(&want))?;
            if s.len() < 2 {
                return eu(format!("operation {}", op));
            }
            let b = self.rvalue(&s[1], l, if bo != "<<" && bo != ">>" { Some(&want) } else { None })?;
            let lv = self.lvalue(&d[0])?;
            return Ok(St::Text(format!("{} = ({})({} {} {});", lv, ct_or(Some(&dt), "int"), a, bo, b)));
        }
        if let Some(uo) = unop(op) {
            let dt = Self::ty(&d[0]);
            let lv = self.lvalue(&d[0])?;
            let r = self.rvalue(&s[0], l, dt.as_deref())?;
            return Ok(St::Text(format!("{} = ({})({}{});", lv, ct_or(dt.as_deref(), "int"), uo, r)));
        }
        if matches!(op, "OPBLKSTART" | "OPBLKEND" | "OPNOP") {
            return Ok(St::Nothing);
        }
        eu(format!("tuple {}", op))
    }

    /// E.body: the function's body text `{ ... }`
    pub fn body(&mut self) -> LR<String> {
        let raw = self.raw.clone();
        let mut items: Vec<It> = vec![];
        let mut pending: Vec<(String, Vec<String>)> = vec![];
        let mut parsed = vec![];
        for l in &raw {
            if l.starts_with("L ") {
                parsed.push(Err(format!("L{}", l.split_whitespace().nth(1).unwrap_or(""))));
            } else if l.starts_with("I ") {
                parsed.push(Ok(parse_line(l)));
            }
        }
        for p in parsed {
            match p {
                Err(lab) => items.push(It::Label(lab)),
                Ok(line) => match self.stmt(&line)? {
                    St::Nothing => {}
                    St::Text(t) => {
                        if t.is_empty() {
                            continue;
                        }
                        let t = if self.marks && !t.contains('\n') {
                            format!("{}  //@{}", t, line.text.split_whitespace().nth(1).unwrap_or(""))
                        } else {
                            t
                        };
                        items.push(It::Stmt(t));
                    }
                    St::It(it) => items.push(it),
                    St::Switch(t, labs) => {
                        pending.push((t, labs));
                        items.push(It::Stmt(format!("__SWITCH{}__", pending.len() - 1)));
                    }
                },
            }
        }
        let mut out = vec![];
        for it in items {
            if let It::Stmt(s) = &it {
                if let Some(n) = s.strip_prefix("__SWITCH").and_then(|x| x.strip_suffix("__")).and_then(|x| x.parse::<usize>().ok()) {
                    out.push(It::Stmt(pending[n].0.clone()));
                    out.extend(pending[n].1.iter().map(|l| It::Goto(l.clone())));
                    continue;
                }
            }
            out.push(it);
        }
        let body = if self.layout.as_deref() == Some("gotos") {
            let refs: HashSet<String> = out.iter().filter_map(|i| i.target().map(|s| s.to_string())).collect();
            let mut flat = vec![];
            for it in &out {
                match it {
                    It::Stmt(s) => flat.push(format!("    {}", s)),
                    It::Label(l) => {
                        if refs.contains(l) {
                            flat.push(format!("    {}:;", l));
                        }
                    }
                    It::Goto(l) => flat.push(format!("    goto {};", l)),
                    It::Br(c, _, l) => flat.push(format!("    if ({}) goto {};", c, l)),
                }
            }
            flat
        } else {
            structure(&out)
        };
        if !self.flags.is_empty() {
            return eu("compare without branch");
        }
        let decl: Vec<String> = self.decl.iter().filter(|(n, _)| !self.params.contains(n) && *n != "this")
            .map(|(n, t)| format!("{} {};", t, n)).collect();
        Ok(format!("{{\n{}{}}}", decl.iter().map(|x| format!("    {}\n", x)).collect::<String>(),
                   body.iter().map(|x| format!("{}\n", x)).collect::<String>()))
    }
}

fn perr_index<T>() -> LR<T> {
    Err(LErr { kind: "IndexError".into(), msg: "list index out of range".into() })
}

fn perr_type<T>(m: &str) -> LR<T> {
    Err(LErr { kind: "TypeError".into(), msg: m.into() })
}

/// il2c.structure
pub fn structure(items: &[It]) -> Vec<String> {
    let mut refs0: HashMap<String, i64> = HashMap::new();
    for it in items {
        if let Some(t) = it.target() {
            *refs0.entry(t.to_string()).or_default() += 1;
        }
    }
    let mut refs = refs0.clone();
    let mut pos: HashMap<String, usize> = HashMap::new();
    for (k, it) in items.iter().enumerate() {
        if let It::Label(l) = it {
            pos.insert(l.clone(), k);
        }
    }
    let closed = |lo: usize, hi: usize| -> bool {
        let mut inner: HashMap<&str, i64> = HashMap::new();
        for it in &items[lo..hi] {
            if let Some(t) = it.target() {
                *inner.entry(t).or_default() += 1;
            }
        }
        items[lo..hi].iter().all(|it| match it {
            It::Label(l) => inner.get(l.as_str()).copied().unwrap_or(0) == refs0.get(l).copied().unwrap_or(0),
            _ => true,
        })
    };
    fn emit(items: &[It], lo: usize, hi: usize, ind: &str, refs: &mut HashMap<String, i64>, refs0: &HashMap<String, i64>,
            pos: &HashMap<String, usize>, closed: &dyn Fn(usize, usize) -> bool) -> Vec<String> {
        let r0 = |l: &str| refs0.get(l).copied().unwrap_or(0);
        let mut out: Vec<String> = vec![];
        let mut k = lo;
        let mut mark: HashMap<usize, usize> = HashMap::new();
        while k < hi {
            match &items[k] {
                It::Stmt(s) => out.push(format!("{}{}", ind, s)),
                It::Goto(l) => out.push(format!("{}goto {};", ind, l)),
                It::Label(l) => {
                    mark.insert(k, out.len());
                    if refs.get(l).copied().unwrap_or(0) != 0 {
                        out.push(format!("{}{}:;", ind, l));
                    }
                }
                It::Br(cond, neg, lab) => {
                    let j = pos.get(lab).copied();
                    if let Some(j) = j.filter(|&j| k < j && j <= hi && closed(k + 1, j)) {
                        let last = if j - 1 > k { Some(&items[j - 1]) } else { None };
                        let e = match last {
                            Some(It::Goto(l2)) => pos.get(l2).copied(),
                            _ => None,
                        };
                        if let (Some(e), Some(It::Goto(l2))) = (e, last) {
                            if j < e && e <= hi && r0(lab) == 1 && r0(l2) == 1 && closed(j + 1, e) {
                                *refs.entry(lab.clone()).or_default() -= 1;
                                *refs.entry(l2.clone()).or_default() -= 1;
                                out.push(format!("{}if ({}) {{", ind, neg));
                                let deeper = format!("{}    ", ind);
                                out.extend(emit(items, k + 1, j - 1, &deeper, refs, refs0, pos, closed));
                                out.push(format!("{}}} else {{", ind));
                                out.extend(emit(items, j + 1, e, &deeper, refs, refs0, pos, closed));
                                out.push(format!("{}}}", ind));
                                k = e;
                                continue;
                            }
                        }
                        *refs.entry(lab.clone()).or_default() -= 1;
                        out.push(format!("{}if ({}) {{", ind, neg));
                        let deeper = format!("{}    ", ind);
                        out.extend(emit(items, k + 1, j, &deeper, refs, refs0, pos, closed));
                        out.push(format!("{}}}", ind));
                        k = j;
                        continue;
                    }
                    if let Some(j) = j.filter(|&j| lo <= j && j < k && mark.contains_key(&j) && r0(lab) == 1 && closed(j + 1, k)) {
                        let m = mark[&j];
                        let body: Vec<String> = if refs.get(lab).copied().unwrap_or(0) != 0 { out[m + 1..].to_vec() } else { out[m..].to_vec() };
                        *refs.entry(lab.clone()).or_default() -= 1;
                        out.truncate(m);
                        out.push(format!("{}do {{", ind));
                        out.extend(body.into_iter().map(|x| format!("    {}", x)));
                        out.push(format!("{}}} while ({});", ind, cond));
                    } else {
                        out.push(format!("{}if ({}) goto {};", ind, cond, lab));
                    }
                }
            }
            k += 1;
        }
        out
    }
    emit(items, 0, items.len(), "    ", &mut refs, &refs0, &pos, &closed)
}

/// il2c_lift.pure
pub fn pure(rhs: &str) -> bool {
    if rhs.contains("__cdecl") || rhs.contains("__stdcall") || rhs.contains("__thiscall") || rhs.contains("->*") {
        return false;
    }
    let mut r = rhs.to_string();
    for c in ["(int)", "(char*)", "(unsigned short)", "(unsigned char)", "(unsigned int)", "(float)", "(double)", "(short)",
        "(int*)", "(float*)", "(double*)", "(unsigned short*)", "(unsigned char*)", "(short*)", "(char)", "(bool)", "(void*)",
        "(signed char)", "(__int64)", "(unsigned __int64)"] {
        r = r.replace(c, "");
    }
    !re!(r"[A-Za-z_]\w*\(|->").is_match(&r) && !re!(r"\)\s*\(").is_match(&r)
}

/// il2c_lift.drop_dead
pub fn drop_dead(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(|s| s.to_string()).collect();
    let mut alive = vec![true; lines.len()];
    let tok = re!(r"\bt\d+\b");
    let def = re!(r"^\s+(t\d+) = ([^;]*);$");
    let calldef = re!(r"^(\s+)(t\d+) = \([\w ]+\*?\)(.*\(.*\));$");
    let dcl = re!(r"^\s+[\w ]+\*? (t\d+);$");
    let mut toks: Vec<Vec<String>> = lines.iter().map(|l| tok.find_iter(l).map(|m| m.as_str().to_string()).collect()).collect();
    let mut occ: HashMap<String, i64> = HashMap::new();
    let mut defs: HashMap<String, i64> = HashMap::new();
    let mut decl: HashMap<String, Vec<usize>> = HashMap::new();
    for (k, l) in lines.iter().enumerate() {
        for t in &toks[k] {
            *occ.entry(t.clone()).or_default() += 1;
        }
        if let Some(m) = re!(r"^\s+(t\d+) = ").captures(l) {
            *defs.entry(m[1].to_string()).or_default() += 1;
        }
        if let Some(m) = dcl.captures(l) {
            decl.entry(m[1].to_string()).or_default().push(k);
        }
    }
    let dead = |t: &str, occ: &HashMap<String, i64>, defs: &HashMap<String, i64>, alive: &[bool]| -> bool {
        occ.get(t).copied().unwrap_or(0) == defs.get(t).copied().unwrap_or(0)
            + decl.get(t).map_or(0, |v| v.iter().filter(|&&q| alive[q]).count() as i64)
    };
    loop {
        let mut changed = false;
        for k in 0..lines.len() {
            if !alive[k] {
                continue;
            }
            let Some(m) = def.captures(&lines[k]) else { continue };
            let t = m[1].to_string();
            if !pure(&m[2]) || !dead(&t, &occ, &defs, &alive) {
                continue;
            }
            alive[k] = false;
            for x in &toks[k] {
                *occ.entry(x.clone()).or_default() -= 1;
            }
            *defs.entry(t.clone()).or_default() -= 1;
            if defs[&t] == 0 {
                for &q in decl.get(&t).cloned().unwrap_or_default().iter() {
                    if alive[q] {
                        alive[q] = false;
                        *occ.entry(t.clone()).or_default() -= 1;
                    }
                }
            }
            changed = true;
        }
        if changed {
            continue;
        }
        for k in 0..lines.len() {
            if !alive[k] {
                continue;
            }
            let Some(m) = calldef.captures(&lines[k]) else { continue };
            let (ind, t, call) = (m[1].to_string(), m[2].to_string(), m[3].to_string());
            if !pure(&call) && dead(&t, &occ, &defs, &alive) {
                lines[k] = format!("{}{};", ind, call);
                *occ.entry(t.clone()).or_default() -= 1;
                *defs.entry(t).or_default() -= 1;
                toks[k] = tok.find_iter(&lines[k]).map(|m| m.as_str().to_string()).collect();
                changed = true;
            }
        }
        if !changed {
            return lines.iter().enumerate().filter(|(k, _)| alive[*k]).map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        }
    }
}
