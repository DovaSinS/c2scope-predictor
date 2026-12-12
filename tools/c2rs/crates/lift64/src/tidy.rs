//! tidy64.py: lift2il64's C++ -> plain, readable C++ (casts C++ does anyway dropped, copies propagated, single-use
//! temporaries folded, variables named by role, data as DAT_<address>, locals declared where first set).

use crate::opts::pystr;
use indexmap::IndexMap;
use regex::{Captures, Regex};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

macro_rules! rx {
    ($s:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($s).unwrap())
    }};
}

/// a Python exception: its type name and str()
#[derive(Clone, Debug)]
pub struct TErr {
    pub kind: &'static str,
    pub msg: String,
}

pub type TR<T> = Result<T, TErr>;

fn ve<T>(m: impl Into<String>) -> TR<T> {
    Err(TErr { kind: "ValueError", msg: m.into() })
}
fn ke(k: &str) -> TErr {
    TErr { kind: "KeyError", msg: pystr(k) }
}
fn ie() -> TErr {
    TErr { kind: "IndexError", msg: "list index out of range".into() }
}

thread_local! {
    static COMPOUND: Cell<bool> = Cell::new(true);
    static CALLLOADS: Cell<bool> = Cell::new(true);
}

// ------------------------------------------------------------------------------------------- tokens and types

const BASE: [&str; 16] = ["unsigned", "signed", "char", "short", "int", "long", "__int64", "float", "double", "void", "bool",
                          "const", "volatile", "__m128", "__m128i", "__m128d"];

fn rank(t: &str) -> Option<i32> {
    Some(match t {
        "bool" => 0,
        "char" | "unsigned char" => 1,
        "short" | "unsigned short" => 2,
        "int" | "unsigned int" | "long" | "unsigned long" => 4,
        "__int64" | "unsigned __int64" => 8,
        _ => return None,
    })
}
fn rk(t: &str) -> i32 {
    rank(t).unwrap_or(0)
}
fn floats(t: &str) -> bool {
    t == "float" || t == "double"
}

type Tok = (&'static str, String);

fn lex(s: &str) -> TR<Vec<Tok>> {
    let re = rx!(r"^\s*(?:(?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+\.\d*(?:[eE][+-]?\d+)?[fF]?|\d+[uUlL]*)|(?P<id>[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)|(?P<op>->|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+\+|--|[-+*/%&|^]=|[-+*/%&|^~!<>=?:.,()\[\]{}]))");
    let s = s.trim_end();
    let (mut out, mut i) = (vec![], 0);
    while i < s.len() {
        let m = re.captures(&s[i..]);
        let end = m.as_ref().map_or(0, |m| m.get(0).unwrap().end());
        let Some(m) = m.filter(|_| end > 0) else {
            if s[i..].trim().is_empty() {
                break;
            }
            return ve(format!("lex: {}", pystr(&s[i..].chars().take(20).collect::<String>())));
        };
        i += end;
        for k in ["num", "id", "op"] {
            if let Some(g) = m.name(k) {
                out.push((k, g.as_str().to_string()));
            }
        }
    }
    Ok(out)
}

pub fn canon_ty(words: &[&str], stars: usize) -> String {
    let t = words.iter().filter(|x| **x != "const").cloned().collect::<Vec<_>>().join(" ");
    let t = match t.as_str() {
        "signed char" => "char".to_string(),
        "unsigned" => "unsigned int".into(),
        "long long" => "__int64".into(),
        "unsigned long long" => "unsigned __int64".into(),
        "signed int" => "int".into(),
        _ => t,
    };
    t + &"*".repeat(stars)
}
fn canon_s(t: &str, stars: usize) -> String {
    canon_ty(&t.split_whitespace().collect::<Vec<_>>(), stars)
}

fn integral(t: &str) -> bool {
    rank(t).is_some()
}
fn signed(t: &str) -> bool {
    !t.starts_with("unsigned") && t != "bool"
}
fn promote(t: &str) -> String {
    if integral(t) && rk(t) < 4 { "int".into() } else { t.into() }
}

fn usual(a: Option<&str>, b: Option<&str>) -> Option<String> {
    let (a, b) = (a?, b?);
    if a.ends_with('*') || b.ends_with('*') {
        return None;
    }
    if floats(a) || floats(b) {
        return Some(if a == "double" || b == "double" { "double" } else { "float" }.into());
    }
    if !(integral(a) && integral(b)) {
        return None;
    }
    let (mut a, mut b) = (promote(a), promote(b));
    if a == "long" {
        a = "int".into();
    }
    if b == "long" {
        b = "int".into();
    }
    if a == b {
        return Some(a);
    }
    if signed(&a) == signed(&b) {
        return Some(if rk(&a) >= rk(&b) { a } else { b });
    }
    let (u, s) = if !signed(&a) { (a, b) } else { (b, a) };
    Some(if rk(&u) >= rk(&s) { u } else { s })
}

fn lit_value(n: &str) -> Option<i128> {
    let t = n.trim_end_matches(['u', 'U', 'l', 'L']);
    if t.contains('.') || t.ends_with('f') || t.ends_with('F') {
        return None;
    }
    if t.to_lowercase().starts_with("0x") {
        i128::from_str_radix(&t[2..], 16).ok()
    } else {
        t.parse().ok()
    }
}

fn fits(v: i128, t: &str) -> bool {
    let (lo, hi): (i128, i128) = match t {
        "bool" => (0, 1),
        "char" => (-128, 127),
        "unsigned char" => (0, 255),
        "short" => (-32768, 32767),
        "unsigned short" => (0, 65535),
        "int" | "long" => (-(1 << 31), (1 << 31) - 1),
        "unsigned int" | "unsigned long" => (0, (1 << 32) - 1),
        "__int64" => (-(1 << 63), (1 << 63) - 1),
        "unsigned __int64" => (0, (1 << 64) - 1),
        _ => return false,
    };
    lo <= v && v <= hi
}

// ------------------------------------------------------------------------------------------- expressions

#[derive(Clone, Debug, PartialEq)]
pub enum E {
    Num(String),
    Id(String),
    Cast(String, Box<E>),
    Un(String, Box<E>),
    Bin(String, Box<E>, Box<E>),
    Tern(Box<E>, Box<E>, Box<E>),
    Call(Box<E>, Vec<E>),
    Idx(Box<E>, Box<E>),
    Mem(Box<E>, String, String),
}
use E::*;

fn id(s: &str) -> E {
    Id(s.into())
}
fn num(s: &str) -> E {
    Num(s.into())
}
fn cast(t: &str, e: E) -> E {
    Cast(t.into(), Box::new(e))
}
fn un(op: &str, e: E) -> E {
    Un(op.into(), Box::new(e))
}
fn bin(op: &str, a: E, b: E) -> E {
    Bin(op.into(), Box::new(a), Box::new(b))
}

impl E {
    fn kind(&self) -> &'static str {
        match self {
            Num(_) => "num",
            Id(_) => "id",
            Cast(..) => "cast",
            Un(..) => "un",
            Bin(..) => "bin",
            Tern(..) => "tern",
            Call(..) => "call",
            Idx(..) => "idx",
            Mem(..) => "mem",
        }
    }
    fn is_id(&self, v: &str) -> bool {
        matches!(self, Id(x) if x == v)
    }
    fn id_name(&self) -> Option<&str> {
        if let Id(x) = self { Some(x) } else { None }
    }
    fn num_lit(&self) -> Option<i128> {
        if let Num(x) = self { lit_value(x) } else { None }
    }
    fn is_assign(&self) -> bool {
        matches!(self, Bin(op, ..) if assign_op(op))
    }
}

fn binp(op: &str) -> Option<i32> {
    Some(match op {
        "*" | "/" | "%" => 13,
        "+" | "-" => 12,
        "<<" | ">>" => 11,
        "<" | ">" | "<=" | ">=" => 10,
        "==" | "!=" => 9,
        "&" => 8,
        "^" => 7,
        "|" => 6,
        "&&" => 5,
        "||" => 4,
        _ => return None,
    })
}
fn assign_op(op: &str) -> bool {
    matches!(op, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=")
}
/// Python `op in "+-"`
fn pm(op: &str) -> bool {
    !op.is_empty() && "+-".contains(op)
}

fn tok_repr(t: &[Tok]) -> String {
    format!("[{}]", t.iter().map(|(k, v)| format!("({}, {})", pystr(k), pystr(v))).collect::<Vec<_>>().join(", "))
}

struct Parser<'a> {
    t: Vec<Tok>,
    i: usize,
    types: &'a HashSet<String>,
}

impl<'a> Parser<'a> {
    fn peek(&self, k: usize) -> (Option<&'static str>, Option<&str>) {
        self.t.get(self.i + k).map_or((None, None), |x| (Some(x.0), Some(x.1.as_str())))
    }
    fn pv(&self) -> Option<&str> {
        self.peek(0).1
    }
    fn take(&mut self, v: Option<&str>) -> TR<(Option<&'static str>, Option<String>)> {
        let tk = self.peek(0);
        let tk = (tk.0, tk.1.map(|s| s.to_string()));
        if let Some(v) = v {
            if tk.1.as_deref() != Some(v) {
                return ve(format!("expected {} got {}", v, tk.1.as_deref().unwrap_or("None")));
            }
        }
        self.i += 1;
        Ok(tk)
    }
    fn expr(&mut self) -> TR<E> {
        self.assign()
    }
    fn assign(&mut self) -> TR<E> {
        let lhs = self.tern()?;
        if self.pv().map_or(false, assign_op) {
            let op = self.take(None)?.1.unwrap();
            return Ok(bin(&op, lhs, self.assign()?));
        }
        Ok(lhs)
    }
    fn tern(&mut self) -> TR<E> {
        let c = self.binary(4)?;
        if self.pv() == Some("?") {
            self.take(None)?;
            let a = self.assign()?;
            self.take(Some(":"))?;
            let b = self.assign()?;
            return Ok(Tern(Box::new(c), Box::new(a), Box::new(b)));
        }
        Ok(c)
    }
    fn binary(&mut self, minp: i32) -> TR<E> {
        let mut lhs = self.unary()?;
        loop {
            let (k, op) = self.peek(0);
            let op = op.map(|s| s.to_string());
            let p = if k == Some("op") { op.as_deref().and_then(binp) } else { None };
            match p {
                Some(p) if p >= minp => {
                    self.take(None)?;
                    let rhs = self.binary(p + 1)?;
                    lhs = bin(op.as_deref().unwrap(), lhs, rhs);
                }
                _ => return Ok(lhs),
            }
        }
    }
    fn cast_type(&mut self) -> Option<String> {
        let (mut j, mut words, mut stars) = (self.i + 1, Vec::<String>::new(), 0);
        while j < self.t.len() {
            let (k, v) = (self.t[j].0, self.t[j].1.as_str());
            if k == "id" && (BASE.contains(&v) || self.types.contains(v)) && stars == 0 {
                words.push(v.into());
            } else if v == "*" && !words.is_empty() {
                stars += 1;
            } else if v == ")" && !words.is_empty() && words.iter().any(|w| w != "const" && w != "volatile") {
                self.i = j + 1;
                return Some(canon_ty(&words.iter().map(|s| s.as_str()).collect::<Vec<_>>(), stars));
            } else {
                return None;
            }
            j += 1;
        }
        None
    }
    fn unary(&mut self) -> TR<E> {
        let (k, v) = self.peek(0);
        let v = v.map(|s| s.to_string());
        if v.as_deref() == Some("(") {
            if let Some(ty) = self.cast_type() {
                return Ok(cast(&ty, self.unary()?));
            }
        }
        if k == Some("op") && matches!(v.as_deref(), Some("-" | "!" | "~" | "*" | "&" | "+")) {
            self.take(None)?;
            return Ok(un(v.as_deref().unwrap(), self.unary()?));
        }
        let p = self.primary()?;
        self.postfix(p)
    }
    fn primary(&mut self) -> TR<E> {
        let (k, v) = self.take(None)?;
        match (k, v) {
            (Some("num"), Some(v)) => Ok(Num(v)),
            (Some("id"), Some(v)) => Ok(Id(v)),
            (_, Some(v)) if v == "(" => {
                let e = self.expr()?;
                self.take(Some(")"))?;
                Ok(e)
            }
            (_, v) => ve(format!("primary: {}", v.map_or("None".to_string(), |v| pystr(&v)))),
        }
    }
    fn postfix(&mut self, mut e: E) -> TR<E> {
        loop {
            match self.pv() {
                Some("(") => {
                    self.take(None)?;
                    let mut args = vec![];
                    if self.pv() != Some(")") {
                        args.push(self.assign()?);
                        while self.pv() == Some(",") {
                            self.take(None)?;
                            args.push(self.assign()?);
                        }
                    }
                    self.take(Some(")"))?;
                    e = Call(Box::new(e), args);
                }
                Some("[") => {
                    self.take(None)?;
                    let i = self.expr()?;
                    self.take(Some("]"))?;
                    e = Idx(Box::new(e), Box::new(i));
                }
                Some(v @ ("->" | ".")) => {
                    let v = v.to_string();
                    self.take(None)?;
                    let name = self.take(None)?.1.unwrap_or_else(|| "None".into());
                    e = Mem(Box::new(e), v, name);
                }
                _ => return Ok(e),
            }
        }
    }
}

fn parse(s: &str, types: &HashSet<String>) -> TR<E> {
    let mut p = Parser { t: lex(s)?, i: 0, types };
    let e = p.expr()?;
    if p.i != p.t.len() {
        return ve(format!("trailing {}", tok_repr(&p.t[p.i.min(p.t.len())..])));
    }
    Ok(e)
}

fn prec(e: &E) -> i32 {
    match e {
        Bin(op, ..) => if assign_op(op) { 2 } else { binp(op).unwrap_or(0) },
        Num(_) | Id(_) => 17,
        Call(..) | Idx(..) | Mem(..) => 16,
        Un(..) | Cast(..) => 15,
        Tern(..) => 3,
    }
}

fn bits(op: &str) -> bool {
    matches!(op, "&" | "|" | "^" | "<<" | ">>")
}

pub fn show(e: &E, need: i32) -> String {
    let s = match e {
        Num(x) | Id(x) => x.clone(),
        Cast(t, x) => format!("({}){}", t, show(x, 15)),
        Un(op, x) => {
            let mut inner = show(x, 15);
            if matches!(op.as_str(), "-" | "&" | "*" | "+") && inner.starts_with(op.as_str()) {
                inner = format!("({})", inner);
            }
            format!("{}{}", op, inner)
        }
        Bin(op, a0, b0) if assign_op(op) => {
            let r = &**b0;
            match r {
                Bin(rop, ra, rb) if COMPOUND.with(|c| c.get()) && op == "="
                    && matches!(rop.as_str(), "+" | "-" | "|" | "&" | "^" | "<<" | ">>" | "*") && **ra == **a0 && a0.kind() == "id" => {
                    if pm(rop) && **rb == num("1") {
                        format!("{}{}", if rop == "+" { "++" } else { "--" }, a0.id_name().unwrap())
                    } else {
                        format!("{} {}= {}", show(a0, 3), rop, show(rb, 2))
                    }
                }
                _ => format!("{} {} {}", show(a0, 3), op, show(b0, 2)),
            }
        }
        Bin(op, a0, b0) => {
            let p = binp(op).unwrap_or(0);
            let (mut a, mut b) = (show(a0, p), show(b0, p + 1));
            if pm(op) && b0.kind() == "num" && matches!(&**a0, Cast(t, _) if t == "char*") {
                if let Some(v) = b0.num_lit() {
                    if v >= 10 {
                        b = format!("0x{:x}", v);
                    }
                }
            }
            if let Bin(o2, ..) = &**a0 {
                if !assign_op(o2) && o2 != op && (bits(o2) != bits(op) || (bits(op) && bits(o2))) && prec(a0) >= p {
                    a = format!("({})", a);
                }
            }
            if let Bin(o3, ..) = &**b0 {
                if !assign_op(o3) && o3 != op && (bits(o3) != bits(op) || (bits(op) && bits(o3))) && prec(b0) > p {
                    b = format!("({})", b);
                }
            }
            format!("{} {} {}", a, op, b)
        }
        Tern(c, a, b) => format!("{} ? {} : {}", show(c, 4), show(a, 3), show(b, 3)),
        Call(f, args) => format!("{}({})", show(f, 16), args.iter().map(|a| show(a, 2)).collect::<Vec<_>>().join(", ")),
        Idx(a, i) => format!("{}[{}]", show(a, 16), show(i, 0)),
        Mem(a, op, n) => format!("{}{}{}", show(a, 16), op, n),
    };
    if prec(e) < need { format!("({})", s) } else { s }
}

fn kids(e: &E) -> Vec<&E> {
    match e {
        Cast(_, x) | Un(_, x) | Mem(x, ..) => vec![x],
        Bin(_, a, b) | Idx(a, b) => vec![a, b],
        Tern(a, b, c) => vec![a, b, c],
        Call(f, a) => std::iter::once(&**f).chain(a.iter()).collect(),
        _ => vec![],
    }
}

fn walk(e: &E) -> Vec<&E> {
    let mut out = vec![e];
    for k in kids(e) {
        out.extend(walk(k));
    }
    out
}

fn remap(e: &E, f: &mut dyn FnMut(E) -> E) -> E {
    let n = match e {
        Cast(t, x) => Cast(t.clone(), Box::new(remap(x, f))),
        Un(o, x) => Un(o.clone(), Box::new(remap(x, f))),
        Bin(o, a, b) => Bin(o.clone(), Box::new(remap(a, f)), Box::new(remap(b, f))),
        Tern(a, b, c) => Tern(Box::new(remap(a, f)), Box::new(remap(b, f)), Box::new(remap(c, f))),
        Call(g, a) => Call(Box::new(remap(g, f)), a.iter().map(|x| remap(x, f)).collect()),
        Idx(a, b) => Idx(Box::new(remap(a, f)), Box::new(remap(b, f))),
        Mem(a, o, n) => Mem(Box::new(remap(a, f)), o.clone(), n.clone()),
        x => x.clone(),
    };
    f(n)
}

fn ids(e: &E) -> Vec<String> {
    walk(e).into_iter().filter_map(|n| n.id_name().map(|s| s.to_string())).collect()
}

fn has_side(e: &E) -> bool {
    walk(e).iter().any(|n| matches!(n, Call(..) | Idx(..) | Mem(..)) || matches!(n, Un(o, _) if o == "*") || n.is_assign())
}

fn has_call(e: &E) -> bool {
    walk(e).iter().any(|n| matches!(n, Call(..)) || n.is_assign())
}

fn strip_casts(mut r: &E) -> &E {
    while let Cast(_, x) = r {
        r = x;
    }
    r
}

// ------------------------------------------------------------------------------------------- the unit

#[derive(Clone, Debug)]
pub struct St {
    ind: usize,
    kind: &'static str,
    e: Option<E>,
    /// case text / label name
    txt: Option<String>,
    /// goto / ifgoto target
    lab: Option<String>,
    decl: bool,
}

fn st(ind: usize, kind: &'static str, e: Option<E>) -> St {
    St { ind, kind, e, txt: None, lab: None, decl: false }
}

fn has_expr(k: &str) -> bool {
    matches!(k, "if" | "elif" | "while" | "dowhile" | "switch" | "return" | "expr" | "ifgoto")
}

type Defs = HashMap<String, Vec<usize>>;

pub struct Unit {
    head: Vec<String>,
    fptrs: IndexMap<String, (String, String)>,
    structs: BTreeMap<String, HashMap<String, String>>,
    typenames: HashSet<String>,
    globs: HashMap<String, bool>,
    protos: HashMap<String, (String, Vec<String>)>,
    ret: String,
    name: String,
    params: Vec<(String, String)>,
    vars: IndexMap<String, String>,
    locals: Vec<String>,
    arrays: Vec<String>,
    frame: i64,
    frame_class: Option<String>,
    frame_dtor: String,
    frame_at: bool,
    frame_layout: Option<Vec<(String, String)>>,
    stmts: Vec<St>,
    block: BTreeSet<String>,
    pub applied: BTreeSet<String>,
    pub cands: BTreeSet<(String, String)>,
    snames: HashMap<String, String>,
    lnames: HashMap<String, String>,
    typed: Option<HashMap<String, String>>,
    initd: Option<HashSet<String>>,
}

impl Unit {
    pub fn new(text: &str) -> TR<Unit> {
        let lines: Vec<&str> = text.trim_end_matches('\n').split('\n').collect();
        let sigrx = rx!(r"^\S.*\bFUN_[0-9a-f]+\(.*\)$");
        let Some(k) = lines.iter().position(|l| sigrx.is_match(l) && !l.trim_end().ends_with(';')) else {
            return Err(TErr { kind: "StopIteration", msg: String::new() });
        };
        let head: Vec<String> = lines[..k].iter().map(|s| s.to_string()).collect();
        let sig = lines[k];
        let n1 = lines.get(k + 1).ok_or_else(ie)?;
        if *n1 != "{" || *lines.last().unwrap() != "}" {
            return Err(TErr { kind: "AssertionError", msg: String::new() });
        }
        let body: Vec<&str> = if k + 2 <= lines.len() - 1 { lines[k + 2..lines.len() - 1].to_vec() } else { vec![] };
        let mut fptrs: IndexMap<String, (String, String)> = IndexMap::new();
        let fp = rx!(r"\(((?:unsigned )?[\w]+\**) \(\*\)\(([^()]*)\)\)");
        let body: Vec<String> = body.iter().map(|l| fp.replace_all(l, |m: &Captures| {
            let key = (m[1].to_string(), m[2].to_string());
            if let Some((n, _)) = fptrs.iter().find(|(_, kv)| **kv == key) {
                return format!("({})", n);
            }
            let n = if fptrs.is_empty() { "Callback".to_string() } else { format!("Callback{}", fptrs.len() + 1) };
            fptrs.insert(n.clone(), key);
            format!("({})", n)
        }).into_owned()).collect();
        let mut structs: BTreeMap<String, HashMap<String, String>> = BTreeMap::new();
        let mut cur: Option<String> = None;
        for l in &head {
            if let Some(m) = rx!(r"^struct (\w+) \{$").captures(l) {
                structs.entry(m[1].to_string()).or_default();
                cur = Some(m[1].to_string());
                continue;
            }
            if let (Some(m), Some(c)) = (rx!(r"^\s+virtual (.+?) (\w+)\((.*)\);$").captures(l), &cur) {
                structs.get_mut(c).unwrap().insert(m[2].to_string(), m[1].to_string());
            }
            if l.starts_with("};") {
                cur = None;
            }
        }
        let mut cstructs = HashSet::new();
        for l in &head {
            if let Some(m) = rx!(r"^struct (\w+) \{.*\};$").captures(l) {
                cstructs.insert(m[1].to_string());
            }
        }
        let mut typenames: HashSet<String> = structs.keys().cloned().collect();
        typenames.extend(fptrs.keys().cloned());
        typenames.extend(cstructs);
        let (mut globs, mut protos) = (HashMap::new(), HashMap::new());
        for l in &head {
            if let Some(m) = rx!(r#"^extern (?:"C" )?(__declspec\(thread\) )?unsigned char (g_[0-9a-f]+)\[\];$"#).captures(l) {
                globs.insert(m[2].to_string(), m.get(1).is_some());
                continue;
            }
            if let Some(m) = rx!(r"^(.+?) (FUN_[0-9a-f]+)\((.*)\);$").captures(l) {
                let args = m[3].split(',').map(|a| a.trim()).filter(|a| !a.is_empty() && *a != "void").map(|a| a.to_string()).collect();
                protos.entry(m[2].to_string()).or_insert((m[1].to_string(), args));
            }
        }
        let Some(m) = rx!(r"^(.+?) (FUN_[0-9a-f]+)\((.*)\)$").captures(sig) else {
            return Err(TErr { kind: "AttributeError", msg: "'NoneType' object has no attribute 'group'".into() });
        };
        let (ret, name) = (m[1].to_string(), m[2].to_string());
        let mut params = vec![];
        for p in m[3].split(',') {
            let p = p.trim();
            if !p.is_empty() && p != "void" {
                let Some((t, n)) = p.rsplit_once(' ') else { return ve("not enough values to unpack (expected 2, got 1)") };
                params.push((t.to_string(), n.to_string()));
            }
        }
        let mut vars: IndexMap<String, String> = params.iter().map(|(t, n)| (n.clone(), t.clone())).collect();
        let mut fcls: HashMap<String, (i64, String)> = HashMap::new();
        for l in &head {
            if let Some(m) = rx!(r"^struct (\w+) \{ __int64 q\[(\d+)\]; (~(\w+)\(\) \{.*\}) \};$").captures(l) {
                if m[1] == m[4] {
                    fcls.insert(m[1].to_string(), (m[2].parse().unwrap_or(0), m[3].to_string()));
                }
            }
        }
        let mut u = Unit { head, fptrs, structs, typenames, globs, protos, ret, name, params, vars: IndexMap::new(),
                           locals: vec![], arrays: vec![], frame: 0, frame_class: None, frame_dtor: String::new(),
                           frame_at: false, frame_layout: None, stmts: vec![], block: BTreeSet::new(),
                           applied: BTreeSet::new(), cands: BTreeSet::new(), snames: HashMap::new(),
                           lnames: HashMap::new(), typed: None, initd: None };
        let decl = rx!(r"^((?:unsigned |signed )?(?:__int64|int|char|short|long|float|double|bool|__m128i|__m128d|__m128)) (\w+);$");
        let arr = rx!(r"^((?:unsigned |signed )?(?:__int64|int|char|short|long|float|double)) (\w+)\[(\d+)\];$");
        for l in &body {
            let s = l.trim();
            let ind = l.len() - l.trim_start().len();
            if let Some(m) = decl.captures(s) {
                if ind == 4 && u.stmts.is_empty() {
                    vars.insert(m[2].to_string(), canon_s(&m[1], 0));
                    u.locals.push(m[2].to_string());
                    continue;
                }
            }
            if let Some(m) = arr.captures(s) {
                if ind == 4 && u.stmts.is_empty() {
                    u.arrays.push(s.to_string());
                    vars.insert(m[2].to_string(), canon_s(&m[1], 1));
                    continue;
                }
            }
            if let Some(m) = rx!(r"^struct \{ __int64 q\[(\d+)\]; \} lframe;$").captures(s) {
                if u.stmts.is_empty() {
                    u.frame = m[1].parse().unwrap_or(0);
                    vars.insert("lframe".into(), "Locals".into());
                    continue;
                }
            }
            if let Some(m) = rx!(r"^(\w+) lframe;$").captures(s) {
                if let Some(fc) = fcls.get(&m[1]).filter(|_| u.frame == 0) {
                    u.frame = fc.0;
                    u.frame_class = Some(m[1].to_string());
                    u.frame_dtor = fc.1.clone();
                    vars.insert("lframe".into(), "Locals".into());
                    if !u.stmts.is_empty() || ind != 4 {
                        u.stmts.push(st(ind, "framedecl", None));
                        u.frame_at = true;
                    }
                    continue;
                }
            }
            if s.starts_with("struct {") {
                return ve("frame object");
            }
            let x = u.parse_line(ind, s)?;
            u.stmts.push(x);
        }
        u.vars = vars;
        Ok(u)
    }

    fn parse_line(&self, ind: usize, s: &str) -> TR<St> {
        let p = |x: &str| parse(x, &self.typenames);
        let ex: [(&'static str, &Regex); 6] = [("if", rx!(r"^if \((.*)\) \{$")), ("elif", rx!(r"^\} else if \((.*)\) \{$")),
            ("while", rx!(r"^while \((.*)\) \{$")), ("dowhile", rx!(r"^\} while \((.*)\);$")),
            ("switch", rx!(r"^switch \((.*)\) \{$")), ("return", rx!(r"^return (.+);$"))];
        for (kind, r) in ex {
            if let Some(m) = r.captures(s) {
                return Ok(st(ind, kind, Some(p(&m[1])?)));
            }
        }
        let fixed: [(&'static str, &str); 7] = [("else", "} else {"), ("close", "}"), ("do", "do {"), ("ret0", "return;"),
                                                 ("block", "{"), ("break", "break;"), ("continue", "continue;")];
        for (kind, t) in fixed {
            if s == t {
                return Ok(st(ind, kind, None));
            }
        }
        if let Some(m) = rx!(r"^(case .+|default):$").captures(s) {
            return Ok(St { txt: Some(m[1].to_string()), ..st(ind, "case", None) });
        }
        if let Some(m) = rx!(r"^(L[0-9a-f]+):;?$").captures(s) {
            return Ok(St { txt: Some(m[1].to_string()), ..st(ind, "label", None) });
        }
        if let Some(m) = rx!(r"^goto (L[0-9a-f]+);$").captures(s) {
            return Ok(St { lab: Some(m[1].to_string()), ..st(ind, "goto", None) });
        }
        if let Some(m) = rx!(r"^if \((.*)\) goto (L[0-9a-f]+);$").captures(s) {
            return Ok(St { lab: Some(m[2].to_string()), ..st(ind, "ifgoto", Some(p(&m[1])?)) });
        }
        if rx!(r"^goto \w+;$").is_match(s) || rx!(r"^\w+:$").is_match(s) {
            return ve("goto");
        }
        if let Some(x) = s.strip_suffix(';') {
            return Ok(st(ind, "expr", Some(p(x)?)));
        }
        ve(format!("line: {}", pystr(s)))
    }

    // ------------------------------------------------------------------------------------- types

    fn ty(&self, e: &E) -> Option<String> {
        match e {
            Num(t) => {
                let Some(v) = lit_value(t) else {
                    return Some(if t.ends_with('f') || t.ends_with('F') { "float" } else { "double" }.into());
                };
                Some(if fits(v, "int") {
                    "int"
                } else if t.to_lowercase().starts_with("0x") && fits(v, "unsigned int") {
                    "unsigned int"
                } else if fits(v, "__int64") {
                    "__int64"
                } else {
                    "unsigned __int64"
                }.into())
            }
            Id(v) => self.vars.get(v).cloned(),
            Cast(t, _) => Some(t.clone()),
            Un(op, x) => {
                let t = self.ty(x);
                match op.as_str() {
                    "*" => t.filter(|t| t.ends_with('*')).map(|t| t[..t.len() - 1].to_string()),
                    "&" => t.map(|t| t + "*"),
                    "!" => Some("bool".into()),
                    _ => t.map(|t| promote(&t)),
                }
            }
            Bin(op, a, b) => {
                if assign_op(op) {
                    return self.ty(a);
                }
                if matches!(op.as_str(), "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||") {
                    return Some("bool".into());
                }
                let (a, b) = (self.ty(a), self.ty(b));
                if op == "<<" || op == ">>" {
                    return a.filter(|a| integral(a)).map(|a| promote(&a));
                }
                if a.as_deref().map_or(false, |a| a.ends_with('*')) && b.as_deref().map_or(false, integral) && pm(op) {
                    return a;
                }
                usual(a.as_deref(), b.as_deref())
            }
            Tern(_, a, b) => {
                let (a, b) = (self.ty(a), self.ty(b));
                if a == b { a } else { usual(a.as_deref(), b.as_deref()) }
            }
            Call(f, _) => match &**f {
                Id(n) if self.protos.contains_key(n) => Some(self.protos[n].0.clone()),
                Id(n) if n.starts_with("_Interlocked") => Some(if n.ends_with("64") { "__int64" } else { "long" }.into()),
                Cast(t, _) if self.fptrs.contains_key(t) => Some(canon_s(&self.fptrs[t].0, 0)),
                Mem(x, _, n) => match &**x {
                    Cast(t, _) => self.structs.get(t.trim_end_matches('*')).and_then(|s| s.get(n)).map(|r| canon_s(r, 0)),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        }
    }

    // ------------------------------------------------------------------------------------- casts

    fn implicit_ok(&self, x: &E, l: Option<&str>) -> bool {
        let (Some(tx), Some(l)) = (self.ty(x), l) else { return false };
        if tx == l {
            return true;
        }
        if let Num(t) = x {
            return lit_value(t).map_or(false, |v| integral(l) && fits(v, l));
        }
        if integral(&tx) && integral(l) {
            return rk(&tx) <= rk(l);
        }
        if floats(&tx) && floats(l) {
            return tx == "float" || l == "double";
        }
        false
    }

    fn fits_in(&self, x: &E, t: &str) -> bool {
        if !integral(t) {
            return false;
        }
        if let Num(n) = x {
            return lit_value(n).map_or(false, |v| fits(v, t));
        }
        if let Some(tx) = self.ty(x) {
            if integral(&tx) && (tx == t || (rk(&tx) < rk(t) && (signed(t) || !signed(&tx))) || (rk(&tx) <= rk(t) && signed(&tx) == signed(t))) {
                return true;
            }
        }
        if let Cast(c, _) = x {
            if integral(c) {
                return c == t || (rk(c) < rk(t) && (signed(t) || !signed(c)));
            }
        }
        if let Bin(op, a, b) = x {
            if op == "&" && !signed(t) {
                return self.fits_in(a, t) || self.fits_in(b, t);
            }
        }
        false
    }

    fn strip(&self, e: &E, want: Option<&str>) -> TR<E> {
        Ok(match e {
            Cast(t, x0) => {
                let mut x = self.strip(x0, None)?;
                if let Cast(xt, xx) = &x {
                    if t.ends_with('*') && xt.ends_with('*') && xt != "char*" || t.ends_with('*') && xt == "char*" {
                        x = (**xx).clone();
                    }
                }
                if let Un(o1, x1) = &x {
                    if o1 == "&" {
                        if let Un(o2, x2) = &**x1 {
                            if o2 == "*" {
                                return self.strip(&cast(t, (**x2).clone()), want);
                            }
                        }
                    }
                }
                loop {
                    let next = match &x {
                        Cast(xt, xx) if integral(xt) && xx.num_lit().map_or(false, |v| fits(v, xt)) => (**xx).clone(),
                        _ => break,
                    };
                    x = next;
                }
                if t.ends_with('*') {
                    if let Cast(xt, xx) = &x {
                        if (xt == "__int64" || xt == "unsigned __int64") && self.ty(xx).unwrap_or_default().ends_with('*') {
                            return self.strip(&cast(t, (**xx).clone()), want);
                        }
                    }
                }
                let tx = self.ty(&x);
                if tx.as_deref() == Some(t.as_str()) && x.kind() != "num" {
                    return Ok(x);
                }
                if let Some(v) = x.num_lit() {
                    if let Some(w) = want {
                        if integral(t) && integral(w) && fits(v, t) && fits(v, w) {
                            return Ok(x);
                        }
                    }
                    if integral(t) && fits(v, t) && (self.ty(&x).as_deref() == Some(t.as_str()) || want == Some(t.as_str())) {
                        return Ok(x);
                    }
                }
                if want == Some(t.as_str()) && self.implicit_ok(&x, Some(t)) {
                    return Ok(x);
                }
                cast(t, x)
            }
            Un(op, x0) => {
                let x = self.strip(x0, None)?;
                if let Un(o2, x2) = &x {
                    if op == "*" && o2 == "&" || op == "&" && o2 == "*" {
                        return Ok((**x2).clone());
                    }
                }
                if op == "-" && x.num_lit() == Some(1 << 31) {
                    return Ok(bin("-", un("-", num("2147483647")), num("1")));
                }
                if op == "-" && x.num_lit() == Some(1 << 63) {
                    return Ok(bin("-", un("-", num("9223372036854775807")), num("1")));
                }
                if op == "-" && self.ty(&x).unwrap_or_default().starts_with("unsigned") {
                    return Ok(bin("-", num("0"), x));
                }
                un(op, x)
            }
            Bin(op, a0, b0) => {
                if assign_op(op) {
                    let a = self.strip(a0, None)?;
                    let l = self.ty(&a);
                    let b = self.strip(b0, if op == "=" { l.as_deref() } else { None })?;
                    return Ok(bin(op, a, b));
                }
                let (mut a, mut b) = (self.strip(a0, None)?, self.strip(b0, None)?);
                if op == "<<" || op == ">>" {
                    if let Cast(bt, bx) = &b {
                        if integral(bt) && self.ty(bx).map_or(false, |t| integral(&t)) {
                            b = (**bx).clone();
                        }
                    }
                    return Ok(bin(op, a, b));
                }
                if op == "&&" || op == "||" {
                    return Ok(bin(op, a, b));
                }
                let c = usual(self.ty(&a).as_deref(), self.ty(&b).as_deref());
                let rel = matches!(op.as_str(), "<" | ">" | "<=" | ">=");
                for side in 0..2 {
                    let (me, other) = if side == 0 { (&a, &b) } else { (&b, &a) };
                    let Cast(mt, x) = me else { continue };
                    if c.as_deref() != Some(mt.as_str()) {
                        continue;
                    }
                    let (tx, to) = (self.ty(x), self.ty(other));
                    let Some(txs) = tx.as_deref() else { continue };
                    if usual(Some(txs), to.as_deref()) != c {
                        continue;
                    }
                    if !self.implicit_ok(x, c.as_deref()) {
                        continue;
                    }
                    if rel && x.kind() != "num" && integral(txs) && to.as_deref().map_or(false, integral)
                        && signed(txs) != signed(to.as_deref().unwrap()) && other.kind() != "num" {
                        continue;
                    }
                    let x = (**x).clone();
                    if side == 0 { a = x } else { b = x }
                }
                for side in 0..2 {
                    let (me, other) = if side == 0 { (&a, &b) } else { (&b, &a) };
                    if let (Cast(mt, x), Some(cc)) = (me, c.as_deref()) {
                        if let Some(v) = x.num_lit() {
                            if integral(cc) && fits(v, cc) && fits(v, mt)
                                && usual(self.ty(x).as_deref(), self.ty(other).as_deref()).as_deref() == Some(cc) {
                                let x = (**x).clone();
                                if side == 0 { a = x } else { b = x }
                            }
                        }
                    }
                }
                for side in 0..2 {
                    let (me, other) = if side == 0 { (&a, &b) } else { (&b, &a) };
                    if let (Cast(mt, x), Some(cc)) = (me, c.as_deref()) {
                        if integral(mt) && promote(mt) == cc && self.fits_in(x, mt) && self.ty(x).map_or(false, |t| integral(&t))
                            && usual(self.ty(x).as_deref(), self.ty(other).as_deref()).as_deref() == Some(cc) {
                            let x = (**x).clone();
                            if side == 0 { a = x } else { b = x }
                        }
                    }
                }
                bin(op, a, b)
            }
            Tern(c, a, b) => Tern(Box::new(self.strip(c, None)?), Box::new(self.strip(a, want)?), Box::new(self.strip(b, want)?)),
            Call(f, args0) => {
                let f2 = if f.kind() != "id" { self.strip(f, None)? } else { (**f).clone() };
                let pts: Option<Vec<String>> = match &**f {
                    Id(n) => self.protos.get(n).map(|p| p.1.iter().map(|t| if !t.contains('*') { canon_s(t, 0) } else { t.replace(" *", "*") }).collect()),
                    _ => None,
                };
                let mut args = vec![];
                for (i, a) in args0.iter().enumerate() {
                    let w = pts.as_ref().filter(|p| !p.is_empty() && i < p.len())
                        .map(|p| canon_s(&p[i].replace('*', ""), p[i].matches('*').count()));
                    args.push(self.strip(a, w.as_deref())?);
                }
                if matches!(&**f, Id(n) if n.starts_with("_Interlocked")) {
                    let a0 = args.first().ok_or_else(ie)?.clone();
                    args[0] = nonvolatile(a0);
                }
                Call(Box::new(f2), args)
            }
            Idx(a, i) => Idx(Box::new(self.strip(a, None)?), Box::new(self.strip(i, None)?)),
            Mem(a, o, n) => Mem(Box::new(self.strip(a, None)?), o.clone(), n.clone()),
            x => x.clone(),
        })
    }

    fn frame_addr(&self, mut e: &E) -> Option<i128> {
        while let Cast(t, x) = e {
            if matches!(t.as_str(), "__int64" | "unsigned __int64" | "char*") || t.ends_with('*') && x.kind() == "un" {
                e = x;
            } else {
                break;
            }
        }
        if *e == un("&", id("lframe")) {
            return Some(0);
        }
        if let Bin(op, a, b) = e {
            if op == "+" {
                if let Some(v) = b.num_lit() {
                    let ta = if let Cast(t, _) = &**a { Some(t.clone()) } else { self.ty(a) };
                    if matches!(ta.as_deref(), Some("__int64" | "unsigned __int64" | "char*")) {
                        if let Some(k) = self.frame_addr(a) {
                            return Some(k + v);
                        }
                    }
                }
            }
        }
        None
    }

    fn frame_field(&self, e: &E) -> Option<(i128, String)> {
        if let Un(o, x) = e {
            if let Cast(t, y) = &**x {
                if o == "*" && t.ends_with('*') {
                    return self.frame_addr(y).map(|k| (k, t[..t.len() - 1].to_string()));
                }
            }
        }
        None
    }

    fn do_frame(&mut self) -> TR<()> {
        if self.frame == 0 {
            return Ok(());
        }
        let mut fields: BTreeMap<i128, String> = BTreeMap::new();
        fn scan(u: &Unit, e: &E, fields: &mut BTreeMap<i128, String>) -> TR<()> {
            if let Some((k, t)) = u.frame_field(e) {
                if fields.get(&k).map_or(false, |x| *x != t) {
                    return ve("frame field typed twice");
                }
                fields.insert(k, t);
                return Ok(());
            }
            for c in kids(e) {
                scan(u, c, fields)?;
            }
            Ok(())
        }
        for s in &self.stmts {
            if let (true, Some(e)) = (has_expr(s.kind), &s.e) {
                scan(self, e, &mut fields)?;
            }
        }
        let size = |t: &str| -> Option<i128> {
            Some(match t {
                "__int64" | "unsigned __int64" | "double" => 8,
                "int" | "unsigned int" | "float" => 4,
                "short" | "unsigned short" => 2,
                "char" | "unsigned char" => 1,
                _ => return None,
            })
        };
        let sname = |s: i128| match s { 8 => "__int64", 4 => "int", _ => "char" };
        let (mut pos, mut layout): (i128, Vec<(i128, String)>) = (0, vec![]);
        for (&k, t) in &fields {
            let Some(sz) = size(t).filter(|&sz| k >= pos && k % sz == 0) else { return ve("frame layout") };
            while pos < k {
                let step = if pos % 8 == 0 && k - pos >= 8 { 8 } else if pos % 4 == 0 && k - pos >= 4 { 4 } else { 1 };
                layout.push((pos, sname(step).into()));
                pos += step;
            }
            layout.push((k, t.clone()));
            pos = k + sz;
        }
        while pos < self.frame as i128 * 8 {
            let step = if pos % 8 == 0 { 8 } else if pos % 4 == 0 { 4 } else { 1 };
            layout.push((pos, sname(step).into()));
            pos += step;
        }
        let mut used: HashSet<i128> = fields.keys().cloned().collect();
        fn scan_addr(u: &Unit, e: &E, used: &mut HashSet<i128>) {
            if matches!(e, Cast(..) | Bin(..) | Un(..)) {
                if let Some(k) = u.frame_addr(e) {
                    used.insert(k);
                    return;
                }
            }
            for c in kids(e) {
                scan_addr(u, c, used);
            }
        }
        for s in &self.stmts {
            if let (true, Some(e)) = (has_expr(s.kind), &s.e) {
                scan_addr(self, e, &mut used);
            }
        }
        let mut groups: Vec<(i128, String, usize, bool)> = vec![];
        for (off, t) in layout {
            let pad = !used.contains(&off);
            match groups.last_mut() {
                Some(g) if pad && g.3 && g.1 == t => g.2 += 1,
                _ => groups.push((off, t, 1, pad)),
            }
        }
        let ords = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth",
                    "eleventh", "twelfth"];
        let npads = groups.iter().filter(|g| g.3).count();
        let (mut names, mut fl): (HashMap<i128, String>, Vec<(String, String)>) = (HashMap::new(), vec![]);
        let (mut nf, mut npad) = (0, 0);
        for (off, t, cnt, pad) in &groups {
            if *pad {
                npad += 1;
                let nm = if npads > 1 { format!("unused{}", npad) } else { "unused".into() };
                fl.push((t.clone(), if *cnt > 1 { format!("{}[{}]", nm, cnt) } else { nm.clone() }));
                names.insert(*off, nm);
                continue;
            }
            let nm = if nf < ords.len() { ords[nf].to_string() } else { format!("item{}", nf + 1) };
            nf += 1;
            names.insert(*off, nm.clone());
            fl.push((t.clone(), nm));
        }
        self.frame_layout = Some(fl);
        fn rw(u: &Unit, e: &E, fields: &BTreeMap<i128, String>, names: &HashMap<i128, String>) -> TR<E> {
            if let Some((k, _)) = u.frame_field(e) {
                if fields.contains_key(&k) {
                    return Ok(Mem(Box::new(id("locals")), ".".into(), names[&k].clone()));
                }
            }
            if matches!(e, Cast(..) | Bin(..) | Un(..)) {
                if let Some(k) = u.frame_addr(e) {
                    let Some(nm) = names.get(&k) else { return ve("frame address between fields") };
                    let tgt = if k == 0 { un("&", id("locals")) } else { un("&", Mem(Box::new(id("locals")), ".".into(), nm.clone())) };
                    return Ok(cast("__int64", tgt));
                }
            }
            let r = |x: &E| rw(u, x, fields, names).map(Box::new);
            Ok(match e {
                Cast(t, x) => Cast(t.clone(), r(x)?),
                Un(o, x) => Un(o.clone(), r(x)?),
                Bin(o, a, b) => Bin(o.clone(), r(a)?, r(b)?),
                Tern(a, b, c) => Tern(r(a)?, r(b)?, r(c)?),
                Call(f, a) => Call(r(f)?, a.iter().map(|x| rw(u, x, fields, names)).collect::<TR<Vec<_>>>()?),
                Idx(a, b) => Idx(r(a)?, r(b)?),
                Mem(a, o, n) => Mem(r(a)?, o.clone(), n.clone()),
                x if x.is_id("lframe") => return ve("frame used whole"),
                x => x.clone(),
            })
        }
        for k in 0..self.stmts.len() {
            if has_expr(self.stmts[k].kind) {
                let e = rw(self, self.stmts[k].e.as_ref().unwrap(), &fields, &names)?;
                self.stmts[k].e = Some(e);
            }
        }
        self.vars.insert("locals".into(), "Locals".into());
        self.vars.shift_remove("lframe");
        Ok(())
    }

    // ------------------------------------------------------------------------------------- statements

    fn strip_all(&mut self) -> TR<()> {
        for k in 0..self.stmts.len() {
            let s = &self.stmts[k];
            if !has_expr(s.kind) {
                continue;
            }
            let want = if s.kind == "return" { Some(self.ret.clone()) } else { None };
            let e = self.strip(s.e.as_ref().unwrap(), want.as_deref())?;
            self.stmts[k].e = Some(e);
        }
        Ok(())
    }

    fn defs_uses(&self) -> (Defs, Defs, HashSet<String>) {
        let (mut defs, mut uses, mut addr): (Defs, Defs, HashSet<String>) = Default::default();
        for (i, s) in self.stmts.iter().enumerate() {
            let Some(e) = s.e.as_ref().filter(|_| has_expr(s.kind)) else { continue };
            let walkon = match e {
                Bin(op, l, r) if s.kind == "expr" && assign_op(op) && l.kind() == "id" => {
                    let lhs = l.id_name().unwrap().to_string();
                    defs.entry(lhs.clone()).or_default().push(i);
                    if op != "=" {
                        uses.entry(lhs).or_default().push(i);
                    }
                    &**r
                }
                _ => e,
            };
            for n in walk(walkon) {
                if let Id(v) = n {
                    uses.entry(v.clone()).or_default().push(i);
                }
                if let Un(o, x) = n {
                    if let (true, Some(v)) = (o == "&", x.id_name()) {
                        addr.insert(v.to_string());
                    }
                }
            }
        }
        (defs, uses, addr)
    }

    fn stable(&self, e: &E, defs: &Defs) -> bool {
        for n in walk(e) {
            if let Id(v) = n {
                if self.vars.contains_key(v) && self.params.iter().any(|p| p.1 == *v) && defs.get(v).map_or(true, |d| d.is_empty()) {
                    continue;
                }
                if self.globs.contains_key(v) || v.starts_with("DAT_") {
                    continue;
                }
                return false;
            }
            if matches!(n, Call(..) | Idx(..) | Mem(..)) || matches!(n, Un(o, _) if o == "*") || n.is_assign() {
                return false;
            }
        }
        true
    }

    fn subst(&mut self, i: usize, v: &str, r: &E) {
        let mut f = |n: E| if n.is_id(v) { r.clone() } else { n };
        let s = &mut self.stmts[i];
        match (s.kind, s.e.as_ref()) {
            ("expr", Some(Bin(op, l, rhs))) if assign_op(op) && l.kind() == "id" => {
                s.e = Some(Bin(op.clone(), l.clone(), Box::new(remap(rhs, &mut f))));
            }
            (k, Some(e)) if has_expr(k) => s.e = Some(remap(e, &mut f)),
            _ => {}
        }
    }

    fn def_rhs(&self, i: usize) -> (&str, &E) {
        match self.stmts[i].e.as_ref() {
            Some(Bin(op, _, r)) => (op, r),
            _ => ("", self.stmts[i].e.as_ref().unwrap()),
        }
    }

    fn var(&self, v: &str) -> TR<String> {
        self.vars.get(v).cloned().ok_or_else(|| ke(v))
    }

    fn copyprop(&mut self, allow: Option<&BTreeSet<String>>, mut done: Option<&mut BTreeSet<String>>) -> TR<()> {
        let empty = BTreeSet::new();
        let allow = allow.unwrap_or(&empty);
        let mut changed = true;
        while changed {
            changed = false;
            let (defs, uses, addr) = self.defs_uses();
            for v in self.locals.clone() {
                let d = defs.get(&v).cloned().unwrap_or_default();
                if d.len() != 1 || addr.contains(&v) || self.block.contains(&v) {
                    continue;
                }
                let (op, r) = self.def_rhs(d[0]);
                if op != "=" {
                    continue;
                }
                let mut r = r.clone();
                let ok = self.stable(&r, &defs) && matches!(strip_casts(&r), Id(_) | Num(_));
                let rr = strip_casts(&r);
                let cand = !ok && rr.id_name().map_or(false, |n| self.locals.iter().any(|l| l == n)
                    && defs.get(n).map_or(0, |d| d.len()) == 1 && !addr.contains(n));
                if cand && done.is_some() && !allow.contains(&v) {
                    self.cands.insert(("copy".into(), v.clone()));
                }
                if !ok && !(cand && allow.contains(&v)) {
                    continue;
                }
                if cand {
                    if let Some(d) = done.as_deref_mut() {
                        d.insert(v.clone());
                    }
                }
                self.applied.insert(v.clone());
                let tv = self.var(&v)?;
                let tr = self.ty(&r);
                if tr.as_deref() != Some(tv.as_str()) && !(r.kind() == "num" || self.implicit_ok(&r, Some(&tv))) {
                    r = cast(&tv, r);
                } else if tr.as_deref() != Some(tv.as_str()) && r.kind() != "num" {
                    r = cast(&tv, r);
                }
                let us: BTreeSet<usize> = uses.get(&v).cloned().unwrap_or_default().into_iter().collect();
                for i in us {
                    self.subst(i, &v, &r);
                }
                self.stmts.remove(d[0]);
                changed = true;
                break;
            }
            if !changed {
                changed = self.dead();
            }
        }
        Ok(())
    }

    fn dead(&mut self) -> bool {
        let (defs, uses, addr) = self.defs_uses();
        for v in &self.locals {
            if uses.get(v).map_or(false, |u| !u.is_empty()) || addr.contains(v) {
                continue;
            }
            if let Some(&i) = defs.get(v).and_then(|d| d.first()) {
                let r = self.def_rhs(i).1.clone();
                if has_call(&r) || has_side(&r) {
                    self.stmts[i].e = Some(r);
                } else {
                    self.stmts.remove(i);
                }
                return true;
            }
        }
        false
    }

    fn nextstmt(&self, i: usize) -> Option<usize> {
        let (a, b) = (self.stmts.get(i)?, self.stmts.get(i + 1)?);
        if matches!(b.kind, "expr" | "return" | "if" | "switch" | "ifgoto") && b.ind == a.ind {
            return Some(i + 1);
        }
        if b.kind == "dowhile" && b.ind as i64 == a.ind as i64 - 4 {
            return Some(i + 1);
        }
        None
    }

    fn inline(&mut self, allow: Option<&BTreeSet<String>>) -> TR<()> {
        let mut changed = true;
        while changed {
            changed = false;
            let (defs, uses, addr) = self.defs_uses();
            for v in self.locals.clone() {
                let (d, u) = (defs.get(&v).cloned().unwrap_or_default(), uses.get(&v).cloned().unwrap_or_default());
                if d.len() != 1 || u.len() != 1 || addr.contains(&v) || self.block.contains(&v) {
                    continue;
                }
                let i = d[0];
                let (op, r) = self.def_rhs(i);
                if op != "=" {
                    continue;
                }
                let mut r = r.clone();
                let Some(j) = self.nextstmt(i).filter(|&j| u[0] == j) else { continue };
                if allow.map_or(false, |a| !a.contains(&v)) {
                    self.cands.insert(("inline".into(), v.clone()));
                    continue;
                }
                let je = self.stmts[j].e.clone().unwrap();
                if walk(&je).iter().filter(|n| n.is_id(&v)).count() != 1 {
                    continue;
                }
                if !CALLLOADS.with(|c| c.get()) && walk(&je).iter().any(|n| matches!(n, Call(..)))
                    && walk(&r).iter().any(|n| matches!(n, Un(o, _) if o == "*") || matches!(n, Idx(..) | Mem(..))) {
                    continue;
                }
                self.applied.insert(v.clone());
                let tv = self.var(&v)?;
                let tr = self.ty(&r);
                if tr.as_deref() != Some(tv.as_str()) && !self.implicit_ok(&r, Some(&tv)) {
                    r = cast(&tv, r);
                } else if tr.as_deref() != Some(tv.as_str()) && r.kind() != "num" {
                    r = cast(&tv, r);
                }
                self.subst(j, &v, &r);
                self.stmts.remove(i);
                changed = true;
                break;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------- naming

    fn ptrish(&self, v: &str, seen: &mut HashSet<String>) -> bool {
        seen.insert(v.to_string());
        for s in &self.stmts {
            if s.kind != "expr" {
                continue;
            }
            if let Some(Bin(op, l, r)) = &s.e {
                if op == "=" && l.kind() == "id" && !seen.contains(l.id_name().unwrap()) {
                    let mut r: &E = r;
                    if let Bin(o2, ra, rb) = r {
                        if pm(o2) && rb.kind() == "num" {
                            r = ra;
                        }
                    }
                    if r.is_id(v) && self.ptrish(l.id_name().unwrap(), seen) {
                        return true;
                    }
                }
            }
        }
        for s in &self.stmts {
            let Some(e) = s.e.as_ref().filter(|_| has_expr(s.kind)) else { continue };
            for n in walk(e) {
                if let Cast(t, b) = n {
                    if t.ends_with('*') {
                        let mut b: &E = b;
                        while let Bin(o, x, _) = b {
                            if o == "+" || o == "-" { b = x } else { break }
                        }
                        if b.is_id(v) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn role(&self, v: &str) -> TR<&'static str> {
        let t = self.var(v)?;
        let (mut stepped, mut counted, mut returned) = (false, false, false);
        for s in &self.stmts {
            if let Some(e) = s.e.as_ref().filter(|_| has_expr(s.kind)) {
                if let Bin(op, l, r) = e {
                    if let Bin(o2, ra, rb) = &**r {
                        if op == "=" && l.is_id(v) && ra.is_id(v) {
                            if let Num(n) = &**rb {
                                if o2 == "-" && n == "1" {
                                    counted = true;
                                } else if pm(o2) {
                                    stepped = true;
                                }
                            }
                        }
                    }
                }
            }
            if s.kind == "return" && s.e.as_ref().map_or(false, |e| e.is_id(v)) {
                returned = true;
            }
        }
        Ok(if returned {
            "result"
        } else if counted {
            "count"
        } else if stepped && self.ptrish(v, &mut HashSet::new()) {
            "cursor"
        } else if self.ptrish(v, &mut HashSet::new()) {
            "ptr"
        } else if floats(&t) {
            "f"
        } else if t == "unsigned char" || t == "bool" {
            "flag"
        } else if stepped {
            "index"
        } else {
            "value"
        })
    }

    fn rename(&mut self) -> TR<()> {
        let mut names: HashMap<String, String> = HashMap::new();
        let mut used: HashSet<String> = HashSet::new();
        let mut pick = |base: &str| {
            let (mut n, mut k) = (base.to_string(), 2);
            while used.contains(&n) {
                n = format!("{}{}", base, k);
                k += 1;
            }
            used.insert(n.clone());
            n
        };
        let (defs, uses, _) = self.defs_uses();
        for (t, p) in &self.params {
            if uses.get(p).map_or(true, |u| u.is_empty()) && defs.get(p).map_or(true, |d| d.is_empty()) {
                names.insert(p.clone(), pick("unused"));
                continue;
            }
            let r = if self.ptrish(p, &mut HashSet::new()) { "obj" } else if floats(t) { "x" } else if t == "unsigned char" { "flag" } else { "value" };
            names.insert(p.clone(), pick(r));
        }
        for v in self.locals.clone() {
            if uses.contains_key(&v) || defs.contains_key(&v) {
                let r = self.role(&v)?;
                names.insert(v, pick(r));
            }
        }
        let mut cnt: HashMap<&str, usize> = HashMap::new();
        let mut lnames = HashMap::new();
        for (i, s) in self.stmts.iter().enumerate() {
            if s.kind == "label" {
                let l = s.txt.clone().unwrap();
                let back = self.stmts.iter().enumerate().any(|(j, t)| matches!(t.kind, "goto" | "ifgoto") && t.lab.as_deref() == Some(&l) && j > i);
                let base = if back { "again" } else { "done" };
                let c = cnt.entry(base).or_insert(0);
                *c += 1;
                lnames.insert(l, if *c == 1 { base.to_string() } else { format!("{}{}", base, c) });
            }
        }
        self.lnames = lnames;
        self.snames = self.structs.keys().enumerate()
            .map(|(k, s)| (s.clone(), if k == 0 { "VObject".to_string() } else { format!("VObject{}", k + 1) })).collect();
        let (globs, snames) = (&self.globs, &self.snames);
        let mut f = |n: E| match n {
            Id(ref x) if names.contains_key(x) => Id(names[x].clone()),
            Id(ref x) if x.starts_with("g_") && globs.contains_key(x) => Id(format!("DAT_{}", &x[2..])),
            Cast(ref t, ref e) if snames.contains_key(t.trim_end_matches('*')) => {
                let b = t.trim_end_matches('*');
                Cast(format!("{}{}", snames[b], &t[b.len()..]), e.clone())
            }
            Mem(a, o, ref m) if rx!(r"^s\d+$").is_match(m) => {
                let k: i64 = m[1..].parse().unwrap_or(0);
                Mem(a, o, format!("Unk_{:02X}", k))
            }
            n => n,
        };
        for s in self.stmts.iter_mut() {
            if let Some(e) = s.e.take() {
                s.e = Some(remap(&e, &mut f));
            }
        }
        let mut nv = IndexMap::new();
        for (v, t) in &self.vars {
            nv.insert(names.get(v).cloned().unwrap_or(v.clone()), t.clone());
        }
        self.vars = nv;
        self.params = self.params.iter().map(|(t, p)| (t.clone(), names.get(p).cloned().unwrap_or(p.clone()))).collect();
        self.locals = self.locals.iter().filter_map(|v| names.get(v).cloned()).collect();
        Ok(())
    }

    // ------------------------------------------------------------------------------------- globals

    fn type_globals(&mut self) {
        let mut uses: IndexMap<String, BTreeSet<String>> = IndexMap::new();
        let mut loads: HashMap<String, usize> = HashMap::new();
        let exprs: Vec<&E> = self.stmts.iter().filter(|s| has_expr(s.kind)).filter_map(|s| s.e.as_ref()).collect();
        for e in &exprs {
            for n in walk(e) {
                if let Some((g, t)) = deref_cast_id(n) {
                    if g.starts_with("DAT_") {
                        uses.entry(g.to_string()).or_default().insert(t[..t.len().saturating_sub(1)].to_string());
                    }
                }
            }
            for n in walk(e) {
                if let Id(x) = n {
                    if x.starts_with("DAT_") {
                        uses.entry(x.clone()).or_default().insert("@".into());
                    }
                }
            }
        }
        for e in &exprs {
            for n in walk(e) {
                if let Some((g, _)) = deref_cast_id(n) {
                    *loads.entry(g.to_string()).or_default() += 1;
                }
            }
        }
        let mut keep = HashSet::new();
        for l in self.head.iter().filter(|l| !l.starts_with("extern")) {
            for m in rx!(r"\b(?:g|DAT)_([0-9a-f]+)\b").captures_iter(l) {
                keep.insert(format!("DAT_{}", &m[1]));
            }
        }
        let mut typed = HashMap::new();
        for (g, ts) in &uses {
            if keep.contains(g) {
                continue;
            }
            let tys: Vec<&String> = ts.iter().filter(|t| *t != "@").collect();
            let refs = exprs.iter().map(|e| walk(e).iter().filter(|n| n.is_id(g)).count()).sum::<usize>();
            if tys.len() == 1 && refs == loads.get(g).copied().unwrap_or(0) {
                typed.insert(g.clone(), tys[0].clone());
            }
        }
        let mut f = |n: E| match &n {
            Un(o, x) if o == "*" => match &**x {
                Cast(_, y) if y.id_name().map_or(false, |g| typed.contains_key(g)) => (**y).clone(),
                _ => n,
            },
            _ => n,
        };
        for s in self.stmts.iter_mut() {
            if let Some(e) = s.e.take() {
                s.e = Some(remap(&e, &mut f));
            }
        }
        for (g, t) in &typed {
            self.vars.insert(g.clone(), t.clone());
        }
        self.typed = Some(typed);
    }

    // ------------------------------------------------------------------------------------- output

    fn declinit(&mut self) {
        let mut initd = HashSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        if self.stmts.iter().any(|s| matches!(s.kind, "label" | "goto" | "ifgoto")) {
            self.initd = Some(initd);
            return;
        }
        for s in self.stmts.iter_mut() {
            if let (true, 4, Some(Bin(op, l, r))) = (s.kind == "expr", s.ind, &s.e) {
                if op == "=" {
                    if let Some(v) = l.id_name() {
                        if self.locals.iter().any(|x| x == v) && !seen.contains(v) && !initd.contains(v) && !ids(r).iter().any(|x| x == v) {
                            initd.insert(v.to_string());
                            s.decl = true;
                        }
                    }
                }
            }
            if let Some(e) = s.e.as_ref().filter(|_| has_expr(s.kind)) {
                seen.extend(ids(e));
            }
        }
        self.initd = Some(initd);
    }

    pub fn text(&self) -> TR<String> {
        let mut out: Vec<String> = vec![];
        let fl = self.frame_layout.as_ref().filter(|l| !l.is_empty());
        for l in &self.head {
            if let (Some(fc), Some(fl)) = (&self.frame_class, fl) {
                if l.starts_with(&format!("struct {} {{ __int64 q[", fc)) {
                    out.push("struct Locals {".into());
                    for (t, nm) in fl {
                        out.push(format!("    {} {};", t, nm));
                    }
                    out.push(format!("    {}", self.frame_dtor.replace(&format!("~{}()", fc), "~Locals()")));
                    out.push("};".into());
                    continue;
                }
            }
            if let Some(m) = rx!(r#"^extern (?:"C" )?(__declspec\(thread\) )?unsigned char (g_[0-9a-f]+)\[\];$"#).captures(l) {
                let g = format!("DAT_{}", &m[2][2..]);
                let t = self.typed.as_ref().and_then(|t| t.get(&g));
                out.push(format!("extern {}{}{} {}{};", if l.starts_with("extern \"C\"") { "\"C\" " } else { "" },
                                 m.get(1).map_or("", |x| x.as_str()), t.map_or("unsigned char", |s| s.as_str()), g,
                                 if t.is_some() { "" } else { "[]" }));
                continue;
            }
            if let Some(m) = rx!(r"^struct (\w+) \{$").captures(l) {
                out.push(format!("struct {} {{", self.snames.get(&m[1]).map_or(&m[1], |s| s.as_str())));
                continue;
            }
            if let Some(m) = rx!(r"^(\s+virtual .+? )s(\d+)(\(.*\);)$").captures(l) {
                out.push(format!("{}Unk_{:02X}{}", &m[1], m[2].parse::<i64>().unwrap_or(0), &m[3]));
                continue;
            }
            out.push(l.clone());
        }
        if !self.fptrs.is_empty() {
            let inc = |l: &str| l.starts_with("#include") || l.starts_with("};");
            let mut k = if out.iter().any(|l| inc(l)) {
                (0..=out.len()).filter(|&i| i == 0 || inc(&out[i - 1])).max().unwrap()
            } else {
                0
            };
            for (n, (r, a)) in &self.fptrs {
                out.insert(k, format!("typedef {} (*{})({});", r, n, a));
                k += 1;
            }
        }
        let ps = self.params.iter().map(|(t, p)| format!("{} {}", t, p)).collect::<Vec<_>>().join(", ");
        out.push(format!("{} {}({})", self.ret, self.name, if ps.is_empty() { "void" } else { &ps }));
        out.push("{".into());
        let empty = HashSet::new();
        let initd = self.initd.as_ref().unwrap_or(&empty);
        let mut used = HashSet::new();
        for s in &self.stmts {
            if let Some(e) = s.e.as_ref().filter(|_| has_expr(s.kind)) {
                used.extend(ids(e));
            }
        }
        if self.frame_class.is_some() && !self.frame_at {
            out.push("    Locals locals;".into());
        }
        if let (Some(fl), None) = (fl, &self.frame_class) {
            out.push("    struct Locals {".into());
            for (t, nm) in fl {
                out.push(format!("        {} {};", t, nm));
            }
            out.push("    } locals;".into());
        }
        for a in &self.arrays {
            out.push(format!("    {}", a));
        }
        for v in &self.locals {
            if used.contains(v) && !initd.contains(v) {
                out.push(format!("    {} {};", self.var(v)?, v));
            }
        }
        let lname = |l: &Option<String>| { let l = l.clone().unwrap_or_default(); self.lnames.get(&l).cloned().unwrap_or(l) };
        for s in &self.stmts {
            let pad = " ".repeat(s.ind);
            let e = || show(s.e.as_ref().unwrap(), 0);
            out.push(match s.kind {
                "if" => format!("{}if ({}) {{", pad, e()),
                "elif" => format!("{}}} else if ({}) {{", pad, e()),
                "while" => format!("{}while ({}) {{", pad, e()),
                "dowhile" => format!("{}}} while ({});", pad, e()),
                "switch" => format!("{}switch ({}) {{", pad, e()),
                "return" => format!("{}return {};", pad, e()),
                "else" => format!("{}}} else {{", pad),
                "close" => format!("{}}}", pad),
                "do" => format!("{}do {{", pad),
                "block" => format!("{}{{", pad),
                "framedecl" => format!("{}Locals locals;", pad),
                "ret0" => format!("{}return;", pad),
                "break" | "continue" => format!("{}{};", pad, s.kind),
                "case" => format!("{}{}:", pad, s.txt.as_deref().unwrap_or("")),
                "label" => format!("{}{}:", pad, lname(&s.txt)),
                "goto" => format!("{}goto {};", pad, lname(&s.lab)),
                "ifgoto" => format!("{}if ({}) goto {};", pad, e(), lname(&s.lab)),
                _ => {
                    if s.decl {
                        let v = match s.e.as_ref() { Some(Bin(_, l, _)) => l.id_name().unwrap_or("").to_string(), _ => String::new() };
                        format!("{}{} {};", pad, self.var(&v)?, e())
                    } else {
                        format!("{}{};", pad, e())
                    }
                }
            });
        }
        if self.ret == "void" && out.last().map(|s| s.as_str()) == Some("    return;") && !out[out.len() - 2].trim_end().ends_with(':') {
            out.pop();
        }
        out.push("}".into());
        for i in 0..out.len() - 1 {
            let t = out[i].trim().to_string();
            if rx!(r"^\s+\w+:$").is_match(&out[i]) && !t.starts_with("case") && !t.starts_with("default") && out[i + 1].trim().starts_with('}') {
                out[i].push(';');
            }
        }
        let t = out.join("\n") + "\n";
        Ok(rx!(r"\n{3,}").replace_all(&t, "\n\n").into_owned())
    }
}

/// *(T*)NAME -> (NAME, T*)
fn deref_cast_id(n: &E) -> Option<(&str, &str)> {
    if let Un(o, x) = n {
        if let Cast(t, y) = &**x {
            if o == "*" {
                return y.id_name().map(|g| (g, t.as_str()));
            }
        }
    }
    None
}

fn nonvolatile(a: E) -> E {
    match a {
        Cast(t, x) if t.contains("volatile") => Cast(t.replace("volatile", "").replace("  ", " ").replace(" *", "*").trim().to_string(), x),
        a => a,
    }
}

// ------------------------------------------------------------------------------------------- driver

/// a value of a rung dict: an int, or a set of variable names (copy_allow / inline_allow / block)
#[derive(Clone, Debug, PartialEq)]
pub enum TV {
    Int(i64),
    Set(BTreeSet<String>),
}

/// a rung of the ladder (Python: a dict, insertion-ordered), plus the reverse / greedy searches' keys
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TOpts {
    pub keys: Vec<(String, TV)>,
}

impl TOpts {
    pub fn get(&self, k: &str) -> Option<i64> {
        self.keys.iter().find(|x| x.0 == k).and_then(|x| if let TV::Int(v) = x.1 { Some(v) } else { None })
    }
    pub fn set_of(&self, k: &str) -> Option<&BTreeSet<String>> {
        self.keys.iter().find(|x| x.0 == k).and_then(|x| if let TV::Set(v) = &x.1 { Some(v) } else { None })
    }
    pub fn on(&self, k: &str) -> bool {
        self.get(k).unwrap_or(0) != 0
    }
    /// dict(o, k=v)
    pub fn with(&self, k: &str, v: TV) -> TOpts {
        let mut o = self.clone();
        match o.keys.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 = v,
            None => o.keys.push((k.into(), v)),
        }
        o
    }
    /// Python repr of the dict (sets as sorted lists: only the ladder's int rungs are ever printed with repr)
    pub fn repr(&self) -> String {
        format!("{{{}}}", self.keys.iter().map(|(k, v)| format!("'{}': {}", k, match v {
            TV::Int(i) => i.to_string(),
            TV::Set(s) => format!("[{}]", s.iter().map(|x| pystr(x)).collect::<Vec<_>>().join(", ")),
        })).collect::<Vec<_>>().join(", "))
    }
    /// json.dumps of the dict (sets as sorted lists)
    pub fn json(&self) -> String {
        format!("{{{}}}", self.keys.iter().map(|(k, v)| format!("{}: {}", crate::opts::jstr(k), match v {
            TV::Int(i) => i.to_string(),
            TV::Set(s) => format!("[{}]", s.iter().map(|x| crate::opts::jstr(x)).collect::<Vec<_>>().join(", ")),
        })).collect::<Vec<_>>().join(", "))
    }
}

pub fn ladder() -> Vec<TOpts> {
    let r = |v: &[(&str, i64)]| TOpts { keys: v.iter().map(|(k, x)| (k.to_string(), TV::Int(*x))).collect() };
    vec![
        r(&[("copy", 1), ("inline", 1), ("decl", 1), ("typed", 1), ("comp", 1)]),
        r(&[("copy", 1), ("inline", 1), ("decl", 1), ("typed", 1), ("comp", 1), ("callloads", 0)]),
        r(&[("copy", 1), ("inline", 1), ("decl", 1), ("typed", 1)]),
        r(&[("copy", 1), ("inline", 1), ("decl", 0), ("typed", 1)]),
        r(&[("copy", 1), ("inline", 1), ("decl", 1), ("typed", 0)]),
        r(&[("copy", 1), ("inline", 0), ("decl", 1), ("typed", 0)]),
        r(&[("copy", 0), ("inline", 0), ("decl", 0), ("typed", 0)]),
    ]
}

const TAIL_TRY: [&str; 3] = ["    } catch (...) {", "        throw;", "    }"];
const TAIL_SWALLOW: [&str; 2] = ["    } catch (...) {", "    }"];

fn tail_of(mode: &str) -> &'static [&'static str] {
    if mode == "try" { &TAIL_TRY } else { &TAIL_SWALLOW }
}

fn eh_unwrap(text: &str) -> TR<(String, Option<&'static str>)> {
    let l: Vec<&str> = text.split('\n').collect();
    let Some(i) = l.iter().position(|x| *x == "    try {") else { return Ok((text.to_string(), None)) };
    for mode in ["try", "swallow"] {
        let tail = tail_of(mode);
        for j in i + 1..l.len() {
            if l.len() >= j + tail.len() && l[j..j + tail.len()] == *tail {
                let mut rest = &l[j + tail.len()..];
                if rest.first() == Some(&"    return 0;") {
                    rest = &rest[1..];
                }
                if rest.first() != Some(&"}") {
                    break;
                }
                let inner: Vec<&str> = l[i + 1..j].iter().map(|x| x.strip_prefix("    ").unwrap_or(x)).collect();
                let all: Vec<&str> = l[..i].iter().chain(inner.iter()).chain(rest.iter()).cloned().collect();
                return Ok((all.join("\n"), Some(mode)));
            }
        }
    }
    ve("try block")
}

fn eh_rewrap(text: &str, mode: &str) -> TR<String> {
    let l: Vec<&str> = text.split('\n').collect();
    let Some(k0) = l.iter().position(|x| *x == "{") else { return ve("'{' is not in list") };
    let mut k = k0 + 1;
    let void = l[if k0 == 0 { l.len() - 1 } else { k0 - 1 }].starts_with("void ");     // Python's L[k - 2], -1 included
    while k < l.len() {
        if l[k].starts_with("    struct ") && l[k].ends_with('{') {
            while !rx!(r"^    \} \w+;$").is_match(l.get(k).ok_or_else(ie)?) {
                k += 1;
            }
            k += 1;
        } else if rx!(r"^    [\w ]+\*? \w+(\[\d+\])?;$").is_match(l[k]) {
            k += 1;
        } else {
            break;
        }
    }
    let Some(end) = l.iter().rposition(|x| *x == "}") else { return ve("max() arg is an empty sequence") };
    let mut out: Vec<String> = l[..k.min(l.len())].iter().map(|s| s.to_string()).collect();
    out.push("    try {".into());
    if k < end {
        out.extend(l[k..end].iter().map(|x| if x.trim().is_empty() { x.to_string() } else { format!("    {}", x) }));
    }
    out.extend(tail_of(mode).iter().map(|s| s.to_string()));
    if mode == "swallow" && !void {
        out.push("    return 0;".into());
    }
    out.extend(l[end..].iter().map(|s| s.to_string()));
    Ok(out.join("\n"))
}

pub fn tidy_one(text: &str, o: &TOpts, applied: Option<&mut BTreeSet<String>>) -> TR<String> {
    let (plain, mode) = eh_unwrap(text)?;
    let t = tidy_one_plain(&plain, o, applied)?;
    match mode {
        Some(m) => eh_rewrap(&t, m),
        None => Ok(t),
    }
}

fn prep(text: &str, o: &TOpts) -> TR<Unit> {
    let mut u = Unit::new(text)?;
    u.block = o.set_of("block").cloned().unwrap_or_default();
    u.strip_all()?;
    u.do_frame()?;
    u.strip_all()?;
    Ok(u)
}

/// _tidy_one
pub fn tidy_one_plain(text: &str, o: &TOpts, applied: Option<&mut BTreeSet<String>>) -> TR<String> {
    COMPOUND.with(|c| c.set(o.on("comp")));
    CALLLOADS.with(|c| c.set(o.get("callloads").unwrap_or(1) != 0));
    let mut u = prep(text, o)?;
    if o.on("copy") {
        let mut done = BTreeSet::new();
        u.copyprop(o.set_of("copy_allow"), if o.set_of("copy_allow").is_some() { Some(&mut done) } else { None })?;
        u.strip_all()?;
    }
    if o.on("inline") {
        u.inline(o.set_of("inline_allow"))?;
        u.strip_all()?;
    }
    u.dead();
    u.rename()?;
    if o.on("typed") {
        u.type_globals();
        u.strip_all()?;
    }
    if o.on("decl") {
        u.declinit();
    }
    if let Some(a) = applied {
        a.extend(u.applied.iter().cloned());
    }
    u.text()
}

/// candidates: the moves (('inline'|'copy', var)) that o leaves out but could still make
pub fn candidates(text: &str, o: &TOpts) -> TR<Vec<(String, String)>> {
    let mut u = prep(text, o)?;
    if o.on("copy") {
        let mut done = BTreeSet::new();
        u.copyprop(o.set_of("copy_allow"), Some(&mut done))?;
        u.strip_all()?;
    }
    let empty = BTreeSet::new();
    u.inline(Some(o.set_of("inline_allow").unwrap_or(&empty)))?;
    Ok(u.cands.into_iter().collect())
}

fn caught(e: &TErr) -> bool {
    matches!(e.kind, "ValueError" | "KeyError" | "IndexError" | "AssertionError" | "StopIteration")
}

fn tidy_helpers(text: &str) -> TR<String> {
    let re = rx!(r"(?ms)^inline (?P<ret>[\w ]+?) (?P<name>ehdtor_(?P<va>[0-9a-f]+))\((?P<args>[^)]*)\)\n\{\n.*?^\}\n");
    let externs: Vec<&str> = text.split('\n').filter(|l| l.starts_with("extern ")).collect();
    let mut out = String::new();
    let mut last = 0;
    for m in re.captures_iter(text) {
        let g = m.get(0).unwrap();
        out.push_str(&text[last..g.start()]);
        last = g.end();
        let (name, va) = (&m["name"], &m["va"]);
        let unit = format!("{}\n\n{}", externs.join("\n"), g.as_str().replacen("inline ", "", 1).replacen(name, &format!("FUN_{}", va), 1));
        let o = TOpts { keys: ["copy", "inline", "decl", "typed"].iter().zip([1, 1, 1, 0]).map(|(k, v)| (k.to_string(), TV::Int(v))).collect() };
        let t = match tidy_one_plain(&unit, &o, None) {
            Ok(t) => t,
            Err(e) if caught(&e) => unit.clone(),
            Err(e) => return Err(e),
        };
        let f = format!("FUN_{}(", va);
        let Some(i) = t.find(&f) else { return ve("substring not found") };
        let Some(i) = t[..i].rfind('\n') else { return ve("substring not found") };
        let body = t[i + 1..].replacen(&f, &format!("{}(", name), 1);
        out.push_str("inline ");
        out.push_str(&rx!(r"\bg_([0-9a-f]+)\b").replace_all(&body, "DAT_$1"));
    }
    out.push_str(&text[last..]);
    Ok(out)
}

/// tidy: [(rung, text)] most rewritten first, each text once
pub fn tidy(text: &str) -> TR<Vec<(TOpts, String)>> {
    let text = if rx!(r"(?ms)^inline (?P<ret>[\w ]+?) (?P<name>ehdtor_(?P<va>[0-9a-f]+))\((?P<args>[^)]*)\)\n\{\n.*?^\}\n").is_match(text) {
        tidy_helpers(text)?
    } else {
        text.to_string()
    };
    let (mut out, mut seen): (Vec<(TOpts, String)>, HashSet<String>) = (vec![], HashSet::new());
    let mut err = None;
    for o in ladder() {
        match tidy_one(&text, &o, None) {
            Ok(t) => {
                if seen.insert(t.clone()) {
                    out.push((o, t));
                }
            }
            Err(e) if caught(&e) => err = Some(e),
            Err(e) => return Err(e),
        }
    }
    if out.is_empty() {
        return ve(err.map(|e| e.msg).unwrap_or_default());
    }
    Ok(out)
}

/// `c2scope tidy64 FILE`: the most rewritten text (`_all FILE`: every candidate as `=== rung` + text, the parity
/// driver; Python has no CLI for it)
pub fn run(mut argv: Vec<String>) -> i32 {
    let all = argv.first().map_or(false, |a| a == "_all");
    if all {
        argv.remove(0);
    }
    let Some(p) = argv.first() else {
        return crate::regfix::tb("IndexError: list index out of range");
    };
    let text = match crate::regfix::read_text(p) {
        Ok(t) => t,
        Err(e) => return crate::regfix::tb(&e),
    };
    match tidy(&text) {
        Ok(c) if all => {
            for (o, t) in c {
                print!("=== {}
{}", o.repr(), t);
            }
            0
        }
        Ok(c) => {
            print!("{}", c[0].1);
            0
        }
        Err(e) if e.msg.is_empty() => crate::regfix::tb(e.kind),
        Err(e) => crate::regfix::tb(&format!("{}: {}", e.kind, e.msg)),
    }
}
