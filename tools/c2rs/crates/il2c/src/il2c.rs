//! tools/il2c.py: C++ from c2's IL at Lower's entry, one statement per tuple (docs/c2/il2c.md).
//!
//! The Emitter is also il2c_lift's LiftEmitter: `lift` set, the methods LiftEmitter overrides (name_of, var,
//! lvalue, rvalue, stmt, call, body) go to crate::lift, which calls the `base_*` ones here for `super()`.

use crate::{head, py_repr, py_split, py_strip, re};
use lift2il::py::{catch, raise, unsup};
use lift2il::PyErr;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use trace::pyjson::{self, J};

pub const DOC: &str = "C++ from c2's IL at Lower's entry: one statement per tuple, so that compiling it gives that IL back (optimised IL is
close to a fixed point of the optimiser) and with it, ideally, the same code.  Doc: docs/c2/il2c.md.

usage: il2c.py emit <src> --func F [-o OUT.cpp] [-- <cl args>]
         one traced compile: the function's IL at Lower's entry, written as C++; the unit with the function's body
         replaced goes to OUT.cpp (default: printed)
       il2c.py test --rows ROWS.jsonl [--limit N] [--jobs 8] [--out DIR] [--start K] [--step S]
         the round trip on functions whose source is known (rows: id, src, func, c2, flags): emit, compile the
         emitted unit, compare the function's code with the original source's (tsweep's bdiff: 0 = the same
         instruction stream up to relocations); per row `ok bdiff N`, `cl-error`, or `unsupported: <construct>`

The body keeps the original signature; every IL temporary and compiler symbol is a local declared at the top with
the type of its IL type code; a variable keeps its source name. Memory operands are `*(T*)((char*)base + idx*S + D)`,
compares and branches `if (a < b) goto L;`, calls by their undecorated names (llvm-undname) with each argument cast
to the parameter's type, member calls qualified (`((C*)p)->C::m(..)`: a direct call, as in the IL).
Not yet written (the function is reported `unsupported`): indirect calls, intrinsics, struct copies, EH state,
address-taken locals of unknown type, string literals, x87 parity branches.
";

pub fn ctype(t: &str) -> Option<&'static str> {
    Some(match t {
        "1001" => "signed char", "1002" => "short", "1004" => "int", "1008" => "__int64", "2001" => "unsigned char",
        "2002" => "unsigned short", "2004" => "unsigned int", "2008" => "unsigned __int64", "4004" => "float",
        "4008" => "double", "5004" => "float", "5008" => "double", "e004" => "float", "e008" => "double",
        _ => return None,
    })
}
fn ct(t: Option<&str>) -> &'static str {
    t.and_then(ctype).unwrap_or("int")
}

pub fn binop(op: &str) -> Option<&'static str> {
    Some(match op {
        "add" | "OPADD" => "+", "sub" | "OPSUB" => "-", "and" | "OPAND" => "&", "or" | "OPOR" => "|", "xor" | "OPXOR" => "^",
        "imul" | "OPMUL" => "*", "shl" | "OPSHL" => "<<", "shr" | "sar" | "OPSHR" => ">>", "OPDIV" => "/", "OPMOD" => "%",
        _ => return None,
    })
}
pub fn unop(op: &str) -> Option<&'static str> {
    Some(match op { "neg" | "OPNEG" => "-", "not" | "OPNOT" => "~", _ => return None })
}
pub fn cc_op(cc: &str) -> Option<&'static str> {
    Some(match cc {
        "e" => "==", "ne" => "!=", "l" | "b" => "<", "le" | "be" => "<=", "g" | "a" => ">", "ge" | "ae" => ">=",
        _ => return None,
    })
}
pub fn neg_cc(cc: &str) -> &'static str {
    match cc {
        "e" => "ne", "ne" => "e", "l" => "ge", "ge" => "l", "le" => "g", "g" => "le", "b" => "ae", "ae" => "b", "be" => "a",
        _ => "be",
    }
}
const UNSIGNED_CC: [&str; 4] = ["b", "be", "a", "ae"];

// ------------------------------------------------------------------------------------------------- undecorated names

/// UNDNAME: Homebrew's llvm-undname, else one on PATH (shutil.which).
pub fn undname_exe() -> Option<String> {
    static U: OnceLock<Option<String>> = OnceLock::new();
    U.get_or_init(|| {
        let brew = "/opt/homebrew/opt/llvm/bin/llvm-undname";
        if std::path::Path::new(brew).exists() {
            return Some(brew.to_string());
        }
        which("llvm-undname").filter(|p| std::path::Path::new(p).exists())
    }).clone()
}

/// shutil.which (Windows: the current directory first, PATHEXT).
fn which(cmd: &str) -> Option<String> {
    let path = std::env::var("PATH").unwrap_or_default();
    let mut dirs: Vec<String> = vec![];
    if cfg!(windows) {
        dirs.push(".".into());
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    dirs.extend(path.split(sep).filter(|d| !d.is_empty()).map(String::from));
    let exts: Vec<String> = if cfg!(windows) {
        let pe = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WS;.MSC".into());
        let e: Vec<String> = pe.split(';').filter(|x| !x.is_empty()).map(String::from).collect();
        if e.iter().any(|x| cmd.to_lowercase().ends_with(&x.to_lowercase())) { vec![String::new()] } else { e }
    } else {
        vec![String::new()]
    };
    for d in dirs {
        for e in &exts {
            let p = std::path::Path::new(&d).join(format!("{}{}", cmd, e));
            if p.is_file() {
                return Some(p.display().to_string());
            }
        }
    }
    None
}

static UND: Mutex<Option<HashMap<String, Option<String>>>> = Mutex::new(None);

/// undname(names): {decorated: undecorated} by llvm-undname, cached.
pub fn undname(names: &[&str]) -> Vec<Option<String>> {
    let todo: Vec<String> = {
        let g = UND.lock().unwrap();
        names.iter().filter(|n| !g.as_ref().is_some_and(|m| m.contains_key(**n))).map(|n| n.to_string()).collect()
    };
    if !todo.is_empty() {
        let Some(exe) = undname_exe() else { unsup("llvm-undname not found (brew install llvm)") };
        let out = std::process::Command::new(&exe).args(&todo).output().map(|o| trace::driver::read_cp1252(&o.stdout)).unwrap_or_default();
        let out: Vec<&str> = trace::driver::py_splitlines(&out);
        let mut g = UND.lock().unwrap();
        let m = g.get_or_insert_with(HashMap::new);
        let mut i = 0;
        while i + 1 < out.len() {
            let k = py_strip(out[i]);
            if todo.iter().any(|t| t == k) {
                m.insert(k.to_string(), Some(py_strip(out[i + 1]).to_string()));
            }
            i += 2;
        }
        for n in &todo {
            m.entry(n.clone()).or_insert(None);
        }
    }
    let g = UND.lock().unwrap();
    names.iter().map(|n| g.as_ref().and_then(|m| m.get(*n).cloned()).flatten()).collect()
}
pub fn und1(n: &str) -> Option<String> {
    undname(&[n]).pop().flatten()
}

pub fn split_top(s: &str, sep: char) -> Vec<String> {
    let (mut out, mut d, mut cur) = (vec![], 0i64, String::new());
    for ch in s.chars() {
        d += "<([".contains(ch) as i64;
        d -= ">)]".contains(ch) as i64;
        if ch == sep && d == 0 {
            out.push(py_strip(&cur).to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !py_strip(&cur).is_empty() {
        out.push(py_strip(&cur).to_string());
    }
    out
}

#[derive(Clone, Debug)]
pub struct Func {
    pub kind: &'static str,
    pub name: String,
    pub cls: Option<String>,
    pub params: Vec<String>,
    pub ret: String,
    pub conv: String,
    pub stat: bool,
}

/// parse_func: an undecorated function's kind, qualified name, class, parameter types, return type.
pub fn parse_func(u: Option<&str>) -> Option<Func> {
    let m = re!(r"^(?:(public|private|protected): )?(?:(static|virtual) )?(.*?)\s*\b(__cdecl|__thiscall|__stdcall|__fastcall)\s+(.+?)\((.*)\)(\s*const)?$")
        .captures(u.unwrap_or(""))?;
    let stat = m.get(2).map(|x| x.as_str());
    let (ret, conv, name, params) = (&m[3], &m[4], &m[5], &m[6]);
    let ps = if ["", "void"].contains(&py_strip(params)) { vec![] } else { split_top(params, ',') };
    let cls = name.rsplit_once("::").map(|x| x.0.to_string());
    let kind = if conv == "__thiscall" && stat != Some("static") { "member" } else { "free" };
    Some(Func { kind, name: name.to_string(), cls, params: ps, ret: py_strip(ret).to_string(), conv: conv.to_string(), stat: stat == Some("static") })
}

/// parse_data: (type, qualified name) of an undecorated variable.
pub fn parse_data(u: Option<&str>) -> (Option<String>, Option<String>) {
    match re!(r"^(?:(?:public|private|protected): )?(?:static )?(.*?)\s*\b([\w:<>~]+)$").captures(u.unwrap_or("")) {
        Some(m) => (Some(m[1].to_string()), Some(m[2].to_string())),
        None => (None, None),
    }
}

// --------------------------------------------------------------------------------------------------- the IL lines

pub fn split_ops(side: &str) -> Vec<String> {
    let (mut out, mut d, mut cur) = (vec![], 0i64, String::new());
    for ch in side.chars() {
        d += (ch == '[') as i64;
        d -= (ch == ']') as i64;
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

pub fn x64() -> bool {
    static X: OnceLock<bool> = OnceLock::new();
    *X.get_or_init(|| c2core::Build::select(None).get("arch").and_then(|v| v.as_str()) == Some("x64"))
}

/// A line's notes (`k=v`), in Python dict order.
#[derive(Clone, Debug, Default)]
pub struct Notes(pub Vec<(String, String)>);
impl Notes {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(a, _)| a == k).map(|(_, b)| b.as_str())
    }
    pub fn gs(&self, k: &str) -> &str {
        self.get(k).unwrap_or("")
    }
    /// `notes[k]` (KeyError)
    pub fn idx(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| raise("KeyError", py_repr(k)))
    }
    pub fn set(&mut self, k: &str, v: &str) {
        match self.0.iter_mut().find(|(a, _)| a == k) {
            Some(x) => x.1 = v.to_string(),
            None => self.0.push((k.to_string(), v.to_string())),
        }
    }
    pub fn setdefault(&mut self, k: &str, v: &str) {
        if self.get(k).is_none() {
            self.0.push((k.to_string(), v.to_string()));
        }
    }
}

#[derive(Clone, Debug)]
pub struct Line {
    pub op: String,
    pub line: i64,
    pub dsts: Vec<String>,
    pub srcs: Vec<String>,
    pub notes: Notes,
    pub text: String,
}

fn py_isdigit(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

/// parse_line: an `I` dump line; the address operands repeated after memory operands left out.
pub fn parse_line(l: &str) -> Line {
    let f = py_split(l, Some(5));
    let fi = |i: usize| -> &String { f.get(i).unwrap_or_else(|| raise("IndexError", "list index out of range")) };
    let op = fi(2).clone();
    let ln = if py_isdigit(fi(3).trim_start_matches('-')) {
        crate::argp::py_int(fi(3), false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", py_repr(fi(3)))))
    } else {
        0
    };
    let rest = if f.len() > 5 && f[5].contains('|') { f[5].split_once('|').unwrap().1.to_string() } else { String::new() };
    let (rest, nt) = match rest.split_once(" ; ") { Some((a, b)) => (a.to_string(), b.to_string()), None => (rest, String::new()) };
    let (d, s) = match rest.split_once("<-") { Some((a, b)) => (a.to_string(), b.to_string()), None => (rest.clone(), String::new()) };
    let mut notes = Notes::default();
    for c in re!(r"(?:^| )(\w+)=(\S+)").captures_iter(&nt) {
        notes.set(&c[1], &c[2]);
    }
    let dsts = split_ops(py_strip(&d));
    let mut srcs = split_ops(py_strip(&s));
    if x64() {
        for (i, t) in srcs.iter().enumerate() {
            if let Some(m) = re!(r"^(s\d+):").captures(t) {
                if let Some(v) = notes.get(&format!("s{}", i)).map(String::from) {
                    notes.setdefault(&m[1], &v);
                }
            }
        }
    }
    let mut inner: HashMap<String, i64> = HashMap::new();
    for t in dsts.iter().chain(srcs.iter()) {
        if t.starts_with('[') {
            for c in re!(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+").captures_iter(t.split(']').next().unwrap()) {
                *inner.entry(c[1].to_string()).or_insert(0) += 1;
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
            if srcs.last().is_some_and(|x| !x.starts_with('[')) {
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
    Line { op, line: ln, dsts, srcs, notes, text: l.to_string() }
}

pub fn strip_reg(t: &str) -> &str {
    if re!(r"^(e?[a-d]x|e?[sd]i|e?bp|[a-d][lh]|GF\d|ST\(\d\)|xmm\d)=").is_match(t) {
        t.split_once('=').unwrap().1
    } else {
        t
    }
}

/// `t.rsplit(":", 1)[0]`
pub fn base(t: &str) -> &str {
    t.rsplit_once(':').map_or(t, |x| x.0)
}

pub fn is_pas(t: &str) -> bool {
    re!(r"^pas\d+").is_match(t)
}

// -------------------------------------------------------------------------------------------------------- emitter

/// What stmt() gives: None, a statement text, or one of the tuples.
#[derive(Clone, Debug, PartialEq)]
pub enum St {
    None,
    Text(String),
    /// ("stmt", text)
    Stmt(String),
    /// ("br", cond, neg, label)
    Br(String, String, String),
    /// ("goto", label) (a missing label is Python's None: "None")
    Goto(String),
    /// il2c_lift's ("switch", text, labels)
    Switch(String, Vec<String>),
}

/// An item of structure(): `stmt` text, `label` L, `br` cond neg L, `goto` L.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Stmt(String),
    Label(String),
    Br(String, String, String),
    Goto(String),
}
impl Item {
    fn jump(&self) -> Option<&str> {
        match self {
            Item::Br(_, _, l) | Item::Goto(l) => Some(l),
            _ => None,
        }
    }
}

/// An ordered map (Python dict / OrderedDict).
#[derive(Clone, Debug)]
pub struct OMap<V>(pub Vec<(String, V)>);
impl<V> Default for OMap<V> {
    fn default() -> Self {
        OMap(vec![])
    }
}
impl<V: Clone> OMap<V> {
    pub fn get(&self, k: &str) -> Option<&V> {
        self.0.iter().find(|(a, _)| a == k).map(|(_, v)| v)
    }
    pub fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
    pub fn set(&mut self, k: &str, v: V) {
        match self.0.iter_mut().find(|(a, _)| a == k) {
            Some(x) => x.1 = v,
            None => self.0.push((k.to_string(), v)),
        }
    }
    pub fn setdefault(&mut self, k: &str, v: V) -> V {
        if let Some(x) = self.get(k) {
            return x.clone();
        }
        self.0.push((k.to_string(), v.clone()));
        v
    }
    pub fn pop(&mut self, k: &str) -> Option<V> {
        let i = self.0.iter().position(|(a, _)| a == k)?;
        Some(self.0.remove(i).1)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub struct Emitter {
    pub il: Vec<Line>,
    pub raw: Vec<String>,
    pub params: Vec<String>,
    pub ret: String,
    pub is_member: bool,
    pub decl: OMap<String>,
    pub flags: OMap<(String, String, String, Line)>,
    pub args: OMap<String>,
    pub globals: OMap<String>,
    pub prelude: Vec<String>,
    pub loads: OMap<String>,
    pub argsrc: OMap<String>,
    /// il2c_lift's LiftEmitter
    pub lift: bool,
    pub lx: crate::lift::LiftX,
}

impl Emitter {
    pub fn new(il: &[String], params: Vec<String>, ret: &str, is_member: bool) -> Emitter {
        Emitter {
            il: il.iter().filter(|l| l.starts_with("I ")).map(|l| parse_line(l)).collect(),
            raw: il.to_vec(),
            params,
            ret: ret.to_string(),
            is_member,
            decl: OMap::default(),
            flags: OMap::default(),
            args: OMap::default(),
            globals: OMap::default(),
            prelude: vec![],
            loads: OMap::default(),
            argsrc: OMap::default(),
            lift: false,
            lx: Default::default(),
        }
    }

    fn param(&self, n: &str) -> bool {
        self.params.iter().any(|p| p == n)
    }

    // --- operands (the overridable ones dispatch to crate::lift for a LiftEmitter)
    pub fn name_of(&mut self, n: &str) -> String {
        if self.lift { crate::lift::name_of(self, n) } else { self.base_name_of(n) }
    }
    pub fn base_name_of(&mut self, n: &str) -> String {
        if n == "_this" {
            return "this".into();
        }
        if let Some(r) = n.strip_prefix('_') {
            if self.param(r) {
                return r.to_string();
            }
            return format!("v_{}", r);
        }
        n.to_string()
    }

    pub fn var(&mut self, n: &str, ty: &str) -> String {
        if self.lift { crate::lift::var(self, n, ty) } else { self.base_var(n, ty) }
    }
    pub fn base_var(&mut self, n: &str, ty: &str) -> String {
        if n.starts_with('?') || n.starts_with('@') {
            let u = und1(n);
            let (_t, q) = parse_data(u.as_deref());
            let Some(q) = q else { unsup(format!("global {}", n)) };
            if n.starts_with("??_C@") {
                unsup("string literal");
            }
            return format!("({})({})", ct(Some(ty)), q);
        }
        let nm = self.name_of(n);
        if nm == "this" || (n.starts_with('_') && self.param(&n[1..])) {
            return format!("({})({})", ct(Some(ty)), nm);
        }
        if let Some(c) = ctype(ty) {
            let d = self.decl.setdefault(&nm, c.to_string());
            if d != c {
                return format!("({})({})", c, nm);
            }
        }
        nm
    }

    pub fn lvalue(&mut self, tok: &str) -> String {
        if self.lift { crate::lift::lvalue(self, tok) } else { self.base_lvalue(tok) }
    }
    pub fn base_lvalue(&mut self, tok: &str) -> String {
        let tok = strip_reg(tok);
        if tok.starts_with('[') {
            return self.mem(tok, false);
        }
        let Some(m) = re!(r"^([^:]+):([0-9a-f]+)$").captures(tok) else { unsup(format!("operand {}", tok)) };
        let (n, ty) = (m[1].to_string(), m[2].to_string());
        let Some(c) = ctype(&ty) else { unsup(format!("type {}", ty)) };
        if n.starts_with('?') || n.starts_with('@') {
            let u = und1(&n);
            let (_t, q) = parse_data(u.as_deref());
            let Some(q) = q else { unsup(format!("global {}", n)) };
            return format!("*({}*)&({})", c, q);
        }
        let nm = self.name_of(&n);
        if nm == "this" {
            unsup("this assigned");
        }
        if n.starts_with('_') && self.param(&n[1..]) {
            return format!("*({}*)&({})", c, nm);
        }
        let d = self.decl.setdefault(&nm, c.to_string());
        if d == c { nm } else { format!("*({}*)&({})", c, nm) }
    }

    pub fn mem(&mut self, tok: &str, vol: bool) -> String {
        let tok = re!(r"\]@[0-9a-f]+:").replace_all(tok, "]:").to_string();
        let Some(m) = re!(r"^\[(.*)\]:([0-9a-f]+)$").captures(&tok) else { unsup(format!("memory {}", tok)) };
        let (inner, ty) = (m[1].to_string(), m[2].to_string());
        let Some(c) = ctype(&ty) else { unsup(format!("memory type {}", ty)) };
        let mut parts: Vec<String> = vec![];
        for term in split_plus(&inner) {
            let term = py_strip(&term).to_string();
            if term.is_empty() {
                continue;
            }
            if let Some(mm) = re!(r"^([^:*]+):([0-9a-f]+)(?:\*(\d+))?$").captures(&term) {
                let e = self.var(&mm[1], "1004");
                parts.push(match mm.get(3) { None => e, Some(s) => format!("({})*{}", e, s.as_str()) });
            } else if re!(r"^-?\d+$").is_match(&term) {
                if term != "0" && term != "-0" {
                    parts.push(term);
                }
            } else {
                unsup(format!("address term {}", term));
            }
        }
        let b = parts.first().cloned().unwrap_or_else(|| "0".into());
        let rest: String = parts.iter().skip(1).map(|p| match p.strip_prefix('-') { Some(r) => format!(" - {}", r), None => format!(" + {}", p) }).collect();
        format!("*({}{}*)((char*)({}){})", if vol { "volatile " } else { "" }, c, b, rest)
    }

    pub fn rvalue(&mut self, tok: &str, line: &Line, want: Option<&str>) -> String {
        if self.lift { crate::lift::rvalue(self, tok, line, want) } else { self.base_rvalue(tok, line, want) }
    }
    pub fn base_rvalue(&mut self, tok: &str, line: &Line, want: Option<&str>) -> String {
        let tok = strip_reg(tok);
        let want = want.filter(|w| !w.is_empty());
        if tok.starts_with('[') {
            let e = self.mem(tok, false);
            return match want.and_then(ctype) { Some(c) => format!("({}){}", c, e), None => e };
        }
        let Some(m) = re!(r"^(.+):([0-9a-f]+)$").captures(tok) else { unsup(format!("operand {}", tok)) };
        let (n, ty) = (m[1].to_string(), m[2].to_string());
        if let Some(a) = self.args.get(&n) {
            return a.clone();
        }
        if n == "fconst" {
            let fre = re!(r"^-?[\d.]+(e[-+]?\d+)?");
            let Some(v) = line.notes.0.iter().map(|(_, v)| v).find(|v| fre.is_match(v)) else { unsup("float constant") };
            let v = fre.find(v).unwrap().as_str().to_string();
            let dotted = v.contains('.') || v.contains('e');
            return if ["5004", "4004", "e004"].contains(&ty.as_str()) {
                if dotted { format!("{}f", v) } else { format!("{}.0f", v) }
            } else if dotted { v } else { v + ".0" };
        }
        if re!(r"^-?\d+$").is_match(&n) {
            let t = ct(Some(want.unwrap_or(&ty)));
            return format!("({}){}", t, if n.starts_with('-') { format!("({})", n) } else { n });
        }
        if re!(r"^s\d+$").is_match(&n) && line.notes.gs(&n).starts_with('L') {
            unsup("label operand");
        }
        if line.notes.get("s0") == Some("&") && line.op != "lea" {
            if n.starts_with('?') && !(n.starts_with("??_7") || n.starts_with("??_C") || n.starts_with("??_R")) {
                let (_t, q) = parse_data(und1(&n).as_deref());
                if let Some(q) = q {
                    return format!("(int)&{}", q);
                }
            }
            if !(n.starts_with('_') || re!(r"^s\d+$").is_match(&n)) {
                unsup(format!("address of {}", if n.starts_with("??_7") { "a vtable".to_string() }
                    else if n.starts_with("??_C") { "a string literal".to_string() } else { n.clone() }));
            }
            if n.starts_with('_') && self.param(&n[1..]) {
                return format!("(int)&{}", &n[1..]);
            }
            unsup("address-taken local");
        }
        let e = self.var(&n, &ty);
        if let Some(w) = want {
            if w != ty {
                if let Some(c) = ctype(w) {
                    return format!("({})({})", c, e);
                }
            }
        }
        e
    }

    pub fn ty(&self, tok: &str) -> Option<String> {
        re!(r":([0-9a-f]+)$").captures(strip_reg(tok)).map(|c| c[1].to_string())
    }

    pub fn ctype_of(&self, tok: &str) -> &'static str {
        ct(self.ty(tok).as_deref())
    }

    // --- statements
    pub fn call(&mut self, l: &Line) -> String {
        if self.lift { crate::lift::call(self, l) } else { self.base_call(l) }
    }
    pub fn base_call(&mut self, l: &Line) -> String {
        let d: Vec<String> = l.dsts.iter().filter(|t| !is_pas(t)).cloned().collect();
        let srcs: Vec<String> = l.srcs.iter().filter(|t| !is_pas(t)).cloned().collect();
        if srcs.is_empty() {
            unsup("call without a target");
        }
        let mut tgt = base(strip_reg(&srcs[0])).to_string();
        let nt = l.notes.gs(&tgt);
        if tgt.starts_with('[') || (re!(r"^[ts]\d+$").is_match(&tgt) && !(nt.starts_with('?') || nt.starts_with('_'))) {
            return self.indirect(l, &d, &srcs);
        }
        if re!(r"^s\d+$").is_match(&tgt) {
            tgt = l.notes.idx(&tgt).to_string();
        }
        let u = und1(&tgt);
        let Some(f) = parse_func(u.as_deref()) else {
            if !tgt.starts_with('?') {
                unsup(format!("C function {}", tgt));
            }
            unsup(format!("callee {}", tgt))
        };
        let last = f.name.rsplit("::").next().unwrap();
        if last.starts_with('~') || last.starts_with("operator") || f.cls.as_ref().is_some_and(|c| !c.is_empty() && last == c.rsplit("::").next().unwrap()) {
            unsup("constructor / destructor / operator call");
        }
        let mut argv: Vec<String> = srcs[1..].iter().map(|a| self.rvalue(a, l, None)).collect();
        let mut this = String::new();
        if f.kind == "member" {
            if argv.is_empty() {
                unsup("member call without this");
            }
            this = argv.remove(0);
        }
        if argv.len() != f.params.len() {
            unsup("argument count");
        }
        let mut cast = vec![];
        for (a, p) in argv.iter().zip(&f.params) {
            if let Some(r) = p.strip_suffix('&') {
                cast.push(format!("*({}*)({})", py_strip(r), a));
            } else if re!(r"^(class|struct|union) [^*]*$").is_match(p) {
                unsup("class argument by value");
            } else {
                cast.push(format!("({})({})", p, a));
            }
        }
        let e = if f.kind == "member" {
            format!("(({}*)({}))->{}({})", f.cls.clone().unwrap_or_else(|| "None".into()), this, f.name, cast.join(", "))
        } else {
            format!("{}({})", f.name, cast.join(", "))
        };
        if let Some(d0) = d.first() {
            if re!(r"^(class|struct|union) [^*]*$").is_match(&f.ret) {
                unsup("class returned by value");
            }
            let lv = self.lvalue(d0);
            return format!("{} = ({}){};", lv, ct(self.ty(d0).as_deref()), e);
        }
        e + ";"
    }

    /// A call through memory or a register: a virtual call when `[vp+D]` reads a vtable loaded from the first
    /// argument, else through a `__cdecl` function pointer.
    pub fn indirect(&mut self, l: &Line, d: &[String], srcs: &[String]) -> String {
        let tok = strip_reg(&srcs[0]).to_string();
        let args: Vec<String> = srcs[1..].to_vec();
        let rty = if let Some(d0) = d.first() { self.ctype_of(d0) } else { "void" };
        if let Some(m) = re!(r"^\[([ts]\d+):[0-9a-f]+\+(\d+)\]:[0-9a-f]+$").captures(&tok) {
            if !args.is_empty() && self.loads.has(&m[1]) {
                let src = self.loads.get(&m[1]).unwrap().clone();
                let mm = re!(r"^\[([^+\]]+):[0-9a-f]+\+0\]:").captures(&src);
                let a0 = base(strip_reg(&args[0])).to_string();
                let a0src = self.argsrc.get(&a0).cloned().unwrap_or_else(|| a0.clone());
                let disp: i64 = m[2].parse().unwrap_or(i64::MAX);
                if let Some(mm) = mm {
                    if disp % 4 == 0 && (mm[1] == a0src || mm[1] == a0) {
                        let slot = disp / 4;
                        let mut ps: Vec<String> = args[1..].iter().map(|a| self.ctype_of(a).to_string()).collect();
                        if self.lift {
                            ps = ps.into_iter().zip(&args[1..]).map(|(p, a)| {
                                let c = crate::lift::arg_ctype(self, a);
                                if ["float", "double", "__int64"].contains(&c.as_str()) { c } else { p }
                            }).collect();
                        }
                        let mut argv: Vec<String> = args.iter().map(|a| self.rvalue(a, l, None)).collect();
                        if self.lift {
                            let mut tys: Vec<Option<String>> = vec![None];
                            tys.extend(ps.iter().cloned().map(Some));
                            let (a2, t2) = crate::lift::bi_collapse(self, l, argv, tys);
                            argv = a2;
                            ps = t2[1..].iter().map(|t| t.clone().unwrap_or_else(|| "None".into())).collect();
                        }
                        let cls = format!("il2c_vc{}", self.prelude.len());
                        let decl = format!("struct {} {{\n{}    virtual {} s{}({});\n}};\n", cls,
                                           (0..slot).map(|k| format!("    virtual void s{}();\n", k)).collect::<String>(), rty, slot, ps.join(", "));
                        self.prelude.push(decl);
                        let e = format!("(({}*)({}))->s{}({})", cls, argv[0], slot, ps.iter().zip(&argv[1..]).map(|(p, a)| {
                            if p.starts_with("il2c_bi_") || p.starts_with("il2c_bvn_") { a.clone() } else { format!("({})({})", p, a) }
                        }).collect::<Vec<_>>().join(", "));
                        if let Some(d0) = d.first() {
                            let lv = self.lvalue(d0);
                            return format!("{} = ({}){};", lv, rty, e);
                        }
                        return e + ";";
                    }
                }
            }
        }
        let argv: Vec<String> = args.iter().map(|a| self.rvalue(a, l, None)).collect();
        let ps: Vec<&str> = args.iter().map(|a| self.ctype_of(a)).collect();
        let target = if tok.starts_with('[') { self.mem(&tok, false) } else { self.rvalue(&srcs[0], l, None) };
        let pj = ps.join(", ");
        let fp = format!("(({} (__cdecl*)({}))({}))", rty, if pj.is_empty() { "void" } else { &pj }, target);
        let e = format!("{}({})", fp, ps.iter().zip(&argv).map(|(p, a)| format!("({})({})", p, a)).collect::<Vec<_>>().join(", "));
        if let Some(d0) = d.first() {
            let lv = self.lvalue(d0);
            return format!("{} = ({}){};", lv, rty, e);
        }
        e + ";"
    }

    pub fn stmt(&mut self, l: &Line) -> St {
        if self.lift { crate::lift::stmt(self, l) } else { self.base_stmt(l) }
    }
    pub fn base_stmt(&mut self, l: &Line) -> St {
        let op = l.op.as_str();
        let d = &l.dsts;
        let s: Vec<String> = l.srcs.iter().filter(|t| !is_pas(t)).cloned().collect();
        let gi = |v: &Vec<String>, i: usize| -> String { v.get(i).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range")) };
        if op == "OPARG" {
            let n = base(strip_reg(&gi(d, 0))).to_string();
            let v = self.rvalue(&gi(&s, 0), l, None);
            self.args.set(&n, v);
            self.argsrc.set(&n, base(strip_reg(&s[0])).to_string());
            return St::None;
        }
        if (op == "OPASSIGN" || op == "mov") && !d.is_empty() && !s.is_empty() && strip_reg(&s[0]).starts_with('[')
            && re!(r"^[ts]\d+:").is_match(strip_reg(&d[0])) {
            self.loads.set(base(strip_reg(&d[0])), strip_reg(&s[0]).to_string());
        }
        if op == "OPCALL" {
            return St::Text(self.call(l));
        }
        if op == "OPCMP" {
            let ty = self.ty(&gi(&s, 0)).unwrap_or_else(|| "1004".into());
            let k = base(strip_reg(&gi(d, 0))).to_string();
            self.flags.set(&k, (s[0].clone(), gi(&s, 1), ty, l.clone()));
            return St::None;
        }
        if op == "OPBRANCH" {
            let f = s.iter().find(|t| t.ends_with(":9000") || t.ends_with(":8000")).cloned();
            let lab = l.notes.0.iter().map(|(_, v)| v).find(|v| v.starts_with('L')).cloned();
            let cc = l.notes.get("cc").map(String::from);
            let (Some(f), Some(lab), Some(cc)) = (f, lab, cc.clone().filter(|c| cc_op(c).is_some())) else {
                unsup(format!("branch (cc {})", cc.unwrap_or_else(|| "None".into())))
            };
            let k = base(strip_reg(&f)).to_string();
            let Some((a, b, ty, lc)) = self.flags.pop(&k) else { raise("KeyError", py_repr(&k)) };
            let mut want = ty.clone();
            if ty.starts_with('1') && UNSIGNED_CC.contains(&cc.as_str()) {
                want = format!("2{}", &ty[1..]);
            }
            let x = self.rvalue(&a, &lc, Some(&want));
            let y = self.rvalue(&b, &lc, Some(&want));
            let cond = format!("{} {} {}", x, cc_op(&cc).unwrap(), y);
            let neg = if !["float", "double"].contains(&ct(Some(&ty))) {
                format!("{} {} {}", x, cc_op(neg_cc(&cc)).unwrap(), y)
            } else {
                format!("!({})", cond)
            };
            return St::Br(cond, neg, lab);
        }
        if op == "OPGOTO" {
            let lab = l.notes.0.iter().map(|(_, v)| v).find(|v| v.starts_with('L')).cloned();
            return St::Goto(lab.unwrap_or_else(|| "None".into()));
        }
        if op == "OPRET" {
            if s.is_empty() {
                return St::Text("return;".into());
            }
            let v = &s[0];
            if py_strip(&self.ret) == "bool" {
                if strip_reg(v).starts_with('[') {
                    let m = self.mem(strip_reg(v), false);
                    return St::Text(format!("return {};", re!(r"^\*\(unsigned char\*\)").replace(&m, "*(bool*)")));
                }
                if re!(r"^[01]:").is_match(v) {
                    return St::Text(format!("return {};", if v.starts_with('1') { "true" } else { "false" }));
                }
            }
            let r = self.rvalue(v, l, None);
            return St::Text(format!("return ({})({});", self.ret, r));
        }
        if ["OPASSIGN", "mov", "movzx", "movsx", "OPPAREN", "OPCONVERT"].contains(&op) {
            let d0 = gi(d, 0);
            let dt = self.ty(&d0);
            let vol = l.dsts.iter().chain(l.srcs.iter()).any(|t| is_pas(t));
            let lhs = if vol && strip_reg(&d0).starts_with('[') { self.mem(strip_reg(&d0), true) } else { self.lvalue(&d0) };
            let s0 = gi(&s, 0);
            let rhs = if vol && strip_reg(&s0).starts_with('[') { self.mem(strip_reg(&s0), true) } else { self.rvalue(&s0, l, None) };
            return St::Text(format!("{} = ({})({});", lhs, ct(dt.as_deref()), rhs));
        }
        if op == "lea" {
            let e = self.mem(strip_reg(&gi(&s, 0)), false);
            let lv = self.lvalue(&gi(d, 0));
            return St::Text(format!("{} = (int)&{};", lv, e));
        }
        if let Some(bo) = binop(op) {
            if !d.is_empty() && strip_reg(&d[0]).starts_with('[') && !s.is_empty() && strip_reg(&s[0]) == strip_reg(&d[0]) && s.len() > 1 {
                let dt = self.ty(&d[0]);
                let vol = l.dsts.iter().any(|t| is_pas(t));
                let m = self.mem(strip_reg(&d[0]), vol);
                if bo == "<<" || bo == ">>" {
                    let r = self.rvalue(&s[1], l, None);
                    return St::Text(format!("{} {}= {};", m, bo, r));
                }
                let r = self.rvalue(&s[1], l, dt.as_deref());
                return St::Text(format!("{} {}= {};", m, bo, r));
            }
            let d0 = gi(d, 0);
            let dt = self.ty(&d0);
            let dts = || dt.clone().unwrap_or_else(|| raise("TypeError", "'NoneType' object is not subscriptable"));
            let mut want = dt.clone();
            if op == "shr" && dts().starts_with('1') {
                want = Some(format!("2{}", &dts()[1..]));
            }
            if op == "sar" && dts().starts_with('2') {
                want = Some(format!("1{}", &dts()[1..]));
            }
            let a = self.rvalue(&gi(&s, 0), l, want.as_deref());
            let b = if s.len() > 1 { Some(self.rvalue(&s[1], l, if bo != "<<" && bo != ">>" { want.as_deref() } else { None })) } else { None };
            let Some(b) = b else { unsup(format!("operation {}", op)) };
            let lv = self.lvalue(&d0);
            return St::Text(format!("{} = ({})({} {} {});", lv, ct(dt.as_deref()), a, bo, b));
        }
        if let Some(uo) = unop(op) {
            let d0 = gi(d, 0);
            let dt = self.ty(&d0);
            let lv = self.lvalue(&d0);
            let r = self.rvalue(&gi(&s, 0), l, dt.as_deref());
            return St::Text(format!("{} = ({})({}{});", lv, ct(dt.as_deref()), uo, r));
        }
        if ["OPBLKSTART", "OPBLKEND", "OPNOP"].contains(&op) {
            return St::None;
        }
        unsup(format!("tuple {}", op))
    }

    /// fold_addresses (not called: measured worse, as in the Python).
    pub fn fold_addresses(&mut self) {
        let mut defs: HashMap<String, i64> = HashMap::new();
        let mut uses: HashMap<String, i64> = HashMap::new();
        let mut lea: OMap<(String, i64, String)> = OMap::default();
        for l in &self.raw {
            if !l.starts_with("I ") {
                continue;
            }
            let pl = parse_line(l);
            for t in &pl.dsts {
                if let Some(m) = re!(r"^([ts]\d+):").captures(strip_reg(t)) {
                    *defs.entry(m[1].to_string()).or_insert(0) += 1;
                }
            }
            if pl.op == "lea" && !pl.dsts.is_empty() {
                let m = re!(r"^([ts]\d+):[0-9a-f]+$").captures(strip_reg(&pl.dsts[0]));
                let mm = pl.srcs.first().and_then(|s| re!(r"^\[([^+\]]+):[0-9a-f]+\+(-?\d+)\]:[0-9a-f]+$").captures(strip_reg(s)));
                if let (Some(m), Some(mm)) = (m, mm) {
                    lea.set(&m[1], (mm[1].to_string(), mm[2].parse().unwrap_or(0), l.clone()));
                }
            }
            for t in pl.dsts.iter().skip(1).chain(pl.srcs.iter()) {
                if let Some(m) = re!(r"^([ts]\d+):").captures(strip_reg(t)) {
                    *uses.entry(m[1].to_string()).or_insert(0) += 1;
                }
            }
        }
        let fold: Vec<(String, (String, i64, String))> = lea.0.into_iter()
            .filter(|(t, _)| defs.get(t) == Some(&1) && uses.get(t).copied().unwrap_or(0) == 0).collect();
        if fold.is_empty() {
            return;
        }
        let mut out = vec![];
        for l in &self.raw {
            if l.starts_with("I ") && fold.iter().any(|(_, v)| &v.2 == l) {
                continue;
            }
            let mut l = l.clone();
            for (t, (x, dd, _)) in &fold {
                let r = regex::Regex::new(&format!(r"\[{}:1004\+([^\]]*)", regex::escape(t))).unwrap();
                l = r.replace_all(&l, |c: &regex::Captures| {
                    let rest = &c[1];
                    let wrapped = format!("[{}]", rest);
                    match re!(r"\+(-?\d+)\]$").captures(&wrapped) {
                        Some(d0) => format!("[{}:1004+{}{}", x, &rest[..rest.len() - d0[1].len()], d0[1].parse::<i64>().unwrap_or(0) + dd),
                        None => format!("[{}:1004+{}", x, rest),
                    }
                }).to_string();
            }
            out.push(l);
        }
        self.raw = out;
    }

    pub fn body(&mut self) -> String {
        if self.lift { crate::lift::body(self) } else { self.base_body(&mut |em, l| em.stmt(l), &mut |it| structure(it)) }
    }

    /// il2c's body(): `stmt` and `structure` given (LiftEmitter.body swaps both in).
    pub fn base_body(&mut self, stmt: &mut dyn FnMut(&mut Emitter, &Line) -> St, structure_fn: &mut dyn FnMut(Vec<Item>) -> Vec<String>) -> String {
        enum K { Label(String), Stmt(Line) }
        let mut out = vec![];
        for l in self.raw.clone() {
            if l.starts_with("L ") {
                out.push(K::Label(format!("L{}", py_split(&l, None).get(1).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range")))));
            } else if l.starts_with("I ") {
                out.push(K::Stmt(parse_line(&l)));
            }
        }
        let mut items = vec![];
        for k in out {
            match k {
                K::Label(x) => items.push(Item::Label(x)),
                K::Stmt(x) => match stmt(self, &x) {
                    St::None => {}
                    St::Text(t) => if !t.is_empty() { items.push(Item::Stmt(t)) },
                    St::Stmt(t) => items.push(Item::Stmt(t)),
                    St::Br(a, b, c) => items.push(Item::Br(a, b, c)),
                    St::Goto(lab) => items.push(Item::Goto(lab)),
                    St::Switch(..) => raise("ValueError", "too many values to unpack"),
                },
            }
        }
        let mut body = structure_fn(items);
        if !self.flags.is_empty() {
            unsup("compare without branch");
        }
        if py_strip(&self.ret) == "bool" {
            let rb = re!(r"^return \(bool\)\((\w+)\);$");
            for b in &body {
                if let Some(m) = rb.captures(b) {
                    if self.decl.get(&m[1]).map(String::as_str) == Some("unsigned char") {
                        self.decl.set(&m[1], "bool".into());
                    }
                }
            }
            body = body.into_iter().map(|b| {
                let inner = rb.replace(&b, "$1").to_string();
                if self.decl.get(&inner).map(String::as_str) == Some("bool") { inner } else { b }
            }).collect();
            body = body.into_iter().map(|b| re!(r"\(unsigned char\)\(\(unsigned char\)([01])\)")
                .replace_all(&b, |c: &regex::Captures| if &c[1] == "1" { "true" } else { "false" }).to_string()).collect();
        }
        let decl: Vec<String> = self.decl.0.iter().filter(|(n, _)| !self.param(n) && n != "this").map(|(n, t)| format!("{} {};", t, n)).collect();
        format!("{{\n{}{}}}", decl.iter().map(|x| format!("    {}\n", x)).collect::<String>(), body.iter().map(|x| format!("{}\n", x)).collect::<String>())
    }
}

/// `re.split(r"\+(?=[^+]*?(?:[\w?$@]|-))", inner)`: split at a `+` whose following run up to the next `+` holds a
/// word character, `?`, `$`, `@` or `-`.
fn split_plus(s: &str) -> Vec<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = vec![];
    let mut cur = String::new();
    for (i, &c) in cs.iter().enumerate() {
        if c == '+' {
            let ok = cs[i + 1..].iter().take_while(|&&x| x != '+').any(|&x| x.is_alphanumeric() || x == '_' || "?$@-".contains(x));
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

// ---------------------------------------------------------------------------------------------------- structuring

/// structure(items): statement lines with `if`, `if .. else` and `do .. while` where the jumps allow.
pub fn structure(items: Vec<Item>) -> Vec<String> {
    let mut refs0: HashMap<String, i64> = HashMap::new();
    for it in &items {
        if let Some(l) = it.jump() {
            *refs0.entry(l.to_string()).or_insert(0) += 1;
        }
    }
    let mut pos: HashMap<String, usize> = HashMap::new();
    for (k, it) in items.iter().enumerate() {
        if let Item::Label(l) = it {
            pos.insert(l.clone(), k);
        }
    }
    let mut st = S { items: &items, refs0: &refs0, refs: refs0.clone(), pos: &pos };
    st.emit(0, items.len(), "    ")
}

struct S<'a> {
    items: &'a [Item],
    refs0: &'a HashMap<String, i64>,
    refs: HashMap<String, i64>,
    pos: &'a HashMap<String, usize>,
}

impl S<'_> {
    fn r0(&self, l: &str) -> i64 {
        self.refs0.get(l).copied().unwrap_or(0)
    }
    fn r(&self, l: &str) -> i64 {
        self.refs.get(l).copied().unwrap_or(0)
    }
    fn dec(&mut self, l: &str) {
        *self.refs.entry(l.to_string()).or_insert(0) -= 1;
    }
    fn closed(&self, lo: usize, hi: usize) -> bool {
        let hi = hi.min(self.items.len());
        if lo >= hi {
            return true;
        }
        let mut inner: HashMap<&str, i64> = HashMap::new();
        for it in &self.items[lo..hi] {
            if let Some(l) = it.jump() {
                *inner.entry(l).or_insert(0) += 1;
            }
        }
        self.items[lo..hi].iter().all(|it| match it {
            Item::Label(l) => inner.get(l.as_str()).copied().unwrap_or(0) == self.r0(l),
            _ => true,
        })
    }
    fn emit(&mut self, lo: usize, hi: usize, ind: &str) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        let mut k = lo;
        let mut mark: HashMap<usize, usize> = HashMap::new();
        let deeper = format!("{}    ", ind);
        while k < hi {
            match &self.items[k] {
                Item::Stmt(t) => out.push(format!("{}{}", ind, t)),
                Item::Goto(l) => out.push(format!("{}goto {};", ind, l)),
                Item::Label(l) => {
                    mark.insert(k, out.len());
                    if self.r(l) != 0 {
                        out.push(format!("{}{}:;", ind, l));
                    }
                }
                Item::Br(cond, neg, lab) => {
                    let (cond, neg, lab) = (cond.clone(), neg.clone(), lab.clone());
                    let j = self.pos.get(&lab).copied();
                    if let Some(j) = j.filter(|&j| k < j && j <= hi && self.closed(k + 1, j)) {
                        let last = if j >= 1 && j - 1 > k { Some(self.items[j - 1].clone()) } else { None };
                        let e = match &last { Some(Item::Goto(g)) => self.pos.get(g).copied(), _ => None };
                        if let (Some(e), Some(Item::Goto(g))) = (e, &last) {
                            if j < e && e <= hi && self.r0(&lab) == 1 && self.r0(g) == 1 && self.closed(j + 1, e) {
                                self.dec(&lab);
                                self.dec(g);
                                out.push(format!("{}if ({}) {{", ind, neg));
                                out.extend(self.emit(k + 1, j - 1, &deeper));
                                out.push(format!("{}}} else {{", ind));
                                out.extend(self.emit(j + 1, e, &deeper));
                                out.push(format!("{}}}", ind));
                                k = e;
                                continue;
                            }
                        }
                        self.dec(&lab);
                        out.push(format!("{}if ({}) {{", ind, neg));
                        out.extend(self.emit(k + 1, j, &deeper));
                        out.push(format!("{}}}", ind));
                        k = j;
                        continue;
                    }
                    let back = j.filter(|&j| lo <= j && j < k && mark.contains_key(&j) && self.r0(&lab) == 1 && self.closed(j + 1, k));
                    if let Some(j) = back {
                        let m = mark[&j];
                        let body: Vec<String> = if self.r(&lab) != 0 { out[(m + 1).min(out.len())..].to_vec() } else { out[m..].to_vec() };
                        self.dec(&lab);
                        let mut o2 = out[..m].to_vec();
                        o2.push(format!("{}do {{", ind));
                        o2.extend(body.into_iter().map(|x| format!("    {}", x)));
                        o2.push(format!("{}}} while ({});", ind, cond));
                        out = o2;
                    } else {
                        out.push(format!("{}if ({}) goto {};", ind, cond, lab));
                    }
                }
            }
            k += 1;
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------- the unit

/// helpersweep.match_brace: the index just past the brace block starting at text[i] == '{'.
pub fn match_brace(text: &str, i: usize) -> usize {
    let t = text.as_bytes();
    let mut depth = 0i64;
    let mut k = i;
    while k < t.len() {
        let c = t[k];
        if c == b'"' || c == b'\'' {
            let q = c;
            k += 1;
            while k < t.len() && t[k] != q {
                k += if t[k] == b'\\' { 2 } else { 1 };
            }
        } else if t[k..].starts_with(b"//") {
            match text[k..].find('\n') {
                Some(p) => k += p,
                None => return t.len(),
            }
        } else if t[k..].starts_with(b"/*") {
            // Python: k = text.find("*/", k) + 1 -- an unterminated comment restarts the scan at 1 (kept)
            k = match text[k..].find("*/") { Some(p) => k + p + 1, None => 0 };
            k += 1;
            continue;
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return k + 1;
            }
        }
        k += 1;
    }
    t.len()
}

/// helpersweep.functions: (name, params text, body start, body end, definition start) of every definition.
pub type Def = (String, String, usize, usize, usize);
pub fn functions(text: &str) -> Vec<Def> {
    let bare = re!(r"(?s)//[^\n]*|/\*.*?\*/").replace_all(text, |c: &regex::Captures| {
        c[0].bytes().map(|b| if b == b'\n' { '\n' } else { ' ' }).collect::<String>()
    }).to_string();
    let mut out = vec![];
    let def = re!(r"(?:(\w+)\s*::\s*)?(~?\w+|operator\s*(?:\(\)|\[\]|new\b|delete\b|[-+*/%^&|~!=<>,]+))\s*\(([^;{}()]*(?:\([^()]*\)[^;{}()]*)*)\)\s*(?:const\s*)?(?::[^{;]*)?\{");
    for m in def.captures_iter(&bare) {
        let name: String = m[2].chars().filter(|c| !trace::py_space(*c)).collect();
        if ["if", "while", "for", "switch", "catch", "return", "sizeof"].contains(&name.as_str()) {
            continue;
        }
        let whole = m.get(0).unwrap();
        let b = whole.end() - 1;
        let e = match_brace(text, b);
        out.push((name, m[3].to_string(), b, e, whole.start()));
    }
    out
}

pub const OPCODES: &[(&str, &str)] = &[("2", "new"), ("3", "delete"), ("4", "="), ("5", ">>"), ("6", "<<"), ("7", "!"), ("8", "=="),
    ("9", "!="), ("A", "[]"), ("C", "->"), ("D", "*"), ("E", "++"), ("F", "--"), ("G", "-"), ("H", "+"), ("I", "&"), ("J", "->*"),
    ("K", "/"), ("L", "%"), ("M", "<"), ("N", "<="), ("O", ">"), ("P", ">="), ("Q", ","), ("R", "()"), ("S", "~"), ("T", "^"),
    ("U", "|"), ("V", "&&"), ("W", "||"), ("X", "*="), ("Y", "+="), ("Z", "-="), ("_0", "/="), ("_1", "%="), ("_2", ">>="),
    ("_3", "<<="), ("_4", "&="), ("_5", "|="), ("_6", "^=")];

/// Python `text[a:b]` with a possibly negative a (byte offsets, moved to a char boundary).
fn pyslice(text: &str, a: i64, b: usize) -> &str {
    let n = text.len() as i64;
    let mut a = if a < 0 { (n + a).max(0) } else { a.min(n) } as usize;
    let mut b = b.min(text.len());
    while a < text.len() && !text.is_char_boundary(a) {
        a += 1;
    }
    while b < text.len() && !text.is_char_boundary(b) {
        b += 1;
    }
    if a >= b { "" } else { &text[a..b] }
}

/// helpersweep.body_of
pub fn hs_body_of(text: &str, f: &str) -> Def {
    let (mut name, mut cls): (String, Option<String>) = match re!(r"^\?(\w+)@(\w+)@").captures(f) {
        Some(m) => (m[1].to_string(), Some(m[2].to_string())),
        None => (f.trim_matches(|c| "?_@".contains(c)).to_string(), None),
    };
    if let Some(c) = re!(r"^\?\?([01])(\w+)@").captures(f) {
        name = format!("{}{}", if &c[1] == "1" { "~" } else { "" }, &c[2]);
        cls = Some(c[2].to_string());
    }
    if let Some(t) = re!(r"^\?(\w+)@\?\$(\w+)@").captures(f) {
        name = t[1].to_string();
        cls = Some(t[2].to_string());
    }
    if let Some(o) = re!(r"^\?\?(_[0-6]|[2-9A-Z])(?:\?\$)?(\w+)@").captures(f) {
        if let Some((_, op)) = OPCODES.iter().find(|(k, _)| *k == &o[1]) {
            name = format!("operator{}", op);
            cls = Some(o[2].to_string());
        }
    }
    for fd in functions(text) {
        if fd.0 == name {
            let headt = pyslice(text, fd.4 as i64 - 200, fd.2);
            let pat = if name.starts_with("operator") {
                name.chars().map(|c| regex::escape(&c.to_string())).collect::<Vec<_>>().join(r"\s*")
            } else {
                regex::escape(&name)
            };
            let ok = match &cls {
                None => true,
                Some(c) => {
                    let r = regex::Regex::new(&format!(r"\b{}\s*::\s*{}\s*\(", regex::escape(c), pat)).unwrap();
                    r.is_match(pyslice(text, fd.4 as i64 - c.chars().count() as i64 - 4, fd.2)) || headt.contains(c.as_str())
                }
            };
            if ok {
                return fd;
            }
        }
    }
    raise("SystemExit", format!("definition of {} not found in the TU", f))
}

/// rwsweep.body_of: helpersweep.body_of, plus free functions given as `?name@@Y...` or by plain name.
pub fn body_of(text: &str, func: &str) -> Def {
    let m = re!(r"^\?(\w+?)@@Y").captures(func);
    if m.is_some() || !func.starts_with('?') {
        let mut name = match &m { Some(m) => m[1].to_string(), None => func.to_string() };
        if m.is_none() && re!(r"^[_@][A-Za-z_]\w*(@\d+)?$").is_match(func) {
            let names: Vec<String> = functions(text).into_iter().map(|f| f.0).collect();
            let c = re!(r"@\d+$").replace(func, "").to_string();
            let c = c.chars().skip(1).collect::<String>();
            name = if names.contains(&c) || !names.iter().any(|n| n == func) { c } else { func.to_string() };
        }
        for f in functions(text) {
            if f.0 == name {
                return f;
            }
        }
        raise("SystemExit", format!("definition of {} not found in the TU", func));
    }
    hs_body_of(text, func)
}

/// find_def: the definition of func; among overloads, the one with the decorated name's parameter count.
pub fn find_def(text: &str, func: &str) -> Def {
    lift2il::trace_il::import_notes();
    let fd = body_of(text, func);
    let f = if func.starts_with('?') { parse_func(und1(func).as_deref()) } else { None };
    let Some(f) = f else { return fd };
    let want = f.params.len();
    let count = |p: &str| { let p = py_strip(p); if p.is_empty() || p == "void" { 0 } else { split_top(p, ',').len() } };
    if count(&fd.1) == want {
        return fd;
    }
    for g in functions(text) {
        if g.0 == fd.0 && count(&g.1) == want {
            return g;
        }
    }
    fd
}

/// signature_info: (source parameter names, return type text, member?) of the definition fd.
pub fn signature_info(_text: &str, fd: &Def, func: &str) -> (Vec<String>, String, bool) {
    let mut ps = vec![];
    for p in split_top(&fd.1, ',') {
        let p = py_strip(&re!(r"=.*$").replace(&p, "")).to_string();
        let m = re!(r"(\w+)\s*(\[[^\]]*\])?$").captures(&p);
        if let Some(m) = m {
            if p != "void" && p != "..." && !re!(r"\A(?:const\s+)?\w+(?:\s*[*&]+)?\z").is_match(&p) {
                ps.push(m[1].to_string());
            }
        }
    }
    let u = if func.starts_with('?') { und1(func) } else { None };
    let f = u.as_deref().and_then(|u| parse_func(Some(u)));
    let mut ret = f.as_ref().map_or("int".to_string(), |f| f.ret.clone());
    for k in ["public: ", "private: ", "protected: ", "static ", "virtual "] {
        ret = ret.replace(k, "");
    }
    (ps, ret, f.is_some_and(|f| f.kind == "member"))
}

/// trace_il: the function's IL lines at Lower's entry (lift2il::trace_il).
pub fn trace_il(src: &str, func: &str, cl: &[String], keep: Option<&str>) -> Vec<String> {
    match lift2il::trace_il::trace_il(src, func, cl, keep) {
        Ok(v) => v,
        Err(e) => unsup(e),
    }
}

/// emit_unit: (the unit with the body replaced, the IL, prelude + body).
pub fn emit_unit(src: &str, func: &str, cl: &[String], keep: Option<&str>) -> (String, Vec<String>, String) {
    let il = trace_il(src, func, cl, keep);
    let text = crate::read_text(src).unwrap_or_else(|_| crate::no_file(src));
    let fd = find_def(&text, func);
    let (ps, ret, member) = signature_info(&text, &fd, func);
    let mut em = Emitter::new(&il, ps, &ret, member);
    let body = em.body();
    let (_name, _params, b, e, d) = fd;
    let start = line_start(&text, d);
    let pre: String = em.prelude.concat();
    let mut after = (e + 1).min(text.len());
    while after < text.len() && !text.is_char_boundary(after) {
        after += 1;
    }
    let unit = format!("{}{}{}{}{}", &text[..start], pre, &text[start..b], body, &text[after..]);
    (unit, il, format!("{}{}", pre, body))
}

/// line_start: the start of the definition's first line (a return type or template header may precede the name).
pub fn line_start(text: &str, d: usize) -> usize {
    let mut k = text[..d].rfind('\n').map_or(0, |p| p + 1);
    loop {
        let lim = k.saturating_sub(1);
        let p = text[..lim].rfind('\n').map_or(0, |x| x + 1);
        let prev = py_strip(&text[p..k]);
        if k == 0 || prev.is_empty() || prev.ends_with(';') || prev.ends_with('}') || prev.ends_with('{')
            || prev.starts_with("//") || prev.starts_with('#') || prev.starts_with("/*") {
            return k;
        }
        k = p;
    }
}

/// listing: the function's instructions from a plain traced compile with a listing (None: no .asm).
pub fn listing(src: &str, cl: &[String], keep: &str, func: &str) -> (Option<c2core::listing::Instrs>, String) {
    let _ = std::fs::create_dir_all(keep);
    let c = trace::driver::Ctx::new();
    let mut cl2 = cl.to_vec();
    cl2.push("/FAsc".into());
    let t = trace::driver::run_trace(&c, src, &[], &cl2, None, Some(keep), false, true, Some("__none__"), None);
    let asm = std::fs::read_dir(keep).ok().and_then(|rd| {
        let mut names: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect();
        names.sort();
        names.into_iter().find(|f| f.ends_with(".asm"))
    });
    let Some(asm) = asm else { return (None, t.out) };
    let p = std::path::Path::new(keep).join(asm);
    match c2core::listing::listing_instrs(&p, func, x64()) {
        Ok(i) => (Some(i), t.out),
        Err(e) => raise("SystemExit", e),
    }
}

fn mkdtemp(prefix: &str) -> String {
    trace::mkdtemp(&std::env::temp_dir(), prefix)
}

/// one(r, out_dir): one row's round trip.
pub fn one(r: &J, out_dir: Option<&str>) -> J {
    lift2il::trace_il::import_notes();
    let mut res = J::obj();
    res.set("id", r.get("id").cloned().unwrap_or(J::Null));
    let func = r.get("func").and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| raise("KeyError", "'func'"));
    res.set("func", J::Str(func.clone()));
    let src = r.get("src").and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| raise("KeyError", "'src'"));
    let flags: Vec<String> = r.get("flags").map(|v| v.list().iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_else(|| raise("KeyError", "'flags'"));
    let tmp = mkdtemp("il2c-");
    let result = catch(|| {
        c2core::die_raises(true);   // Python catches the SystemExit of a failed trace here
        let em = catch(|| emit_unit(&src, &func, &flags, Some(&format!("{}/t", tmp))));
        c2core::die_raises(false);
        let (unit, il, body) = match em {
            Ok(x) => x,
            Err(e) if e.kind == "Unsupported" => {
                res.set("result", J::Str(format!("unsupported: {}", e.msg)));
                return;
            }
            Err(e) if e.kind == "SystemExit" => {
                res.set("result", J::Str(format!("unsupported: {}", head(&e.msg, 80))));
                return;
            }
            Err(e) => std::panic::panic_any(e),
        };
        res.set("tuples", J::Int(il.iter().filter(|l| l.starts_with("I ")).count() as i64));
        let base = std::path::Path::new(&src).file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        let em = std::path::Path::new(&tmp).join(base).display().to_string();
        let _ = crate::write_text(&em, &unit);
        let srcdir = std::path::absolute(&src).ok().and_then(|p| p.parent().map(|x| x.display().to_string())).unwrap_or_default();
        let mut fl = flags.clone();
        fl.push(format!("/I{}", srcdir));
        let (a, outa) = listing(&em, &fl, &format!("{}/e", tmp), &func);
        if let Some(od) = out_dir {
            let id = r.get("id").map(|v| v.py_str()).unwrap_or_else(|| "None".into());
            let _ = crate::write_text(&std::path::Path::new(od).join(format!("{}.cpp", id)).display().to_string(), &body);
        }
        let a = match a {
            Some(a) if !a.raw.is_empty() => a,
            _ => {
                let errs: Vec<String> = re!(r"error C\d+:[^\n]*").find_iter(&outa).map(|m| m.as_str().to_string()).collect();
                res.set("result", J::Str("cl-error".into()));
                let tail: String = { let c: Vec<char> = outa.chars().collect(); c[c.len().saturating_sub(200)..].iter().collect() };
                res.set("error", J::Str(head(errs.first().unwrap_or(&tail), 200)));
                return;
            }
        };
        let (b, _) = listing(&src, &flags, &format!("{}/o", tmp), &func);
        let b = match b {
            Some(b) if !b.raw.is_empty() => b,
            _ => {
                res.set("result", J::Str("no original listing".into()));
                return;
            }
        };
        res.set("bdiff", J::Int(c2core::tsweep::bdiff(&a, &b, x64())));
        res.set("rdiff", J::Int(c2core::tsweep::rdiff(&a, &b, x64())));
        res.set("n_orig", J::Int(b.raw.len() as i64));
        res.set("n_emit", J::Int(a.raw.len() as i64));
        res.set("result", J::Str("ok".into()));
    });
    let _ = std::fs::remove_dir_all(&tmp);
    if let Err(e) = result {
        std::panic::panic_any(e);
    }
    res
}

fn emit_parser() -> crate::argp::Parser {
    use crate::argp::*;
    Parser {
        prog: "il2c.py emit",
        usage: "usage: il2c.py emit [-h] --func FUNC [-o O] src\n".into(),
        help: "usage: il2c.py emit [-h] --func FUNC [-o O] src\n\npositional arguments:\n  src\n\noptions:\n  -h, --help   show this help message and exit\n  --func FUNC\n  -o O\n".into(),
        args: vec![pos("src"), opt(&["--func"], "func").req(), opt(&["-o"], "o")],
    }
}

fn test_parser() -> crate::argp::Parser {
    use crate::argp::*;
    let u = "usage: il2c.py test [-h] --rows ROWS [--limit LIMIT] [--start START]\n                    [--step STEP] [--jobs JOBS] [--out OUT]\n";
    Parser {
        prog: "il2c.py test",
        usage: u.into(),
        help: format!("{}\noptions:\n  -h, --help     show this help message and exit\n  --rows ROWS\n  --limit LIMIT\n  --start START\n  --step STEP\n  --jobs JOBS\n  --out OUT\n", u),
        args: vec![opt(&["--rows"], "rows").req(), opt(&["--limit"], "limit").int(Some(100)), opt(&["--start"], "start").int(Some(0)),
                   opt(&["--step"], "step").int(Some(1)), opt(&["--jobs"], "jobs").int(Some(8)), opt(&["--out"], "out")],
    }
}

/// Python `lst[start::step][:limit]`
fn py_slice<T: Clone>(v: &[T], start: i64, step: i64, limit: i64) -> Vec<T> {
    if step == 0 {
        raise("ValueError", "slice step cannot be zero");
    }
    let n = v.len() as i64;
    let mut out = vec![];
    if step > 0 {
        let mut i = if start < 0 { (n + start).max(0) } else { start.min(n) };
        while i < n {
            out.push(v[i as usize].clone());
            i += step;
        }
    } else {
        let mut i = if start < 0 { n + start } else { start.min(n - 1) };
        while i >= 0 {
            out.push(v[i as usize].clone());
            i += step;
        }
    }
    let l = if limit < 0 { (out.len() as i64 + limit).max(0) } else { limit.min(out.len() as i64) } as usize;
    out.truncate(l);
    out
}

/// `c2scope il2c ..` = tools/il2c.py
pub fn run(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    trace::unitcompose::take_argv(&mut argv, false);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    match catch(|| main(argv)) {
        Ok(rc) => rc,
        Err(e) => crate::traceback(&e, ""),
    }
}

fn main(argv: Vec<String>) -> i32 {
    if argv.is_empty() || !["emit", "test", "one"].contains(&argv[0].as_str()) {
        raise("SystemExit", DOC);
    }
    let cmd = argv[0].clone();
    let argv = argv[1..].to_vec();
    if cmd == "emit" {
        let (argv, cl) = trace::driver::split_cl(&argv);
        let a = emit_parser().parse(&argv);
        let tmp = mkdtemp("il2c-");
        let r = catch(|| emit_unit(a.get("src").unwrap(), a.get("func").unwrap(), &cl, Some(&tmp)));
        let _ = std::fs::remove_dir_all(&tmp);
        let (unit, _il, body) = r.unwrap_or_else(|e| std::panic::panic_any(e));
        if let Some(o) = a.get("o") {
            let _ = crate::write_text(o, &unit);
        }
        println!("{}", body);
        return 0;
    }
    if cmd == "one" {
        let a0 = argv.first().unwrap_or_else(|| raise("IndexError", "list index out of range"));
        let r = crate::json_loads(a0);
        let res = one(&r, argv.get(1).map(String::as_str));
        println!("{}", pyjson::dumps(&res, None));
        return 0;
    }
    let a = test_parser().parse(&argv);
    let text = crate::read_text(a.get("rows").unwrap()).unwrap_or_else(|_| crate::no_file(a.get("rows").unwrap()));
    let rows: Vec<J> = text.lines().filter(|l| !py_strip(l).is_empty())
        .map(crate::json_loads).collect();
    let rows = py_slice(&rows, a.int("start"), a.int("step"), a.int("limit"));
    if let Some(o) = a.get("out") {
        let _ = std::fs::create_dir_all(o);
    }
    let exe = std::env::current_exe().unwrap();
    let out = a.get("out").map(String::from);
    let jobs = a.int("jobs").max(1) as usize;
    let run1 = |r: &J| -> J {
        let c2 = r.get("c2").map(|v| v.py_str()).unwrap_or_else(|| std::env::var("C2_BUILD").unwrap_or_default());
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["il2c", "one", &pyjson::dumps(r, None)]);
        if let Some(o) = &out {
            cmd.arg(o);
        }
        cmd.env("C2_BUILD", c2);
        let p = cmd.output().unwrap();
        let so = String::from_utf8_lossy(&p.stdout).to_string();
        match so.trim().lines().last().and_then(|l| pyjson::parse(l).ok()) {
            Some(j) => j,
            None => {
                let mut j = J::obj();
                j.set("id", r.get("id").cloned().unwrap_or(J::Null));
                j.set("func", r.get("func").cloned().unwrap_or(J::Null));
                j.set("result", J::Str("crash".into()));
                let se = String::from_utf8_lossy(&p.stderr).to_string();
                j.set("error", J::Str(head(se.trim().lines().last().unwrap_or("?"), 200)));
                j
            }
        }
    };
    // ThreadPoolExecutor.map: results printed in row order as they come
    let n = rows.len();
    let results: Mutex<Vec<Option<J>>> = Mutex::new(vec![None; n]);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let cv = std::sync::Condvar::new();
    let mut tally: Vec<(String, i64)> = vec![];
    let mut bd: Vec<i64> = vec![];
    std::thread::scope(|sc| {
        for _ in 0..jobs.min(n.max(1)) {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= n {
                    break;
                }
                let j = run1(&rows[i]);
                results.lock().unwrap()[i] = Some(j);
                cv.notify_all();
            });
        }
        for i in 0..n {
            let res = {
                let mut g = results.lock().unwrap();
                while g[i].is_none() {
                    g = cv.wait(g).unwrap();
                }
                g[i].take().unwrap()
            };
            println!("{}", pyjson::dumps(&res, None));
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let k = res.get("result").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let key = if k.starts_with("unsupported") {
                let tail = k.split_once(": ").map_or_else(|| raise("IndexError", "list index out of range"), |x| x.1.to_string());
                format!("unsupported: {}", py_split(&tail, None).first().cloned().unwrap_or_else(|| raise("IndexError", "list index out of range")))
            } else {
                k.clone()
            };
            match tally.iter_mut().find(|(a, _)| *a == key) {
                Some(x) => x.1 += 1,
                None => tally.push((key, 1)),
            }
            if k == "ok" {
                bd.push(res.get("bdiff").and_then(|v| v.as_i64()).unwrap_or(0));
            }
        }
    });
    let mut mc = tally.clone();
    mc.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\n{} rows: {}", n, mc.iter().map(|(k, v)| format!("{} {}", k, v)).collect::<Vec<_>>().join(", "));
    if !bd.is_empty() {
        let mut s = bd.clone();
        s.sort();
        println!("compiled: {}; the same instruction stream (bdiff 0): {}; bdiff <= 2: {}; median bdiff {}", bd.len(),
                 bd.iter().filter(|&&x| x == 0).count(), bd.iter().filter(|&&x| x <= 2).count(), s[s.len() / 2]);
    }
    0
}

#[allow(dead_code)]
fn _unused(_: PyErr) {}
