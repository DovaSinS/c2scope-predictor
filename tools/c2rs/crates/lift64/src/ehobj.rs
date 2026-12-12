//! ehobj64.py: constructor mode. Every EH state of the function destroys `this+off` (ehinfo64 "home 0"): the lifted
//! body becomes a class whose members are built in the initializer list (member classes forwarding to the original
//! constructor calls, destructors only declared), the rest of the body in the constructor.

use crate::img::Image;
use crate::lifter::LErr;
use crate::opts::{Opts, OV};
use crate::regfix::{imported_exc, tb};
use crate::{guard, open_image, unit};
use indexmap::IndexMap;
use regex::{Captures, Regex};
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

macro_rules! rx {
    ($s:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($s).unwrap())
    }};
}

/// re.sub with a lookbehind: `ok(text before the match)` decides; a refused match is retried one character later
fn sub_lb(re: &Regex, s: &str, ok: impl Fn(&str) -> bool, rep: impl Fn(&Captures) -> String) -> String {
    let (mut out, mut last, mut pos) = (String::new(), 0, 0);
    while pos <= s.len() {
        let Some(c) = re.captures_at(s, pos) else { break };
        let m = c.get(0).unwrap();
        if !ok(&s[..m.start()]) {
            pos = m.start() + s[m.start()..].chars().next().map_or(1, |c| c.len_utf8());
            continue;
        }
        out.push_str(&s[last..m.start()]);
        out.push_str(&rep(&c));
        last = m.end();
        pos = if m.end() > m.start() { m.end() } else { m.end() + 1 };
    }
    out.push_str(&s[last..]);
    out
}

fn split_args(s: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for ch in s.chars() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
        }
        if ch == ',' && depth == 0 {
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

/// strip: an expression without its integer casts and outer parentheses
fn strip(e: &str) -> String {
    let mut e = rx!(r"\((?:unsigned )?(?:__int64|int|short|char|unsigned)\)").replace_all(e, "").trim().to_string();
    while e.starts_with('(') && e.ends_with(')') {
        let (mut depth, mut ok) = (0, true);
        let n = e.chars().count();
        for (k, ch) in e.chars().enumerate() {
            depth += (ch == '(') as i32;
            depth -= (ch == ')') as i32;
            if depth == 0 && k < n - 1 {
                ok = false;
                break;
            }
        }
        if !ok {
            break;
        }
        e = e[1..e.len() - 1].trim().to_string();
    }
    e
}

type Al = IndexMap<String, i64>;

fn alias_of(e: &str, al: &Al) -> Option<i64> {
    let s = strip(e);
    if let Some(m) = rx!(r"^(\w+)$").captures(&s) {
        if let Some(v) = al.get(&m[1]) {
            return Some(*v);
        }
    }
    if let Some(m) = rx!(r"^(\w+)\s*\+\s*\(?(-?\d+)\)?$").captures(&s) {
        if let Some(v) = al.get(&m[1]) {
            return m[2].parse::<i64>().ok().map(|x| v + x);
        }
    }
    None
}

fn subst(e: &str, env: &IndexMap<String, String>, al: &Al) -> String {
    let mut e = e.to_string();
    for _ in 0..6 {
        let n = rx!(r"\b[atv]\d+\b|\bv_\w+\b").replace_all(&e, |m: &Captures| {
            let w = &m[0];
            if let Some(&o) = al.get(w) {
                if o != 0 { format!("((__int64)this + {})", o) } else { "((__int64)this)".into() }
            } else if let Some(v) = env.get(w) {
                format!("({})", v)
            } else {
                w.to_string()
            }
        }).into_owned();
        if n == e {
            break;
        }
        e = n;
    }
    e
}

/// STORE: *(T*)((char*)(BASE) + OFF) = VAL;  ->  (ty, base, off, val)
fn store(s: &str) -> Option<(String, String, Option<String>, String)> {
    let m = rx!(r"^\*\(([\w ]+)\*\)\(\(char\*\)").captures(s)?;
    if !s.ends_with(';') {
        return None;
    }
    let k = m.get(0).unwrap().end();
    if s.as_bytes().get(k) != Some(&b'(') {
        return None;
    }
    let b = s.as_bytes();
    let (mut depth, mut j) = (0i32, k);
    for (jj, &c) in b.iter().enumerate().skip(k) {
        j = jj;
        depth += (c == b'(') as i32;
        depth -= (c == b')') as i32;
        if depth == 0 {
            break;
        }
    }
    let base = s[k..j + 1].to_string();
    let mm = rx!(r"^(?: \+ (\d+))?\) = (.*);$").captures(&s[j + 1..])?;
    Some((m[1].to_string(), base, mm.get(1).map(|x| x.as_str().to_string()), mm[2].to_string()))
}

fn call_re() -> &'static Regex {
    rx!(r"^(?:(?P<dst>\w+) = \([\w ]+\))?(?P<fn>FUN_[0-9a-f]+)\((?P<args>.*)\);$")
}
fn assign_re() -> &'static Regex {
    rx!(r"^(?P<dst>\w+) = (?P<val>.*);$")
}

/// build()'s parts
#[derive(Clone)]
pub struct Parts {
    end: i64,
    head: String,
    out_types: Vec<String>,
    cls: String,
    fields: Vec<String>,
    params: Vec<String>,
    inits: Vec<String>,
    decls: Vec<String>,
    pre: Vec<String>,
    body: Vec<String>,
    va: u64,
}

struct Member {
    kind: &'static str,
    func: String,
    args: Vec<String>,
    ptys: Vec<String>,
    ty: String,
    val: String,
    order: usize,
}

/// NotShape (a reason) or another Python exception (kind, message)
enum BErr {
    NotShape,
    Exc(LErr),
}

fn ns<T>() -> Result<T, BErr> {
    Err(BErr::NotShape)
}

fn build(text: &str, va: u64, states: &BTreeMap<i64, u64>) -> Result<Parts, BErr> {
    let (mut head, mut rest) = match text.split_once("\n\n") {
        Some((h, r)) => (h, r),
        None => (text, ""),
    };
    if rest.is_empty() {
        head = "";
        rest = text;
    }
    let Some((sigline, body)) = rest.split_once('\n') else {
        return Err(BErr::Exc(LErr { kind: "ValueError".into(), msg: "not enough values to unpack (expected 2, got 1)".into() }));
    };
    let sre = Regex::new(&format!(r"^(.*?) FUN_{:x}\((.*)\)$", va)).unwrap();
    let Some(m) = sre.captures(sigline) else { return ns() };
    let params: Vec<String> = m[2].split(',').map(|p| p.trim()).filter(|p| !p.is_empty() && *p != "void").map(|p| p.to_string()).collect();
    if params.first().map_or(true, |p| !p.ends_with(" a0")) {
        return ns();
    }
    let mut sigs: std::collections::HashMap<String, Vec<String>> = Default::default();
    for ln in head.split('\n') {
        if let Some(mm) = rx!(r"^(.*?) (FUN_[0-9a-f]+)\((.*)\);$").captures(ln) {
            sigs.entry(mm[2].to_string()).or_insert_with(|| mm[3].split(',').map(|t| t.trim()).filter(|t| !t.is_empty()).map(|t| t.to_string()).collect());
        }
    }
    let lines: Vec<&str> = body.trim_end_matches('\n').split('\n').collect();
    if lines[0] != "{" || *lines.last().unwrap() != "}" || lines.len() < 2 {
        return Err(BErr::Exc(LErr { kind: "AssertionError".into(), msg: String::new() }));
    }
    let lines = &lines[1..lines.len() - 1];
    let (mut decls, mut stmts): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for ln in lines {
        if stmts.is_empty() && rx!(r"^    [\w ]+\*? \w+(\[\d+\])?;$").is_match(ln) {
            decls.push(ln.to_string());
        } else {
            stmts.push(ln.to_string());
        }
    }
    let mut al: Al = IndexMap::new();
    al.insert("a0".into(), 0);
    let mut env: IndexMap<String, String> = IndexMap::new();
    let mut members: BTreeMap<i64, Member> = BTreeMap::new();
    let want: HashSet<i64> = states.keys().cloned().collect();
    let mut built: HashSet<i64> = HashSet::new();
    let mut k = 0;
    while k < stmts.len() {
        let s = stmts[k].trim().to_string();
        k += 1;
        if s.is_empty() {
            continue;
        }
        let done = built == want;
        let top = members.keys().next_back().copied().unwrap_or(-1);
        if done {
            let (mc, ms) = (call_re().captures(&s), store(&s));
            let fits = if let Some(mc) = mc.as_ref().filter(|mc| mc.name("dst").is_none()) {
                let a0 = split_args(&mc["args"]);
                a0.first().and_then(|a| alias_of(a, &al)).map_or(false, |off| off > top)
            } else if let Some((_, base, off, _)) = &ms {
                alias_of(base, &al).map_or(false, |b| b + off.as_deref().map_or(0, |o| o.parse().unwrap_or(0)) > top)
            } else {
                assign_re().is_match(&s) && mc.is_none() && !s.contains("FUN_") && !s.contains("))(")
            };
            if !fits {
                k -= 1;
                break;
            }
        }
        if ["if ", "if(", "}", "goto", "return", "else", "L_", "switch", "do ", "while"].iter().any(|p| s.starts_with(p))
            || s.ends_with(':') || s.ends_with('{') {
            return ns();
        }
        if let Some(mc) = call_re().captures(&s) {
            let args = split_args(&mc["args"]);
            let off = args.first().and_then(|a| alias_of(a, &al));
            let Some(off) = off.filter(|o| !members.contains_key(o)) else { return ns() };
            let func = mc["fn"].to_string();
            members.insert(off, Member {
                kind: if want.contains(&off) { "eh" } else { "obj" }, func: func.clone(),
                args: args[1..].iter().map(|a| subst(a, &env, &al)).collect(),
                ptys: sigs.get(&func).map(|v| v.iter().skip(1).cloned().collect()).unwrap_or_default(),
                ty: String::new(), val: String::new(), order: members.len() });
            if want.contains(&off) {
                built.insert(off);
            }
            if let Some(d) = mc.name("dst") {
                env.insert(d.as_str().to_string(), "0".into());
                return ns();
            }
            continue;
        }
        if let Some((ty, base, off, val)) = store(&s) {
            let Some(b) = alias_of(&base, &al) else { return ns() };
            let off = b + off.as_deref().map_or(0, |o| o.parse().unwrap_or(0));
            if members.contains_key(&off) {
                return ns();
            }
            let order = members.len();
            members.insert(off, Member { kind: "scalar", func: String::new(), args: vec![], ptys: vec![], ty: ty.trim().to_string(),
                                         val: subst(&val, &env, &al), order });
            continue;
        }
        if let Some(ma) = assign_re().captures(&s) {
            match alias_of(&ma["val"], &al) {
                Some(a) => {
                    al.insert(ma["dst"].to_string(), a);
                }
                None => {
                    let v = subst(&ma["val"], &env, &al);
                    env.insert(ma["dst"].to_string(), v);
                }
            }
            continue;
        }
        return ns();
    }
    if built != want {
        return ns();
    }
    let offs: Vec<i64> = members.keys().cloned().collect();
    if offs.iter().enumerate().any(|(n, o)| members[o].order != n) {
        return ns();
    }
    let tail: Vec<String> = stmts[k.min(stmts.len())..].to_vec();
    let (mut out_types, mut fields, mut inits) = (vec![], vec![], vec![]);
    let mut pos = 0i64;
    for (n, &off) in offs.iter().enumerate() {
        let mb = &members[&off];
        let nxt = offs.get(n + 1).copied();
        if off > pos {
            fields.push(format!("    unsigned char pad{:x}[{}];", pos, off - pos));
        }
        if mb.kind == "scalar" {
            let sz = match mb.ty.as_str() {
                "int" | "unsigned int" | "float" => 4,
                "short" | "unsigned short" => 2,
                "char" | "unsigned char" => 1,
                _ => 8,
            };
            if off % sz != 0 {
                return ns();
            }
            fields.push(format!("    {} f{:x};", mb.ty, off));
            inits.push(format!("f{:x}({})", off, mb.val));
            pos = off + sz;
            continue;
        }
        let sz = nxt.map_or(8, |x| x - off);
        let tn = if mb.kind == "eh" { format!("M{:x}_{:x}_FUN_{:x}", off, va, states[&off]) } else { format!("N{:x}_{:x}", off, va) };
        let store = if off % 8 == 0 && sz % 8 == 0 { format!("__int64 d[{}];", sz / 8) } else { format!("unsigned char d[{}];", sz) };
        let na = mb.args.len();
        let mut pt = if mb.ptys.is_empty() { vec!["__int64".to_string(); na] } else { mb.ptys.clone() };
        if pt.len() != na {
            pt.extend(vec!["__int64".to_string(); na]);
            pt.truncate(na);
        }
        let ps = pt.iter().enumerate().map(|(j, t)| format!("{} p{}", t, j)).collect::<Vec<_>>().join(", ");
        let call = format!("{}({})", mb.func, std::iter::once("(__int64)this".to_string()).chain((0..pt.len()).map(|j| format!("p{}", j)))
            .collect::<Vec<_>>().join(", "));
        out_types.push(format!("struct {} {{ {} {}({}) {{ {}; }}{} }};", tn, store, tn, ps, call,
                               if mb.kind == "eh" { format!(" ~{}();", tn) } else { String::new() }));
        fields.push(format!("    {} m{:x};", tn, off));
        inits.push(format!("m{:x}({})", off, mb.args.join(", ")));
        pos = off + sz;
    }
    let used: HashSet<String> = rx!(r"\b[atv]\d+\b|\bv_\w+\b").find_iter(&tail.join("\n")).map(|m| m.as_str().to_string()).collect();
    let mut pre = vec![];
    for (name, &off) in &al {
        if used.contains(name) {
            let plus = if off != 0 { format!(" + {}", off) } else { String::new() };
            pre.push(if name == "a0" { format!("    __int64 a0 = (__int64)this{};", plus) } else { format!("    {} = (__int64)this{};", name, plus) });
        }
    }
    for (name, val) in &env {
        if used.contains(name) {
            pre.push(format!("    {} = {};", name, val));
        }
    }
    for ln in &tail {
        if let Some(ma) = assign_re().captures(ln.trim()) {
            if let Some(a) = alias_of(&ma["val"], &al) {
                al.entry(ma["dst"].to_string()).or_insert(a);
            }
        }
    }
    let mut body_lines = vec![];
    for ln in &tail {
        let st = ln.trim();
        if let Some(mr) = rx!(r"^return(?: (.*))?;$").captures(st) {
            if let Some(g) = mr.get(1) {
                if alias_of(g.as_str(), &al) != Some(0) && g.as_str().trim() != "0" {
                    return ns();
                }
            }
            body_lines.push(format!("{}return;", &ln[..ln.len() - ln.trim_start().len()]));
            continue;
        }
        body_lines.push(ln.clone());
    }
    while body_lines.last().map_or(false, |l| l.trim() == "return;") {
        body_lines.pop();
    }
    let mut keep_decls = vec![];
    for d in &decls {
        let Some(m) = rx!(r"\b(\w+);$").captures(d) else {
            return Err(BErr::Exc(LErr { kind: "AttributeError".into(), msg: "'NoneType' object has no attribute 'group'".into() }));
        };
        if used.contains(&m[1]) && &m[1] != "a0" {
            keep_decls.push(d.clone());
        }
    }
    Ok(Parts { end: pos, head: head.to_string(), out_types, cls: format!("C_{:x}", va), fields, params: params[1..].to_vec(), inits,
               decls: keep_decls, pre, body: body_lines, va })
}

fn render(p: &Parts, body: Option<&[String]>, names: Option<&IndexMap<String, String>>, head: Option<&str>) -> String {
    let empty = IndexMap::new();
    let names = names.unwrap_or(&empty);
    let ps = p.params.iter().map(|q| {
        let (ty, nm) = q.rsplit_once(' ').unwrap_or(("", q));
        format!("{} {}", ty, names.get(nm).map_or(nm, |s| s.as_str()))
    }).collect::<Vec<_>>().join(", ");
    let inits: Vec<String> = if names.is_empty() { p.inits.clone() } else {
        p.inits.iter().map(|x| rx!(r"\b(a\d+)\b").replace_all(x, |m: &Captures| names.get(&m[1]).cloned().unwrap_or(m[1].to_string())).into_owned()).collect()
    };
    let h = head.filter(|h| !h.is_empty()).unwrap_or(&p.head);
    let mut src: Vec<String> = if !h.trim().is_empty() { vec![h.trim_end().to_string(), String::new()] } else { vec![] };
    src.extend(p.out_types.iter().cloned());
    src.push(format!("struct {} {{", p.cls));
    src.extend(p.fields.iter().cloned());
    src.push(format!("    {}({});", p.cls, ps));
    src.push("};".into());
    src.push(format!("{}::{}({})", p.cls, p.cls, if ps.is_empty() { "void" } else { &ps }));
    src.push(format!("    : {}", inits.join(", ")));
    src.push("{".into());
    match body {
        Some(b) => src.extend(b.iter().cloned()),
        None => src.extend(p.decls.iter().chain(&p.pre).chain(&p.body).cloned()),
    }
    src.push("}".into());
    let text = src.join("\n") + "\n";
    if head.is_some() { rx!(r"\bg_([0-9a-f]{9})\b").replace_all(&text, "DAT_$1").into_owned() } else { text }
}

fn unparen(e: &str) -> String {
    let mut e = e.to_string();
    for _ in 0..12 {
        let n = sub_lb(rx!(r"\(\s*([\w.]+)\s*\)"), &e, |b| !b.chars().next_back().map_or(false, |c| c.is_alphanumeric() || c == '_' || c == ']'),
                       |m| m[1].to_string());
        if n == e {
            break;
        }
        e = n;
    }
    e
}

fn clean(e: &str) -> String {
    if e.contains("this") {
        return e.to_string();
    }
    let e = unparen(&strip(e));
    let e = sub_lb(rx!(r"\b(g_[0-9a-f]{9}|DAT_[0-9a-f]{9})\b"), &e,
                   |b| !b.chars().next_back().map_or(false, |c| c.is_alphanumeric() || c == '_' || c == '*') && !b.ends_with("(__int64)"),
                   |m| format!("(__int64){}", &m[1]));
    rx!(r"\(\(+(\*\([\w ]+\*\)\w+)\)+\)").replace_all(&e, "$1").into_owned()
}

fn szof(t: &str) -> Option<i64> {
    Some(match t {
        "__int64" | "unsigned __int64" | "double" => 8,
        "int" | "unsigned int" | "float" => 4,
        "short" | "unsigned short" => 2,
        "char" | "unsigned char" | "bool" => 1,
        _ => return None,
    })
}

/// as_fields: stores to self+off past the members become fields; None when the body stays as it is
fn as_fields(p: &Parts, bl: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let fs = rx!(r"^(\s*)\*\(([\w ]+)\*\)\(\(char\*\)self \+ (0x[0-9a-f]+|\d+)\) = (.*);$");
    let num = |s: &str| if let Some(h) = s.strip_prefix("0x") { i64::from_str_radix(h, 16).unwrap_or(0) } else { s.parse().unwrap_or(0) };
    let mut seen: BTreeMap<i64, String> = BTreeMap::new();
    for ln in bl {
        if let Some(m) = fs.captures(ln) {
            let off = num(&m[3]);
            let ty = m[2].trim().to_string();
            let Some(sz) = szof(&ty) else { return None };
            if off < p.end || off % sz != 0 || seen.get(&off).map_or(false, |t| *t != ty) {
                return None;
            }
            seen.insert(off, ty);
        }
    }
    if seen.is_empty() {
        return None;
    }
    for ln in bl {
        if fs.is_match(ln) {
            continue;
        }
        for off in seen.keys() {
            if Regex::new(&format!(r"self \+ (?:0x{:x}|{})\b", off, off)).unwrap().is_match(ln) {
                return None;
            }
        }
    }
    let offs: Vec<i64> = seen.keys().cloned().collect();
    if offs.windows(2).any(|w| w[0] + szof(&seen[&w[0]]).unwrap() > w[1]) {
        return None;
    }
    let mut fields = p.fields.clone();
    let mut pos = p.end;
    for off in &offs {
        if *off > pos {
            fields.push(format!("    unsigned char pad{:x}[{}];", pos, off - pos));
        }
        fields.push(format!("    {} f{:x};", seen[off], off));
        pos = off + szof(&seen[off]).unwrap();
    }
    let out = bl.iter().map(|ln| match fs.captures(ln) {
        Some(m) => format!("{}f{:x} = {};", &m[1], num(&m[3]), &m[4]),
        None => ln.clone(),
    }).collect();
    Some((fields, out))
}

/// tidied: constructor texts whose body after the members went through tidy64, most rewritten first
fn tidied(p: &Parts) -> Vec<String> {
    let sig = std::iter::once("__int64 a0".to_string()).chain(p.params.iter().cloned()).collect::<Vec<_>>().join(", ");
    let body: Vec<String> = p.decls.iter().cloned().chain(p.pre.iter().map(|x| x.replace("(__int64)this", "a0"))).chain(p.body.iter().cloned()).collect();
    let mut ic = p.clone();
    ic.inits = p.inits.iter().map(|x| clean(x)).collect();
    if !p.body.iter().any(|l| !l.trim().is_empty()) {
        return vec![render(&ic, Some(&[]), None, Some(&p.head)), render(p, Some(&[]), None, None)];
    }
    let pseudo = format!("{}void FUN_{:x}({})\n{{\n{}\n}}\n", if p.head.trim().is_empty() { String::new() } else { format!("{}\n\n", p.head) },
                         p.va, sig, body.join("\n"));
    let Ok(cands) = crate::tidy::tidy(&pseudo) else { return vec![] };
    let fre = Regex::new(&format!(r"(?s)^void FUN_{:x}\((.*)\)\n\{{\n(.*)\n\}}\n?$", p.va)).unwrap();
    let mut out = vec![];
    for (_, t) in cands {
        let (mut hd, mut rest) = t.split_once("\n\n").unwrap_or((&t, ""));
        if rest.is_empty() {
            hd = "";
            rest = &t;
        }
        let Some(m) = fre.captures(rest) else { continue };
        let pn: Vec<String> = m[1].split(',').map(|x| x.trim().rsplit(' ').next().unwrap_or("").to_string()).collect();
        if pn.len() != p.params.len() + 1 {
            continue;
        }
        let pn: Vec<String> = pn.into_iter().enumerate().map(|(j, n)| if n.starts_with("unused") { format!("arg{}", j) } else { n }).collect();
        let names: IndexMap<String, String> = pn[1..].iter().enumerate().map(|(j, n)| (format!("a{}", j + 1), n.clone())).collect();
        let mut bl: Vec<String> = m[2].split('\n').map(|s| s.to_string()).collect();
        let selfre = Regex::new(&format!(r"\b{}\b", regex::escape(&pn[0]))).unwrap();
        if bl.iter().any(|l| selfre.is_match(l)) {
            bl = std::iter::once("    __int64 self = (__int64)this;".to_string())
                .chain(bl.iter().map(|l| selfre.replace_all(l, "self").into_owned())).collect();
        }
        bl.retain(|l| !rx!(r"^\s*return( 0)?;$").is_match(l));
        let have: HashSet<String> = rx!(r"\b(FUN_[0-9a-f]+|DAT_[0-9a-f]+)\b").captures_iter(hd)
            .filter(|c| matches!(hd[c.get(0).unwrap().end()..].chars().next(), Some('[' | '(')))
            .map(|c| c[1].to_string()).collect();
        let extra: Vec<String> = p.head.split('\n').filter(|l| !l.trim().is_empty() && !have.iter().any(|h| l.contains(h.as_str())))
            .map(|l| rx!(r"\bg_([0-9a-f]{9})\b").replace_all(l, "DAT_$1").into_owned()).collect();
        let h2 = hd.split('\n').filter(|l| !l.trim().is_empty()).map(|s| s.to_string())
            .chain(extra.into_iter().filter(|x| !hd.contains(x.as_str()))).collect::<Vec<_>>().join("\n");
        if let Some((fl, bf)) = as_fields(p, &bl) {
            let mut q = ic.clone();
            q.fields = fl;
            out.push(render(&q, Some(&bf), Some(&names), Some(&h2)));
        }
        out.push(render(&ic, Some(&bl), Some(&names), Some(&h2)));
        out.push(render(p, Some(&bl), Some(&names), Some(&h2)));
    }
    out
}

/// ctor_text: (the raw constructor text, its parts), or None when the function is not this shape
pub fn ctor_text(img: &Image, va: u64, size: u64, opts: &Opts) -> Result<Option<(String, Parts)>, LErr> {
    let info = img.with_eh(|e| -> Result<Option<BTreeMap<i64, u64>>, String> {
        let Some(info) = eh64::eh_info(e, va, None)? else { return Ok(None) };
        if !info.tries.is_empty() {
            return Ok(None);
        }
        let mut states = BTreeMap::new();
        for s in &info.states {
            let Some(c) = s.cleanup.as_ref().filter(|c| c.calls.len() == 1) else { return Ok(None) };
            let Some(eh64::Rcx::Home(0, a)) = c.calls[0].rcx else { return Ok(None) };
            if states.contains_key(&a) {
                return Ok(None);
            }
            states.insert(a, c.calls[0].target);
        }
        Ok(if states.is_empty() { None } else { Some(states) })
    }).and_then(|x| x).map_err(|e| LErr { kind: "RuntimeError".into(), msg: e })?;
    let Some(states) = info else { return Ok(None) };
    let o = opts.with("callee_args", OV::Int(1)).without("eh");
    let (text, _) = unit(img, va, size, &o)?;
    match build(&text, va, &states) {
        Ok(p) => Ok(Some((render(&p, None, None, None), p))),
        Err(BErr::NotShape) => Ok(None),
        Err(BErr::Exc(e)) => Err(e),
    }
}

/// ctor_texts: the tidied constructor texts first, the raw one last ([] when not this shape)
pub fn ctor_texts(img: &Image, va: u64, size: u64, opts: &Opts) -> Result<Vec<String>, LErr> {
    let Some((raw, parts)) = ctor_text(img, va, size, opts)? else { return Ok(vec![]) };
    let mut out: Vec<String> = vec![];
    for t in tidied(&parts).into_iter().chain(std::iter::once(raw)) {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// `c2scope ehobj64 VA [VA ...]`: each function's constructor-mode text (`_all VA ..`: every text of ctor_texts as
/// `=== n` + text, the parity driver)
pub fn run(mut argv: Vec<String>) -> i32 {
    let all = argv.first().map_or(false, |a| a == "_all");
    if all {
        argv.remove(0);
    }
    let img = match open_image(crate::binary_default().as_deref()) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    for a in &argv {
        let Ok(va) = u64::from_str_radix(a.trim().trim_start_matches("0x").trim_start_matches("0X"), 16) else {
            return tb(&format!("ValueError: invalid literal for int() with base 16: '{}'", a));
        };
        let Some(end) = img.pdata().get(&va).map(|x| x.0) else { return tb(&format!("KeyError: {}", va)) };
        match guard(|| ctor_texts(&img, va, end - va, &Opts::new())) {
            Ok(ts) if all && !ts.is_empty() => {
                for (n, t) in ts.iter().enumerate() {
                    println!("=== {}
{}", n, t);
                }
            }
            Ok(ts) if !ts.is_empty() => println!("{}", ts[0]),
            Ok(_) => println!("0x{:x}: not constructor-shaped", va),
            Err(e) => return tb(&imported_exc(&e)),
        }
    }
    0
}
