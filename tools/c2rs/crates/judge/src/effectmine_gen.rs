//! tools/effectmine.py's mutation generators (agent R): the helper templates, the unit's top-level positions, GenCtx,
//! effectmine's own generators, realize.py's code-neutral constructs over the whole body (g_copy .. g_helperbind, with
//! _more_decls / _ifstmt / _eqif_cond ..), generate() and site_context(). Positions are byte offsets (Python's are
//! character offsets: equal on ASCII sources).

use indexmap::IndexMap;
use lift2il::py::{catch, raise};
use realize::rw::{self, decl_at, ident, ident0, is_kw, nl, pfx, py_strip, stmt, Body, Def, ASSIGN, KEYWORDS};
use regex::Regex;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use trace::pyjson::J;

macro_rules! re {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}

pub type Ed = (usize, usize, String);

/// One generated mutation: (family / class, description, edits, tail, meta)
#[derive(Clone, Debug)]
pub struct Item {
    pub fam: String,
    pub desc: String,
    pub edits: Vec<Ed>,
    pub tail: String,
    pub meta: Vec<(&'static str, J)>,
}

fn it(fam: &str, desc: String, edits: Vec<Ed>, meta: Vec<(&'static str, J)>) -> Item {
    Item { fam: fam.to_string(), desc, edits, tail: String::new(), meta }
}

fn mi(i: i64) -> Vec<(&'static str, J)> {
    vec![("i", J::Int(i))]
}

// ------------------------------------------------------------------------------------------------- helpers

pub const HELPERS: [(&str, &str); 14] = [
    ("hs_bind", "template<class HsT> __forceinline HsT& hs_bind(HsT& x) { HsT& r = x; return r; }"),
    ("hs_id", "template<class HsT> __forceinline HsT hs_id(HsT x) { return x; }"),
    ("hs_cp", "template<class HsT> __forceinline HsT hs_cp(HsT x) { HsT r = x; return r; }"),
    ("hs_nop", "template<class HsT> __forceinline void hs_nop(HsT) { }"),
    ("hs_nopr", "template<class HsT> __forceinline void hs_nopr(const HsT&) { }"),
    ("rz_g", "template<class RzT> struct rz_g { static RzT v; };"),
    ("rz_keep", "template<class RzT> __forceinline void rz_keep(RzT x) { rz_g<RzT>::v = x; }"),
    ("rz_ret", "template<class RzT> RzT rz_ret();"),
    ("rz_ext", "extern int rz_ext(int);"),
    ("rz_sub", "template<class RzT> struct rz_sub { RzT v; __forceinline RzT& get() { return v; } };"),
    ("em_cr", "template<class EmT> __forceinline const EmT& em_cr(const EmT& x) { return x; }"),
    ("em_v", "template<class EmT> struct em_v { EmT v; __forceinline em_v(const EmT& x) : v(x) { } __forceinline EmT get() const { return v; } };"),
    ("em_mkv", "template<class EmT> __forceinline em_v<EmT> em_mkv(const EmT& x) { return em_v<EmT>(x); }"),
    ("em_idr", "template<class EmT> __forceinline EmT em_idr(const EmT& x) { EmT r(x); return r; }"),
];

fn helper_re() -> &'static Regex {
    re!(r"\b(hs_bind|hs_id|hs_cp|hs_nop|hs_nopr|rz_g|rz_keep|rz_ret|rz_ext|rz_sub|em_cr|em_v|em_mkv|em_idr)\b")
}

/// helpers_used(edits, tail), sorted
pub fn helpers_used(edits: &[Ed], tail: &str) -> Vec<String> {
    let mut used: BTreeSet<String> = BTreeSet::new();
    for e in edits {
        used.extend(helper_re().captures_iter(&e.2).map(|m| m[1].to_string()));
    }
    used.extend(helper_re().captures_iter(tail).map(|m| m[1].to_string()));
    for h in used.clone() {
        match h.as_str() {
            "rz_keep" => {
                used.insert("rz_g".into());
            }
            "em_mkv" => {
                used.insert("em_v".into());
            }
            _ => {}
        }
    }
    used.into_iter().collect()
}

pub fn defined_helpers(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for (nm, _) in HELPERS {
        let e = regex::escape(nm);
        if Regex::new(&format!(r"(?:inline|__forceinline)[^;{{]*\b{}\s*\(", e)).unwrap().is_match(text)
            || Regex::new(&format!(r"\bstruct\s+{}\b", e)).unwrap().is_match(text)
            || Regex::new(&format!(r"\bextern\s+int\s+{}\s*\(", e)).unwrap().is_match(text) {
            out.insert(nm.to_string());
        }
    }
    out
}

/// The helper definitions of the set hs (minus those the source defines), one line.
pub fn prelude(hs: &[String], have: &HashSet<String>) -> String {
    let ls: Vec<&str> = HELPERS.iter().filter(|(h, _)| hs.iter().any(|x| x == h) && !have.contains(*h)).map(|x| x.1).collect();
    if ls.is_empty() { String::new() } else { ls.join(" ") + "\n" }
}

// ------------------------------------------------------------------------------------------------- top level

fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

fn find_from(t: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    (from..t.len()).find(|&j| t[j..].starts_with(pat))
}

/// _toplevel(text, k): (construct start, opaque depth at k)
pub fn toplevel(text: &str, k: usize) -> (usize, usize) {
    let t = text.as_bytes();
    let n = t.len();
    let (mut i, mut stack, mut boundary, mut outer): (usize, Vec<bool>, usize, Option<usize>) = (0, vec![], 0, None);
    let mut lastword: Vec<String> = vec![];
    let mut bol = true;
    while i < k && i < n {
        let ch = t[i];
        if bol && ch == b'#' {
            let mut j = i;
            let e = loop {
                let e = find_from(t, j, b"\n").unwrap_or(n);
                if e > 0 && t[e - 1] == b'\\' {
                    j = e + 1;
                    continue;
                }
                break e;
            };
            i = e;
            continue;
        }
        if ch == b'\n' {
            bol = true;
            i += 1;
            continue;
        }
        if ch == b' ' || ch == b'\t' || ch == b'\r' {
            i += 1;
            continue;
        }
        bol = false;
        if t[i..].starts_with(b"//") {
            i = find_from(t, i, b"\n").unwrap_or(n);
            continue;
        }
        if t[i..].starts_with(b"/*") {
            i = find_from(t, i + 2, b"*/").map(|e| e + 2).unwrap_or(n);
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let mut j = i + 1;
            while j < n && t[j] != ch {
                j += if t[j] == b'\\' { 2 } else { 1 };
            }
            i = j + 1;
            continue;
        }
        if (ch as char).is_ascii_alphabetic() || ch == b'_' || ch >= 0x80 {
            let mut j = i;
            while j < n && alnum(t[j]) {
                j += 1;
            }
            lastword.push(String::from_utf8_lossy(&t[i..j]).to_string());
            if lastword.len() > 4 {
                lastword.remove(0);
            }
            i = j;
            continue;
        }
        let any = |s: &Vec<bool>| s.iter().any(|&x| x);
        if ch == b'{' {
            let lo = i.saturating_sub(12);
            let opaque = !(lastword.iter().any(|w| w == "namespace")
                || (lastword.iter().any(|w| w == "extern") && t[lo..i].iter().filter(|&&c| c == b'"').count() >= 2));
            if opaque && !any(&stack) {
                outer = Some(boundary);
            }
            stack.push(opaque);
            if !any(&stack) {
                boundary = i + 1;
            }
        } else if ch == b'}' {
            stack.pop();
            if !any(&stack) {
                boundary = i + 1;
            }
        } else if ch == b';' && !any(&stack) {
            boundary = i + 1;
        }
        if ch == b'{' || ch == b'}' || ch == b';' {
            lastword.clear();
        }
        i += 1;
    }
    let depth = stack.iter().filter(|&&s| s).count();
    let start = if depth == 0 { Some(boundary) } else { outer };
    (skip_ws(text, start.unwrap_or(0), k), depth)
}

fn skip_ws(text: &str, mut i: usize, k: usize) -> usize {
    let t = text.as_bytes();
    let n = t.len();
    while i < k {
        if i >= n {
            break;
        }
        if matches!(t[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else if t[i..].starts_with(b"//") {
            i = find_from(t, i, b"\n").map(|e| e + 1).unwrap_or(n);
        } else if t[i..].starts_with(b"/*") {
            i = find_from(t, i + 2, b"*/").map(|e| e + 2).unwrap_or(n);
        } else if t[i] == b'#' && (i == 0 || t[i - 1] == b'\n') {
            i = find_from(t, i, b"\n").map(|e| e + 1).unwrap_or(n);
        } else {
            break;
        }
    }
    i.min(k)
}

// ------------------------------------------------------------------------------------------------- context

pub struct GenCtx {
    pub text: String,
    pub fd: Def,
    pub cls: Option<String>,
    pub b: Body,
    pub line0: i64,
    /// the base's blocks: (block, its source line offsets)
    pub blocks: Vec<(i64, Vec<i64>)>,
    /// the base's registers per named value
    pub regs: IndexMap<String, Vec<String>>,
    pub mtype: Rc<RefCell<HashMap<String, Option<String>>>>,
}

impl GenCtx {
    pub fn new(text: &str, func: &str, blocks: Vec<(i64, Vec<i64>)>, regs: IndexMap<String, Vec<String>>,
               mtype: Rc<RefCell<HashMap<String, Option<String>>>>) -> GenCtx {
        let (fd, cls) = realize::x64::find_def(text, func);
        let mut b = Body::new(text, &fd, cls.as_deref());
        more_decls(&mut b);
        let line0 = nl(text, 0, fd.4) as i64;
        GenCtx { text: text.to_string(), fd, cls, b, line0, blocks, regs, mtype }
    }

    pub fn lineoff(&self, tok: usize) -> i64 {
        nl(&self.text, 0, self.b.toks[tok].1) as i64 - self.line0
    }

    fn t(&self, i: usize) -> &str {
        &self.b.toks[i].0
    }

    /// B.toks[i - 1][0] with Python's negative index
    fn tm1(&self, i: usize) -> &str {
        let n = self.b.toks.len();
        &self.b.toks[(i + n - 1) % n].0
    }

    fn s(&self, i: usize) -> usize {
        self.b.toks[i].1
    }

    fn e(&self, i: usize) -> usize {
        self.b.toks[i].2
    }
}

fn kw_but(t: &str, but: &[&str]) -> bool {
    KEYWORDS.contains(&t) && !but.contains(&t)
}

/// realize._more_decls: every declarator of a plain declaration statement
fn more_decls(b: &mut Body) {
    const TYQ: [&str; 8] = ["const", "unsigned", "signed", "struct", "class", "volatile", "long", "short"];
    let n = b.toks.len();
    let mut added: Vec<String> = vec![];
    for &i in &b.starts.clone() {
        let mut q = i;
        while q < n && (ident(&b.toks[q].0) || matches!(b.toks[q].0.as_str(), "*" | "&" | "::" | "<" | ">")) {
            q += 1;
        }
        if q >= n || !matches!(b.toks[q].0.as_str(), "," | "=" | ";" | "[") || q - i < 2 {
            continue;
        }
        if kw_but(&b.toks[i].0, &TYQ) || b.paren[i] != 0 {
            continue;
        }
        let nm_k = q - 1;
        if !ident(&b.toks[nm_k].0) {
            continue;
        }
        let tyk: Vec<&str> = (i..nm_k).map(|k| b.toks[k].0.as_str()).collect();
        let stars: String = tyk.iter().filter(|x| **x == "*" || **x == "&").copied().collect();
        let base = tyk.iter().filter(|x| **x != "*" && **x != "&").copied().collect::<Vec<_>>().join(" ").replace(" :: ", "::");
        if base.is_empty() || !ident0(&base) {
            continue;
        }
        let mut decls = vec![(nm_k, stars)];
        let (mut j, mut d) = (q, 0i64);
        while j < n && !(b.toks[j].0 == ";" && d == 0) {
            let x = b.toks[j].0.as_str();
            d += matches!(x, "(" | "[" | "{") as i64;
            d -= matches!(x, ")" | "]" | "}") as i64;
            if x == "," && d == 0 {
                let (mut k, mut st) = (j + 1, String::new());
                while k < n && matches!(b.toks[k].0.as_str(), "*" | "&") {
                    st += &b.toks[k].0;
                    k += 1;
                }
                if k + 1 < n && ident(&b.toks[k].0) && matches!(b.toks[k + 1].0.as_str(), "," | "=" | ";" | "[") {
                    decls.push((k, st));
                }
            }
            j += 1;
        }
        for (k, st) in decls {
            let nm = b.toks[k].0.clone();
            if !b.vars.contains_key(&nm) && !is_kw(&nm) {
                b.vars.insert(nm.clone(), (py_strip(&format!("{} {}", base, st)).to_string(), k as i64));
                added.push(nm);
            }
        }
    }
    for nm in added {
        let d = b.vars[&nm].1;
        let u: Vec<usize> = (0..n).filter(|&k| b.toks[k].0 == nm && k as i64 != d
            && (k == 0 || !matches!(b.toks[k - 1].0.as_str(), "." | "->" | "::"))).collect();
        b.uses.insert(nm, u);
    }
}

// ------------------------------------------------------------------------------------------------- token helpers

fn is_id_or_num(t: &str) -> bool {
    ident(t) || t.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn pmatch(c: &GenCtx, i: usize) -> Option<usize> {
    let o = c.t(i);
    let cl = match o {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => raise("KeyError", rw_repr(o)),
    };
    let mut d = 0i64;
    for k in i..c.b.toks.len() {
        let x = c.t(k);
        d += (x == o) as i64;
        d -= (x == cl) as i64;
        if d == 0 {
            return Some(k);
        }
    }
    None
}

fn rw_repr(s: &str) -> String {
    il2c::py_repr(s)
}

fn match_back(c: &GenCtx, j: usize) -> Option<usize> {
    let cl = c.t(j);
    let o = if cl == ")" { "(" } else { "[" };
    let mut d = 0i64;
    for k in (0..=j).rev() {
        let x = c.t(k);
        d += (x == cl) as i64;
        d -= (x == o) as i64;
        if d == 0 {
            return Some(k);
        }
    }
    None
}

fn prim_end(c: &GenCtx, i: usize) -> Option<usize> {
    let n = c.b.toks.len();
    let t = if i < n { c.t(i) } else { "" };
    let mut k = if t == "(" {
        pmatch(c, i)? + 1
    } else if is_id_or_num(t) && (!is_kw(t) || t == "this") {
        i + 1
    } else {
        return None;
    };
    while k < n {
        let x = c.t(k);
        if (x == "." || x == "->") && k + 1 < n && ident(c.t(k + 1)) {
            k += 2;
        } else if x == "[" || x == "(" {
            k = pmatch(c, k)? + 1;
        } else {
            break;
        }
    }
    Some(k)
}

fn prim_start(c: &GenCtx, j: usize) -> Option<usize> {
    let mut k = j as i64;
    while k >= 0 {
        let ku = k as usize;
        let x = c.t(ku);
        if x == ")" || x == "]" {
            let o = match_back(c, ku)?;
            if o > 0 && ((ident(c.t(o - 1)) && !is_kw(c.t(o - 1))) || matches!(c.t(o - 1), ")" | "]")) {
                k = o as i64 - 1;
                continue;
            }
            if x == "]" {
                return None;
            }
            return if o == 0 || !matches!(c.t(o - 1), "." | "->") { Some(o) } else { None };
        }
        if is_id_or_num(x) && (!is_kw(x) || x == "this") {
            if ku > 1 && matches!(c.t(ku - 1), "." | "->") {
                k -= 2;
                continue;
            }
            if ku > 0 && c.t(ku - 1) == "::" {
                return None;
            }
            return Some(ku);
        }
        return None;
    }
    None
}

fn is_assign(t: &str) -> bool {
    ASSIGN.contains(&t)
}

fn src<'a>(c: &'a GenCtx, i: usize, j: usize) -> &'a str {
    c.b.src(i, j)
}

fn ws_eq(a: &str, b: &str) -> bool {
    let f = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    f(a) == f(b)
}

// ------------------------------------------------------------------------------------------------- effectmine's generators

const SAFE_L: [&str; 13] = ["(", ",", ";", "{", "}", "=", "return", "&&", "||", "?", ":", "!", ""];
const SAFE_R: [&str; 7] = [")", ",", ";", "&&", "||", "?", ":"];

fn commute_of(op: &str) -> Option<&'static str> {
    Some(match op {
        "+" => "+", "*" => "*", "&" => "&", "|" => "|", "^" => "^", "==" => "==", "!=" => "!=",
        "<" => ">", ">" => "<", "<=" => ">=", ">=" => "<=",
        _ => return None,
    })
}

fn safe_l(t: &str) -> bool {
    (SAFE_L.contains(&t) && !t.is_empty()) || is_assign(t)
}

fn gen_commute(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut out = vec![];
    for i in 1..n.saturating_sub(1) {
        let op = c.t(i);
        let Some(cop) = commute_of(op) else { continue };
        if c.t(i + 1) == "=" {
            continue;
        }
        let (Some(a), Some(z)) = (prim_start(c, i - 1), prim_end(c, i + 1)) else { continue };
        if a == 0 || z >= n {
            continue;
        }
        if !safe_l(c.t(a - 1)) || !(SAFE_R.contains(&c.t(z)) || c.t(z) == "]") {
            continue;
        }
        if c.t(a - 1) == "(" && a >= 2 && c.t(a - 2) == "for" {
            continue;
        }
        if (op == "*" || op == "&") && !((a..i).any(|q| b.vars.contains_key(c.t(q))) || c.t(a).starts_with(|ch: char| ch.is_ascii_digit())
            || matches!(c.t(i - 1), ")" | "]")) {
            continue;
        }
        if (op == "<" || op == ">") && (c.t(a) == "template" || (c.t(a).starts_with(|ch: char| ch.is_ascii_uppercase()) && !b.vars.contains_key(c.t(a)))) {
            continue;
        }
        let (l, r) = (src(c, a, i), src(c, i + 1, z));
        let kind = if matches!(op, "<" | ">" | "<=" | ">=") { "cmpflip" } else { "commute" };
        out.push(it(kind, format!("`{} {} {}` as `{} {} {}` at line +{}", pfx(l, 24), op, pfx(r, 24), pfx(r, 24), cop, pfx(l, 24), c.lineoff(i)),
                    vec![(c.s(a), c.e(z - 1), format!("{} {} {}", r, cop, l))], vec![("op", J::Str(op.into())), ("i", J::Int(i as i64))]));
    }
    out
}

const BOPS: [&str; 8] = ["+", "-", "*", "&", "|", "^", "<<", ">>"];

fn gen_compound(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let toks: Vec<&str> = (i..j).map(|q| c.t(q)).collect();
        let Some(eq) = toks.iter().position(|t| is_assign(t)) else { continue };
        if eq == 0 || toks[..eq].iter().any(|t| matches!(*t, "(" | "++" | "--" | ",")) || decl_at(&b.text, c.s(i)).is_some() {
            continue;
        }
        let lhs = src(c, i, i + eq);
        let (ra0, rz0) = (i + eq + 1, j - 1);
        if ra0 >= rz0 {
            continue;
        }
        let rhs = src(c, ra0, rz0);
        let op = toks[eq];
        let base = &op[..op.len() - 1];
        if op != "=" && BOPS.contains(&base) {
            out.push(it("compound.expand", format!("`{} {} ..` as `{} = {} {} (..)` at line +{}", pfx(lhs, 24), op, pfx(lhs, 20), pfx(lhs, 20), base, c.lineoff(i)),
                        vec![(c.s(i), c.e(j - 1), format!("{} = {} {} ({});", lhs, lhs, base, rhs))], mi(i as i64)));
        } else if op == "=" {
            let n = eq;
            let sl = |a: usize, z: usize| -> Vec<&str> { toks[a.min(toks.len())..z.min(toks.len())].to_vec() };
            if sl(eq + 1, eq + 1 + n) == toks[..eq] && eq + 1 + n < toks.len() - 1 {
                let bop = toks[eq + 1 + n];
                if BOPS.contains(&bop) {
                    let ra = i + eq + 2 + n;
                    if prim_end(c, ra) == Some(j - 1) {
                        out.push(it("compound.fold", format!("`{} = {} {} ..` as `{} {}= ..` at line +{}", pfx(lhs, 20), pfx(lhs, 20), bop, pfx(lhs, 20), bop, c.lineoff(i)),
                                    vec![(c.s(i), c.e(j - 1), format!("{} {}= {};", lhs, bop, src(c, ra, j - 1)))], mi(i as i64)));
                    }
                }
            }
        }
    }
    out
}

fn gen_incdec(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let toks: Vec<&str> = (i..j).map(|q| c.t(q)).collect();
        let (v, op) = if toks.len() == 3 && matches!(toks[1], "++" | "--") && ident(toks[0]) {
            (toks[0], toks[1])
        } else if toks.len() == 3 && matches!(toks[0], "++" | "--") && ident(toks[1]) {
            (toks[1], toks[0])
        } else {
            continue;
        };
        let txt = src(c, i, j);
        let o0 = &op[..1];
        for alt in [format!("{}{};", op, v), format!("{}{};", v, op), format!("{} {}= 1;", v, o0), format!("{} = {} {} 1;", v, v, o0)] {
            if alt.replace(' ', "") != txt.replace(' ', "") {
                out.push(it("incdec", format!("`{}` as `{}` at line +{}", txt, alt, c.lineoff(i)), vec![(c.s(i), c.e(j - 1), alt)], mi(i as i64)));
            }
        }
    }
    out
}

fn gen_nullcmp(c: &GenCtx) -> Vec<Item> {
    let n = c.b.toks.len();
    let mut out = vec![];
    for i in 0..n.saturating_sub(2) {
        if !matches!(c.t(i), "if" | "while") || c.t(i + 1) != "(" {
            continue;
        }
        let Some(pc) = pmatch(c, i + 1) else { continue };
        let a = i + 2;
        let neg = c.t(a) == "!";
        let a1 = if neg { a + 1 } else { a };
        let z = prim_end(c, a1);
        if z == Some(pc) {
            let z = pc;
            let e = src(c, a1, z);
            out.push(it("nullcmp.add", format!("`{}` as `{} {} 0` at line +{}", pfx(src(c, a, z), 30), pfx(e, 30), if neg { "==" } else { "!=" }, c.lineoff(i)),
                        vec![(c.s(a), c.e(z - 1), format!("{} {} 0", e, if neg { "==" } else { "!=" }))], mi(i as i64)));
            continue;
        }
        if let Some(z) = prim_end(c, a) {
            if z + 2 == pc && matches!(c.t(z), "==" | "!=") && matches!(c.t(z + 1), "0" | "NULL") {
                let e = src(c, a, z);
                let bang = if c.t(z) == "==" { "!" } else { "" };
                out.push(it("nullcmp.drop", format!("`{}` as `{}{}` at line +{}", pfx(src(c, a, pc), 30), bang, pfx(e, 30), c.lineoff(i)),
                            vec![(c.s(a), c.e(pc - 1), format!("{}{}", bang, e))], mi(i as i64)));
            }
        }
    }
    out
}

fn gen_index(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut out = vec![];
    for (v, uses) in &b.uses {
        let ty = &b.vars[v].0;
        if !ty.contains('*') || ty.contains('&') {
            continue;
        }
        for &i in uses {
            if i + 1 < n && c.t(i + 1) == "[" {
                let k = pmatch(c, i + 1);
                let Some(k) = k else { continue };
                if i > 0 && matches!(c.t(i - 1), "." | "->" | "&") {
                    continue;
                }
                if k + 1 < n && matches!(c.t(k + 1), "." | "->" | "[") {
                    continue;
                }
                let idx = src(c, i + 2, k);
                out.push(it("index", format!("`{}[{}]` as `*({} + ({}))` at line +{}", v, pfx(idx, 20), v, pfx(idx, 20), c.lineoff(i)),
                            vec![(c.s(i), c.e(k), format!("*({} + ({}))", v, idx))], mi(i as i64)));
            }
        }
    }
    out
}

fn gen_wrapx(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    let mut out = vec![];
    for (_v, uses) in &b.uses {
        for &i in uses {
            let js: BTreeSet<usize> = [i + 1, b.chain_end(i)].into_iter().collect();
            for j in js {
                if seen.contains(&(i, j)) || b.written(i, j) {
                    continue;
                }
                if (j < n && matches!(c.t(j), "(" | "::")) || (i > 0 && matches!(c.t(i - 1), "&" | "::")) {
                    continue;
                }
                seen.insert((i, j));
                let expr = src(c, i, j);
                let what = if expr == "this" { "this" } else if j > i + 1 { "chain" } else { "var" };
                for (nm, pre, post) in [("em_cr", "em_cr(", ")"), ("em_mkv", "em_mkv(", ").get()"), ("em_idr", "em_idr(", ")"), ("hs_id2", "hs_id(hs_id(", "))")] {
                    out.push(it(&format!("wrapx.{}.{}", what, nm), format!("{}{}{} at line +{}", pre, pfx(expr, 30), post, c.lineoff(i)),
                                vec![(c.s(i), c.e(j - 1), format!("{}{}{}", pre, expr, post))], mi(i as i64)));
                }
            }
        }
    }
    out
}

/// realize._member_type
fn member_type(c: &GenCtx, name: &str) -> Option<String> {
    let text = re!(r"(?s)//[^\n]*|/\*.*?\*/").replace_all(&c.text, " ");
    let r = Regex::new(&format!(r"(?:^|[;{{}}])\s*((?:const\s+|unsigned\s+|signed\s+|struct\s+)*[A-Za-z_][\w:<>]*(?:\s*\*+)?)\s*((?:\*?\s*\w+\s*,\s*)*)\*?\s*\b{}\s*(?:;|,|\[)",
                                regex::escape(name))).unwrap();
    for m in r.captures_iter(&text) {
        let ty = py_strip(&m[1]).to_string();
        let first = ty.split_whitespace().next().unwrap_or("");
        if !kw_but(first, &["const", "unsigned", "signed", "struct"]) && ty != "return" && ty != "else" {
            return Some(ty);
        }
    }
    None
}

fn gen_subobj(c: &GenCtx) -> Vec<Item> {
    let n = c.b.toks.len();
    let mut done: HashSet<(usize, usize)> = HashSet::new();
    let mut out = vec![];
    for i in 1..n.saturating_sub(1) {
        if !matches!(c.t(i), "->" | ".") || !ident(c.t(i + 1)) {
            continue;
        }
        let Some(a) = prim_start(c, i - 1) else { continue };
        if a > 0 && matches!(c.t(a - 1), "&" | "." | "->") {
            continue;
        }
        let z = i + 2;
        if z < n && matches!(c.t(z), "(" | "." | "->" | "[") {
            continue;
        }
        let m = c.t(i + 1).to_string();
        let cached = c.mtype.borrow().get(&m).cloned();
        let ty = match cached {
            Some(t) => t,
            None => {
                let t = member_type(c, &m);
                c.mtype.borrow_mut().insert(m.clone(), t.clone());
                t
            }
        };
        let Some(ty) = ty.filter(|t| !t.is_empty() && !t.contains('&')) else { continue };
        let chain = src(c, a, z);
        if !done.insert((a, z)) {
            continue;
        }
        out.push(it("subobj", format!("`{}` through rz_sub<{}>::get() at line +{}", pfx(chain, 30), ty, c.lineoff(i)),
                    vec![(c.s(a), c.e(z - 1), format!("((rz_sub<{} >*)&{})->get()", ty, chain))], mi(a as i64)));
    }
    out
}

const SYMCMP: [&str; 15] = ["memcmp", "strcmp", "strncmp", "wcscmp", "wcsncmp", "_stricmp", "_strnicmp", "stricmp", "strnicmp",
    "_wcsicmp", "_mbscmp", "lstrcmpA", "lstrcmpW", "lstrcmpiA", "lstrcmpiW"];

fn gen_argswap(c: &GenCtx) -> Vec<Item> {
    let n = c.b.toks.len();
    let mut out = vec![];
    for i in 0..n.saturating_sub(3) {
        if !SYMCMP.contains(&c.t(i)) || c.t(i + 1) != "(" || (i > 0 && matches!(c.t(i - 1), "." | "->" | "::")) {
            continue;
        }
        let Some(z) = pmatch(c, i + 1) else { continue };
        let (mut args, mut a0, mut d) = (vec![], i + 2, 0i64);
        for k in i + 2..=z {
            let x = c.t(k);
            d += matches!(x, "(" | "[") as i64;
            d -= matches!(x, ")" | "]") as i64;
            if (x == "," && d == 0) || k == z {
                args.push((a0, k));
                a0 = k + 1;
            }
        }
        if args.len() < 2 {
            continue;
        }
        let prv = c.tm1(i);
        let nxt = if z + 1 < n { c.t(z + 1) } else { "" };
        let eq0 = matches!(nxt, "==" | "!=") && z + 2 < n && matches!(c.t(z + 2), "0" | "NULL");
        let cond = prv == "(" && i > 1 && matches!(c.t(i - 2), "if" | "while") && nxt == ")";
        if !(prv == "!" || eq0 || cond) {
            continue;
        }
        let ((a1, b1), (a2, b2)) = (args[0], args[1]);
        let (x1, x2) = (src(c, a1, b1), src(c, a2, b2));
        let f = c.t(i);
        out.push(it("argswap", format!("{}({}, {}, ..) as {}({}, {}, ..) at line +{}", f, pfx(x1, 20), pfx(x2, 20), f, pfx(x2, 20), pfx(x1, 20), c.lineoff(i)),
                    vec![(c.s(a1), c.e(b1 - 1), x2.to_string()), (c.s(a2), c.e(b2 - 1), x1.to_string())], mi(i as i64)));
    }
    out
}

fn gen_retwrap(c: &GenCtx) -> Vec<Item> {
    let n = c.b.toks.len();
    let mut out = vec![];
    for i in 0..n.saturating_sub(2) {
        if c.t(i) != "return" || c.t(i + 1) == ";" {
            continue;
        }
        let mut j = i + 1;
        while j < n && c.t(j) != ";" {
            j += 1;
        }
        if j - i < 3 {
            continue;
        }
        let e = src(c, i + 1, j);
        for h in ["hs_id", "hs_cp"] {
            out.push(it(&format!("retwrap.{}", h), format!("return {}({}) at line +{}", h, pfx(e, 30), c.lineoff(i)),
                        vec![(c.s(i + 1), c.e(j - 1), format!("{}({})", h, e))], mi(i as i64)));
        }
    }
    out
}

fn scal(ty: &str) -> bool {
    re!(r"^(?:unsigned\s+|signed\s+)?(?:int|long|short|char|bool|float|double|__int64|size_t|DWORD|UINT|BYTE|WORD|BOOL)$").is_match(ty)
}

fn gen_constq(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for &st in &b.starts {
        let Some(m) = decl_at(&b.text, c.s(st)) else { continue };
        let v = m.s2(&b.text).to_string();
        if !b.vars.contains_key(&v) || b.paren[st] != 0 {
            continue;
        }
        let ty = py_strip(m.s1(&b.text)).to_string();
        if b.vars[&v].1 < 0 || ty.contains('&') {
            continue;
        }
        if ty.starts_with("const ") && m.g3 == "=" {
            out.push(it("constq.remove", format!("`{} {}` without const at line +{}", ty, v, c.lineoff(st)),
                        vec![(m.g1.0, m.g1.1, format!("{} ", &ty[6..]))], mi(st as i64)));
            continue;
        }
        if m.g3 != "=" || ty.contains("const") {
            continue;
        }
        if b.uses[&v].iter().any(|&i| b.written(i, i + 1)) || b.uses[&v].iter().any(|&i| c.tm1(i) == "&") {
            continue;
        }
        if !(scal(&ty) || ty.ends_with('*')) {
            continue;
        }
        out.push(it("constq.add", format!("`const {} {}` at line +{}", ty, v, c.lineoff(st)), vec![(m.g1.0, m.g1.0, "const ".into())], mi(st as i64)));
        if ty.ends_with('*') {
            out.push(it("constq.addptr", format!("`{} const {}` at line +{}", ty, v, c.lineoff(st)), vec![(m.g1.1, m.g1.1, " const ".into())], mi(st as i64)));
        }
    }
    out
}

fn width_of(ty: &str) -> Option<&'static str> {
    Some(match ty {
        "int" => "long", "long" => "int", "unsigned int" => "unsigned long", "unsigned" => "unsigned long",
        "unsigned long" => "unsigned int", "signed int" => "long",
        _ => return None,
    })
}

fn gen_width(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for &st in &b.starts {
        let Some(m) = decl_at(&b.text, c.s(st)) else { continue };
        let v = m.s2(&b.text);
        if !b.vars.contains_key(v) {
            continue;
        }
        let ty = re!(r"\s+").replace_all(py_strip(m.s1(&b.text)), " ").to_string();
        if let Some(w) = width_of(&ty) {
            out.push(it("width", format!("`{} {}` as `{}` at line +{}", ty, v, w, c.lineoff(st)), vec![(m.g1.0, m.g1.1, format!("{} ", w))], mi(st as i64)));
        }
    }
    out
}

fn gen_pad(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    let open = if !b.toks.is_empty() && c.t(0) == "{" { Some(c.e(0)) } else { None };
    if let Some(o) = open {
        for n in [1usize, 2, 4, 8, 16] {
            let txt = (0..n).map(|q| format!("int em_u{} = 0;", q)).collect::<Vec<_>>().join(" ");
            out.push(it("pad.init.top", format!("{} unused `int em_u = 0;` at the function's start", n), vec![(o, o, format!(" {}", txt))],
                        vec![("i", J::Int(0)), ("n", J::Int(n as i64))]));
        }
        out.push(it("pad.noinit.top", "unused `int em_u;` at the function's start".into(), vec![(o, o, " int em_u0;".into())],
                    vec![("i", J::Int(0)), ("n", J::Int(1))]));
    }
    for &st in &b.starts {
        if b.paren[st] != 0 || matches!(c.t(st), "case" | "default" | "else" | "}") {
            continue;
        }
        if matches!(c.tm1(st), ")" | "else") {
            continue;
        }
        let pos = c.s(st);
        let meta = || vec![("i", J::Int(st as i64)), ("n", J::Int(1))];
        out.push(it("pad.init", format!("unused `int em_u = 0;` before line +{}", c.lineoff(st)), vec![(pos, pos, "int em_u0 = 0; ".into())], meta()));
        out.push(it("pad.vol", format!("unused `volatile int em_u = 0;` before line +{}", c.lineoff(st)), vec![(pos, pos, "volatile int em_u0 = 0; ".into())], meta()));
    }
    out
}

fn gen_scope(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for &st in &b.starts {
        let Some(m) = decl_at(&b.text, c.s(st)) else { continue };
        if b.paren[st] != 0 {
            continue;
        }
        let blk = b.block[st];
        let end = b.close.get(&blk).copied();
        let Some(end) = end else { continue };
        if blk == 0 && c.t(0) != "{" {
            continue;
        }
        if matches!(c.tm1(st), ")" | "else") {
            continue;
        }
        if (st..end).any(|q| matches!(c.t(q), "case" | "default" | "goto")) {
            continue;
        }
        out.push(it("scope", format!("{{ }} from `{} {}` to the end of its block at line +{}", pfx(py_strip(m.s1(&b.text)), 20), m.s2(&b.text), c.lineoff(st)),
                    vec![(c.s(st), c.s(st), "{ ".into()), (c.s(end), c.s(end), "} ".into())], mi(st as i64)));
    }
    out
}

fn gen_hop(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for k in 0..b.starts.len().saturating_sub(2) {
        let (Some(a), Some(bb), Some(d)) = (stmt(b, k), stmt(b, k + 1), stmt(b, k + 2)) else { continue };
        if a.1 != bb.0 || bb.1 != d.0 || !(b.block[a.0] == b.block[bb.0] && b.block[bb.0] == b.block[d.0]) {
            continue;
        }
        let (ia, wa, ma, mwa) = rw::facts(b, a.0, a.1);
        let mut ok = true;
        for x in [bb, d] {
            let (ib, wb, mb, mwb) = rw::facts(b, x.0, x.1);
            if wa.intersection(&ib).next().is_some() || wb.intersection(&ia).next().is_some() || (ma && mb && (mwa || mwb)) {
                ok = false;
            }
        }
        if !ok {
            continue;
        }
        let (sa, sb, sd) = (src(c, a.0, a.1), src(c, bb.0, bb.1), src(c, d.0, d.1));
        out.push(it("hop.down", format!("`{}` moved below the next two statements at line +{}", pfx(sa, 30), c.lineoff(a.0)),
                    vec![(c.s(a.0), c.e(d.1 - 1), format!("{} {} {}", sb, sd, sa))], mi(a.0 as i64)));
        out.push(it("hop.up", format!("`{}` moved above the two statements before it at line +{}", pfx(sd, 30), c.lineoff(d.0)),
                    vec![(c.s(a.0), c.e(d.1 - 1), format!("{} {} {}", sd, sa, sb))], mi(d.0 as i64)));
    }
    out
}

fn gen_declplace(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    let open = if !b.toks.is_empty() && c.t(0) == "{" { Some(c.e(0)) } else { None };
    let body = rw::sl(&b.text, b.b, b.e);
    for (k, &st) in b.starts.iter().enumerate() {
        let Some(m) = decl_at(&b.text, c.s(st)) else { continue };
        let v = m.s2(&b.text).to_string();
        if b.paren[st] != 0 || !b.vars.contains_key(&v) {
            continue;
        }
        let ty = py_strip(m.s1(&b.text)).to_string();
        if ty.contains('&') || ty.contains("const") || !(scal(&re!(r"\s+").replace_all(&ty, " ")) || ty.ends_with('*')) {
            continue;
        }
        let r = Regex::new(&format!(r"[;{{}}(]\s*(?:const\s+)?[\w:<>]+[\s*&]+{}\s*[=;\[,]", regex::escape(&v))).unwrap();
        if r.find_iter(body).count() != 1 {
            continue;
        }
        let Some(s) = stmt(b, k) else { continue };
        if (s.0..s.1).any(|q| c.t(q) == "," && b.paren[q] == 0) {
            continue;
        }
        if m.g3 == "=" && b.block[st] != 0 && open.is_some() && b.block[st] != b.block[b.starts[0]] {
            let o = open.unwrap();
            out.push(it("declhoist", format!("`{} {}` declared at the function's start, assigned at line +{}", ty, v, c.lineoff(st)),
                        vec![(o, o, format!(" {} {};", ty, v)), (m.g1.0, m.g2.1, v.clone())], mi(st as i64)));
        }
        if m.g3 == ";" {
            let nxt = if k + 1 < b.starts.len() { stmt(b, k + 1) } else { None };
            if let Some(nx) = nxt {
                if nx.0 == s.1 && c.t(nx.0) == v && c.t(nx.0 + 1) == "=" {
                    out.push(it("merge", format!("`{} {}; {} = ..` as `{} {} = ..` at line +{}", ty, v, v, ty, v, c.lineoff(st)),
                                vec![(c.s(s.0), c.e(nx.0 + 1), format!("{} {} =", ty, v))], mi(st as i64)));
                }
            }
            let later: Vec<usize> = b.uses[&v].iter().copied().filter(|&i| i > st).collect();
            if !later.is_empty() {
                let fst = b.starts.iter().copied().filter(|&x| x <= later[0]).max().unwrap_or_else(|| raise("ValueError", "max() arg is an empty sequence"));
                if b.block[fst] == b.block[st] && fst != s.1 && b.starts.contains(&fst) && b.paren[fst] == 0 && !matches!(c.t(fst), "case" | "default" | "else") {
                    out.push(it("declsink", format!("`{} {};` moved to its first use at line +{}", ty, v, c.lineoff(fst)),
                                vec![(c.s(s.0), c.e(s.1 - 1), String::new()), (c.s(fst), c.s(fst), format!("{} {}; ", ty, v))], mi(st as i64)));
                }
            }
        }
        if m.g3 == "=" && st != b.starts[0] && b.block[st] == b.block[b.starts[0]] && open.is_some() {
            let o = open.unwrap();
            out.push(it("declhoist.top", format!("`{} {}` declared at the function's start, assigned at line +{}", ty, v, c.lineoff(st)),
                        vec![(o, o, format!(" {} {};", ty, v)), (m.g1.0, m.g2.1, v.clone())], mi(st as i64)));
        }
    }
    out
}

const DECL_KINDS: [(&str, &str); 8] = [("extvar", "extern int em_dv{n}_{q};"), ("fdecl", "int em_df{n}_{q}(int);"), ("fwd", "struct em_ds{n}_{q};"),
    ("sdef", "struct em_dt{n}_{q} { int a; };"), ("tdef", "typedef int em_dy{n}_{q};"), ("tmpl", "template<class EmT> void em_dg{n}_{q}(EmT);"),
    ("enum", "enum em_de{n}_{q} { em_dE{n}_{q} };"), ("inl", "inline int em_di{n}_{q}() { return 1; }")];
const DECL_N: [usize; 11] = [1, 2, 3, 4, 5, 6, 8, 12, 16, 24, 32];

fn gen_decls(c: &GenCtx) -> Vec<Item> {
    let (p, _depth) = toplevel(&c.text, c.fd.4);
    let mut out = vec![];
    for (wh, pos) in [("before", p), ("top", 0)] {
        for (kind, fmt) in DECL_KINDS {
            for n in DECL_N {
                let txt = (0..n).map(|q| fmt.replace("{n}", &n.to_string()).replace("{q}", &q.to_string())).collect::<Vec<_>>().join(" ");
                let head = fmt.split("{n}").next().unwrap();
                out.push(it(&format!("decl.{}.{}", kind, wh), format!("{} x `{}..` {}", n, head, wh), vec![(pos, pos, txt + " ")],
                            vec![("n", J::Int(n as i64)), ("i", J::Int(-1))]));
            }
        }
    }
    for n in [1usize, 2, 3, 4, 6, 8] {
        let txt = (0..n).map(|q| format!("int em_dd{}_{}(int x) {{ return x * {} + 1; }}", n, q, q + 3)).collect::<Vec<_>>().join(" ");
        out.push(it("deffn.before", format!("{} dummy function definitions before the function", n), vec![(p, p, txt + " ")],
                    vec![("n", J::Int(n as i64)), ("i", J::Int(-1))]));
    }
    out
}

fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(|c: char| c.is_whitespace())
}

fn gen_move(c: &GenCtx) -> Vec<Item> {
    let text = &c.text;
    let (p, depth) = toplevel(text, c.fd.4);
    if depth != 0 {
        return vec![];
    }
    let e = c.fd.3 + 1;
    let mine = rw::sl(text, p, e).to_string();
    let mut out = vec![];
    let fns: Vec<sweep::helpersweep::Fn_> = sweep::helpersweep::functions(text).into_iter().filter(|f| f.3 < p).collect();
    if !fns.is_empty() {
        let mut prev = &fns[0];
        for f in &fns[1..] {
            if f.3 > prev.3 {
                prev = f;
            }
        }
        let (q, d2) = toplevel(text, prev.4);
        if d2 == 0 && q < p {
            let between = rw::sl(text, q, p);
            if mine.contains('\n') {
                let k = between.matches('\n').count() as i64 - py_rstrip(between).matches('\n').count() as i64 - 1;
                out.push(it("move.up", format!("moved before {} (the previous definition)", prev.0),
                            vec![(q, e, format!("{}\n{}\n{}", mine, py_rstrip(between), "\n".repeat(k.max(0) as usize)))], mi(-1)));
            }
        }
    }
    let mut mv = it("move.end", "moved to the end of the unit".into(), vec![(p, e, "\n".repeat(mine.matches('\n').count()))], mi(-1));
    mv.tail = format!("\n{}\n", mine);
    out.push(mv);
    out
}

// ------------------------------------------------------------------------------------------------- realize's constructs

fn loophead(c: &GenCtx, o: usize) -> bool {
    let prev = if o > 0 { c.t(o - 1) } else { "" };
    if prev == "do" {
        return true;
    }
    if prev == ")" {
        let (mut d, mut k) = (0i64, o as i64 - 1);
        while k >= 0 {
            d += (c.t(k as usize) == ")") as i64;
            d -= (c.t(k as usize) == "(") as i64;
            if d == 0 {
                break;
            }
            k -= 1;
        }
        return k > 0 && matches!(c.t(k as usize - 1), "for" | "while");
    }
    false
}

pub fn in_loop(c: &GenCtx, st: usize) -> bool {
    let mut o = c.b.block[st];
    while o != 0 {
        if loophead(c, o) {
            return true;
        }
        o = c.b.block[o];
    }
    false
}

fn scope_ok(c: &GenCtx, st: usize, uses: &[usize]) -> bool {
    let blk = c.b.block[st];
    blk == 0 || uses.iter().all(|&i| blk < i && i < c.b.close.get(&blk).copied().unwrap_or(1 << 30))
}

fn int_ty(ty: &str) -> bool {
    re!(r"\b(int|long|short|char|float|double|bool|unsigned|signed|size_t|__int64|DWORD|UINT)\b").is_match(ty)
}

fn strip_const(ty: &str) -> String {
    let t = re!(r"\bconst\s+(\w+)$").replace(ty, "$1").to_string();
    re!(r"\s*\bconst$").replace(&t, "").to_string()
}

fn max_start_le(c: &GenCtx, x: i64) -> usize {
    c.b.starts.iter().copied().filter(|&s| s as i64 <= x).max().unwrap_or_else(|| raise("ValueError", "max() arg is an empty sequence"))
}

fn g_copy(c: &GenCtx, v: &str, sts: &[usize]) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    if !b.vars.contains_key(v) || v == "this" {
        return out;
    }
    let (ty, decl) = b.vars[v].clone();
    if ty.contains('&') || ty.contains('[') {
        return out;
    }
    if !ty.contains('*') && !int_ty(&ty) {
        return out;
    }
    for &st in sts {
        if decl >= st as i64 || matches!(c.t(st), "case" | "default" | "else") || in_loop(c, st) {
            continue;
        }
        let later: Vec<usize> = b.uses[v].iter().copied().filter(|&i| i >= st).collect();
        if later.is_empty() || !later.iter().any(|&i| b.written(i, i + 1)) || !scope_ok(c, st, &later) {
            continue;
        }
        if decl >= 0 && !b.uses[v].iter().any(|&i| i < st) {
            let dm = decl_at(&b.text, c.s(max_start_le(c, decl)));
            if dm.map(|d| d.g3 != "=").unwrap_or(true) {
                continue;
            }
        }
        let pos = c.s(st);
        let mut ed = vec![(pos, pos, format!("{} rz_c = {}; ", strip_const(&ty), v))];
        ed.extend(later.iter().map(|&i| (c.s(i), c.e(i), "rz_c".to_string())));
        out.push(it("copy", format!("{} rz_c = {}; at line +{}, {} later uses renamed", ty, v, c.lineoff(st), later.len()), ed, vec![]));
    }
    out
}

fn g_uncopy(c: &GenCtx, sts: &[usize]) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for &st in sts {
        let Some(m) = decl_at(&b.text, c.s(st)) else { continue };
        if m.g3 != "=" {
            continue;
        }
        let k = m.s2(&b.text).to_string();
        let after = rw::sl(&b.text, m.end, m.end + 80);
        let Some(mm) = re!(r"^\s*([A-Za-z_]\w*)\s*;").captures(after) else { continue };
        let s0 = mm[1].to_string();
        if !b.vars.contains_key(&s0) || s0 == "this" || !b.uses.contains_key(&k) {
            continue;
        }
        let mend = m.end + mm.get(0).unwrap().end();
        if b.uses[&s0].iter().any(|&i| c.s(i) > mend && i > st) {
            continue;
        }
        if b.vars[&s0].0.replace(' ', "") != py_strip(m.s1(&b.text)).replace(' ', "") {
            continue;
        }
        let mut ed = vec![(c.s(st), mend, String::new())];
        ed.extend(b.uses[&k].iter().map(|&i| (c.s(i), c.e(i), s0.clone())));
        out.push(it("uncopy", format!("`{} {} = {};` removed at line +{}, {} spelled {}", py_strip(m.s1(&b.text)), k, s0, c.lineoff(st), k, s0), ed, vec![]));
    }
    out
}

fn pclose(c: &GenCtx, i: usize) -> Option<usize> {
    let mut d = 0i64;
    for k in i..c.b.toks.len() {
        d += (c.t(k) == "(") as i64;
        d -= (c.t(k) == ")") as i64;
        if d == 0 {
            return Some(k);
        }
    }
    None
}

/// _ifelse: (cond close, then {, then }, else {, else })
fn ifelse(c: &GenCtx, j: usize) -> Option<(usize, usize, usize, usize)> {
    let n = c.b.toks.len();
    if j + 4 >= n || c.t(j) != "if" || c.t(j + 1) != "(" {
        return None;
    }
    let cl = pclose(c, j + 1)?;
    if c.t(cl + 1) != "{" {
        return None;
    }
    let e1 = *c.b.close.get(&(cl + 1))?;
    if e1 + 2 >= n || c.t(e1 + 1) != "else" || c.t(e1 + 2) != "{" {
        return None;
    }
    Some((cl, cl + 1, e1, e1 + 2))
}

fn cond_safe(c: &GenCtx, i: usize, j: usize, a: usize, z: usize) -> bool {
    let cond: Vec<&str> = (a + 1..z).map(|k| c.t(k)).collect();
    let st: Vec<&str> = (i..j).map(|k| c.t(k)).collect();
    let plain = !cond.iter().any(|t| matches!(*t, "->" | "[" | "*" | "(" | "." | "++" | "--") || is_assign(t));
    let Some(eq) = st.iter().position(|t| is_assign(t)) else { return false };
    let lhs = &st[..eq];
    if lhs.len() == 1 {
        return !cond.contains(&lhs[0]) && (!st.contains(&"(") || plain);
    }
    plain
}

fn g_headdup(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let Some(ie) = ifelse(c, j) else { continue };
        if decl_at(&b.text, c.s(i)).is_some() {
            continue;
        }
        let _near = (c.lineoff(i), c.lineoff(ie.1 + 1), c.lineoff(ie.3 + 1));
        if !cond_safe(c, i, j, j + 1, ie.0) {
            continue;
        }
        let txt = rw::sl(&b.text, c.s(i), c.e(j - 1)).to_string();
        out.push(it("headdup", format!("`{}` (line +{}) into both arms of the if that follows", pfx(&txt, 40), c.lineoff(i)),
                    vec![(c.s(i), c.e(j - 1), String::new()), (c.e(ie.1), c.e(ie.1), format!(" {}", txt)), (c.e(ie.3), c.e(ie.3), format!(" {}", txt))], vec![]));
    }
    out
}

fn g_headhoist(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for j in 0..b.toks.len() {
        let Some(ie) = ifelse(c, j) else { continue };
        if !b.starts.contains(&j) {
            continue;
        }
        let k1 = b.starts.iter().position(|&s| s == ie.1 + 1);
        let k2 = b.starts.iter().position(|&s| s == ie.3 + 1);
        let (Some(k1), Some(k2)) = (k1, k2) else { continue };
        let (Some(s1), Some(s2)) = (stmt(b, k1), stmt(b, k2)) else { continue };
        let t1 = rw::sl(&b.text, c.s(s1.0), c.e(s1.1 - 1)).to_string();
        let t2 = rw::sl(&b.text, c.s(s2.0), c.e(s2.1 - 1));
        if !ws_eq(&t1, t2) || decl_at(&b.text, c.s(s1.0)).is_some() {
            continue;
        }
        if !cond_safe(c, s1.0, s1.1, j + 1, ie.0) {
            continue;
        }
        out.push(it("headhoist", format!("`{}` (lines +{}, +{}) hoisted above the if", pfx(&t1, 40), c.lineoff(s1.0), c.lineoff(s2.0)),
                    vec![(c.s(j), c.s(j), format!("{} ", t1)), (c.s(s1.0), c.e(s1.1 - 1), String::new()), (c.s(s2.0), c.e(s2.1 - 1), String::new())], vec![]));
    }
    out
}

type IfStmt = (usize, usize, usize, Option<usize>, Option<usize>);

/// _ifstmt: (cond close, then start, then end, else start, else end); IndexError / KeyError inside: None
fn ifstmt(c: &GenCtx, i: usize) -> Option<IfStmt> {
    let n = c.b.toks.len();
    if i + 3 >= n || c.t(i) != "if" || c.t(i + 1) != "(" {
        return None;
    }
    let pc = pclose(c, i + 1)?;
    if pc + 1 >= n {
        return None;
    }
    let r = catch(|| {
        let e1 = rw::stmt_end(&c.b, pc + 1);
        if e1 < n && c.t(e1) == "else" {
            (pc, pc + 1, e1, Some(e1 + 1), Some(rw::stmt_end(&c.b, e1 + 1)))
        } else {
            (pc, pc + 1, e1, None, None)
        }
    });
    match r {
        Ok(x) => Some(x),
        Err(e) if e.kind == "IndexError" || e.kind == "KeyError" => None,
        Err(e) => raise(e.kind, e.msg),
    }
}

fn arm(c: &GenCtx, a: usize, z: usize) -> String {
    if c.t(a) == "{" && c.b.close.get(&a) == Some(&(z - 1)) {
        return py_strip(rw::sl(&c.b.text, c.e(a), c.s(z - 1))).to_string();
    }
    rw::sl(&c.b.text, c.s(a), c.e(z - 1)).to_string()
}

fn simple(c: &GenCtx, i: usize, j: usize) -> bool {
    let t0 = c.t(i);
    if kw_but(t0, &["this"]) || decl_at(&c.b.text, c.s(i)).is_some() {
        return false;
    }
    !(i..j).any(|k| matches!(c.t(k), "return" | "break" | "continue" | "goto" | "case" | "{" | "}"))
}

fn g_headdup2(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let ie = if j < b.toks.len() { ifstmt(c, j) } else { None };
        let Some((pc, a1, z1, a2, z2)) = ie else { continue };
        if matches!(c.t(i), "case" | "default" | "else" | "return") {
            continue;
        }
        let dm = decl_at(&b.text, c.s(i));
        let end = if a2.is_some() { z2.unwrap() } else { z1 };
        if let Some(dm) = &dm {
            let nm = dm.s2(&b.text);
            if !(b.uses.contains_key(nm) && b.uses[nm].iter().all(|&u| j <= u && u < end)) {
                continue;
            }
        }
        if dm.is_none() && !simple(c, i, j) {
            continue;
        }
        if !cond_safe(c, i, j, j + 1, pc) {
            continue;
        }
        if a2.is_some() && c.t(a1) == "{" && c.t(a2.unwrap()) == "{" {
            continue;
        }
        let txt = rw::sl(&b.text, c.s(i), c.e(j - 1)).to_string();
        let cond = rw::sl(&b.text, c.s(j), c.e(pc));
        let s2 = match a2 { Some(a) => arm(c, a, z2.unwrap()), None => String::new() };
        let new = format!("{} {{ {} {} }} else {{ {} {} }}", cond, txt, arm(c, a1, z1), txt, s2);
        let nls = nl(&b.text, c.s(i), c.e(end - 1));
        out.push(it("headdup", format!("`{}` (line +{}) into both arms of the if that follows{}", pfx(&txt, 40), c.lineoff(i),
                                       if a2.is_some() { "" } else { " (an else arm is made for it)" }),
                    vec![(c.s(i), c.e(end - 1), new + &"\n".repeat(nls))], vec![]));
    }
    out
}

fn g_taildup(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut out = vec![];
    for i in 1..n.saturating_sub(1) {
        if c.t(i) != "if" || c.t(i - 1) == "else" || b.paren[i] != 0 {
            continue;
        }
        let Some((pc, a1, z1, a2, z2)) = ifstmt(c, i) else { continue };
        let end = if a2.is_some() { z2.unwrap() } else { z1 };
        if end >= n || !b.starts.contains(&end) {
            continue;
        }
        let k = b.starts.iter().position(|&s| s == end).unwrap();
        let Some((ti, tj)) = stmt(b, k) else { continue };
        if !simple(c, ti, tj) {
            continue;
        }
        let cond = rw::sl(&b.text, c.s(i), c.e(pc));
        let tail = rw::sl(&b.text, c.s(ti), c.e(tj - 1)).to_string();
        let s1 = arm(c, a1, z1);
        let s2 = match a2 { Some(a) => arm(c, a, z2.unwrap()), None => String::new() };
        if (a1..end).any(|q| matches!(c.t(q), "return" | "break" | "continue" | "goto")) {
            continue;
        }
        let new = format!("{} {{ {} {} }} else {{ {} {} }}", cond, s1, tail, s2, tail);
        let nls = nl(&b.text, c.s(i), c.e(tj - 1));
        out.push(it("taildup", format!("`{}` (line +{}) into both arms of the if before it{}", pfx(&tail, 40), c.lineoff(ti),
                                       if a2.is_some() { "" } else { " (an else arm is made for it)" }),
                    vec![(c.s(i), c.e(tj - 1), new + &"\n".repeat(nls))], vec![]));
    }
    out
}

fn g_tailhoist(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut out = vec![];
    for i in 1..n.saturating_sub(1) {
        if c.t(i) != "if" || c.t(i - 1) == "else" || b.paren[i] != 0 {
            continue;
        }
        let Some((_pc, a1, z1, a2, z2)) = ifstmt(c, i) else { continue };
        let (Some(a2), Some(z2)) = (a2, z2) else { continue };
        if c.t(a1) != "{" || c.t(a2) != "{" {
            continue;
        }
        let mut lasts = vec![];
        for (a, z) in [(a1, z1), (a2, z2)] {
            let st: Vec<usize> = b.starts.iter().copied().filter(|&x| a < x && x + 1 < z && b.block[x] == a).collect();
            let Some(&last) = st.last() else { break };
            let k = b.starts.iter().position(|&s| s == last).unwrap();
            let s = stmt(b, k);
            match s {
                Some(s) if s.1 == z - 1 => lasts.push(s),
                _ => break,
            }
        }
        if lasts.len() != 2 {
            continue;
        }
        let t1 = rw::sl(&b.text, c.s(lasts[0].0), c.e(lasts[0].1 - 1)).to_string();
        let t2 = rw::sl(&b.text, c.s(lasts[1].0), c.e(lasts[1].1 - 1));
        if !ws_eq(&t1, t2) || !simple(c, lasts[0].0, lasts[0].1) {
            continue;
        }
        out.push(it("tailhoist", format!("`{}` (lines +{}, +{}) written once after the if", pfx(&t1, 40), c.lineoff(lasts[0].0), c.lineoff(lasts[1].0)),
                    vec![(c.s(lasts[0].0), c.e(lasts[0].1 - 1), String::new()), (c.s(lasts[1].0), c.e(lasts[1].1 - 1), String::new()),
                         (c.e(z2 - 1), c.e(z2 - 1), format!(" {}", t1))], vec![]));
    }
    out
}

fn scalar_re() -> &'static Regex {
    re!(r"\b(int|long|short|char|bool|unsigned|signed|size_t|__int64|DWORD|UINT|WORD|BYTE|BOOL|float|double)\b")
}

/// realize._eqif_cond
pub fn eqif_cond(c: &GenCtx, v: &str) -> Option<String> {
    if v == "this" {
        return c.cls.as_ref().map(|_| "((int)this & 1)".to_string());
    }
    let ty = &c.b.vars.get(v)?.0;
    if ty.contains('[') || ty.contains('&') {
        return None;
    }
    if ty.contains('*') {
        return Some(format!("((int){} & 1)", v));
    }
    if scalar_re().is_match(ty) && !re!(r"\b(float|double)\b").is_match(ty) {
        return Some(format!("((int){} & 1)", v));
    }
    None
}

fn g_eqif(c: &GenCtx, v: &str, sts: &[usize]) -> Vec<Item> {
    let b = &c.b;
    let mut out = vec![];
    let Some(cond) = eqif_cond(c, v) else { return out };
    for &st in sts {
        let s = b.starts.iter().position(|&x| x == st).and_then(|k| stmt(b, k));
        let Some((i, j)) = s else { continue };
        if b.paren[st] != 0 {
            continue;
        }
        if let Some(dm) = decl_at(&b.text, c.s(i)) {
            let g1 = dm.s1(&b.text);
            if dm.g3 == "=" && !rw::sl(&b.text, dm.end, c.e(j - 1)).contains(',') && !re!(r"\bconst\b|&|\[").is_match(g1)
                && (scalar_re().is_match(g1) || g1.contains('*')) {
                let e = py_strip(rw::sl(&b.text, dm.end, c.s(j - 1))).to_string();
                let (t1, nm) = (py_strip(g1), dm.s2(&b.text));
                out.push(it("eqif", format!("`{} {}; if {} {} = .. else ..` at line +{} (equal arms, merged after Color)", t1, nm, cond, nm, c.lineoff(i)),
                            vec![(c.s(i), c.e(j - 1), format!("{} {}; if {} {{ {} = {}; }} else {{ {} = {}; }}", t1, nm, cond, nm, e, nm, e))], vec![]));
                continue;
            }
        }
        if !simple(c, i, j) {
            continue;
        }
        let toks: Vec<&str> = (i..j).map(|q| c.t(q)).collect();
        let txt = rw::sl(&b.text, c.s(i), c.e(j - 1)).to_string();
        if toks.len() > 2 && toks[..2].iter().all(|x| ident(x) && !is_kw(x)) && matches!(toks[2], "(" | ";" | "=" | "[") {
            continue;
        }
        let calls = toks.contains(&"new") || toks[..toks.len() - 1].iter().enumerate().any(|(q, t)| ident0(t) && !is_kw(t) && toks[q + 1] == "(");
        let eq = toks.iter().position(|t| is_assign(t) || *t == "++" || *t == "--");
        if calls && (eq.is_none() || eq != Some(1) || !b.vars.contains_key(toks[0])) {
            out.push(it("eqif", format!("`if {} {} else ..` at line +{} (equal arms with a call, merged after Color)", cond, pfx(&txt, 40), c.lineoff(i)),
                        vec![(c.s(i), c.e(j - 1), format!("if {} {{ {} }} else {{ {} }}", cond, txt, txt))], vec![]));
            continue;
        }
        let Some(eq) = eq else { continue };
        let lhs: Vec<&str> = if !matches!(toks[eq], "++" | "--") || eq != 0 { toks[..eq].to_vec() } else { toks[1..2.min(toks.len())].to_vec() };
        if lhs.len() != 1 || !b.vars.contains_key(lhs[0]) || lhs[0] == "this" {
            continue;
        }
        let l0 = lhs[0];
        let mut defs: Vec<i64> = b.uses.get(l0).map(|u| u.iter().filter(|&&u| b.written(u, u + 1)).map(|&u| u as i64).collect()).unwrap_or_default();
        let dpos = b.vars[l0].1;
        if dpos >= 0 {
            let dd = decl_at(&b.text, c.s(max_start_le(c, dpos)));
            if dd.map(|d| d.g3 == "=").unwrap_or(false) {
                defs.push(dpos);
            }
        } else {
            defs.push(-1);
        }
        if toks[eq] == "=" && defs.len() < 2 {
            continue;
        }
        let ty = &b.vars[l0].0;
        if ty.contains('&') || ty.contains('[') || !(scalar_re().is_match(ty) || ty.contains('*')) {
            continue;
        }
        if b.uses.get(l0).map(|u| u.iter().any(|&q| b.written(q, q + 1) && c.tm1(q) == "&")).unwrap_or(false) {
            continue;
        }
        out.push(it("eqif", format!("`if {} {} else {}` at line +{} (equal arms, merged after Color)", cond, pfx(&txt, 30), pfx(&txt, 20), c.lineoff(i)),
                    vec![(c.s(i), c.e(j - 1), format!("if {} {{ {} }} else {{ {} }}", cond, txt, txt))], vec![]));
    }
    out
}

fn cond_vars(c: &GenCtx, limit: usize) -> Vec<String> {
    const KEEP: [&str; 12] = ["esi", "edi", "ebx", "ebp", "rsi", "rdi", "rbx", "rbp", "r12", "r13", "r14", "r15"];
    let mut cand: Vec<String> = if c.cls.is_some() { vec!["this".into()] } else { vec![] };
    cand.extend(c.b.vars.keys().filter(|v| *v != "this").cloned());
    let mut out = vec![];
    for v in cand {
        let regs = c.regs.get(&v).cloned().unwrap_or_default();
        if !regs.is_empty() && regs.iter().all(|r| KEEP.contains(&r.as_str())) && eqif_cond(c, &v).is_some() {
            out.push(v);
        }
    }
    out.truncate(limit);
    out
}

fn g_uneqif(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let n = b.toks.len();
    let mut out = vec![];
    for i in 1..n.saturating_sub(1) {
        if c.t(i) != "if" || c.t(i - 1) == "else" || b.paren[i] != 0 {
            continue;
        }
        let Some((pc, a1, z1, Some(a2), Some(z2))) = ifstmt(c, i) else { continue };
        let (s1, s2) = (arm(c, a1, z1), arm(c, a2, z2));
        if !ws_eq(&s1, &s2) {
            continue;
        }
        let old = rw::sl(&b.text, c.s(i), c.e(z2 - 1));
        let r = py_rstrip(&s1);
        let body = if r.ends_with(';') || r.ends_with('}') { s1.clone() } else { format!("{};", s1) };
        out.push(it("uneqif", format!("equal arms `if {}` at line +{} written once", pfx(rw::sl(&b.text, c.s(i + 1), c.e(pc)), 30), c.lineoff(i)),
                    vec![(c.s(i), c.e(z2 - 1), format!("{{ {} }}", body) + &"\n".repeat(old.matches('\n').count()))], vec![]));
    }
    out
}

/// helpersweep.used_helpers with effectmine's target (an element of fns: `cand is not target` holds for it).
/// Deviation: the identifiers are visited sorted (Python: set order, which PYTHONHASHSEED makes run-dependent).
fn used_helpers(text: &str, target: &sweep::helpersweep::Fn_, tidx: Option<usize>, fns: &[sweep::helpersweep::Fn_]) -> Vec<sweep::helpersweep::Fn_> {
    let mut seen = HashSet::new();
    let (mut todo, mut out) = (vec![target.clone()], vec![]);
    while let Some(f) = todo.pop() {
        let ids: BTreeSet<&str> = re!(r"[A-Za-z_]\w*").find_iter(rw::sl(text, f.2, f.3)).map(|m| m.as_str()).collect();
        for id in ids {
            for (ci, cd) in fns.iter().enumerate().filter(|(_, x)| x.0 == id) {
                if !seen.contains(&cd.2) && Some(ci) != tidx {
                    seen.insert(cd.2);
                    out.push(cd.clone());
                    todo.push(cd.clone());
                }
            }
        }
    }
    out
}

fn g_helperbind(c: &GenCtx) -> Vec<Item> {
    let fns = sweep::helpersweep::functions(&c.text);
    let tidx = fns.iter().position(|f| f.2 == c.fd.2);
    let target = match tidx { Some(k) => fns[k].clone(), None => c.fd.clone() };
    let mut seen = HashSet::new();
    let mut out = vec![];
    let mut hs = vec![target.clone()];
    hs.extend(used_helpers(&c.text, &target, tidx, &fns));
    for h in hs {
        let sites = sweep::helpersweep::sites_in(&c.text, &h).unwrap_or_else(|e| raise("ValueError", e));
        for (s, e, expr) in sites {
            if !seen.insert((s, e)) {
                continue;
            }
            out.push(it("helperbind", format!("&hs_bind({}) in {}", pfx(&expr, 40), h.0), vec![(s, e, format!("&hs_bind({})", expr))], vec![]));
        }
    }
    out
}

fn gen_realize(c: &GenCtx) -> Vec<Item> {
    let b = &c.b;
    let sts = b.starts.clone();
    let mut out = vec![];
    for v in b.vars.keys().filter(|x| *x != "this") {
        out.extend(g_copy(c, v, &sts));
    }
    out.extend(g_uncopy(c, &sts));
    out.extend(g_headdup(c));
    out.extend(g_headdup2(c));
    out.extend(g_headhoist(c));
    out.extend(g_taildup(c));
    out.extend(g_tailhoist(c));
    let conds = cond_vars(c, 4);
    let mut vs: Vec<String> = if c.cls.is_some() { vec!["this".into()] } else { vec![] };
    vs.extend(b.vars.iter().filter(|(v, d)| *v != "this" && d.1 < 0).map(|x| x.0.clone()));
    for v in &vs {
        out.extend(g_eqif(c, v, &sts));
    }
    for w in &conds {
        out.extend(g_eqif(c, w, &sts).into_iter().map(|mut g| { g.fam = "eqif2".into(); g }));
    }
    for (v, d) in b.vars.iter().filter(|(v, d)| *v != "this" && d.1 >= 0) {
        if eqif_cond(c, v).is_none() {
            continue;
        }
        let mut near: BTreeSet<usize> = BTreeSet::new();
        for &u in b.uses.get(v).map(|x| x.as_slice()).unwrap_or(&[]) {
            let k = b.starts.iter().enumerate().filter(|(_, &st)| st <= u).map(|(q, _)| q).max().unwrap_or(0);
            for q in k.saturating_sub(2)..(k + 3).min(b.starts.len()) {
                if b.starts[q] as i64 > d.1 {
                    near.insert(b.starts[q]);
                }
            }
        }
        let near: Vec<usize> = near.into_iter().collect();
        out.extend(g_eqif(c, v, &near).into_iter().map(|mut g| { g.fam = "eqifv".into(); g }));
    }
    out.extend(g_uneqif(c));
    out.extend(g_helperbind(c));
    out
}

const RW_FAMS: [&str; 12] = ["wrap", "alias", "swap", "split", "touch", "cflow", "paren", "guard", "const", "unalias", "byval", "subst"];

/// gen_rwsweep: rwsweep's families on the body (a family that fails here is reported, the others run)
fn gen_rwsweep(c: &mut GenCtx) -> Vec<Item> {
    let mut out = vec![];
    for fam in RW_FAMS {
        let Some(g) = rw::family(fam) else { continue };
        match catch(|| g(&mut c.b)) {
            Ok(v) => out.extend(v.into_iter().map(|(f, d, e)| it(&f, d, e, vec![]))),
            Err(e) => eprintln!("effectmine: rwsweep {} failed here: {}", fam, e.msg),
        }
    }
    out
}

/// _cls_of(fam, desc)
pub fn cls_of(fam: &str, d: &str) -> String {
    let first = || d.split_whitespace().next().unwrap_or_else(|| raise("IndexError", "list index out of range")).to_string();
    match fam {
        "wrap" => {
            if let Some(m) = re!(r"^(arg )?(hs_\w+)\((.*)").captures(d) {
                let g3 = m.get(3).map_or("", |x| x.as_str());
                let what = if m.get(1).is_some() {
                    "arg"
                } else if g3.starts_with("this)") {
                    "this"
                } else if re!(r"->|\.|\[").is_match(g3.split(')').next().unwrap()) {
                    "chain"
                } else {
                    "var"
                };
                return format!("wrap.{}.{}", what, &m[2]);
            }
        }
        "alias" => return format!("alias.{}", first()),
        "touch" => return format!("touch.{}", first()),
        "cflow" => {
            for (k, v) in [("swap arms", "swaparms"), ("empty then", "emptythen"), ("copied into both", "taildup"), ("for(;;)", "forever"),
                           ("for(;cond;)", "for"), ("do-while", "dowhile"), ("goto", "goto")] {
                if d.contains(k) {
                    return format!("cflow.{}", v);
                }
            }
        }
        "paren" => {
            let m = re!(r"^(unwrap )?(\w+)").captures(d).unwrap_or_else(|| raise("AttributeError", "'NoneType' object has no attribute 'group'"));
            return format!("paren.{}{}", if m.get(1).is_some() { "unwrap." } else { "" }, &m[2]);
        }
        "const" => return format!("const.{}", first().replace('-', "")),
        "guard" => return format!("guard.{}", first()),
        "eqif" => {
            return if d.contains("with a call") { "eqif.call".into() } else if d.starts_with('`') && d.contains("; if") { "eqif.decl".into() } else { "eqif.assign".into() };
        }
        "headdup" | "taildup" => return format!("{}{}", fam, if d.contains("else arm is made") { ".mkelse" } else { "" }),
        _ => {}
    }
    fam.to_string()
}

/// asm_ranges: the body's inline assembler, which no rewrite may touch
fn asm_ranges(c: &GenCtx) -> Vec<(usize, usize)> {
    let (bb, be) = (c.b.b, c.b.e);
    let t = &c.text;
    let mut out = vec![];
    for m in re!(r"\b_?_asm\b").find_iter(rw::sl(t, bb, be)) {
        let a = bb + m.start();
        let k = m.end() + bb;
        let rest = rw::sl(t, k, k + 400);
        if rest.trim_start().starts_with('{') {
            let o = k + rest.find('{').unwrap();
            let z = t[o..].find('}').map(|x| x + o);
            out.push((a, match z { Some(z) if z > 0 => z + 1, _ => be }));
        } else {
            let z = t[k..].find('\n').map(|x| x + k);
            out.push((a, match z { Some(z) if z > 0 => z, _ => be }));
        }
    }
    out
}

/// One generated candidate as generate() returns it.
#[derive(Clone, Debug)]
pub struct Cand {
    pub cls: String,
    pub fam: String,
    pub desc: String,
    pub edits: Vec<Ed>,
    pub tail: String,
    pub meta: Vec<(&'static str, J)>,
}

pub fn sorted_edits(e: &[Ed]) -> Vec<Ed> {
    let mut k = e.to_vec();
    k.sort();
    k
}

pub fn generate(c: &mut GenCtx) -> Vec<Cand> {
    let mut out = vec![];
    let mut seen: HashSet<(Vec<Ed>, String)> = HashSet::new();
    let asm = asm_ranges(c);
    let names = ["gen_rwsweep", "gen_realize", "gen_commute", "gen_compound", "gen_incdec", "gen_nullcmp", "gen_index", "gen_wrapx",
                 "gen_subobj", "gen_argswap", "gen_retwrap", "gen_constq", "gen_width", "gen_pad", "gen_scope", "gen_hop", "gen_declplace",
                 "gen_decls", "gen_move"];
    for (gi, name) in names.iter().enumerate() {
        let r = catch(|| match gi {
            0 => gen_rwsweep(c),
            1 => gen_realize(c),
            2 => gen_commute(c),
            3 => gen_compound(c),
            4 => gen_incdec(c),
            5 => gen_nullcmp(c),
            6 => gen_index(c),
            7 => gen_wrapx(c),
            8 => gen_subobj(c),
            9 => gen_argswap(c),
            10 => gen_retwrap(c),
            11 => gen_constq(c),
            12 => gen_width(c),
            13 => gen_pad(c),
            14 => gen_scope(c),
            15 => gen_hop(c),
            16 => gen_declplace(c),
            17 => gen_decls(c),
            _ => gen_move(c),
        });
        let items = match r {
            Ok(v) => v,
            Err(e) => {
                eprintln!("effectmine: generator {} failed: {}({})", name, e.kind, il2c::py_repr(&e.msg));
                continue;
            }
        };
        for x in items {
            let key = (sorted_edits(&x.edits), x.tail.clone());
            if seen.contains(&key) || (x.edits.is_empty() && x.tail.is_empty()) {
                continue;
            }
            if x.edits.iter().any(|e| asm.iter().any(|&(a, z)| (a <= e.0 && e.0 < z) || (a < e.1 && e.1 <= z))) {
                continue;
            }
            seen.insert(key);
            let cls = if gi <= 1 { cls_of(&x.fam, &x.desc) } else { x.fam.clone() };
            let fam = cls.split('.').next().unwrap().to_string();
            out.push(Cand { cls, fam, desc: x.desc, edits: x.edits, tail: x.tail, meta: x.meta });
        }
    }
    out
}

/// site_context: where a mutation is (the record's `ctx`)
pub fn site_context(c: &GenCtx, edits: &[Ed], meta_i: Option<i64>) -> J {
    let b = &c.b;
    let unit = || trace::jobj! {"where" => J::Str("unit".into()), "line" => J::Null};
    if meta_i == Some(-1) || edits.is_empty() {
        return unit();
    }
    let pos = edits.iter().map(|e| e.0).min().unwrap();
    if pos < b.b || pos > b.e {
        return unit();
    }
    let n = b.toks.len();
    let k = b.toks.iter().position(|t| t.1 >= pos).unwrap_or(n.saturating_sub(1));
    let line = nl(&c.text, 0, pos) as i64 - c.line0;
    let st = b.starts.iter().copied().filter(|&s| s <= k).max().unwrap_or(0);
    let blk = c.blocks.iter().find(|(_, ls)| ls.contains(&line)).map(|x| x.0);
    let var = (k..(k + 12).min(n)).map(|q| &b.toks[q].0).find(|t| b.vars.contains_key(*t)).cloned();
    let (mut vk, mut vt) = (J::Null, J::Null);
    if let Some(v) = &var {
        let (ty, d) = &b.vars[v];
        vk = J::Str(if v == "this" { "this" } else if *d < 0 { "param" } else { "local" }.into());
        vt = J::Str(if ty.contains('&') {
            "ref"
        } else if ty.contains('*') {
            "ptr"
        } else if re!(r"\b(float|double)\b").is_match(ty) {
            "float"
        } else if re!(r"(?:unsigned\s+|signed\s+)?(?:int|long|short|char|bool|float|double|__int64|size_t|DWORD|UINT|BYTE|WORD|BOOL)").is_match(ty) {
            "int"
        } else {
            "class"
        }.into());
    }
    let stmt_t = if st < n { b.toks[st].0.as_str() } else { "" };
    let sk = if stmt_t == "if" {
        "if"
    } else if matches!(stmt_t, "for" | "while" | "do") {
        "loop"
    } else if stmt_t == "return" {
        "return"
    } else if decl_at(&b.text, b.toks[st].1).is_some() {
        "decl"
    } else {
        "stmt"
    };
    let lp = if b.starts.contains(&st) { in_loop(c, st) } else { false };
    trace::jobj! {"where" => J::Str("body".into()), "line" => J::Int(line), "block" => blk.map_or(J::Null, J::Int), "loop" => J::Bool(lp),
                  "var" => var.map_or(J::Null, J::Str), "vkind" => vk, "vtype" => vt, "stmt" => J::Str(sk.into())}
}
