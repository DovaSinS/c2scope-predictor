//! tools/rwsweep.py's library part as realize.py uses it: the lexer, Body (the target's tokens, blocks, statements,
//! variables and their uses), the rewrite families (FAMILIES), prelude_for, overlap, _mask, parse_want_regs.
//! Positions are byte offsets of the (latin-1 decoded) text; Python's are character offsets of the same text.
//! rwsweep's sweep itself (Run, main, the x64 sweep) is not here.

use indexmap::IndexMap;
use lift2il::py::{catch, raise};
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};

macro_rules! re {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}
pub(crate) use re;

pub const PRELUDE: &str = "template<class HsT> __forceinline HsT& hs_bind(HsT& x) { HsT& r = x; return r; }\n\
template<class HsT> __forceinline HsT hs_id(HsT x) { return x; }\n\
template<class HsT> __forceinline HsT hs_cp(HsT x) { HsT r = x; return r; }\n\
template<class HsT> __forceinline void hs_nop(HsT) { }\n\
template<class HsT> __forceinline void hs_nopr(const HsT&) { }\n";

pub const KEYWORDS: &[&str] = &["if", "else", "while", "for", "do", "switch", "case", "default", "return", "break", "continue",
    "goto", "sizeof", "new", "delete", "throw", "try", "catch", "const", "volatile", "static", "register", "unsigned", "signed",
    "struct", "class", "union", "enum", "typedef", "typename", "template", "this", "true", "false"];
pub const ASSIGN: &[&str] = &["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="];
pub const NOCALL: &[&str] = &["if", "while", "for", "switch", "sizeof", "return", "catch", "hs_bind", "hs_id", "hs_cp", "hs_nop",
    "hs_nopr", "__assume"];
/// rwsweep's second SCALAR (the one byval_returns and gen_subst read at run time)
const SCALAR: &[&str] = &["bool", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "__int64", "size_t",
    "intptr_t", "uintptr_t", "BOOL", "BYTE", "WORD", "DWORD", "UINT", "INT", "LONG", "ULONG", "USHORT", "uint8_t", "uint16_t",
    "uint32_t", "int8_t", "int16_t", "int32_t", "uint", "int8", "uint8", "int16", "uint16", "int32", "uint32"];
const PURE: &[&str] = &["sqrt", "sqrtf", "fabs", "fabsf", "sin", "sinf", "cos", "cosf", "tan", "tanf", "atan", "atanf", "atan2",
    "atan2f", "exp", "expf", "log", "logf", "pow", "powf", "floor", "floorf", "ceil", "ceilf"];

pub fn is_kw(t: &str) -> bool {
    KEYWORDS.contains(&t)
}
/// `t in KEYWORDS - {..}`
pub fn is_kw_but(t: &str, but: &[&str]) -> bool {
    is_kw(t) && !but.contains(&t)
}
fn is_assign(t: &str) -> bool {
    ASSIGN.contains(&t)
}
fn nocall(t: &str) -> bool {
    NOCALL.contains(&t)
}
/// re.match(r"[A-Za-z_]", t)
pub fn ident0(t: &str) -> bool {
    t.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}
/// re.match(r"[A-Za-z_]\w*$", t)
pub fn ident(t: &str) -> bool {
    re!(r"^[A-Za-z_]\w*$").is_match(t)
}
/// re.match(r"[\w)\]]", s[-1:])
fn wordish_end(s: &str) -> bool {
    s.chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ')' || c == ']')
}

/// Python text[a:b] on byte offsets ("" when a >= b)
pub fn sl(t: &str, a: usize, b: usize) -> &str {
    let b = b.min(t.len());
    if a >= b { "" } else { &t[a..b] }
}
/// Python s[:n] (characters)
pub fn pfx(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace())
}
/// text.count("\n", a, b)
pub fn nl(t: &str, a: usize, b: usize) -> usize {
    sl(t, a, b).bytes().filter(|&c| c == b'\n').count()
}

/// A rewrite: (family, description, [(start, end, replacement)])
pub type Cons = (String, String, Vec<(usize, usize, String)>);

fn cons(fam: &str, desc: String, ed: Vec<(usize, usize, String)>) -> Cons {
    (fam.to_string(), desc, ed)
}

/// Tokens of text[lo:hi]: (text, start, end), without spaces and comments.
pub fn lex(text: &str, lo: usize, hi: usize) -> Vec<(String, usize, usize)> {
    let tok = re!(r#"(?s)\s+|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|\d[\w.]*|->\*?|\+\+|--|<<=|>>=|[-+*/%&|^!=<>]=|&&|\|\||::|<<|>>|."#);
    let s = sl(text, lo, hi);
    let mut out = vec![];
    for m in tok.find_iter(s) {
        let t = m.as_str();
        if t.chars().all(|c| c.is_whitespace()) || t.starts_with("//") || t.starts_with("/*") {
            continue;
        }
        out.push((t.to_string(), lo + m.start(), lo + m.end()));
    }
    out
}

/// A DECL match at a position: (start, end, group 1 span, group 2 span, group 3 text)
pub struct DeclM {
    pub start: usize,
    pub end: usize,
    pub g1: (usize, usize),
    pub g2: (usize, usize),
    pub g3: String,
}

/// DECL.match(text, pos)
pub fn decl_at(text: &str, pos: usize) -> Option<DeclM> {
    let r = re!(r"\A((?:const\s+)?(?:(?:unsigned|signed)\s+)?[A-Za-z_][\w:]*(?:\s+const)?(?:\s*[*&]+(?:\s*const\b)?\s*|\s+))([A-Za-z_]\w*)\s*(=|;)");
    if pos > text.len() {
        return None;
    }
    let c = r.captures(&text[pos..])?;
    let g = |k: usize| { let m = c.get(k).unwrap(); (pos + m.start(), pos + m.end()) };
    Some(DeclM { start: pos, end: pos + c.get(0).unwrap().end(), g1: g(1), g2: g(2), g3: c[3].to_string() })
}

impl DeclM {
    pub fn s1<'a>(&self, t: &'a str) -> &'a str {
        &t[self.g1.0..self.g1.1]
    }
    pub fn s2<'a>(&self, t: &'a str) -> &'a str {
        &t[self.g2.0..self.g2.1]
    }
}

/// The target's body as tokens with block structure, declared variables and their uses.
pub struct Body {
    pub text: String,
    pub cls: Option<String>,
    pub b: usize,
    pub e: usize,
    pub d: usize,
    pub toks: Vec<(String, usize, usize)>,
    pub paren: Vec<i64>,
    pub block: Vec<usize>,
    pub close: HashMap<usize, usize>,
    pub starts: Vec<usize>,
    pub vars: IndexMap<String, (String, i64)>,
    pub uses: IndexMap<String, Vec<usize>>,
    refp: std::cell::RefCell<HashMap<String, BTreeSet<usize>>>,
}

pub type Def = il2c::il2c::Def;

impl Body {
    pub fn new(text: &str, f: &Def, cls: Option<&str>) -> Body {
        let (_name, params, b, e, d) = f.clone();
        let toks = lex(text, b, e);
        let n = toks.len();
        let mut paren = vec![0i64; n];
        let mut block = vec![0usize; n];
        let mut close = HashMap::new();
        let mut stack: Vec<usize> = vec![];
        let mut depth = 0i64;
        for (i, (t, _, _)) in toks.iter().enumerate() {
            paren[i] = depth;
            block[i] = stack.last().copied().unwrap_or(0);
            if t == "(" || t == "[" {
                depth += 1;
            } else if t == ")" || t == "]" {
                depth -= 1;
                paren[i] = depth;
            } else if t == "{" {
                stack.push(i);
            } else if t == "}" {
                let o = stack.pop().unwrap_or_else(|| raise("IndexError", "pop from empty list"));
                close.insert(o, i);
                block[i] = stack.last().copied().unwrap_or(0);
            }
        }
        let mut starts = vec![];
        for i in 1..n.saturating_sub(1) {
            let p = toks[i - 1].0.as_str();
            if matches!(p, ";" | "{" | "}") && paren[i] == 0 && !matches!(toks[i].0.as_str(), "else" | "}" | ")") {
                if p == "}" && toks[i].0 == "while" {
                    continue;
                }
                starts.push(i);
            }
        }
        let mut vars: IndexMap<String, (String, i64)> = IndexMap::new();
        for p in params.split(',') {
            if let Some(m) = re!(r"^\s*(.*?[\s*&])(\w+)\s*$").captures(p) {
                if !py_strip(&m[1]).is_empty() {
                    vars.insert(m[2].to_string(), (py_strip(&m[1]).to_string(), -1));
                }
            }
        }
        if let Some(c) = cls {
            vars.insert("this".into(), (format!("{}*", c), -1));
        }
        for &i in &starts {
            let s = toks[i].1;
            let Some(m) = decl_at(text, s) else { continue };
            if m.end > e {
                continue;
            }
            let ty = py_strip(m.s1(text)).to_string();
            let first = ty.split_whitespace().next().unwrap_or("");
            if is_kw_but(first, &["const", "unsigned", "signed"]) || vars.contains_key(&ty) {
                continue;
            }
            let k = (i..n).find(|&j| toks[j].1 == m.g2.0).unwrap_or_else(|| raise("StopIteration", ""));
            vars.insert(m.s2(text).to_string(), (ty, k as i64));
        }
        let mut uses: IndexMap<String, Vec<usize>> = vars.keys().map(|v| (v.clone(), vec![])).collect();
        for (i, (t, _, _)) in toks.iter().enumerate() {
            if let Some((_, k)) = vars.get(t) {
                if *k != i as i64 && (i == 0 || !matches!(toks[i - 1].0.as_str(), "." | "->" | "::")) {
                    uses.get_mut(t).unwrap().push(i);
                }
            }
        }
        Body { text: text.to_string(), cls: cls.map(|s| s.to_string()), b, e, d, toks, paren, block, close, starts, vars, uses,
               refp: Default::default() }
    }

    pub fn t(&self, i: usize) -> &str {
        &self.toks[i].0
    }

    /// Token index just past the member/index chain starting at identifier token i (stops before a method).
    pub fn chain_end(&self, i: usize) -> usize {
        let n = self.toks.len();
        let mut k = i + 1;
        while k < n {
            let t = self.t(k);
            if (t == "->" || t == ".") && k + 2 < n && self.t(k + 2) != "(" {
                k += 2;
            } else if t == "[" {
                let mut d = 0i64;
                while k < n {
                    d += (self.t(k) == "[") as i64;
                    d -= (self.t(k) == "]") as i64;
                    k += 1;
                    if d == 0 {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        k
    }

    /// Is the expression at tokens [i, j) assigned, stepped or address-taken?
    pub fn written(&self, i: usize, j: usize) -> bool {
        let nxt = if j < self.toks.len() { self.t(j) } else { "" };
        let prv = if i > 0 { self.t(i - 1) } else { "" };
        if is_assign(nxt) || nxt == "++" || nxt == "--" || prv == "++" || prv == "--" {
            return true;
        }
        if prv == "&" {
            let pp = if i > 1 { self.t(i - 2) } else { "" };
            return !(wordish_end(pp) && !is_kw(pp));
        }
        false
    }

    pub fn src(&self, i: usize, j: usize) -> &str {
        sl(&self.text, self.toks[i].1, self.toks[j - 1].2)
    }

    fn line(&self, pos: usize) -> usize {
        nl(&self.text, self.b, pos)
    }

    fn ref_params(&self, name: &str) -> BTreeSet<usize> {
        if let Some(s) = self.refp.borrow().get(name) {
            return s.clone();
        }
        let s = ref_params(&self.text, name);
        self.refp.borrow_mut().insert(name.to_string(), s.clone());
        s
    }
}

/// (callee name, argument index) when tokens [i, j) are one whole argument of a call `f(..)` / `p->f(..)`.
fn call_arg(b: &Body, i: usize, j: usize) -> Option<(String, usize)> {
    if i == 0 || !matches!(b.t(i - 1), "(" | ",") || j >= b.toks.len() || !matches!(b.t(j), "," | ")") {
        return None;
    }
    let (mut d, mut k, mut idx) = (0i64, i as i64 - 1, 0usize);
    while k >= 0 {
        let t = b.t(k as usize);
        if t == ")" || t == "]" {
            d += 1;
        } else if t == "(" || t == "[" {
            if d == 0 {
                break;
            }
            d -= 1;
        } else if t == "," && d == 0 {
            idx += 1;
        }
        k -= 1;
    }
    if k < 1 || b.t(k as usize) != "(" || !ident(b.t(k as usize - 1)) || is_kw(b.t(k as usize - 1)) {
        return None;
    }
    Some((b.t(k as usize - 1).to_string(), idx))
}

/// `&` not next to another `&` ((?<!&)&(?!&))
fn lone_amp(s: &str) -> bool {
    let c = s.as_bytes();
    (0..c.len()).any(|k| c[k] == b'&' && (k == 0 || c[k - 1] != b'&') && (k + 1 >= c.len() || c[k + 1] != b'&'))
}

/// Indices of the parameters of every declaration of function `name` that are non-const lvalue references.
pub fn ref_params(text: &str, name: &str) -> BTreeSet<usize> {
    let r = Regex::new(&format!(r"\b{}\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?:const\s*)?[{{;:]", regex::escape(name))).unwrap();
    let mut out = BTreeSet::new();
    for m in r.captures_iter(text) {
        for (k, prm) in m[1].split(',').enumerate() {
            let prm = re!(r"=.*").replace(prm, "");
            if lone_amp(&prm) && !re!(r"\bconst\b[^&]*&").is_match(&prm) {
                out.insert(k);
            }
        }
    }
    out
}

fn lvalue_arg(b: &Body, i: usize, j: usize) -> bool {
    match call_arg(b, i, j) {
        Some((name, idx)) => b.ref_params(&name).contains(&idx),
        None => false,
    }
}

/// a call's argument token ranges: from the `(` at i + 1
fn call_args(b: &Body, i: usize) -> (Vec<(usize, usize)>, usize) {
    let (mut d, mut k, mut a0, mut args) = (0i64, i + 1, i + 2, vec![]);
    while k < b.toks.len() {
        let x = b.t(k);
        d += matches!(x, "(" | "[") as i64;
        d -= matches!(x, ")" | "]") as i64;
        if (x == "," && d == 1) || d == 0 {
            if k > a0 {
                args.push((a0, k));
            }
            a0 = k + 1;
            if d == 0 {
                break;
            }
        }
        k += 1;
    }
    (args, k)
}

pub fn gen_wrap(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    for (v, uses) in b.uses.iter() {
        for &i in uses {
            let set: BTreeSet<usize> = [i + 1, b.chain_end(i)].into_iter().collect();
            for j in set {
                if !seen.insert((i, j)) {
                    continue;
                }
                let expr = b.src(i, j);
                let w = b.written(i, j) || lvalue_arg(b, i, j);
                let decl = j < b.toks.len() && is_assign(b.t(j)) && b.starts.contains(&i) && v == "this";
                let hs: &[&str] = if w { &["hs_bind"] } else { &["hs_id", "hs_cp", "hs_bind"] };
                for h in hs {
                    if (*h == "hs_bind" && expr == "this") || decl {
                        continue;
                    }
                    out.push(cons("wrap", format!("{}({}) @{}", h, expr, b.toks[i].1 as i64 - b.b as i64),
                                  vec![(b.toks[i].1, b.toks[j - 1].2, format!("{}({})", h, expr))]));
                }
            }
        }
    }
    let n = b.toks.len();
    for i in 0..n.saturating_sub(1) {
        let t = b.t(i);
        if !ident0(t) || nocall(t) || is_kw(t) || b.t(i + 1) != "(" {
            continue;
        }
        let (args, _k) = call_args(b, i);
        let refs = b.ref_params(t);
        for (ai, &(a, z)) in args.iter().enumerate() {
            if z - a < 2 || (z - a == 2 && b.t(a) == "&") || matches!(b.t(a), "hs_id" | "hs_cp") {
                continue;
            }
            if b.t(a) == "&" || seen.contains(&(a, z)) || refs.contains(&ai) {
                continue;
            }
            let expr = b.src(a, z);
            for h in ["hs_id", "hs_cp"] {
                out.push(cons("wrap", format!("arg {}({}) of {}", h, pfx(expr, 40), t),
                              vec![(b.toks[a].1, b.toks[z - 1].2, format!("{}({})", h, expr))]));
            }
        }
    }
    out
}

/// comments blanked byte for byte (newlines kept): positions stay those of the text
pub fn bare(text: &str) -> String {
    re!(r"(?s)//[^\n]*|/\*.*?\*/").replace_all(text, |c: &regex::Captures| {
        c[0].bytes().map(|x| if x == b'\n' { '\n' } else { ' ' }).collect::<String>()
    }).to_string()
}

fn is_class(text: &str, ty: &str) -> bool {
    if ty.contains('*') {
        return false;
    }
    let base = re!(r"\b(const|volatile|struct|class|union)\b|&").replace_all(ty, " ");
    let base = py_strip(&base);
    if base.contains('<') {
        return true;
    }
    let nm = py_strip(base.rsplit("::").next().unwrap_or(""));
    !nm.is_empty() && Regex::new(&format!(r"\b(?:struct|class|union)\s+(?:__declspec\([^)]*\)\s*)?{}\s*[{{:]", regex::escape(nm)))
        .unwrap().is_match(text)
}

type ByVal = IndexMap<String, Vec<(String, Option<String>, bool)>>;

/// {function name: [(return type text, enclosing class or None, nested)]} of the declarations returning a class by value.
pub fn byval_returns(text: &str) -> ByVal {
    let bare = bare(text);
    let mut classes = vec![];
    for m in re!(r"\b(?:struct|class|union)\s+(?:__declspec\([^)]*\)\s*)?(\w+)\s*(?::[^{;]*)?\{").captures_iter(&bare) {
        let b = m.get(0).unwrap().end() - 1;
        classes.push((m[1].to_string(), b, il2c::il2c::match_brace(&bare, b)));
    }
    let mut out: ByVal = IndexMap::new();
    let r = re!(r"(?:^|[;{}:])\s*(?:(?:static|virtual|inline|__forceinline|explicit)\s+)*((?:const\s+)?(?:typename\s+)?[A-Za-z_][\w:]*(?:\s*<[^;{}()]*?>)?(?:::\w+)?)\s+(?:\w+\s*::\s*)?([A-Za-z_]\w*)\s*\(");
    for m in r.captures_iter(&bare) {
        let rt = py_strip(&m[1]).to_string();
        let name = m[2].to_string();
        let base0 = re!(r"\b(const|typename)\b").replace_all(&rt, " ");
        let base = py_strip(&base0).to_string();
        if is_kw(&name) || SCALAR.contains(&base.as_str()) {
            continue;
        }
        let first = base.split_whitespace().next().unwrap_or_else(|| raise("IndexError", "list index out of range"));
        if is_kw(first) || matches!(first, "return" | "else" | "new" | "delete") || name == base || name.starts_with("rz_")
            || name.starts_with("hs_") {
            continue;
        }
        if !is_class(&bare, &base) {
            let last = base.rsplit("::").next().unwrap_or("");
            let td = Regex::new(&format!(r"\btypedef\s+(?:typename\s+)?([^;{{}}]+?)\s+{}\s*;", regex::escape(last))).unwrap();
            match td.captures(&bare) {
                Some(t) if !t[1].contains('*') && !t[1].contains('&') && is_class(&bare, &t[1]) => {}
                _ => continue,
            }
        }
        let pos = m.get(2).unwrap().start();
        let enc = classes.iter().filter(|c| c.1 < pos && pos < c.2).min_by_key(|c| c.2 - c.1);
        let nested = match enc {
            Some(c) => Regex::new(&format!(r"\b(?:struct|class|union)\s+{}\b|\btypedef\b[^;]*\b{}\s*;", regex::escape(&base), regex::escape(&base)))
                .unwrap().is_match(sl(&bare, c.1, c.2)),
            None => false,
        };
        let ent = (rt.clone(), enc.map(|c| c.0.clone()), nested);
        let l = out.entry(name).or_default();
        if !l.contains(&ent) {
            l.push(ent);
        }
    }
    out
}

/// Where a declaration can go at file scope before position `at`.
fn file_scope_pos(text: &str, at: usize) -> usize {
    let bare = bare(text);
    let rfind_nl = |hi: usize| sl(text, 0, hi).rfind('\n').map(|p| p + 1).unwrap_or(0);
    for m in re!(r"\b(?:namespace|struct|class)\s*\w*\s*(?::[^{;]*)?\{").find_iter(sl(&bare, 0, at)) {
        let b = m.end() - 1;
        if il2c::il2c::match_brace(&bare, b) > at {
            return rfind_nl(m.start());
        }
    }
    let p1 = sl(&bare, 0, at).rfind(';').map(|x| x as i64).unwrap_or(-1);
    let p2 = sl(&bare, 0, at).rfind('}').map(|x| x as i64).unwrap_or(-1);
    let p = p1.max(p2);
    if p < 0 {
        return rfind_nl(at);
    }
    match text[p as usize..].find('\n').map(|q| q + p as usize) {
        Some(q) if q < at => q + 1,
        _ => rfind_nl(at),
    }
}

/// Token index where the object expression ending just before token k (`.` / `->`) starts.
fn obj_start(b: &Body, k: usize) -> Option<usize> {
    let mut j = k as i64 - 1;
    while j >= 0 {
        let t = b.t(j as usize);
        if t == "]" {
            let mut d = 0i64;
            while j >= 0 {
                d += (b.t(j as usize) == "]") as i64;
                d -= (b.t(j as usize) == "[") as i64;
                j -= 1;
                if d == 0 {
                    break;
                }
            }
            continue;
        }
        if !ident(t) || is_kw_but(t, &["this"]) {
            return None;
        }
        if j > 0 && matches!(b.t(j as usize - 1), "." | "->") {
            j -= 2;
            continue;
        }
        return Some(j as usize);
    }
    None
}

pub fn gen_byval(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    let rets = byval_returns(&b.text);
    if rets.is_empty() {
        return out;
    }
    let fn_at = b.d;
    let n = b.toks.len();
    for i in 1..n.saturating_sub(1) {
        let t = b.t(i).to_string();
        let Some(rl) = rets.get(&t) else { continue };
        if b.t(i + 1) != "(" {
            continue;
        }
        let prev = b.t(i - 1);
        let (kinds, obj, start): (Vec<_>, Option<String>, usize);
        if prev == "." || prev == "->" {
            let Some(j) = obj_start(b, i - 1) else { continue };
            let o = b.src(j, i - 1).to_string();
            obj = Some(if prev == "->" { format!("*{}", o) } else { o });
            kinds = rl.iter().filter(|e| e.1.is_some()).cloned().collect();
            start = j;
        } else if prev == "::" {
            continue;
        } else {
            let mut ks: Vec<_> = rl.iter().filter(|e| e.1.is_none()).cloned().collect();
            let mut o = None;
            if b.cls.is_some() && rl.iter().any(|e| e.1 == b.cls) {
                ks = rl.iter().filter(|e| e.1 == b.cls).cloned().collect();
                o = Some("*this".to_string());
            }
            kinds = ks;
            obj = o;
            start = i;
        }
        if kinds.is_empty() {
            continue;
        }
        let (argr, k) = call_args(b, i);
        if k >= n {
            continue;
        }
        let args: Vec<String> = argr.iter().map(|&(a, z)| b.src(a, z).to_string()).collect();
        let (rt, _owner, nested) = kinds[0].clone();
        let na = args.len();
        let wname = format!("rz_bv_{}{}", t, na);
        let mut tps: Vec<String> = if obj.is_some() { vec!["class M".into()] } else { vec![] };
        tps.extend((0..na).map(|q| format!("class A{}", q)));
        let mut prm: Vec<String> = if obj.is_some() { vec!["M& m".into()] } else { vec![] };
        prm.extend((0..na).map(|q| format!("const A{}& a{}", q, q)));
        let call = format!("{}({})", if obj.is_some() { format!("m.{}", t) } else { t.clone() },
                           (0..na).map(|q| format!("a{}", q)).collect::<Vec<_>>().join(", "));
        let rts = if nested && obj.is_some() { format!("typename M::{}", rt.rsplit("::").next().unwrap_or("")) } else { rt.clone() };
        if tps.is_empty() {
            continue;
        }
        let decl = format!("template <{}> inline {} {}({}) {{ return {}; }}\n", tps.join(", "), rts, wname, prm.join(", "), call);
        if b.text.contains(&wname) {
            continue;
        }
        let at = file_scope_pos(&b.text, fn_at);
        let mut ra: Vec<String> = obj.iter().cloned().collect();
        ra.extend(args.iter().cloned());
        let repl = format!("{}({})", wname, ra.join(", "));
        out.push(cons("byval", format!("{} through a by-value inline wrapper (returns {}) at body line {}",
                                       pfx(b.src(start, k + 1), 50), rts, b.line(b.toks[i].1)),
                      vec![(at, at, decl), (b.toks[start].1, b.toks[k].2, repl)]));
    }
    out
}

pub fn gen_alias(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for (v, (ty, decl)) in b.vars.iter() {
        if ty.contains('&') {
            continue;
        }
        for &st in &b.starts {
            if *decl >= st as i64 {
                continue;
            }
            if *decl >= 0 {
                let blk = b.block[*decl as usize];
                if blk != 0 && !(blk < st && st < b.close.get(&blk).copied().unwrap_or(1 << 30)) {
                    continue;
                }
            }
            let blk = b.block[st];
            let end = b.close.get(&blk).copied().unwrap_or(b.toks.len() - 1);
            let inside: Vec<usize> = b.uses[v].iter().copied().filter(|&i| st <= i && i < end).collect();
            if inside.is_empty() || matches!(b.t(st), "case" | "default") {
                continue;
            }
            let wr = inside.iter().any(|&i| b.written(i, i + 1));
            let pos = b.toks[st].1;
            let ren: Vec<(usize, usize, String)> = inside.iter().map(|&i| (b.toks[i].1, b.toks[i].2, "rw_a".to_string())).collect();
            let line = b.line(pos);
            let mut forms: Vec<(&str, String)> = if v == "this" { vec![] } else { vec![("ref", format!("{}& rw_a = {}; ", ty, v))] };
            if !wr {
                forms.push(("val", format!("{} rw_a = {}; ", ty, v)));
            }
            for (nm, ins) in forms {
                let mut ed = vec![(pos, pos, ins)];
                ed.extend(ren.iter().cloned());
                out.push(cons("alias", format!("{} {} at body line {} ({} uses)", nm, v, line, inside.len()), ed));
            }
        }
    }
    out
}

/// (first token, one past the `;`) of the simple statement starting at B.starts[k], or None.
pub fn stmt(b: &Body, k: usize) -> Option<(usize, usize)> {
    let i = b.starts[k];
    if is_kw_but(b.t(i), &["const", "unsigned", "signed", "this"]) {
        return None;
    }
    let mut j = i;
    while j < b.toks.len() && b.t(j) != ";" {
        if matches!(b.t(j), "{" | "}") {
            return None;
        }
        j += 1;
    }
    Some((i, j + 1))
}

pub fn facts(b: &Body, i: usize, j: usize) -> (HashSet<String>, HashSet<String>, bool, bool) {
    let ids: HashSet<String> = (i..j).map(|k| b.t(k)).filter(|t| ident0(t) && !is_kw(t)).map(|t| t.to_string()).collect();
    let (mut wr, mut mem, mut memw) = (HashSet::new(), false, false);
    for k in i..j {
        let t = b.t(k);
        if is_assign(t) || t == "++" || t == "--" {
            let lhs: Vec<&str> = (i..k).map(|q| b.t(q)).collect();
            let base: Vec<&str> = lhs.iter().copied().filter(|x| ident0(x) && !is_kw(x)).collect();
            let ind = lhs.contains(&"->") || lhs.contains(&"[");
            if ind || lhs.first() == Some(&"*") {
                memw = true;
            }
            if !base.is_empty() {
                wr.insert(if !ind { base[base.len() - 1] } else { base[0] }.to_string());
            }
            if (t == "++" || t == "--") && k + 1 < j {
                wr.insert(b.t(k + 1).to_string());
            }
        }
        if t == "->" || t == "[" || (t == "(" && k > i && ident0(b.t(k - 1)) && !is_kw(b.t(k - 1))) {
            mem = true;
            if t == "(" {
                memw = true;
            }
        }
        if t == "*" && (k == i || !wordish_end(b.t(k - 1))) {
            mem = true;
        }
        if t == "&" && k + 1 < j && b.vars.contains_key(b.t(k + 1)) && !wordish_end(b.t(k - 1)) {
            wr.insert(b.t(k + 1).to_string());
        }
    }
    if let Some(m) = decl_at(&b.text, b.toks[i].1) {
        if m.end <= b.toks[j - 1].2 + 1 {
            wr.insert(m.s2(&b.text).to_string());
        }
    }
    (ids, wr, mem, memw)
}

pub fn gen_swap(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len().saturating_sub(1) {
        let (Some(a), Some(c)) = (stmt(b, k), stmt(b, k + 1)) else { continue };
        if a.1 != c.0 || b.block[a.0] != b.block[c.0] {
            continue;
        }
        let (ia, wa, ma, mwa) = facts(b, a.0, a.1);
        let (ib, wb, mb, mwb) = facts(b, c.0, c.1);
        if !wa.is_disjoint(&ib) || !wb.is_disjoint(&ia) || (ma && mb && (mwa || mwb)) {
            continue;
        }
        let (sa, sb) = (b.src(a.0, a.1), b.src(c.0, c.1));
        let line = b.line(b.toks[a.0].1);
        out.push(cons("swap", format!("body line {}: `{}` <-> `{}`", line, pfx(sa, 30), pfx(sb, 30)),
                      vec![(b.toks[a.0].1, b.toks[c.1 - 1].2, format!("{} {}", sb, sa))]));
    }
    out
}

pub fn gen_split(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some(s) = stmt(b, k) else { continue };
        let m = decl_at(&b.text, b.toks[s.0].1);
        let (mut depth, mut multi) = (0i64, false);
        for q in s.0..s.1 {
            let t = b.t(q);
            depth += if matches!(t, "(" | "[" | "{") { 1 } else if matches!(t, ")" | "]" | "}") { -1 } else { 0 };
            multi = multi || (t == "," && depth == 0);
        }
        if let Some(m) = m {
            let (g1, g2) = (m.s1(&b.text), m.s2(&b.text));
            if !multi && m.g3 == "=" && b.vars.contains_key(g2) && !g1.contains('&') && !g1.contains("const") {
                out.push(cons("split", format!("{} {}", g1, g2), vec![(m.start, m.end, format!("{} {}; {} =", g1, g2, g2))]));
            }
        }
    }
    out
}

pub fn gen_reread(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let Some(eq) = (i..j).find(|&q| b.t(q) == "=") else { continue };
        if eq == i || !b.vars.contains_key(b.t(eq - 1)) || (eq - 1 > i && matches!(b.t(eq - 2), "->" | "." | "]")) {
            continue;
        }
        let x = b.t(eq - 1).to_string();
        let rhs: Vec<&str> = (eq + 1..j.saturating_sub(1)).map(|q| b.t(q)).collect();
        if !(rhs.contains(&"->") || rhs.contains(&"[")) || rhs.iter().any(|t| is_assign(t) || matches!(*t, "++" | "--" | "?")) {
            continue;
        }
        if (0..rhs.len().saturating_sub(1)).any(|q| ident0(rhs[q]) && !is_kw(rhs[q]) && rhs[q + 1] == "(") {
            continue;
        }
        let mut ids: HashSet<&str> = rhs.iter().copied().filter(|t| b.vars.contains_key(*t)).collect();
        ids.insert(&x);
        let expr = b.src(eq + 1, j - 1);
        let end = b.close.get(&b.block[i]).copied().unwrap_or(b.toks.len() - 1);
        for q in j..end {
            let t = b.t(q);
            if ident0(t) && !is_kw(t) && !nocall(t) && b.t(q + 1) == "(" {
                break;
            }
            if matches!(t, "while" | "for" | "do" | "goto") || (ids.contains(t) && b.written(q, q + 1)) {
                break;
            }
            if t == x && b.uses[&x].contains(&q) {
                let line = b.line(b.toks[q].1);
                out.push(cons("reread", format!("{} -> ({}) at body line {}", x, expr, line),
                              vec![(b.toks[q].1, b.toks[q].2, format!("({})", expr))]));
            }
        }
    }
    out
}

/// Token index of the `)` matching the `(` at i.
pub fn pclose(b: &Body, i: usize) -> usize {
    let mut d = 0i64;
    for k in i..b.toks.len() {
        d += (b.t(k) == "(") as i64;
        d -= (b.t(k) == ")") as i64;
        if d == 0 {
            return k;
        }
    }
    b.toks.len() - 1
}

/// Token index one past the statement starting at token i (ValueError: no `;` before the body's end).
pub fn stmt_end(b: &Body, i: usize) -> usize {
    let t = b.t(i);
    if t == "{" {
        return b.close.get(&i).copied().unwrap_or_else(|| raise("KeyError", i.to_string())) + 1;
    }
    if t == "if" {
        let e = stmt_end(b, pclose(b, i + 1) + 1);
        return if e < b.toks.len() && b.t(e) == "else" { stmt_end(b, e + 1) } else { e };
    }
    if matches!(t, "while" | "for" | "switch") {
        return stmt_end(b, pclose(b, i + 1) + 1);
    }
    if t == "do" {
        let e = stmt_end(b, i + 1);
        return pclose(b, e + 1) + 2;
    }
    let mut k = i;
    while k < b.toks.len() && b.t(k) != ";" {
        k += 1;
    }
    if k == b.toks.len() {
        raise("ValueError", format!("no statement end after token {}", i));
    }
    k + 1
}

fn txt(b: &Body, i: usize, j: usize) -> &str {
    sl(&b.text, b.toks[i].1, b.toks[j - 1].2)
}

pub fn gen_cflow(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    let n = b.toks.len();
    for i in 1..n.saturating_sub(1) {
        let t = b.t(i);
        let line = b.line(b.toks[i].1);
        if t == "if" && b.t(i + 1) == "(" {
            let pc = pclose(b, i + 1);
            let cond = txt(b, i + 2, pc);
            let e1 = stmt_end(b, pc + 1);
            let s1 = txt(b, pc + 1, e1);
            let has_else = e1 < n && b.t(e1) == "else";
            let e2 = if has_else { stmt_end(b, e1 + 1) } else { e1 };
            let s2 = if has_else { txt(b, e1 + 1, e2) } else { "" };
            let (a, z) = (b.toks[i].1, b.toks[e2 - 1].2);
            if has_else {
                out.push(cons("cflow", format!("swap arms of if at body line {}", line),
                              vec![(a, z, format!("if (!({})) {{ {} }} else {{ {} }}", cond, s2, s1))]));
            } else {
                out.push(cons("cflow", format!("empty then, body in else, if at body line {}", line),
                              vec![(a, z, format!("if (!({})) {{ }} else {{ {} }}", cond, s1))]));
            }
            if b.t(i - 1) != "else" && e2 < n && !matches!(b.t(e2), "}" | "else") && b.paren[i] == 0 {
                let e3 = match catch(|| stmt_end(b, e2)) {
                    Ok(e) => e,
                    Err(x) if x.kind == "ValueError" => continue,
                    Err(x) => std::panic::panic_any(x),
                };
                let tail = txt(b, e2, e3);
                if decl_at(&b.text, b.toks[e2].1).is_none() && !matches!(b.t(e2), "case" | "default" | "break" | "continue") {
                    out.push(cons("cflow", format!("statement after if at body line {} copied into both arms", line),
                                  vec![(a, b.toks[e3 - 1].2, format!("if ({}) {{ {} {} }} else {{ {} {} }}", cond, s1, tail, s2, tail))]));
                }
            }
        }
        if t == "while" && matches!(b.t(i - 1), ";" | "{" | "}") && b.t(i + 1) == "(" {
            let pc = pclose(b, i + 1);
            if b.t(pc + 1) == ";" {
                continue;
            }
            let cond = txt(b, i + 2, pc);
            let e1 = stmt_end(b, pc + 1);
            let body = txt(b, pc + 1, e1);
            let (a, z) = (b.toks[i].1, b.toks[e1 - 1].2);
            let has_cont = re!(r"\bcontinue\b").is_match(body);
            out.push(cons("cflow", format!("while at body line {} as for(;;) with break", line),
                          vec![(a, z, format!("for (;;) {{ if (!({})) break; {} }}", cond, body))]));
            out.push(cons("cflow", format!("while at body line {} as for(;cond;)", line), vec![(a, z, format!("for (; {}; ) {}", cond, body))]));
            if !has_cont {
                out.push(cons("cflow", format!("while at body line {} as if + do-while", line),
                              vec![(a, z, format!("if ({}) {{ do {} while ({}); }}", cond, body, cond))]));
                out.push(cons("cflow", format!("while at body line {} as goto loop", line),
                              vec![(a, z, format!("rw_top{}: if ({}) {{ {} goto rw_top{}; }}", i, cond, body, i))]));
            }
        }
    }
    out
}

fn mirror(op: &str) -> Option<&'static str> {
    Some(match op { "<" => ">", ">" => "<", "<=" => ">=", ">=" => "<=", _ => return None })
}
fn negate(op: &str) -> &'static str {
    match op { "<" => ">=", ">" => "<=", "<=" => ">", _ => "<" }
}
fn edge(op: &str) -> Option<&'static str> {
    Some(match op { "<" => "<=", "<=" => "<", ">" => ">=", ">=" => ">", _ => return None })
}

/// the top-level operators of an if / while condition
fn cond_ops(b: &Body, i: usize, pc: usize) -> Vec<(usize, String)> {
    let (mut ops, mut d) = (vec![], 0i64);
    for q in i + 2..pc {
        let t = b.t(q);
        d += if matches!(t, "(" | "[") { 1 } else if matches!(t, ")" | "]") { -1 } else { 0 };
        if d == 0 && matches!(t, "<" | ">" | "<=" | ">=" | "==" | "!=" | "&&" | "||" | "?" | "," | "=" | "<<" | ">>") {
            ops.push((q, t.to_string()));
        }
    }
    ops
}

pub fn gen_cmp(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    let n = b.toks.len();
    for i in 1..n.saturating_sub(1) {
        if !matches!(b.t(i), "if" | "while") || b.t(i + 1) != "(" {
            continue;
        }
        let pc = pclose(b, i + 1);
        if b.t(i) == "while" && pc + 1 < n && b.t(pc + 1) == ";" {
            continue;
        }
        let ops = cond_ops(b, i, pc);
        if ops.len() != 1 || mirror(&ops[0].1).is_none() {
            continue;
        }
        let (q, op) = (ops[0].0, ops[0].1.as_str());
        if (i + 2..pc).any(|k| matches!(b.t(k), "<" | ">") && matches!(b.t(k - 1), "static_cast" | "const_cast" | "reinterpret_cast")) {
            continue;
        }
        let (a, c) = (txt(b, i + 2, q), txt(b, q + 1, pc));
        let line = b.line(b.toks[i].1);
        let (s, z) = (b.toks[i + 2].1, b.toks[pc - 1].2);
        let m = mirror(op).unwrap();
        out.push(cons("cmp", format!("{} at body line {}: `{} {} {}`", b.t(i), line, py_strip(c), m, py_strip(a)),
                      vec![(s, z, format!("{} {} {}", py_strip(c), m, py_strip(a)))]));
        out.push(cons("cmp", format!("{} at body line {}: `!({} {} {})` (floats: differs for NaN)", b.t(i), line, py_strip(a), negate(op), py_strip(c)),
                      vec![(s, z, format!("!({} {} {})", py_strip(a), negate(op), py_strip(c)))]));
    }
    out
}

pub fn gen_paren(b: &mut Body) -> Vec<Cons> {
    struct P<'a> {
        b: &'a Body,
        seen: HashSet<(usize, usize)>,
        out: Vec<Cons>,
    }
    impl P<'_> {
        fn offer(&mut self, i: usize, j: usize, what: &str) {
            let b = self.b;
            if j < i + 2 || !self.seen.insert((i, j)) {
                return;
            }
            let line = b.line(b.toks[i].1);
            let expr = txt(b, i, j);
            if b.t(i) == "(" && pclose(b, i) == j - 1 {
                if what == "rhs" || what == "return" {
                    self.out.push(cons("paren", format!("unwrap {} at body line {}: {}", what, line, pfx(expr, 40)),
                                       vec![(b.toks[i].1, b.toks[j - 1].2, txt(b, i + 1, j - 1).to_string())]));
                }
                return;
            }
            self.out.push(cons("paren", format!("{} at body line {}: ({})", what, line, pfx(expr, 40)),
                               vec![(b.toks[i].1, b.toks[j - 1].2, format!("({})", expr))]));
        }
        fn terms(&self, i: usize, j: usize) -> Vec<usize> {
            let b = self.b;
            let (mut d, mut cuts) = (0i64, vec![]);
            for k in i..j {
                let t = b.t(k);
                d += matches!(t, "(" | "[") as i64;
                d -= matches!(t, ")" | "]") as i64;
                if d == 0 && matches!(t, "+" | "-") && k > i && wordish_end(b.t(k - 1)) && !is_kw(b.t(k - 1)) {
                    cuts.push(k);
                }
                if d == 0 && matches!(t, "?" | "," | "<" | ">" | "==" | "!=" | "<=" | ">=" | "&&" | "||" | "&" | "|" | "^" | "<<" | ">>") {
                    return vec![];
                }
            }
            cuts
        }
        fn expr_sites(&mut self, i: usize, j: usize, what: &str) {
            self.offer(i, j, what);
            let cuts = self.terms(i, j);
            let mut a = i;
            let mut all = cuts.clone();
            all.push(j);
            for (n, &c) in all.iter().enumerate() {
                self.offer(a, c, "term");
                if 0 < n && n < cuts.len() {
                    self.offer(i, c, "prefix");
                }
                a = c + 1;
            }
        }
    }
    let mut p = P { b, seen: HashSet::new(), out: vec![] };
    for k in 0..b.starts.len() {
        let i = b.starts[k];
        let s = if b.t(i) != "return" { stmt(b, k) } else { None };
        if b.t(i) == "return" {
            let mut j = i;
            while b.t(j) != ";" {
                j += 1;
            }
            p.expr_sites(i + 1, j, "return");
            continue;
        }
        let Some((i, j)) = s else { continue };
        if let Some(eq) = (i..j).find(|&q| is_assign(b.t(q)) && b.paren[q] == b.paren[i]) {
            p.expr_sites(eq + 1, j - 1, "rhs");
        }
    }
    for i in 0..b.toks.len().saturating_sub(1) {
        let t = b.t(i);
        if !ident0(t) || nocall(t) || is_kw(t) || b.t(i + 1) != "(" {
            continue;
        }
        let (mut d, mut k, mut a0) = (0i64, i + 1, i + 2);
        while k < b.toks.len() {
            let x = b.t(k);
            d += matches!(x, "(" | "[") as i64;
            d -= matches!(x, ")" | "]") as i64;
            if (x == "," && d == 1) || d == 0 {
                if k >= a0 + 3 && b.t(a0) != "&" {
                    p.offer(a0, k, "arg");
                }
                a0 = k + 1;
                if d == 0 {
                    break;
                }
            }
            k += 1;
        }
    }
    p.out
}

pub fn gen_guard(b: &mut Body) -> Vec<Cons> {
    let open = re!(r"delete\s*(\[\s*\])?\s*([^;{}]+?)\s*;\s*([^;{}=]+?)\s*=\s*(0|NULL)\s*;");
    let shut = re!(r"if\s*\(\s*([^(){};]+?)\s*(?:!=\s*(?:0|NULL)\s*)?\)\s*\{\s*delete\s*(\[\s*\])?\s*([^;{}]+?)\s*;\s*([^;{}=]+?)\s*=\s*(0|NULL)\s*;\s*\}");
    let mut out = vec![];
    let body = sl(&b.text, b.b, b.e);
    let spans: Vec<(usize, usize)> = shut.find_iter(body).map(|m| (m.start(), m.end())).collect();
    for m in shut.captures_iter(body) {
        let w = m.get(0).unwrap();
        if py_strip(&m[1]) == py_strip(&m[3]) && py_strip(&m[3]) == py_strip(&m[4]) {
            let line = nl(body, 0, w.start());
            let arr = if m.get(2).is_some() { "[]" } else { "" };
            out.push(cons("guard", format!("unguard delete{} {} at body line {}", arr, pfx(py_strip(&m[1]), 30), line),
                          vec![(b.b + w.start(), b.b + w.end(), format!("delete{} {}; {} = {};", arr, &m[3], &m[4], &m[5]))]));
        }
    }
    for m in open.captures_iter(body) {
        let w = m.get(0).unwrap();
        if spans.iter().any(|&(a, z)| a <= w.start() && w.start() < z) || py_strip(&m[2]) != py_strip(&m[3]) {
            continue;
        }
        let line = nl(body, 0, w.start());
        let arr = if m.get(1).is_some() { "[]" } else { "" };
        let x = py_strip(&m[2]);
        out.push(cons("guard", format!("guard delete{} {} at body line {}", arr, pfx(x, 30), line),
                      vec![(b.b + w.start(), b.b + w.end(), format!("if ({}) {{ delete{} {}; {} = {}; }}", x, arr, x, x, &m[4]))]));
    }
    out
}

/// Python int(s, 0) of a decimal or hex literal (ValueError for a decimal with a leading zero)
fn int0(s: &str) -> i128 {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return i128::from_str_radix(h, 16).unwrap_or_else(|_| raise("ValueError", "int"));
    }
    if s.len() > 1 && s.starts_with('0') && s.bytes().any(|c| c != b'0') {
        raise("ValueError", format!("invalid literal for int() with base 0: '{}'", s));
    }
    s.parse::<i128>().unwrap_or_else(|_| raise("ValueError", "int"))
}

fn intlit(b: &Body, i: usize, j: usize) -> Option<i128> {
    let toks: Vec<&str> = (i..j).map(|k| b.t(k)).collect();
    let neg = toks.first() == Some(&"-");
    if toks.len() != 1 + neg as usize {
        return None;
    }
    let m = re!(r"^(0[xX][0-9a-fA-F]+|\d+)[uUlL]*$").captures(toks[toks.len() - 1])?;
    let v = int0(&m[1]);
    Some(if neg { -v } else { v })
}

pub fn gen_const(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len() {
        if let Some((i, j)) = stmt(b, k) {
            let eq: Vec<usize> = (i..j - 1).filter(|&x| b.t(x) == "=" && b.paren[x] == b.paren[i]).collect();
            if eq.len() == 1 && eq[0] > i && decl_at(&b.text, b.toks[i].1).is_none() {
                let v = intlit(b, eq[0] + 1, j - 1);
                let lhs = b.src(i, eq[0]);
                let line = b.line(b.toks[i].1);
                let mut forms: Vec<(&str, i128)> = vec![];
                if let Some(v) = v {
                    if (-128..0).contains(&v) {
                        forms.push(("unsigned char", v & 0xff));
                    }
                    if (-32768..0).contains(&v) {
                        forms.push(("unsigned short", v & 0xffff));
                    }
                    if (128..=255).contains(&v) {
                        forms.push(("signed char", v - 256));
                    }
                    if (32768..=65535).contains(&v) {
                        forms.push(("short", v - 65536));
                    }
                }
                for (ty, nv) in forms {
                    out.push(cons("const", format!("narrow {} = {} as {} {} at body line {}", pfx(lhs, 30), v.unwrap(), ty, nv, line),
                                  vec![(b.toks[i].1, b.toks[j - 1].2, format!(
                                      "{{ typedef char hs_width[sizeof({}) == sizeof({}) ? 1 : -1]; *({}*)&({}) = ({})({}); }}",
                                      lhs, ty, ty, lhs, ty, nv))]));
                }
            }
        }
        let i = b.starts[k];
        if b.t(i) != "for" || b.t(i + 1) != "(" {
            continue;
        }
        let close = pclose(b, i + 1);
        let Some(semi) = (i + 2..close).find(|&x| b.t(x) == ";" && b.paren[x] == b.paren[i + 1] + 1) else { continue };
        let init = if semi > i + 2 { b.src(i + 2, semi).to_string() } else { String::new() };
        let line = b.line(b.toks[i].1);
        let m = if !init.is_empty() { decl_at(&b.text, b.toks[i + 2].1) } else { None };
        if let Some(m) = m.filter(|m| m.g3 == "=" && m.end <= b.toks[semi].1) {
            let name = m.s2(&b.text).to_string();
            let mut prev = vec![];
            for back in 1..4 {
                if k < back || b.block[b.starts[k - back]] != b.block[i] {
                    break;
                }
                let ps = b.starts[k - back];
                if stmt_end(b, ps) > i || (ps..i).any(|x| b.t(x) == name) {
                    break;
                }
                prev.push(ps);
            }
            for (n, &ps) in prev.iter().enumerate() {
                let pos = b.toks[ps].1;
                out.push(cons("const", format!("hoist for-init {} over {} statement(s) at body line {}", pfx(&init, 30), n + 1, line),
                              vec![(pos, pos, format!("{}; ", init)), (b.toks[i + 2].1, b.toks[semi - 1].2, String::new())]));
            }
            out.push(cons("const", format!("for-init {} as a statement at body line {}", pfx(&init, 30), line),
                          vec![(b.toks[i].1, b.toks[i].1, format!("{}; ", init)), (b.toks[i + 2].1, b.toks[semi - 1].2, String::new())]));
        } else if init.is_empty() && k > 0 {
            if let Some(ps) = stmt(b, k - 1) {
                if ps.1 == i && b.block[ps.0] == b.block[i] {
                    if let Some(d) = decl_at(&b.text, b.toks[ps.0].1) {
                        if d.g3 == "=" {
                            let t = b.src(ps.0, ps.1 - 1).to_string();
                            out.push(cons("const", format!("sink {} into the for at body line {}", pfx(&t, 30), line),
                                          vec![(b.toks[ps.0].1, b.toks[ps.1 - 1].2, String::new()), (b.toks[i + 1].2, b.toks[i + 1].2, t)]));
                        }
                    }
                }
            }
        }
    }
    out
}

const TOUCH: [(&str, &str); 8] = [("void", "(void)%s; "), ("nop", "hs_nop(%s); "), ("nopref", "hs_nopr(%s); "), ("cp", "hs_cp(%s); "),
    ("if", "if (%s) { } "), ("assume", "__assume(%s != 0); "), ("self", "%s = %s; "), ("scope", "{ hs_bind(%s); } ")];

fn top_const(ty: &str) -> bool {
    let t = ty.replace('&', " ");
    let t = py_strip(&t);
    if re!(r"\bconst$").is_match(t) {
        return true;
    }
    !t.contains('*') && re!(r"\bconst\b").is_match(t)
}

pub fn gen_touch(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for (v, (ty, decl)) in b.vars.iter() {
        let mut skip: HashSet<&str> = HashSet::new();
        if top_const(ty) {
            skip.insert("self");
        }
        if v != "this" && is_class(&b.text, ty) {
            skip.insert("if");
            skip.insert("assume");
        }
        for &st in &b.starts {
            if *decl >= st as i64 || matches!(b.t(st), "case" | "default") {
                continue;
            }
            if *decl >= 0 {
                let blk = b.block[*decl as usize];
                if blk != 0 && !(blk < st && st < b.close.get(&blk).copied().unwrap_or(1 << 30)) {
                    continue;
                }
            }
            if *decl >= 0 && !b.uses[v].iter().any(|&i| i < st) {
                continue;
            }
            let pos = b.toks[st].1;
            let line = b.line(pos);
            for (nm, fmt) in TOUCH {
                if (v == "this" && matches!(nm, "self" | "scope" | "nopref")) || skip.contains(nm) {
                    continue;
                }
                out.push(cons("touch", format!("{} {} at body line {}", nm, v, line), vec![(pos, pos, fmt.replace("%s", v))]));
            }
        }
    }
    out
}

pub fn gen_recompute(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let Some(eq) = (i..j).find(|&q| b.t(q) == "=" && b.paren[q] == b.paren[i]) else { continue };
        if eq == i || (eq - 1 > i && matches!(b.t(eq - 2), "->" | "." | "]" | "*" | "&")) {
            continue;
        }
        let x = b.t(eq - 1).to_string();
        if !ident(&x) || is_kw(&x) || (i..eq).any(|q| b.t(q) == "const") {
            continue;
        }
        let rhs: Vec<&str> = (eq + 1..j - 1).map(|q| b.t(q)).collect();
        let idents: Vec<(usize, &str)> = rhs.iter().enumerate().filter(|(_, t)| ident0(t)).map(|(q, t)| (q, *t)).collect();
        if idents.is_empty() || idents.iter().any(|&(q, t)| !PURE.contains(&t) || q + 1 >= rhs.len() || rhs[q + 1] != "(") {
            continue;
        }
        if rhs.iter().any(|t| is_assign(t) || matches!(*t, "++" | "--")) {
            continue;
        }
        let uses0: Vec<usize> = (0..b.toks.len()).filter(|&q| b.t(q) == x && q != eq - 1
            && (q == 0 || !matches!(b.t(q - 1), "." | "->" | "::"))).collect();
        let decl: Vec<usize> = uses0.iter().copied().filter(|&q| q < eq
            && matches!(b.t(q - 1), "," | "float" | "double" | "int" | "long" | "short" | "char" | "unsigned")
            && matches!(b.t(q + 1), "," | ";")).collect();
        let bad = decl.iter().filter(|&&q| b.starts.iter().any(|&st| st <= q)).any(|&q| {
            let st = b.starts.iter().copied().filter(|&st| st <= q).max().unwrap();
            (st..q).any(|a| b.t(a) == "const")
        });
        if bad {
            continue;
        }
        let uses: Vec<usize> = uses0.into_iter().filter(|q| !decl.contains(q)).collect();
        if uses.iter().any(|&q| b.written(q, q + 1)) {
            continue;
        }
        if !b.uses.contains_key(&x) {
            b.uses.insert(x.clone(), uses.clone());
        }
        let expr = b.src(eq + 1, j - 1).to_string();
        let end = b.close.get(&b.block[i]).copied().unwrap_or(b.toks.len() - 1);
        let (mut sites, mut call): (Vec<usize>, bool) = (vec![], false);
        for q in j..end {
            let t = b.t(q);
            if ident0(t) && !is_kw(t) && !nocall(t) && !PURE.contains(&t) && b.t(q + 1) == "(" {
                call = true;
            }
            if t == x && uses.contains(&q) && call {
                let st = b.starts.iter().copied().filter(|&a| a <= q).max();
                let Some(st) = st else { continue };
                if st < j || matches!(b.t(st), "else" | "case" | "default") || sites.contains(&st) {
                    continue;
                }
                sites.push(st);
                call = false;
            }
        }
        for &st in &sites {
            let line = b.line(b.toks[st].1);
            out.push(cons("recompute", format!("{} = {} again at body line {}", x, expr, line),
                          vec![(b.toks[st].1, b.toks[st].1, format!("{} = {}; ", x, expr))]));
        }
        if sites.len() > 1 {
            out.push(cons("recompute", format!("{} = {} again at all {} places it is used after a call", x, expr, sites.len()),
                          sites.iter().map(|&st| (b.toks[st].1, b.toks[st].1, format!("{} = {}; ", x, expr))).collect()));
        }
    }
    out
}

pub fn gen_unalias(b: &mut Body) -> Vec<Cons> {
    let r = re!(r"\A(?:const\s+)?[A-Za-z_][\w:<>]*(?:\s+const)?\s*((?:\*\s*(?:const\s*)?)*[*&])\s*(?:const\s+)?([A-Za-z_]\w*)\s*=\s*(&?)\s*((?:this|[A-Za-z_]\w*)(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]\[;]*\])*)\s*;");
    let mut out = vec![];
    for &st in &b.starts {
        let p0 = b.toks[st].1;
        let Some(m) = r.captures(&b.text[p0..]) else { continue };
        if p0 + m.get(0).unwrap().end() > b.e {
            continue;
        }
        let kind = m[1].chars().last().unwrap();
        let (name, amp, chain) = (m[2].to_string(), m[3].to_string(), m[4].to_string());
        if (kind == '&') == !amp.is_empty() {
            continue;
        }
        let root = re!(r"^\w+").find(&chain).map(|x| x.as_str().to_string()).unwrap_or_else(|| raise("AttributeError", "group"));
        let s2 = p0 + m.get(2).unwrap().start();
        let Some(decl) = (st..b.toks.len()).find(|&j| b.toks[j].1 == s2) else { continue };
        let end = b.close.get(&b.block[st]).copied().unwrap_or(b.toks.len() - 1);
        let uses: Vec<usize> = (decl + 1..end).filter(|&i| b.t(i) == name && !matches!(b.t(i - 1), "." | "->" | "::")).collect();
        if uses.is_empty() || uses.iter().any(|&i| b.written(i, i + 1) && kind == '*') {
            continue;
        }
        if b.uses.contains_key(&root) && b.uses[&root].iter().any(|&i| decl < i && i < end && b.written(i, b.chain_end(i)) && b.chain_end(i) == i + 1) {
            continue;
        }
        if kind == '*' && uses.iter().any(|&i| b.t(i - 1) == "&") {
            continue;
        }
        let dend = (st..b.toks.len()).find(|&j| b.t(j) == ";").unwrap_or_else(|| raise("StopIteration", "")) + 1;
        let mut edits = vec![(b.toks[st].1, b.toks[dend - 1].2, String::new())];
        for &i in &uses {
            if kind == '&' {
                edits.push((b.toks[i].1, b.toks[i].2, format!("({})", chain)));
            } else if b.t(i - 1) == "*" && (i < 2 || !wordish_end(b.t(i - 2)) || is_kw(b.t(i - 2))) {
                edits.push((b.toks[i - 1].1, b.toks[i].2, format!("({})", chain)));
            } else {
                edits.push((b.toks[i].1, b.toks[i].2, format!("(&{})", chain)));
            }
        }
        let line = b.line(b.toks[st].1);
        out.push(cons("unalias", format!("{} {}{} = {}{} removed at body line {} ({} uses)", if kind == '&' { "ref" } else { "ptr" },
                                         kind, name, amp, chain, line, uses.len()), edits));
    }
    out
}

pub fn gen_subst(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    for k in 0..b.starts.len() {
        let Some((i, j)) = stmt(b, k) else { continue };
        let Some(m) = decl_at(&b.text, b.toks[i].1) else { continue };
        if m.g3 != "=" || m.end > b.e {
            continue;
        }
        let (ty, v) = (py_strip(m.s1(&b.text)).to_string(), m.s2(&b.text).to_string());
        if ty.contains('&') || !b.vars.contains_key(&v) || b.vars[&v].1 < 0 || ty.contains("static") || ty.contains("volatile") {
            continue;
        }
        let t0 = ty.replace("const", "");
        let first = t0.split_whitespace().next().unwrap_or_else(|| raise("IndexError", "list index out of range"));
        if !(ty.contains('*') || SCALAR.contains(&first)) {
            continue;
        }
        let eq = (i..j).find(|&q| b.toks[q].1 + 1 >= m.end).unwrap_or_else(|| raise("StopIteration", ""));
        let expr: Vec<&str> = (eq + 1..j - 1).map(|q| b.t(q)).collect();
        if expr.is_empty() || expr.iter().any(|t| is_assign(t) || matches!(*t, "++" | "--" | "," | "new" | "delete" | "throw")) {
            continue;
        }
        if (0..expr.len()).any(|q| ident(expr[q]) && !is_kw(expr[q]) && !nocall(expr[q]) && q + 1 < expr.len() && expr[q + 1] == "(") {
            continue;
        }
        let uses = b.uses.get(&v).cloned().unwrap_or_default();
        if uses.len() != 1 || uses[0] < j || b.written(uses[0], uses[0] + 1) {
            continue;
        }
        let u = uses[0];
        let bb = b.block[i];
        let mut q = b.block[u];
        while q != bb && q > bb {
            q = b.block[q];
        }
        if q != bb || u > b.close.get(&bb).copied().unwrap_or(b.toks.len()) {
            continue;
        }
        let between: Vec<&str> = (j..u).map(|q| b.t(q)).collect();
        if between.iter().any(|t| is_assign(t) || matches!(*t, "++" | "--" | "for" | "while" | "do" | "goto" | "case" | "default" | "asm" | "__asm" | "_asm")) {
            continue;
        }
        if (0..between.len()).any(|q| ident(between[q]) && !is_kw(between[q]) && !nocall(between[q]) && q + 1 < between.len() && between[q + 1] == "(") {
            continue;
        }
        let e = b.src(eq + 1, j - 1);
        let line = b.line(b.toks[i].1);
        out.push(cons("subst", format!("{} {} = {} substituted into its one use at body line {}", ty, v, pfx(e, 30), line),
                      vec![(b.toks[i].1, b.toks[j - 1].2, String::new()), (b.toks[u].1, b.toks[u].2, format!("(({})({}))", ty, e))]));
    }
    out
}

pub fn gen_repair(b: &mut Body) -> Vec<Cons> {
    let mut out = vec![];
    let n = b.toks.len();
    for k in 0..b.starts.len() {
        let i = b.starts[k];
        if b.t(i) == "if" && i + 1 < n && b.t(i + 1) == "(" {
            let pc = pclose(b, i + 1);
            if pc + 1 < n && matches!(b.t(pc + 1), "return" | "break" | "continue") {
                let j = (pc + 1..n).find(|&q| matches!(b.t(q), ";" | "{" | "}"));
                if let Some(j) = j {
                    if b.t(j) == ";" && !(j + 1 < n && b.t(j + 1) == "else") {
                        out.push(cons("repair.drop", format!("`{}` removed at body line {}", pfx(b.src(i, j + 1), 50), b.line(b.toks[i].1)),
                                      vec![(b.toks[i].1, b.toks[j].2, String::new())]));
                    }
                }
            }
            continue;
        }
        let Some((i, j)) = stmt(b, k) else { continue };
        let line = b.line(b.toks[i].1);
        let txt = b.src(i, j).to_string();
        if let Some(m) = decl_at(&b.text, b.toks[i].1) {
            let g2 = m.s2(&b.text).to_string();
            if m.end <= b.e && b.vars.contains_key(&g2) && b.vars[&g2].1 >= 0 {
                let ty = m.s1(&b.text).to_string();
                let u = re!(r"^\s*(const\s+)?unsigned(\s+(int|long|short|char))?\s*$").captures(&ty);
                let w = re!(r"^\s*(const\s+)?(signed\s+)?(int|long|short|char)\s*$").captures(&ty);
                let g = |c: &regex::Captures, k: usize| c.get(k).map(|x| x.as_str().to_string()).unwrap_or_default();
                let new = if let Some(u) = &u {
                    Some(format!("{}{} ", g(u, 1), u.get(3).map(|x| x.as_str()).unwrap_or("int")))
                } else { w.as_ref().map(|w| format!("{}unsigned {} ", g(w, 1), g(w, 3))) };
                if let Some(new) = new {
                    out.push(cons("repair.sign", format!("`{} {}` as `{} {}` at body line {}", py_strip(&ty), g2, py_strip(&new), g2, line),
                                  vec![(m.g1.0, m.g1.1, new)]));
                }
                let r: Vec<&str> = (i..j - 1).filter(|&q| b.toks[q].1 >= m.end).map(|q| b.t(q)).collect();
                if r.len() == 2 && matches!(r[0], "++" | "--") && ident(r[1]) {
                    out.push(cons("repair.step", format!("`{} = {}{}` as `{} = {} {} 1` at body line {}", g2, r[0], r[1], g2, r[1], &r[0][..1], line),
                                  vec![(m.end, b.toks[j - 2].2, format!(" {} {} 1", r[1], &r[0][..1]))]));
                }
                if r.len() == 2 && matches!(r[1], "++" | "--") && ident(r[0]) {
                    out.push(cons("repair.step", format!("`{} = {}{}` as `{} = {}` at body line {}", g2, r[0], r[1], g2, r[0], line),
                                  vec![(m.end, b.toks[j - 2].2, format!(" {}", r[0]))]));
                }
                continue;
            }
        }
        let toks: Vec<&str> = (i..j).map(|q| b.t(q)).collect();
        if !toks.iter().any(|t| *t == "(" || *t == "=" || is_assign(t) || matches!(*t, "++" | "--")) {
            continue;
        }
        out.push(cons("repair.drop", format!("`{}` removed at body line {}", pfx(&txt, 50), line), vec![(b.toks[i].1, b.toks[j - 1].2, String::new())]));
        let Some(eq) = toks.iter().enumerate().position(|(q, t)| is_assign(t) && b.paren[i + q] == b.paren[i]) else { continue };
        if eq == 0 {
            continue;
        }
        let (lhs, rhs) = (b.src(i, i + eq).to_string(), b.src(i + eq + 1, j - 1).to_string());
        let lit = re!(r"^\(?\s*-?(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?$").is_match(py_strip(&rhs));
        if lit && toks[eq] == "=" {
            for op in ["|=", "&="] {
                out.push(cons("repair.rmw", format!("`{} = {}` as `{} {} {}` at body line {}", pfx(&lhs, 30), rhs, pfx(&lhs, 30), op, rhs, line),
                              vec![(b.toks[i].1, b.toks[j - 1].2, format!("{} {} {};", lhs, op, rhs))]));
            }
        } else if lit && matches!(toks[eq], "|=" | "&=" | "^=") {
            out.push(cons("repair.rmw", format!("`{} {} {}` as `{} = {}` at body line {}", pfx(&lhs, 30), toks[eq], rhs, pfx(&lhs, 30), rhs, line),
                          vec![(b.toks[i].1, b.toks[j - 1].2, format!("{} = {};", lhs, rhs))]));
        }
        let r = &toks[eq + 1..toks.len() - 1];
        if toks[eq] == "=" && r.len() == 2 && matches!(r[0], "++" | "--") && ident(r[1]) {
            out.push(cons("repair.step", format!("`{} = {}{}` as `{} = {} {} 1` at body line {}", pfx(&lhs, 30), r[0], r[1], pfx(&lhs, 30), r[1], &r[0][..1], line),
                          vec![(b.toks[i].1, b.toks[j - 1].2, format!("{} = {} {} 1;", lhs, r[1], &r[0][..1]))]));
        }
        if toks[eq] == "=" && r.len() == 2 && matches!(r[1], "++" | "--") && ident(r[0]) {
            out.push(cons("repair.step", format!("`{} = {}{}` as `{} = {}` at body line {}", pfx(&lhs, 30), r[0], r[1], pfx(&lhs, 30), r[0], line),
                          vec![(b.toks[i].1, b.toks[j - 1].2, format!("{} = {};", lhs, r[0]))]));
        }
    }
    for i in 1..n.saturating_sub(1) {
        if !matches!(b.t(i), "if" | "while") || b.t(i + 1) != "(" {
            continue;
        }
        let pc = pclose(b, i + 1);
        let ops = cond_ops(b, i, pc);
        if ops.len() != 1 || edge(&ops[0].1).is_none() {
            continue;
        }
        let (q, op) = (ops[0].0, ops[0].1.as_str());
        out.push(cons("repair.edge", format!("{} at body line {}: `{}` as `{}`", b.t(i), b.line(b.toks[i].1), op, edge(op).unwrap()),
                      vec![(b.toks[q].1, b.toks[q].2, edge(op).unwrap().to_string())]));
    }
    out
}

pub type Family = fn(&mut Body) -> Vec<Cons>;

/// rwsweep.FAMILIES
pub fn family(name: &str) -> Option<Family> {
    Some(match name {
        "const" => gen_const,
        "guard" => gen_guard,
        "paren" => gen_paren,
        "cflow" => gen_cflow,
        "touch" => gen_touch,
        "wrap" => gen_wrap,
        "alias" => gen_alias,
        "swap" => gen_swap,
        "split" => gen_split,
        "reread" => gen_reread,
        "recompute" => gen_recompute,
        "cmp" => gen_cmp,
        "unalias" => gen_unalias,
        "byval" => gen_byval,
        "subst" => gen_subst,
        "repair" => gen_repair,
        _ => return None,
    })
}

/// PRELUDE without the helpers the source already defines.
pub fn prelude_for(text: &str) -> String {
    let mut out = String::new();
    for ln in PRELUDE.lines() {
        let names: Vec<String> = re!(r"\b(hs_\w+)\s*\(").captures_iter(ln).map(|c| c[1].to_string()).collect();
        let has = names.iter().any(|nm| Regex::new(&format!(r"(?:inline|__forceinline)[^;{{]*\b{}\s*\(", nm)).unwrap().is_match(text));
        if !has {
            out.push_str(ln);
            out.push('\n');
        }
    }
    out
}

pub fn overlap(e1: &[(usize, usize, String)], e2: &[(usize, usize, String)]) -> bool {
    e1.iter().any(|a| e2.iter().any(|b| (a.0 < b.1 && b.0 < a.1) || a.0 == b.0))
}

/// tsweep._key of a listing instruction: (mnemonic, registers) or, for rep, (mnemonic, the string op)
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Key(pub String, pub Vec<String>);

pub fn key(ins: &(String, String), x64: bool) -> Key {
    let (m, r) = c2core::listing::ins_key(&ins.0, &ins.1, x64);
    Key(m, r)
}

/// rwsweep._mask: the key with every register but esp written `r`
pub fn mask(ins: &(String, String), x64: bool) -> Key {
    let k = key(ins, x64);
    if matches!(ins.0.as_str(), "rep" | "repe" | "repne") {
        return k;
    }
    Key(k.0, k.1.iter().map(|r| if r == "esp" { "esp".to_string() } else { "r".to_string() }).collect())
}

/// rwsweep.parse_want_regs: 'v=rbx,w=rdi' -> {v: rbx, w: rdi}
pub fn parse_want_regs(s: &str) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    for x in s.split(',') {
        if let Some((v, r)) = x.split_once('=') {
            let r = py_strip(r);
            out.insert(py_strip(v).to_string(), ncolsim::model::alias(r).unwrap_or(r).to_string());
        }
    }
    out
}
