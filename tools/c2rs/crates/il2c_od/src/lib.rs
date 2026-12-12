//! il2c_od: the /Od shape of lifted C++ (tools/il2c_od.py, a faithful port).
//!
//! At /O2 the lifted IL's register temporaries become registers; at /Od every declared local owns a frame slot, so
//! `od_fold` folds each temporary back into the expression that reads it, and the other passes give the shapes cl
//! compiles at /Od (loops, switches, else arms, `||` chains, minimal parentheses, the frame structure).
//!
//! Python's module globals (WEBS, SDECLS, DELS, SWTEMPS, BITFIELDS, POSTINC, KCONST) are the `pub static` mutexes
//! below: lock, read (il2c_lift sorts them) and clear as il2c_lift.py does. A Python exception a pass can raise on
//! real input is an `Err("ValueError: ..")` (od_fold, od_postinc); `split_webs` gives `Err("TypeError: ..")`.

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Mutex;

mod driver;
pub use driver::run;

macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new($p).unwrap());
        &*R
    }};
}

// ------------------------------------------------------------------------------------------------ module globals

/// WEBS: dict new temp name -> the temp it was split from (insertion order kept, as a Python dict).
pub static WEBS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
/// SDECLS: structure signatures ("iii", "if") od_struct_copies used.
pub static SDECLS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// DELS: callees od_inline_calls wrapped (`il2c_d_FUN_..`).
pub static DELS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// SWTEMPS: slot numbers od_switch made cl's switch temporary.
pub static SWTEMPS: Mutex<BTreeSet<i64>> = Mutex::new(BTreeSet::new());
/// BITFIELDS: (shift, width) of the inline bitfield setters _bitfield wrote.
pub static BITFIELDS: Mutex<BTreeSet<(i64, i64)>> = Mutex::new(BTreeSet::new());
/// POSTINC: helper name -> its struct declaration (od_postinc).
pub static POSTINC: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
/// KCONST: {1} once _pr wrote an `il2c_k(..)`.
pub static KCONST: Mutex<BTreeSet<i64>> = Mutex::new(BTreeSet::new());

fn webs_set(nm: &str, old: &str) {
    let mut w = WEBS.lock().unwrap();
    if let Some(x) = w.iter_mut().find(|x| x.0 == nm) {
        x.1 = old.to_string();
    } else {
        w.push((nm.to_string(), old.to_string()));
    }
}

// ------------------------------------------------------------------------------------------------ text helpers

fn isw(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn prev_char(h: &str, p: usize) -> Option<char> {
    h[..p].chars().next_back()
}

fn next_char(h: &str, p: usize) -> Option<char> {
    h[p..].chars().next()
}

/// Non-overlapping hits of `needle` with Python's `\b` before (when it starts with a word char) and, if `right`,
/// after it (when it ends with one): `re.finditer(r"\bNEEDLE\b")` for a literal needle.
fn hits(h: &str, needle: &str, right: bool) -> Vec<usize> {
    let mut out = vec![];
    let lw = needle.chars().next().map(isw).unwrap_or(false);
    let rw = needle.chars().next_back().map(isw).unwrap_or(false);
    let mut from = 0;
    while let Some(q) = h[from..].find(needle) {
        let p = from + q;
        let okl = !lw || !prev_char(h, p).map(isw).unwrap_or(false);
        let e = p + needle.len();
        let okr = !right || !rw || !next_char(h, e).map(isw).unwrap_or(false);
        if okl && okr {
            out.push(p);
            from = e;
        } else {
            from = p + h[p..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
        if from > h.len() {
            break;
        }
    }
    out
}

/// `re.search(r"\bW\b", h)`
fn has_word(h: &str, w: &str) -> bool {
    !hits(h, w, true).is_empty()
}

/// `len(re.findall(r"\bW\b", h))`
fn count_word(h: &str, w: &str) -> usize {
    hits(h, w, true).len()
}

/// `re.sub(r"\bW\b", lambda: repl, h)`
fn sub_word(h: &str, w: &str, repl: &str) -> String {
    sub_at(h, &hits(h, w, true), w.len(), repl)
}

fn sub_at(h: &str, at: &[usize], n: usize, repl: &str) -> String {
    let mut out = String::with_capacity(h.len());
    let mut last = 0;
    for &p in at {
        out.push_str(&h[last..p]);
        out.push_str(repl);
        last = p + n;
    }
    out.push_str(&h[last..]);
    out
}

/// `re.search(r"\bgoto L;", h)`
fn has_goto(h: &str, lab: &str) -> bool {
    !hits(h, &format!("goto {};", lab), false).is_empty()
}

fn count_goto(h: &str, lab: &str) -> usize {
    hits(h, &format!("goto {};", lab), false).len()
}

fn sub_goto(h: &str, lab: &str, repl: &str) -> String {
    let nd = format!("goto {};", lab);
    sub_at(h, &hits(h, &nd, false), nd.len(), repl)
}

/// `re.search(r"&\s*\(?\s*T\b", l)`: T's address taken
fn addr_ref(l: &str, t: &str) -> bool {
    for (p, _) in l.match_indices('&') {
        let mut r = l[p + 1..].trim_start();
        if let Some(x) = r.strip_prefix('(') {
            r = x.trim_start();
        }
        if r.starts_with(t) && !r[t.len()..].chars().next().map(isw).unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Python str.count of one char
fn cnt(s: &str, c: char) -> i64 {
    s.matches(c).count() as i64
}

fn braces(s: &str) -> i64 {
    cnt(s, '{') - cnt(s, '}')
}

/// `re.match(r"^\s*(?:k1|k2..)\b", s)`
fn starts_kw(s: &str, kinds: &[&str]) -> bool {
    let t = s.trim_start();
    kinds.iter().any(|k| t.starts_with(k) && !t[k.len()..].chars().next().map(isw).unwrap_or(false))
}

fn tmp_all(s: &str) -> Vec<String> {
    re!(r"\bt\d+\b").find_iter(s).map(|m| m.as_str().to_string()).collect()
}

fn tmp_set(s: &str) -> Vec<String> {
    // a set's members in first-occurrence order (callers here only test membership or union)
    let mut v: Vec<String> = vec![];
    for t in tmp_all(s) {
        if !v.contains(&t) {
            v.push(t);
        }
    }
    v
}

const CASTS: [&str; 20] = ["(int)", "(char*)", "(unsigned short)", "(unsigned char)", "(unsigned int)", "(float)",
    "(double)", "(short)", "(int*)", "(float*)", "(double*)", "(unsigned short*)", "(unsigned char*)", "(short*)",
    "(char)", "(bool)", "(void*)", "(signed char)", "(__int64)", "(unsigned __int64)"];

pub fn has_call(e: &str) -> bool {
    let mut r = e.to_string();
    for c in CASTS {
        r = r.replace(c, "");
    }
    re!(r"[A-Za-z_]\w*\s*\(|->|\)\s*\(").is_match(&r) || ["__cdecl", "__stdcall", "__thiscall", "->*"].iter().any(|k| e.contains(k))
}

pub fn reads_mem(e: &str) -> bool {
    e.contains("*(") || e.contains('&')
}

fn leaf_match(e: &str) -> bool {
    let s = re!(r"\((?:int|unsigned int|char\*)\)").replace_all(e, "");
    re!(r"^[()]*&?(?:self|this|a\d+|v_l\d+|-?\d+)[()]*$").is_match(&s)
}

fn starts_word(r: &str, w: &str) -> bool {
    r.starts_with(w) && !r[w.len()..].chars().next().map(isw).unwrap_or(false)
}

/// DECL = `^\s+(?!return\b|goto\b)[\w ]+\*? t\d+(?:\[\d+\])?;$`: the lookahead sits after a backtracking `\s+`, so
/// a line indented by two spaces or more passes it at an earlier split (`    return t5;` is a DECL: Python's bug, kept).
pub fn decl_match(l: &str) -> bool {
    let rest = re!(r"^[\w ]+\*? t\d+(?:\[\d+\])?;$");
    for (i, c) in l.char_indices() {
        if !c.is_whitespace() {
            break;
        }
        let r = &l[i + c.len_utf8()..];
        if !(starts_word(r, "return") || starts_word(r, "goto")) && rest.is_match(r) {
            return true;
        }
    }
    false
}

fn defl(l: &str) -> Option<(String, String, String)> {
    re!(r"^(\s+)(t\d+) = (.*);$").captures(l).map(|c| (c[1].to_string(), c[2].to_string(), c[3].to_string()))
}

fn slot_all(s: &str) -> Vec<String> {
    re!(r"\b(?:v_l\d+|a\d+|self)\b").find_iter(s).map(|m| m.as_str().to_string()).collect()
}

fn ctrl(l: &str) -> bool {
    re!(r"^\s*(?:\}|.*\{\s*$|L\w+:;|goto\b|if\b|else\b|do\b|while\b|switch\b|case\b|default\b|break\b|continue\b|return\b|__EH|__SWITCH|/\*)").is_match(l)
}

fn store_slot(l: &str) -> Option<String> {
    re!(r"^\s+(v_l\d+|a\d+|self)(?:\[\d+\])? = ").captures(l).map(|c| c[1].to_string())
}

fn label(l: &str) -> Option<String> {
    re!(r"^\s*(L\w+):;\s*$").captures(l).map(|c| c[1].to_string())
}

fn goto(l: &str) -> Option<String> {
    re!(r"^\s*goto (L\w+);\s*$").captures(l).map(|c| c[1].to_string())
}

fn ifl(l: &str) -> Option<(String, String)> {
    re!(r"^(\s*)if \((.*)\) \{\s*$").captures(l).map(|c| (c[1].to_string(), c[2].to_string()))
}

fn assign1(l: &str) -> Option<String> {
    re!(r"^\s+(.*);$").captures(l).map(|c| c[1].to_string())
}

fn decl_any(l: &str) -> bool {
    re!(r"^    [\w ]+\*? \w+(?:\[\d+\])?;$").is_match(l)
}

fn split_lines(body: &str) -> Vec<String> {
    body.split('\n').map(|s| s.to_string()).collect()
}

/// `re.sub(r"^\([\w ]+\*?\)", "", e)`
fn drop_cast(e: &str) -> String {
    re!(r"^\([\w ]+\*?\)").replace(e, "").into_owned()
}

// ------------------------------------------------------------------------------------------------ od_fold

fn fold_leaf(lines: &mut [String], alive: &mut [bool], i: usize, t: &str, e: &str, addr_taken: &HashSet<String>)
             -> Result<bool, String> {
    let isaddr = e.contains('&');
    let slots: HashSet<String> = if isaddr { HashSet::new() } else { slot_all(e).into_iter().collect() };
    if slots.iter().any(|s| addr_taken.contains(s)) {
        return Ok(false);
    }
    let last = (i + 1..lines.len()).filter(|&k| alive[k] && has_word(&lines[k], t) && !decl_match(&lines[k])).max();
    let Some(last) = last else { return Err("ValueError: max() iterable argument is empty".into()) };
    let mut d: i64 = 0;
    for k in i + 1..=last {
        if !alive[k] || decl_match(&lines[k]) {
            continue;
        }
        let l = &lines[k];
        let st = l.trim();
        if label(l).is_some() || goto(l).is_some() || re!(r"^(do|switch|for|while)\b").is_match(st) || st.starts_with("} while") {
            return Ok(false);
        }
        if d - if st.starts_with('}') { 1 } else { 0 } < 0 {
            return Ok(false);
        }
        d += braces(l);
        if let Some(s) = store_slot(l) {
            if slots.contains(&s) && (k < last || has_word(l.split('=').next().unwrap(), t)) {
                return Ok(false);
            }
        }
        if let Some((_, n, _)) = defl(l) {
            if n == t {
                return Ok(false);
            }
        }
        if addr_ref(l, t) {
            return Ok(false);
        }
    }
    let rep = format!("({})", e);
    for k in i + 1..=last {
        if alive[k] && has_word(&lines[k], t) && !decl_match(&lines[k]) {
            lines[k] = sub_word(&lines[k], t, &rep);
        }
    }
    alive[i] = false;
    Ok(true)
}

enum PN {
    S(usize),
    If(usize, Vec<PN>, Option<Vec<PN>>),
    Loop(usize, Vec<PN>),
    Blk(usize, Vec<PN>),
}

fn parse_tree(lines: &[String], mut i: usize) -> (Option<Vec<PN>>, usize) {
    let mut nodes = vec![];
    let n = lines.len();
    while i < n {
        let st = lines[i].trim();
        if st.starts_with('}') {
            return (Some(nodes), i);
        }
        if st.ends_with('{') {
            let (body, j) = parse_tree(lines, i + 1);
            if j >= n {
                return (None, j);
            }
            let body = body.unwrap_or_default();
            if lines[j].trim().starts_with("} else") {
                let (eb, k) = parse_tree(lines, j + 1);
                nodes.push(PN::If(i, body, eb));
                i = k + 1;
            } else {
                if st.starts_with("if ") {
                    nodes.push(PN::If(i, body, None));
                } else if st.starts_with("for ") || st.starts_with("while ") || st.starts_with("do ") {
                    nodes.push(PN::Loop(i, body));
                } else {
                    nodes.push(PN::Blk(i, body));
                }
                i = j + 1;
            }
            continue;
        }
        nodes.push(PN::S(i));
        i += 1;
    }
    (Some(nodes), i)
}

fn tree_uses(lines: &[String], nodes: &[PN], out: &mut HashSet<String>) {
    for nd in nodes {
        match nd {
            PN::S(k) => out.extend(tmp_all(&lines[*k])),
            PN::If(k, a, b) => {
                out.extend(tmp_all(&lines[*k]));
                tree_uses(lines, a, out);
                if let Some(b) = b {
                    tree_uses(lines, b, out);
                }
            }
            PN::Loop(k, a) | PN::Blk(k, a) => {
                out.extend(tmp_all(&lines[*k]));
                tree_uses(lines, a, out);
            }
        }
    }
}

fn back(lines: &[String], nodes: &[PN], live: &HashSet<String>, dead: &mut HashMap<usize, bool>) -> HashSet<String> {
    let mut live = live.clone();
    for nd in nodes.iter().rev() {
        match nd {
            PN::S(k) => {
                let l = &lines[*k];
                if let Some((_, t, rhs)) = defl(l) {
                    if !live.contains(&t) {
                        let strip = has_call(&rhs);
                        dead.insert(*k, strip);
                        if !strip {
                            continue;
                        }
                    }
                    live.remove(&t);
                    live.extend(tmp_all(&rhs));
                } else if l.trim().starts_with("return") {
                    live = tmp_all(l).into_iter().collect();
                } else {
                    live.extend(tmp_all(l));
                }
            }
            PN::If(k, a, b) => {
                let x = back(lines, a, &live, dead);
                let y = match b {
                    Some(b) => back(lines, b, &live, dead),
                    None => live.clone(),
                };
                let mut nl: HashSet<String> = tmp_all(&lines[*k]).into_iter().collect();
                nl.extend(x);
                nl.extend(y);
                live = nl;
            }
            PN::Loop(..) | PN::Blk(..) => {
                let mut allu = HashSet::new();
                tree_uses(lines, std::slice::from_ref(nd), &mut allu);
                allu.extend(live.iter().cloned());
                let body = match nd {
                    PN::Loop(_, b) | PN::Blk(_, b) => b,
                    _ => unreachable!(),
                };
                back(lines, body, &allu, dead);
                live = allu;
            }
        }
    }
    live
}

/// drop_dead_defs: a temporary assigned and never read afterwards loses the assignment (a call keeps the call).
pub fn drop_dead_defs(lines: Vec<String>) -> Vec<String> {
    if lines.iter().any(|l| label(l).is_some() || goto(l).is_some() || {
        let s = l.trim();
        s.starts_with("switch") || s.starts_with("case ") || s.starts_with("default")
    }) {
        return lines;
    }
    let (nodes, _) = parse_tree(&lines, 0);
    let Some(nodes) = nodes else { return lines };
    let mut dead = HashMap::new();
    back(&lines, &nodes, &HashSet::new(), &mut dead);
    let mut out = vec![];
    for (k, l) in lines.iter().enumerate() {
        match dead.get(&k) {
            Some(false) => continue,
            Some(true) => {
                let (ind, _, rhs) = defl(l).unwrap();
                out.push(format!("{}{};", ind, drop_cast(&rhs)));
            }
            None => out.push(l.clone()),
        }
    }
    out
}

/// split_webs (not called by il2c_lift): each straight-line value of a temporary assigned several times gets a name.
/// Python iterates `set(TMP.findall(l))` (hash order) to build its occurrence table; here first-occurrence order.
pub fn split_webs(lines: Vec<String>) -> Result<Vec<String>, String> {
    let n = lines.len();
    let mut lines: Vec<Option<String>> = lines.into_iter().map(Some).collect();
    let te = || "TypeError: expected string or bytes-like object, got 'NoneType'".to_string();
    let mut depth = vec![0i64; n];
    let mut d = 0i64;
    for (k, l) in lines.iter().enumerate() {
        let l = l.as_ref().unwrap();
        depth[k] = d - if l.trim_start().starts_with('}') { 1 } else { 0 };
        d += braces(l);
    }
    let mut occ: Vec<(String, Vec<usize>)> = vec![];
    for (k, l) in lines.iter().enumerate() {
        let l = l.as_ref().unwrap();
        if decl_match(l) {
            continue;
        }
        for t in tmp_set(l) {
            match occ.iter_mut().find(|x| x.0 == t) {
                Some(x) => x.1.push(k),
                None => occ.push((t, vec![k])),
            }
        }
    }
    let mut fresh = 0;
    for (t, ks) in occ {
        let mut defs = vec![];
        for &k in &ks {
            let l = lines[k].as_ref().ok_or_else(te)?;
            if defl(l).map(|x| x.1 == t).unwrap_or(false) {
                defs.push(k);
            }
        }
        if defs.len() < 2 {
            continue;
        }
        for &i in &defs {
            let m = defl(lines[i].as_ref().ok_or_else(te)?);
            let Some(m) = m else { return Err("AttributeError: 'NoneType' object has no attribute 'group'".into()) };
            if m.1 != t {
                continue;
            }
            let after: Vec<usize> = ks.iter().copied().filter(|&k| k > i).collect();
            let mut nxt = n;
            for &k in &after {
                if defs.contains(&k) && depth[k] == depth[i] {
                    let lk = lines[k].as_ref().ok_or_else(te)?;
                    if !has_word(&defl(lk).unwrap().2, &t) {
                        nxt = k;
                        break;
                    }
                }
            }
            let region: Vec<usize> = after.iter().copied().filter(|&k| k < nxt).collect();
            let lo = region.iter().copied().max().unwrap_or(i);
            let mut bad = false;
            for k in i + 1..=lo {
                if depth[k] < depth[i] || label(lines[k].as_deref().unwrap_or("")).is_some() {
                    bad = true;
                    break;
                }
            }
            if bad || region.iter().any(|k| defs.contains(k)) {
                continue;
            }
            if region.is_empty() {
                if nxt == n {
                    continue;
                }
                if !has_call(&m.2) {
                    lines[i] = None;
                }
                continue;
            }
            fresh += 1;
            let nm = format!("t{}", 9000 + fresh);
            webs_set(&nm, &t);
            for k in std::iter::once(i).chain(region.iter().copied()) {
                let l = lines[k].as_ref().ok_or_else(te)?;
                lines[k] = Some(sub_word(l, &t, &nm));
            }
        }
    }
    Ok(lines.into_iter().flatten().collect())
}

#[derive(Clone, PartialEq, Eq)]
struct Bits(Vec<u64>);

impl Bits {
    fn new(n: usize) -> Bits {
        Bits(vec![0; n.div_ceil(64).max(1)])
    }
    fn one(n: usize, b: usize) -> Bits {
        let mut x = Bits::new(n);
        x.0[b / 64] |= 1 << (b % 64);
        x
    }
    fn or(&mut self, o: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&o.0) {
            *a |= b;
        }
    }
    fn and(&self, o: &Bits) -> Bits {
        Bits(self.0.iter().zip(&o.0).map(|(a, b)| a & b).collect())
    }
    fn andnot(&self, o: &Bits) -> Bits {
        Bits(self.0.iter().zip(&o.0).map(|(a, b)| a & !b).collect())
    }
    fn ones(&self) -> Vec<usize> {
        let mut v = vec![];
        for (w, x) in self.0.iter().enumerate() {
            let mut x = *x;
            while x != 0 {
                let b = x.trailing_zeros() as usize;
                v.push(w * 64 + b);
                x &= x - 1;
            }
        }
        v
    }
    fn any(&self) -> bool {
        self.0.iter().any(|x| *x != 0)
    }
}

/// rename_webs: one name per reaching-definitions web of a temporary; a definition nobody reads is dropped.
pub fn rename_webs(lines: Vec<String>) -> Vec<String> {
    let n = lines.len();
    if lines.iter().any(|l| {
        let s = l.trim();
        s.starts_with("switch") || s.starts_with("case ") || s.starts_with("default")
    }) {
        return lines;
    }
    let mut lab: HashMap<String, usize> = HashMap::new();
    for (k, l) in lines.iter().enumerate() {
        if let Some(m) = label(l) {
            lab.insert(m, k);
        }
    }
    let (mut stack, mut close_of, mut else_of, mut open_of) = (vec![], HashMap::new(), HashMap::new(), HashMap::new());
    for (k, l) in lines.iter().enumerate() {
        let st = l.trim();
        if st.starts_with('}') {
            if st.starts_with("} else") {
                let top = *stack.last().expect("IndexError: list index out of range");
                else_of.insert(top, k);
                open_of.insert(k, top);
            } else {
                let o = stack.pop().expect("IndexError: pop from empty list");
                close_of.insert(o, k);
                open_of.insert(k, o);
            }
        }
        if st.ends_with('{') && !st.starts_with("} else") {
            stack.push(k);
        }
    }
    if !stack.is_empty() {
        return lines;
    }
    let mut succ: Vec<Vec<usize>> = (0..n).map(|k| if k + 1 < n { vec![k + 1] } else { vec![] }).collect();
    for (k, l) in lines.iter().enumerate() {
        let st = l.trim();
        if let Some(g) = goto(l) {
            succ[k] = lab.get(&g).map(|&x| vec![x]).unwrap_or_default();
        } else if st.starts_with("return") {
            succ[k] = vec![];
        } else if st.starts_with("if ") && st.ends_with('{') {
            succ[k] = vec![k + 1, if let Some(e) = else_of.get(&k) { e + 1 } else { close_of[&k] }];
        } else if st.starts_with("} else") {
            succ[k] = vec![close_of[&open_of[&k]]];
        } else if st.starts_with("} while") {
            succ[k] = vec![k + 1, open_of[&k] + 1];
        }
    }
    let mut pred: Vec<Vec<usize>> = vec![vec![]; n];
    for k in 0..n {
        for &q in &succ[k] {
            if q < n {
                pred[q].push(k);
            }
        }
    }
    let mut defline: BTreeMap<usize, String> = BTreeMap::new();
    for (k, l) in lines.iter().enumerate() {
        if let Some((_, t, _)) = defl(l) {
            if !decl_match(l) {
                defline.insert(k, t);
            }
        }
    }
    let dlist: Vec<usize> = defline.keys().copied().collect();
    let nb = dlist.len();
    let bit: HashMap<usize, Bits> = dlist.iter().enumerate().map(|(b, &k)| (k, Bits::one(nb, b))).collect();
    let mut tmask: HashMap<String, Bits> = HashMap::new();
    for &k in &dlist {
        tmask.entry(defline[&k].clone()).or_insert_with(|| Bits::new(nb)).or(&bit[&k]);
    }
    let mut inn = vec![Bits::new(nb); n];
    let mut outb = vec![Bits::new(nb); n];
    let mut work: VecDeque<usize> = (0..n).collect();
    let mut inq: HashSet<usize> = (0..n).collect();
    while let Some(k) = work.pop_front() {
        inq.remove(&k);
        let mut st = Bits::new(nb);
        for &q in &pred[k] {
            st.or(&outb[q]);
        }
        let o = if let Some(t) = defline.get(&k) {
            let mut x = st.andnot(&tmask[t]);
            x.or(&bit[&k]);
            x
        } else {
            st.clone()
        };
        inn[k] = st;
        if o != outb[k] {
            outb[k] = o;
            for &q in &succ[k] {
                if q < n && !inq.contains(&q) {
                    work.push_back(q);
                    inq.insert(q);
                }
            }
        }
    }
    let mut parent: HashMap<usize, usize> = defline.keys().map(|&k| (k, k)).collect();
    fn find(parent: &mut HashMap<usize, usize>, mut x: usize) -> usize {
        while parent[&x] != x {
            let gp = parent[&parent[&x]];
            parent.insert(x, gp);
            x = gp;
        }
        x
    }
    let mut used: HashSet<usize> = HashSet::new();
    let mut use_by_t: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (k, l) in lines.iter().enumerate() {
        if decl_match(l) {
            continue;
        }
        let src = match defl(l) {
            Some((_, _, r)) => r,
            None => l.clone(),
        };
        for t in tmp_set(&src) {
            let Some(tm) = tmask.get(&t) else { continue };
            let v = inn[k].and(tm);
            if !v.any() {
                continue;
            }
            let ds: Vec<usize> = v.ones().into_iter().map(|b| dlist[b]).collect();
            for &d in &ds {
                used.insert(d);
                let a = find(&mut parent, d);
                let b = find(&mut parent, ds[0]);
                parent.insert(a, b);
            }
            use_by_t.entry(t).or_default().push((k, ds[0]));
        }
    }
    // webs: t (first definition order) -> root (first appearance order) -> definitions
    let mut webs: Vec<(String, Vec<(usize, Vec<usize>)>)> = vec![];
    for (&d, t) in &defline {
        let r = find(&mut parent, d);
        let wi = match webs.iter().position(|x| &x.0 == t) {
            Some(p) => p,
            None => {
                webs.push((t.clone(), vec![]));
                webs.len() - 1
            }
        };
        match webs[wi].1.iter_mut().find(|x| x.0 == r) {
            Some(x) => x.1.push(d),
            None => webs[wi].1.push((r, vec![d])),
        }
    }
    let mut out: Vec<Option<String>> = lines.iter().cloned().map(Some).collect();
    let mut fresh = 0;
    for (t, mut ws) in webs {
        let mut keep = vec![];
        for (root, ds) in ws.drain(..) {
            if !ds.iter().any(|d| used.contains(d)) {
                for &d in &ds {
                    let (ind, _, rhs) = defl(&lines[d]).unwrap();
                    out[d] = if !has_call(&rhs) { None } else { Some(format!("{}{};", ind, drop_cast(&rhs))) };
                }
            } else {
                keep.push((root, ds));
            }
        }
        if keep.len() < 2 {
            continue;
        }
        for (wi, (root, ds)) in keep.iter().enumerate() {
            if wi == 0 {
                continue;
            }
            fresh += 1;
            let nm = format!("t{}", 9000 + fresh);
            webs_set(&nm, &t);
            let pat = Regex::new(&format!(r"^(\s+){}\b", regex::escape(&t))).unwrap();
            for &d in ds {
                if let Some(o) = &out[d] {
                    out[d] = Some(pat.replace(o, format!("${{1}}{}", nm).as_str()).into_owned());
                }
            }
            for &(k, d0) in use_by_t.get(&t).map(|v| v.as_slice()).unwrap_or(&[]) {
                if find(&mut parent, d0) == *root {
                    if let Some(o) = out[k].clone() {
                        out[k] = Some(match defl(&o) {
                            Some((ind, n2, rhs)) if n2 == t || n2 == nm => format!("{}{} = {};", ind, n2, sub_word(&rhs, &t, &nm)),
                            _ => sub_word(&o, &t, &nm),
                        });
                    }
                }
            }
        }
    }
    out.into_iter().flatten().collect()
}

/// ternaries: `if (c) { t = a; } else { t = b; }` for a temporary in `deep`: `t = c ? a : b;`.
pub fn ternaries(mut lines: Vec<String>, deep: &HashSet<String>) -> Vec<String> {
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..lines.len().saturating_sub(4) {
            let Some((ind, c)) = ifl(&lines[i]) else { continue };
            if lines[i + 2].trim() != "} else {" || lines[i + 4].trim() != "}" {
                continue;
            }
            let (Some(a), Some(b)) = (defl(&lines[i + 1]), defl(&lines[i + 3])) else { continue };
            if a.1 != b.1 || !deep.contains(&a.1) {
                continue;
            }
            let new = format!("{}{} = ({}) ? ({}) : ({});", ind, a.1, c, a.2, b.2);
            lines.splice(i..i + 5, [new]);
            changed = true;
            break;
        }
    }
    lines
}

/// chain_consts: `t = 0; a = t; b = t;` -> `b = a = 0;`.
pub fn chain_consts(mut lines: Vec<String>) -> Vec<String> {
    let mut i = 0;
    while i < lines.len() {
        if let Some((ind, t, e)) = defl(&lines[i]) {
            if re!(r"^[()]*(?:\((?:int|unsigned int|unsigned char|char)\))?[()]*-?\d+[()]*$").is_match(&e) {
                let pat = Regex::new(&format!(r"^\s+([\w.\[\]]+) = [()\w ]*\(*{}\)*;$", regex::escape(&t))).unwrap();
                let mut k = i + 1;
                let mut tg = vec![];
                while k < lines.len() {
                    let Some(u) = pat.captures(&lines[k]) else { break };
                    if decl_match(&lines[k]) {
                        break;
                    }
                    tg.push(u[1].to_string());
                    k += 1;
                }
                let occ: usize = lines.iter().filter(|l| !decl_match(l)).map(|l| count_word(l, &t)).sum();
                if tg.len() >= 2 && occ == tg.len() + 1 {
                    tg.reverse();
                    let new = format!("{}{} = {};", ind, tg.join(" = "), e);
                    lines.splice(i..k, [new]);
                }
            }
        }
        i += 1;
    }
    lines
}

/// od_fold: each temporary folded back into the expression that reads it (il2c_od.od_fold). Err: Python's
/// ValueError (a leaf temporary whose reads all come before its definition).
pub fn od_fold(body: &str, deep: &[String]) -> Result<String, String> {
    let mut lines = rename_webs(split_lines(body));
    lines = chain_consts(lines);
    let n = lines.len();
    let mut alive = vec![true; n];
    let addr_taken: HashSet<String> = re!(r"&(v_l\d+)").captures_iter(body).map(|c| c[1].to_string()).collect();
    let mut uses: HashMap<String, HashMap<usize, i64>> = HashMap::new();
    let mut defs: HashMap<String, i64> = HashMap::new();
    fn account(lines: &[String], alive: &[bool], uses: &mut HashMap<String, HashMap<usize, i64>>,
               defs: &mut HashMap<String, i64>, k: usize, sign: i64) {
        if !alive[k] || decl_match(&lines[k]) {
            return;
        }
        let m = defl(&lines[k]);
        let src = match &m {
            Some((_, _, r)) => r.as_str(),
            None => lines[k].as_str(),
        };
        for t in tmp_all(src) {
            let u = uses.entry(t).or_default();
            let v = u.entry(k).or_insert(0);
            *v += sign;
            if *v == 0 {
                u.remove(&k);
            }
        }
        if let Some((_, t, _)) = m {
            *defs.entry(t).or_insert(0) += sign;
        }
    }
    for k in 0..n {
        account(&lines, &alive, &mut uses, &mut defs, k, 1);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..n {
            if !alive[i] {
                continue;
            }
            let Some((_, t, e)) = defl(&lines[i]) else { continue };
            let ut: Vec<(usize, i64)> = uses.get(&t).map(|u| u.iter().map(|(a, b)| (*a, *b)).collect()).unwrap_or_default();
            let nocc: i64 = ut.iter().map(|x| x.1).sum();
            let d1 = defs.get(&t).copied();
            if d1 == Some(1) && nocc > 1 && !e.contains(t.as_str()) && leaf_match(&e) {
                let mut aff: BTreeSet<usize> = ut.iter().map(|x| x.0).collect();
                aff.insert(i);
                for &k in &aff {
                    account(&lines, &alive, &mut uses, &mut defs, k, -1);
                }
                let ok = fold_leaf(&mut lines, &mut alive, i, &t, &e, &addr_taken)?;
                for &k in &aff {
                    account(&lines, &alive, &mut uses, &mut defs, k, 1);
                }
                if ok {
                    changed = true;
                    break;
                }
                continue;
            }
            if d1 != Some(1) || nocc != 1 || e.contains(t.as_str()) {
                continue;
            }
            let j = ut[0].0;
            if addr_ref(&lines[j], &t) {
                continue;
            }
            if j <= i {
                continue;
            }
            let call = has_call(&e);
            let mem = reads_mem(&e) || call;
            let slots: HashSet<String> = slot_all(&e).into_iter().filter(|s| s != "self").collect();
            let mut ok = true;
            for k in i + 1..j {
                if !alive[k] {
                    continue;
                }
                let l = &lines[k];
                if decl_match(l) {
                    continue;
                }
                if ctrl(l) {
                    ok = false;
                    break;
                }
                if let Some((_, _, e2)) = defl(l) {
                    if has_call(&e2) && (mem || call) {
                        ok = false;
                        break;
                    }
                    if call && (reads_mem(&e2) || re!(r"\b(?:v_l\d+|a\d+|self)\b").is_match(&e2)) {
                        ok = false;
                        break;
                    }
                    continue;
                }
                if call {
                    ok = false;
                    break;
                }
                if let Some(s) = store_slot(l) {
                    if slots.contains(&s) || (mem && addr_taken.contains(&s)) {
                        ok = false;
                        break;
                    }
                    continue;
                }
                ok = false;
                break;
            }
            if !ok {
                continue;
            }
            let rep = format!("({})", e);
            let new = match defl(&lines[j]) {
                Some((ind, nj, rhs)) => format!("{}{} = {};", ind, nj, sub_word(&rhs, &t, &rep)),
                None => sub_word(&lines[j], &t, &rep),
            };
            account(&lines, &alive, &mut uses, &mut defs, i, -1);
            account(&lines, &alive, &mut uses, &mut defs, j, -1);
            lines[j] = new;
            alive[i] = false;
            account(&lines, &alive, &mut uses, &mut defs, j, 1);
            changed = true;
            break;
        }
    }
    let out: Vec<String> = lines.into_iter().zip(alive).filter(|x| x.1).map(|x| x.0).collect();
    if !deep.is_empty() {
        let n0 = out.len();
        let ds: HashSet<String> = deep.iter().cloned().collect();
        let out2 = ternaries(out.clone(), &ds);
        if out2.len() != n0 {
            let save = WEBS.lock().unwrap().clone();
            let text2 = od_fold(&out2.join("\n"), &[])?;
            for (k, v) in save {
                webs_set(&k, &v);
            }
            return Ok(text2);
        }
    }
    let mut text = out.join("\n");
    let webs = WEBS.lock().unwrap().clone();
    for (nm, old) in &webs {
        if has_word(&text, nm) {
            let pat = Regex::new(&format!(r"(?m)^(    [\w ]+?\*? ){};\n", regex::escape(old))).unwrap();
            let t2 = format!("{}\n", text);
            if let Some(m) = pat.captures(&t2) {
                let g0 = m[0].to_string();
                text = text.replacen(&g0, &format!("{}{}{};\n", g0, &m[1], nm), 1);
            }
        }
    }
    WEBS.lock().unwrap().clear();
    Ok(text)
}

// ------------------------------------------------------------------------------------------------ od_clean

/// `_match`: index of the ')' closing the '(' at s[i], or -1.
fn pmatch(s: &[u8], i: usize) -> i64 {
    let mut d = 0i64;
    for (k, &c) in s.iter().enumerate().skip(i) {
        if c == b'(' {
            d += 1;
        } else if c == b')' {
            d -= 1;
            if d == 0 {
                return k as i64;
            }
        }
    }
    -1
}

fn pm(s: &str, i: usize) -> i64 {
    pmatch(s.as_bytes(), i)
}

/// Python slice s[a:b] with a negative b counted from the end (bytes; the text is ASCII where it matters).
fn pslice(s: &str, a: usize, b: i64) -> &str {
    let n = s.len() as i64;
    let b = if b < 0 { (n + b).max(0) } else { b.min(n) } as usize;
    if a >= b { "" } else { &s[a..b] }
}

fn simplify(line: &str, narrow: &HashSet<String>) -> String {
    let b = line.as_bytes();
    let mut out: Vec<u8> = vec![];
    let mut i = 0usize;
    while i < b.len() {
        if b[i..].starts_with(b"(int)(") {
            let j = pmatch(b, i + 5);
            // Python: j == -1 makes the loop restart at 0 forever (unbalanced text never reaches here)
            assert!(j >= 0, "il2c_od.simplify: unbalanced parentheses (Python loops forever here)");
            let j = j as usize;
            let inner = simplify(&line[i + 6..j], narrow);
            if re!(r"unsigned|char|short|float|double|__int64|bool").is_match(&inner) || narrow.iter().any(|n| has_word(&inner, n)) {
                let core = if inner.starts_with("(int)(") && pm(&inner, 5) == inner.len() as i64 - 1 { pslice(&inner, 6, -1) } else { &inner };
                out.extend_from_slice(format!("(int)({})", core).as_bytes());
            } else {
                out.extend_from_slice(format!("({})", inner).as_bytes());
            }
            i = j + 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let mut r = String::from_utf8(out).unwrap();
    for t in ["float", "double"] {
        let pre = format!("({})(", t);
        let star = format!("*({}*)", t);
        let mut i = r.find(&pre).map(|x| x as i64).unwrap_or(-1);
        while i >= 0 {
            let iu = i as usize;
            let j = pm(&r, iu + pre.len() - 1);
            let inner = if j > 0 { r[iu + pre.len()..j as usize].to_string() } else { String::new() };
            let mut core = inner.trim().to_string();
            while core.starts_with('(') && pm(&core, 0) == core.len() as i64 - 1 {
                core = core[1..core.len() - 1].trim().to_string();
            }
            let fl = core.starts_with(&star) && core.get(star.len()..star.len() + 1) == Some("(") && pm(&core, star.len()) == core.len() as i64 - 1;
            if j > 0 && (fl || (core.starts_with(&pre) && pm(&core, pre.len() - 1) == core.len() as i64 - 1)) {
                r = format!("{}({}){}", &r[..iu], inner, &r[j as usize + 1..]);
                i = r[iu..].find(&pre).map(|x| (x + iu) as i64).unwrap_or(-1);
            } else {
                i = r.get(iu + 1..).and_then(|s| s.find(&pre)).map(|x| (x + iu + 1) as i64).unwrap_or(-1);
            }
        }
    }
    let r = re!(r"\(int\)(-?\d+)").replace_all(&r, "${1}").into_owned();
    let r = re!(r"\(int\)\(int\)").replace_all(&r, "(int)").into_owned();
    unparen(r)
}

fn unparen(mut r: String) -> String {
    let mut i = 0usize;
    while i + 1 < r.len() {
        let b = r.as_bytes();
        if b[i] == b'(' && b[i + 1] == b'(' {
            let j = pm(&r, i);
            if j > 0 && pm(&r, i + 1) == j - 1 {
                let j = j as usize;
                r = format!("{}{}{}", &r[..i], &r[i + 1..j], &r[j + 1..]);
                continue;
            }
        }
        i += 1;
    }
    r
}

/// od_clean: casts and parentheses the fold left behind.
pub fn od_clean(body: &str) -> String {
    let mut narrow: HashSet<String> = re!(r"(?m)^    (?:unsigned |signed )?(?:char|short|float|double|__int64|unsigned \w+|bool)\*? (\w+)(?:\[\d+\])?;$")
        .captures_iter(body).map(|c| c[1].to_string()).collect();
    narrow.extend(re!(r"(?m)^    (?:[\w ]+\*) (\w+);$").captures_iter(body).map(|c| c[1].to_string()));
    narrow.insert("this".into());
    narrow.insert("self".into());
    body.split('\n').map(|l| if l.starts_with("    ") && !l.starts_with("    //") && !decl_any(l) { simplify(l, &narrow) } else { l.to_string() })
        .collect::<Vec<_>>().join("\n")
}

/// this_home: `v_lN = (int)(self);` once: the body reads `self`; returns (body, Some(N)) or (body, None).
pub fn this_home(body: &str) -> (String, Option<i64>) {
    let Some(m) = re!(r"(?m)^    (v_l\d+) = \(int\)\(?self\)?;\n").captures(body) else { return (body.to_string(), None) };
    let v = m[1].to_string();
    let g0 = m[0].to_string();
    let nasg = Regex::new(&format!(r"(?m)^\s*{} = ", v)).unwrap().find_iter(body).count();
    if nasg != 1 || Regex::new(&format!(r"&\(*{}\b", v)).unwrap().is_match(body) {
        return (body.to_string(), None);
    }
    let b = body.replacen(&g0, "", 1).replacen(&format!("    int {};\n", v), "", 1);
    (od_parens(&sub_word(&b, &v, "((int)self)")), Some(v[3..].parse().unwrap()))
}

// ------------------------------------------------------------------------------------------------ od_frame

fn scalar(ty: &str) -> Option<i64> {
    Some(match ty {
        "int" | "unsigned int" | "float" | "char*" | "int*" => 4,
        "unsigned char" | "char" | "bool" => 1,
        "unsigned short" | "short" => 2,
        "double" | "__int64" => 8,
        _ => return None,
    })
}

const PIECE_NAMES: [&str; 2] = ["fb", "fa"];

fn pad(n: i64, mut k: i64) -> (Vec<String>, i64) {
    let mut out = vec![];
    if n >= 4 {
        out.push(format!("    int dead{}[{}];", k, n.div_euclid(4)));
        k += 1;
    }
    for _ in 0..n.rem_euclid(4) {
        out.push(format!("    char dead{};", k));
        k += 1;
    }
    (out, k)
}

/// `re.sub(r"(?<![\w.])NAME" + tail, ..)`: hits of name not after a word char or '.', `ok_next` deciding the tail.
fn sub_name(h: &str, name: &str, ok_next: impl Fn(Option<char>) -> bool, repl: &str) -> String {
    let mut at = vec![];
    let mut from = 0;
    while let Some(q) = h[from..].find(name) {
        let p = from + q;
        let okp = !prev_char(h, p).map(|c| isw(c) || c == '.').unwrap_or(false);
        if okp && ok_next(next_char(h, p + name.len())) {
            at.push(p);
            from = p + name.len();
        } else {
            from = p + 1;
        }
    }
    sub_at(h, &at, name.len(), repl)
}

fn pyhex8(v: i64) -> String {
    if v < 0 { format!("-{:07x}", -v) } else { format!("{:08x}", v) }
}

/// od_frame: the frame slots `v_lN` as packed structure locals at the original's offsets: (Some(struct text), body)
/// or (None, body unchanged).
pub fn od_frame(body: &str, size: i64, va: i64) -> (Option<String>, String) {
    let orig = body.to_string();
    // (depth of the low end, bytes, declaration line, name, declaration)
    let mut items: Vec<(i64, i64, String, String, String)> = vec![];
    for m in re!(r"(?m)^    ([\w ]+?\*?) (v_l(\d+))(?:\[(\d+)\])?;\n").captures_iter(body) {
        let after = &m[0][4..];
        if starts_word(after, "return") {
            continue;
        }
        let ty = m[1].to_string();
        let name = m[2].to_string();
        let n: i64 = m[3].parse().unwrap();
        let cnt = m.get(4).map(|x| x.as_str().to_string());
        let Some(sc) = scalar(&ty) else { return (None, orig) };
        let mult = cnt.as_ref().map(|c| c.parse::<i64>().unwrap()).unwrap_or(1);
        let decl = format!("{} {}{};", ty, name, cnt.as_ref().map(|c| format!("[{}]", c)).unwrap_or_default());
        items.push((n - 4, sc * mult, m[0].to_string(), name, decl));
    }
    items.sort();
    let (mut last, mut bytes_mode) = (0i64, false);
    for (d, sz, ..) in &items {
        if *d > size {
            return (None, orig);
        }
        if d - sz < last {
            bytes_mode = true;
        }
        last = last.max(*d);
    }
    let cuts: Vec<(i64, i64)> = if size < 64 || size.rem_euclid(8) == 0 {
        vec![(0, size)]
    } else {
        let mut cuts = None;
        let mut c = size - 4;
        while c > 59 {
            if c.rem_euclid(8) == 0 && size - c < 64 && !items.iter().any(|(d, sz, ..)| d - sz < c && c < *d) {
                cuts = Some(vec![(0, c), (c, size)]);
                break;
            }
            c -= 8;
        }
        match cuts {
            Some(c) => c,
            None => return (None, orig),
        }
    };
    let mut texts = vec![];
    let mut where_: HashMap<String, &str> = HashMap::new();
    for (pi, &(a, b)) in cuts.iter().enumerate() {
        let mut mine: Vec<&(i64, i64, String, String, String)> = items.iter().filter(|x| a < x.0 && x.0 <= b && x.0 - x.1 >= a).collect();
        if bytes_mode {
            mine.clear();
        }
        let (mut fields, mut at, mut k) = (vec![], b, 0i64);
        let mut srt = mine.clone();
        srt.sort_by(|x, y| y.cmp(x));
        for (d, sz, _t, _name, decl) in srt {
            if at > *d {
                let (f, k2) = pad(at - d, k);
                k = k2;
                fields.extend(f);
            }
            fields.push(format!("    {}", decl));
            at = d - sz;
        }
        if at > a {
            let (f, _k2) = pad(at - a, k);
            fields.extend(f);
        }
        texts.push(format!("struct Fr{}_{} {{\n{}\n}};", pi, pyhex8(va), fields.join("\n")));
        for x in mine {
            where_.insert(x.3.clone(), PIECE_NAMES[pi]);
        }
    }
    let mut body = body.to_string();
    for (d, sz, text, name, decl) in &items {
        body = body.replacen(text.as_str(), "", 1);
        if let Some(w) = where_.get(name) {
            body = sub_name(&body, name, |c| !c.map(isw).unwrap_or(false), &format!("{}.{}", w, name));
            continue;
        }
        let Some(pi) = cuts.iter().position(|&(a, b)| a < *d && *d <= b && d - sz >= a) else { return (None, orig) };
        let ty = re!(r"^(.*?) v_l\d+").captures(decl).unwrap()[1].to_string();
        let isarr = decl.contains('[');
        let ptr = format!("(({}*)((char*)&{} + {}))", ty, PIECE_NAMES[pi], cuts[pi].1 - d);
        // re.sub(r"&\(NAME\)|&NAME(?![\w\[])", ptr)
        let (paren, plain) = (format!("&({})", name), format!("&{}", name));
        let mut out = String::new();
        let mut p = 0usize;
        let bb = body.as_bytes();
        while p < body.len() {
            if bb[p] == b'&' {
                if body[p..].starts_with(&paren) {
                    out.push_str(&ptr);
                    p += paren.len();
                    continue;
                }
                if body[p..].starts_with(&plain) && !next_char(&body, p + plain.len()).map(|c| isw(c) || c == '[').unwrap_or(false) {
                    out.push_str(&ptr);
                    p += plain.len();
                    continue;
                }
            }
            let c = body[p..].chars().next().unwrap();
            out.push(c);
            p += c.len_utf8();
        }
        body = out;
        body = sub_name(&body, &format!("{}[", name), |_| true, &format!("{}[", ptr));
        let rep = if isarr { ptr.clone() } else { format!("(*{})", ptr) };
        body = sub_name(&body, name, |c| !c.map(isw).unwrap_or(false), &rep);
    }
    let decl: String = (0..cuts.len()).map(|pi| format!("    Fr{}_{} {};\n", pi, pyhex8(va), PIECE_NAMES[pi])).collect();
    body = body.replacen("{\n", &format!("{{\n{}", decl), 1);
    (Some(format!("#pragma pack(push, 1)\n{}\n#pragma pack(pop)", texts.join("\n"))), body)
}

// ------------------------------------------------------------------------------------------------ od_loops

/// `_close`: index of the `}` line closing the `{` that ends lines[i], or -1.
fn close(lines: &[String], i: usize) -> i64 {
    let mut d = 0i64;
    for k in i..lines.len() {
        d += braces(&lines[k]);
        if (d == 0 && k > i) || (d == 0 && k == i && lines[k].contains('}')) {
            return k as i64;
        }
    }
    -1
}

fn nested_loop(lines: &[String], a: usize, k: usize, kinds: &[&str]) -> bool {
    let mut st: Vec<bool> = vec![];
    for s in &lines[a..k.max(a)] {
        for _ in 0..cnt(s, '}') {
            st.pop();
        }
        for _ in 0..cnt(s, '{') {
            st.push(starts_kw(s, kinds));
        }
    }
    st.iter().any(|x| *x)
}

const LOOPS: [&str; 4] = ["for", "while", "do", "switch"];

fn inner_backjump(lines: &[String], a: usize, b: usize) -> bool {
    for k in a..b {
        if let Some(m) = label(&lines[k]) {
            if (k + 1..b).any(|j| has_goto(&lines[j], &m)) {
                return true;
            }
        }
    }
    false
}

fn refs(lines: &[String], lab: &str) -> usize {
    lines.iter().filter(|l| has_goto(l, lab)).count()
}

fn loop_body(lines: &[String], f: usize, e: usize, lab: &str) -> Option<(Vec<String>, bool)> {
    let body0: Vec<String> = lines[f + 1..e].to_vec();
    let a = f + 1;
    let inside = body0.iter().filter(|l| has_goto(l, lab)).count();
    if inside != refs(lines, lab) || inside == 0 {
        return None;
    }
    let last_back = goto(&lines[e - 1]).map(|g| g == lab).unwrap_or(false);
    if last_back && inside == 1 {
        return None;
    }
    if inner_backjump(lines, a, e) {
        return None;
    }
    for k in a..e - if last_back { 1 } else { 0 } {
        if has_goto(&lines[k], lab) && nested_loop(lines, a, k, &LOOPS) {
            return None;
        }
    }
    let out_lab = if e + 1 < lines.len() { label(&lines[e + 1]) } else { None };
    if let Some(ol) = &out_lab {
        for k in a..e {
            if has_goto(&lines[k], ol) && nested_loop(lines, a, k, &LOOPS) {
                return None;
            }
        }
    }
    let mut body = body0;
    if last_back {
        body.pop();
    } else {
        if body.is_empty() || re!(r"^\s*(?:return\b.*|goto \w+);$").is_match(body.last().unwrap()) {
            return None;
        }
        let ind = format!("{}    ", re!(r"^(\s*)").captures(&lines[f]).unwrap()[1].to_string());
        let nb = body.len();
        let at = |k: usize| -> &String { body.get(nb.wrapping_sub(k)).expect("IndexError: list index out of range") };
        if nb >= 3 && *at(1) == format!("{}}}", ind) && *at(3) == format!("{}}} else {{", ind)
            && goto(at(2)).map(|g| g == lab).unwrap_or(false)
            && !re!(r"^\s*(?:return\b.*|goto \w+|continue|break);$").is_match(at(4)) {
            body.truncate(nb - 3);
            body.push(format!("{}    break;", ind));
            body.push(format!("{}}}", ind));
        } else {
            return None;
        }
    }
    let mut body: Vec<String> = body.iter().map(|l| sub_goto(l, lab, "continue;")).collect();
    let mut drop_out = false;
    if let Some(ol) = &out_lab {
        let n_out = body.iter().filter(|l| has_goto(l, ol)).count();
        if n_out > 0 {
            body = body.iter().map(|l| sub_goto(l, ol, "break;")).collect();
            drop_out = n_out == refs(lines, ol);
        }
    }
    Some((body, drop_out))
}

/// od_loops: the goto forms of /Od `for` and `while` loops written back as loops.
pub fn od_loops(body: &str) -> String {
    let mut lines = split_lines(body);
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..lines.len() {
            let l = lines[i].clone();
            let g = goto(&l);
            let ml = label(&l);
            if let Some(c) = g.filter(|_| i + 1 < lines.len()) {
                let j = i + 1;
                let Some(lab) = label(&lines[j]) else { continue };
                let mut k = j + 1;
                let mut inc = vec![];
                while k < lines.len() && label(&lines[k]).is_none() && assign1(&lines[k]).is_some() && !ctrl(&lines[k]) && !decl_any(&lines[k]) {
                    inc.push(assign1(&lines[k]).unwrap());
                    k += 1;
                }
                let cm = if k < lines.len() { label(&lines[k]) } else { None };
                if cm.as_deref() != Some(c.as_str()) || refs(&lines, &c) != 1 {
                    continue;
                }
                let f = k + 1;
                let Some((ind, cond)) = (if f < lines.len() { ifl(&lines[f]) } else { None }) else { continue };
                let e = close(&lines, f);
                if e < 0 {
                    continue;
                }
                let e = e as usize;
                if goto(&lines[e - 1]).map(|x| x == lab).unwrap_or(false) && refs(&lines, &lab) == 1 {
                    let mut new = vec![format!("{}for (; {}; {}) {{", ind, cond, inc.join(", "))];
                    new.extend_from_slice(&lines[f + 1..e - 1]);
                    new.push(lines[e].clone());
                    lines.splice(i..e + 1, new);
                } else {
                    let Some((lb, dropo)) = loop_body(&lines, f, e, &lab) else { continue };
                    let mut new = vec![format!("{}for (; {}; {}) {{", ind, cond, inc.join(", "))];
                    new.extend(lb);
                    new.push(lines[e].clone());
                    let tail: Vec<String> = if dropo { lines.get(e + 2..).map(|x| x.to_vec()).unwrap_or_default() } else { lines[e + 1..].to_vec() };
                    lines.truncate(i);
                    lines.extend(new);
                    lines.extend(tail);
                }
                changed = true;
                break;
            }
            if let Some(ml) = ml.filter(|_| i + 1 < lines.len()) {
                let Some((ind, cond)) = ifl(&lines[i + 1]) else { continue };
                let e = close(&lines, i + 1);
                if e < 0 {
                    continue;
                }
                let e = e as usize;
                if goto(&lines[e - 1]).map(|x| x == ml).unwrap_or(false) && refs(&lines, &ml) == 1 {
                    let mut new = vec![format!("{}while ({}) {{", ind, cond)];
                    new.extend_from_slice(&lines[i + 2..e - 1]);
                    new.push(lines[e].clone());
                    lines.splice(i..e + 1, new);
                } else {
                    let Some((lb, dropo)) = loop_body(&lines, i + 1, e, &ml) else { continue };
                    let mut new = vec![format!("{}while ({}) {{", ind, cond)];
                    new.extend(lb);
                    new.push(lines[e].clone());
                    let tail: Vec<String> = if dropo { lines.get(e + 2..).map(|x| x.to_vec()).unwrap_or_default() } else { lines[e + 1..].to_vec() };
                    lines.truncate(i);
                    lines.extend(new);
                    lines.extend(tail);
                }
                changed = true;
                break;
            }
        }
    }
    lines.join("\n")
}

// ------------------------------------------------------------------------------------------------ struct copies

/// `_sname`: `S<n>` for an all-int signature, else `SF_<sig>`.
pub fn sname(sig: &str) -> String {
    if !sig.is_empty() && sig.chars().all(|c| c == 'i') { format!("S{}", sig.len()) } else { format!("SF_{}", sig) }
}

/// `_addr`: `*(int*)((char*)(P)[ + k])` at e[i..]: (P, k, end, 'i' | 'f').
fn addr(e: &str, i: usize) -> Option<(String, i64, usize, char)> {
    let s = &e[i..];
    let (ty, pre) = if s.starts_with("*(int*)((char*)(") {
        ('i', "*(int*)((char*)")
    } else if s.starts_with("*(float*)((char*)(") {
        ('f', "*(float*)((char*)")
    } else {
        return None;
    };
    let a = i + pre.len();
    let b = pm(e, a);
    if b < 0 {
        return None;
    }
    let b = b as usize;
    let p = e[a + 1..b].to_string();
    let (mut k, mut j) = (0i64, b + 1);
    if let Some(m) = re!(r"^ \+ (\d+)\)").captures(&e[j..]) {
        k = m[1].parse().unwrap();
        j += m[0].len();
    } else if e[j..].starts_with(')') {
        j += 1;
    } else {
        return None;
    }
    Some((p, k, j, ty))
}

/// od_struct_copies: consecutive dword copies (and a memcpy of a multiple of 4 bytes) as one structure assignment.
pub fn od_struct_copies(body: &str) -> String {
    let mut lines = split_lines(body);
    for l in lines.iter_mut() {
        let Some(m) = re!(r"^(\s+)memcpy\(\(void\*\)(\(.*)$").captures(l) else { continue };
        let ind = m[1].to_string();
        let a = m[2].to_string();
        let j = pm(&a, 0);
        let rest = if j < 0 { a.as_str() } else { &a[j as usize + 1..] };
        let m2 = re!(r"^, \(const void\*\)(\(.*)$").captures(rest);
        let Some(m2) = m2.filter(|_| j >= 0) else { continue };
        let b = m2[1].to_string();
        let j2 = pm(&b, 0);
        let m3 = if j2 > 0 { re!(r"^, \(unsigned int\)\(+(?:\(int\))?(\d+)\)+;$").captures(&b[j2 as usize + 1..]) } else { None };
        let Some(m3) = m3 else { continue };
        let nbytes: i64 = match m3[1].parse() { Ok(v) => v, Err(_) => continue };
        if nbytes % 4 != 0 || nbytes < 8 {
            continue;
        }
        let sig = "i".repeat((nbytes / 4) as usize);
        SDECLS.lock().unwrap().insert(sig.clone());
        *l = format!("{}*({}*){} = *({}*){};", ind, sname(&sig), &a[..j as usize + 1], sname(&sig), &b[..j2 as usize + 1]);
    }
    type Run = (String, (String, i64, usize, char), (String, i64, usize, char));
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        let mut run: Vec<Run> = vec![];
        let mut j = i;
        while j < lines.len() {
            let Some(m) = re!(r"^(\s+)(\*\((?:int|float)\*\)\(\(char\*\)\(.*?) = (.*);$").captures(&lines[j]) else { break };
            let g2 = m[2].to_string();
            let mut rhs = m[3].to_string();
            loop {
                if let Some(r) = rhs.strip_prefix("(int)") {
                    rhs = r.to_string();
                } else if let Some(r) = rhs.strip_prefix("(float)") {
                    rhs = r.to_string();
                } else if rhs.starts_with('(') && pm(&rhs, 0) == rhs.len() as i64 - 1 {
                    rhs = rhs[1..rhs.len() - 1].to_string();
                } else {
                    break;
                }
            }
            let a = addr(&g2, 0);
            let mut b = addr(&rhs, 0);
            if a.as_ref().map(|a| a.2 == g2.len()).unwrap_or(false) && b.is_none() {
                if let Some(ms) = re!(r"^[()]*(v_l(\d+))[()]*$").captures(&rhs) {
                    b = Some((format!("&{}", &ms[1]), -ms[2].parse::<i64>().unwrap(), rhs.len(), 'i'));
                }
            }
            let (Some(a), Some(b)) = (a, b) else { break };
            if a.2 != g2.len() || b.2 != rhs.len() {
                break;
            }
            run.push((m[1].to_string(), a, b));
            j += 1;
        }
        let mut n = 0usize;
        while n < run.len() && run[n].1 .0 == run[0].1 .0 && run[n].1 .1 == 4 * n as i64 + run[0].1 .1
            && ((run[n].2 .0 == run[0].2 .0 && run[n].2 .1 == 4 * n as i64 + run[0].2 .1)
                || (run[0].2 .0.starts_with('&') && run[n].2 .0.starts_with('&') && run[n].2 .1 == run[0].2 .1 + 4 * n as i64)) {
            n += 1;
        }
        let need = if !run.is_empty() && run[0].2 .0.starts_with('&') { 3 } else { 2 };
        if n >= need && run[0].1 .1 == 0 && (run[0].2 .1 == 0 || run[0].2 .0.starts_with('&')) && run[0].1 .0 != run[0].2 .0
            && (0..n).all(|q| run[q].1 .3 == 'i' && run[q].2 .3 == 'i') {
            let sig: String = (0..n).map(|q| run[q].1 .3).collect();
            SDECLS.lock().unwrap().insert(sig.clone());
            let (ind, a, b) = &run[0];
            let src = if b.0.starts_with('&') { b.0.clone() } else { format!("({})", b.0) };
            out.push(format!("{}*({}*)({}) = *({}*){};", ind, sname(&sig), a.0, sname(&sig), src));
            i += n;
            continue;
        }
        out.push(lines[i].clone());
        i += 1;
    }
    out.join("\n")
}

// ------------------------------------------------------------------------------------------------ selfcheck

/// selfcheck(src, flags, only): needs an x86 compile (w8_score.compile_one, w8_diff, coff): no x86 toolchain is staged
/// for the port, so it stops at the compile with Python's own `(compile)` CL-ERR row.
pub fn selfcheck(src: &str, _flags: &str, _only: &[String]) -> Result<Vec<(String, String)>, String> {
    std::fs::read(src).map_err(|e| format!("FileNotFoundError: {}", e))?;
    if let Some(root) = c2core::repo_root() {
        let _ = std::fs::create_dir_all(root.join("work").join("scratch").join("il2c_od"));
    }
    Ok(vec![("(compile)".into(), "CL-ERR x86 compile (w8_score.compile_one) is not ported to Rust".into())])
}

// ------------------------------------------------------------------------------------------------ od_inline_calls

/// od_inline_calls: `if ((0 & 1) != 0) { FUN_x((unsigned int)(p)); }` -> `il2c_d_FUN_x(p, 0);` (DELS).
pub fn od_inline_calls(body: &str) -> String {
    re!(r"(?m)^(\s+)if \(+\(?(-?\d+)\)? & 1\)+ != 0\) \{\n\s+(FUN_[0-9a-f]{8})\(\(unsigned int\)\((.*)\)\);\n\s+\}$")
        .replace_all(body, |c: &regex::Captures| {
            DELS.lock().unwrap().insert(c[3].to_string());
            format!("{}il2c_d_{}({}, {});", &c[1], &c[3], &c[4], &c[2])
        }).into_owned()
}

// ------------------------------------------------------------------------------------------------ od_switch

fn block_open(lines: &[String], close: usize) -> i64 {
    let mut d = 0i64;
    for k in (0..=close).rev() {
        let st = lines[k].trim();
        d += cnt(st, '}') - cnt(st, '{');
        if d == 0 && st.ends_with('{') && !st.starts_with('}') {
            return k as i64;
        }
    }
    -1
}

fn push_ret(lines: &[String], close: usize, t: &str) -> Option<BTreeMap<usize, String>> {
    let o = block_open(lines, close);
    if o < 0 {
        return None;
    }
    let o = o as usize;
    let (mut depth, mut e) = (0i64, None);
    for k in o..=close {
        let st = lines[k].trim();
        if st.starts_with("} else") && depth == 1 {
            e = Some(k);
        }
        depth += braces(st);
    }
    let e = e?;
    let mut out = BTreeMap::new();
    let pat = Regex::new(&format!(r"^(\s+){} = (.*);$", regex::escape(t))).unwrap();
    for (lo, hi) in [(o + 1, e), (e + 1, close)] {
        if hi < 1 || hi - 1 < lo {
            return None;
        }
        let a = hi - 1;
        if let Some(m) = pat.captures(&lines[a]) {
            out.insert(a, format!("{}return {};", &m[1], &m[2]));
        } else if lines[a].trim() == "}" {
            out.extend(push_ret(lines, a, t)?);
        } else if re!(r"^\s+(return\b|goto\b)").is_match(&lines[a]) {
            continue;
        } else {
            return None;
        }
    }
    Some(out)
}

#[derive(Debug)]
struct NoParse;

/// A parsed expression (Python's tuples: atom, grp, un, cast, bin, tern, mem, idx, call).
#[derive(Clone, Debug, PartialEq)]
enum N {
    Atom(String),
    Grp(Box<N>),
    Un(String, Box<N>),
    Cast(String, Box<N>),
    Bin(String, Box<N>, Box<N>),
    Tern(Box<N>, Box<N>, Box<N>),
    Mem(String, Box<N>, String),
    Idx(Box<N>, Box<N>),
    Call(Box<N>, Vec<N>),
}

fn sw_eval(n: &N, t: &str, v: i128) -> Result<i128, NoParse> {
    match n {
        N::Grp(x) => sw_eval(x, t, v),
        N::Atom(a) => {
            if a == t {
                Ok(v)
            } else if !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()) {
                a.parse().map_err(|_| NoParse)
            } else {
                Err(NoParse)
            }
        }
        N::Cast(ty, x) => {
            let x = sw_eval(x, t, v)? & 0xFFFF_FFFF;
            match ty.as_str() {
                "unsigned int" => Ok(x),
                "int" => Ok(if x & 0x8000_0000 != 0 { x - (1i128 << 32) } else { x }),
                _ => Err(NoParse),
            }
        }
        N::Un(op, x) => {
            let x = sw_eval(x, t, v)?;
            match op.as_str() {
                "-" => Ok(-x),
                "!" => Ok((x == 0) as i128),
                _ => Err(NoParse),
            }
        }
        N::Bin(op, l, r) => {
            if op == "&&" {
                return Ok((sw_eval(l, t, v)? != 0 && sw_eval(r, t, v)? != 0) as i128);
            }
            if op == "||" {
                return Ok((sw_eval(l, t, v)? != 0 || sw_eval(r, t, v)? != 0) as i128);
            }
            let (a, b) = (sw_eval(l, t, v)?, sw_eval(r, t, v)?);
            Ok(match op.as_str() {
                "==" => a == b,
                "!=" => a != b,
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                _ => return Err(NoParse),
            } as i128)
        }
        _ => Err(NoParse),
    }
}

/// The tuple children of a node (lists and strings skipped, as `isinstance(x, tuple)`).
fn kids(n: &N) -> Vec<&N> {
    match n {
        N::Atom(_) => vec![],
        N::Grp(x) | N::Un(_, x) | N::Cast(_, x) | N::Mem(_, x, _) => vec![x],
        N::Bin(_, a, b) | N::Idx(a, b) => vec![a, b],
        N::Tern(a, b, c) => vec![a, b, c],
        N::Call(f, _) => vec![f],
    }
}

fn sw_consts(n: &N, out: &mut BTreeSet<i128>) {
    if matches!(n, N::Atom(_) | N::Un(..) | N::Cast(..) | N::Grp(_)) {
        if let Ok(v) = sw_eval(n, "\0", 0) {
            if !matches!(n, N::Un(op, _) if op == "!") {
                out.insert(v);
                return;
            }
        }
    }
    for k in kids(n) {
        sw_consts(k, out);
    }
}

/// `"unsigned" in str(n)`: any string of the tree (call arguments included) contains it.
fn has_unsigned(n: &N) -> bool {
    let s = |x: &str| x.contains("unsigned");
    match n {
        N::Atom(a) => s(a),
        N::Grp(x) => has_unsigned(x),
        N::Un(o, x) | N::Cast(o, x) => s(o) || has_unsigned(x),
        N::Bin(o, a, b) => s(o) || has_unsigned(a) || has_unsigned(b),
        N::Tern(a, b, c) => has_unsigned(a) || has_unsigned(b) || has_unsigned(c),
        N::Mem(o, x, nm) => s(o) || has_unsigned(x) || s(nm),
        N::Idx(a, b) => has_unsigned(a) || has_unsigned(b),
        N::Call(f, args) => has_unsigned(f) || args.iter().any(has_unsigned),
    }
}

fn swif(l: &str) -> Option<(String, String, String)> {
    re!(r"^(\s*)if \((.*)\) (goto L\w+;|\{)$").captures(l).map(|c| (c[1].to_string(), c[2].to_string(), c[3].to_string()))
}

fn sw_run(lines: &[String], a: usize, b: i64, v: i128, t: &str) -> Result<Option<String>, NoParse> {
    let mut k = a as i64;
    while k < b {
        let l = &lines[k as usize];
        if let Some(g) = goto(l) {
            return Ok(Some(g));
        }
        if let Some((ind, cond, tail)) = swif(l) {
            let mut p = P::new(tokens(&cond)?);
            let c = sw_eval(&p.expr(3)?, t, v)?;
            if tail != "{" {
                if c != 0 {
                    return Ok(Some(re!(r"goto (L\w+);").captures(&tail).unwrap()[1].to_string()));
                }
                k += 1;
                continue;
            }
            let e = close(lines, k as usize);
            let elp = format!("{}}} else {{", ind);
            let el = ((k + 1)..e).find(|&q| lines[q as usize].starts_with(&elp));
            let r = if c != 0 {
                sw_run(lines, (k + 1) as usize, el.unwrap_or(e), v, t)?
            } else if let Some(el) = el {
                sw_run(lines, (el + 1) as usize, e, v, t)?
            } else {
                None
            };
            if r.is_some() {
                return Ok(r);
            }
            k = e + 1;
            continue;
        }
        k += 1;
    }
    Ok(None)
}

/// od_switch: a /Od sparse switch's compare tree written back as `switch (e) { case K: .. }` (SWTEMPS).
pub fn od_switch(body: &str) -> String {
    let mut lines = split_lines(body);
    let mut i = 0;
    while i < lines.len() {
        let Some(m) = re!(r"^(\s+)(v_l\d+) = (.*);$").captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let (ind, t, e) = (m[1].to_string(), m[2].to_string(), m[3].to_string());
        let (mut j, mut d, mut conds, mut ok) = (i + 1, 0i64, vec![], true);
        while j < lines.len() {
            let l = &lines[j];
            if label(l).is_some() && d == 0 {
                break;
            }
            if let Some((_, cond, tail)) = swif(l) {
                let parsed = (|| -> Result<N, NoParse> {
                    let mut p = P::new(tokens(&cond)?);
                    let n = p.expr(3)?;
                    if p.peek(0).is_some() {
                        return Err(NoParse);
                    }
                    sw_eval(&n, &t, 0)?;
                    Ok(n)
                })();
                match parsed {
                    Ok(n) => conds.push(n),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
                d += (tail == "{") as i64;
            } else if goto(l).is_some() {
            } else if l.trim() == "}" && d > 0 {
                d -= 1;
            } else if l.trim() == "} else {" && d > 0 {
            } else {
                ok = false;
                break;
            }
            j += 1;
        }
        if !ok || j >= lines.len() || conds.len() < 2 || d != 0 {
            i += 1;
            continue;
        }
        let uses: Vec<usize> = (0..lines.len()).filter(|&k| has_word(&lines[k], &t) && !decl_any(&lines[k])).collect();
        let prep = Regex::new(&format!(r"^\s+{} = [^;]*;$", regex::escape(&t))).unwrap();
        let pre: Vec<usize> = uses.iter().copied().filter(|&k| k < i && prep.is_match(&lines[k])).collect();
        if uses.iter().any(|&k| !(i <= k && k < j) && !pre.contains(&k)) {
            i += 1;
            continue;
        }
        let fall = label(&lines[j]).unwrap();
        let mut ks = BTreeSet::new();
        for n in &conds {
            sw_consts(n, &mut ks);
        }
        let mut ks: Vec<i128> = ks.into_iter().map(|x| if x >= 0x8000_0000 { x - (1i128 << 32) } else { x }).collect();
        ks.sort();
        let res = (|| -> Result<(Vec<(i128, String)>, BTreeSet<String>), NoParse> {
            let mut tgt: Vec<(i128, String)> = vec![];
            for &v in &ks {
                let r = sw_run(&lines, i + 1, j as i64, v, &t)?.unwrap_or_else(|| fall.clone());
                match tgt.iter_mut().find(|x| x.0 == v) {
                    Some(x) => x.1 = r,
                    None => tgt.push((v, r)),
                }
            }
            if ks.is_empty() {
                return Err(NoParse); // ks[0]: IndexError
            }
            let mut probes = BTreeSet::new();
            probes.insert(ks[0] - 1);
            probes.insert(ks[ks.len() - 1] + 1);
            for &x in &ks {
                probes.insert(x + 1);
                probes.insert(x - 1);
            }
            let mut dflt = BTreeSet::new();
            for v in probes {
                if !ks.contains(&v) {
                    dflt.insert(sw_run(&lines, i + 1, j as i64, v, &t)?.unwrap_or_else(|| fall.clone()));
                }
            }
            Ok((tgt, dflt))
        })();
        let Ok((tgt, dflt)) = res else {
            i += 1;
            continue;
        };
        if dflt.len() != 1 {
            i += 1;
            continue;
        }
        let dl = dflt.into_iter().next().unwrap();
        let cases: Vec<(i128, String)> = tgt.into_iter().filter(|x| x.1 != dl).collect();
        if cases.len() < 2 {
            i += 1;
            continue;
        }
        let mut labs: HashMap<String, usize> = HashMap::new();
        for (k, l) in lines.iter().enumerate() {
            if let Some(m) = label(l) {
                labs.insert(m, k);
            }
        }
        if !labs.contains_key(&dl) || cases.iter().any(|x| !labs.contains_key(&x.1)) {
            i += 1;
            continue;
        }
        let dk = labs[&dl];
        if cases.iter().any(|x| !(j <= labs[&x.1] && labs[&x.1] < dk)) || dk < j || !lines[dk].starts_with(&format!("{}L", ind))
            || lines[j..dk].iter().map(|x| braces(x)).sum::<i64>() != 0 {
            i += 1;
            continue;
        }
        let (mut run_, mut bad) = (0i64, false);
        for x in &lines[j..dk] {
            if run_ == 0 && x.trim().starts_with('}') {
                bad = true;
            }
            run_ += braces(x);
        }
        if bad {
            i += 1;
            continue;
        }
        let uns = conds.iter().any(has_unsigned);
        SWTEMPS.lock().unwrap().insert(t[3..].parse().unwrap());
        let mut out: Vec<String> = lines[..i].iter().enumerate().filter(|(k, _)| !pre.contains(k)).map(|x| x.1.clone()).collect();
        out.push(format!("{}switch ({}) {{", ind, if uns { format!("(unsigned int)({})", e) } else { e.clone() }));
        let mut bylab: HashMap<String, Vec<i128>> = HashMap::new();
        for (v, tl) in &cases {
            bylab.entry(tl.clone()).or_default().push(*v);
        }
        let n_d = lines.iter().filter(|l| has_goto(l, &dl)).count() as i64;
        let mut n_din = 0i64;
        for k in j..dk {
            let mut l = lines[k].clone();
            if let Some(ml) = label(&l) {
                if let Some(vs) = bylab.get(&ml) {
                    let mut vs = vs.clone();
                    vs.sort();
                    for v in vs {
                        out.push(format!("{}case {}:", ind, v));
                    }
                }
            }
            if has_goto(&l, &dl) && !nested_loop(&lines, j, k, &LOOPS) {
                l = sub_goto(&l, &dl, "break;");
                n_din += 1;
            }
            out.push(if !l.trim().is_empty() { format!("    {}", l) } else { l });
        }
        out.push(format!("{}}}", ind));
        let n_ddisp = (i + 1..j).filter(|&k| has_goto(&lines[k], &dl)).count() as i64;
        let keep = n_d - n_ddisp - n_din > 0;
        out.extend_from_slice(if keep { &lines[dk..] } else { &lines[dk + 1..] });
        lines = out;
        i += 1;
    }
    lines.join("\n")
}

// ------------------------------------------------------------------------------------------------ returns, else, ||

/// od_return_merge: `if (c) { t = e1; } else { t = e2; } return t;` -> a return in each arm (then od_unelse).
pub fn od_return_merge(body: &str) -> String {
    let mut lines = split_lines(body);
    for r in (1..lines.len()).rev() {
        let Some(m) = re!(r"^\s+return (?:\((?:bool|unsigned char|int)\))*\(*(t\d+)\)*;$").captures(&lines[r]) else { continue };
        if lines[r - 1].trim() != "}" {
            continue;
        }
        let t = m[1].to_string();
        let Some(sub) = push_ret(&lines, r - 1, &t) else { continue };
        let occ: usize = lines.iter().filter(|l| !decl_match(l)).map(|l| count_word(l, &t)).sum();
        if occ != sub.keys().filter(|&&k| has_word(&lines[k], &t)).count() + 1 {
            continue;
        }
        for (k, v) in sub {
            lines[k] = v;
        }
        lines.remove(r);
        return od_return_merge(&lines.join("\n"));
    }
    od_unelse(body)
}

/// od_unelse: the last statement's `if .. return a; } else { .. return b; }` without its else.
pub fn od_unelse(body: &str) -> String {
    let mut lines = split_lines(body);
    let top: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("    } else {")).map(|x| x.0).collect();
    for e in top {
        let prev = if e == 0 { lines.last().unwrap() } else { &lines[e - 1] };   // Python lines[e - 1]
        if !re!(r"^\s+return\b").is_match(prev) {
            continue;
        }
        let Some(close) = (e + 1..lines.len()).find(|&k| lines[k] == "    }") else { continue };
        let tail: Vec<&String> = lines[close + 1..].iter().filter(|l| !l.trim().is_empty()).collect();
        if tail.len() != 1 || tail[0] != "}" {
            continue;
        }
        lines[e] = "    }".into();
        lines.remove(close);
        return lines.join("\n");
    }
    body.to_string()
}

/// negate: !c for an if condition (one top-level comparison flips, else `!(c)`).
pub fn negate(c: &str) -> String {
    let mut c = c.trim().to_string();
    while c.starts_with('(') && pm(&c, 0) == c.len() as i64 - 1 {
        c = c[1..c.len() - 1].trim().to_string();
    }
    let b = c.as_bytes();
    let (mut ops, mut d, mut i) = (vec![], 0i64, 0usize);
    while i < b.len() {
        let ch = b[i];
        if ch == b'(' {
            d += 1;
        } else if ch == b')' {
            d -= 1;
        } else if d == 0 {
            let two = &b[i..(i + 2).min(b.len())];
            if two == b"&&" || two == b"||" {
                return format!("!({})", c);
            }
            if two == b"==" || two == b"!=" || two == b"<=" || two == b">=" {
                ops.push((i, std::str::from_utf8(two).unwrap().to_string()));
                i += 2;
                continue;
            }
            if (ch == b'<' || ch == b'>') && b.get(i + 1) != Some(&b'<') && !(i > 0 && (b[i - 1] == b'<' || b[i - 1] == b'>')) {
                ops.push((i, (ch as char).to_string()));
            }
        }
        i += 1;
    }
    if ops.len() == 1 {
        let (i, op) = &ops[0];
        let flip = match op.as_str() {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            ">=" => "<",
            ">" => "<=",
            "<=" => ">",
            _ => unreachable!(),
        };
        return format!("{} {} {}", c[..*i].trim(), flip, c[i + op.len()..].trim());
    }
    format!("!({})", c)
}

/// od_short_circuit: `if (A) { if (B) goto L; } body.. L:;` -> `if (!A || !B) { body.. }`.
pub fn od_short_circuit(body: &str) -> String {
    let mut lines = split_lines(body);
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..lines.len().saturating_sub(3) {
            let a = ifl(&lines[i]);
            let b = re!(r"^\s+if \((.*)\) goto (L\w+);$").captures(&lines[i + 1]).map(|c| (c[1].to_string(), c[2].to_string()));
            let (Some((ind, ac)), Some((bc, l))) = (a, b) else { continue };
            if lines[i + 2].trim() != "}" {
                continue;
            }
            let target = format!("{}:;", l);
            let Some(lab) = (i + 3..lines.len()).find(|&k| lines[k].trim() == target) else { continue };
            if refs(&lines, &l) != 1 {
                continue;
            }
            let seg = &lines[i + 3..lab];
            if seg.iter().any(|x| label(x).is_some()) || seg.iter().map(|x| braces(x)).sum::<i64>() != 0 {
                continue;
            }
            let mut new = vec![format!("{}if ({} || {}) {{", ind, negate(&ac), negate(&bc))];
            new.extend(seg.iter().map(|x| format!("    {}", x)));
            new.push(format!("{}}}", ind));
            lines.splice(i..lab + 1, new);
            changed = true;
            break;
        }
    }
    lines.join("\n")
}

/// A Python slice bound: negative counts from the end, clamped to 0..=n.
fn pyidx(n: usize, i: i64) -> usize {
    if i < 0 { (n as i64 + i).max(0) as usize } else { (i as usize).min(n) }
}

fn depth_of(lines: &[String], k: usize) -> i64 {
    lines[..k].iter().map(|l| braces(l)).sum::<i64>() - if lines[k].trim().starts_with('}') { 1 } else { 0 }
}

/// od_goto_else: `if (c) { s; goto L; } r; L:;` -> `if (c) { s; } else { r; }`.
pub fn od_goto_else(body: &str) -> String {
    let mut lines = split_lines(body);
    let mut changed = true;
    while changed {
        changed = false;
        for i in 0..lines.len() {
            let Some((ind, ac)) = ifl(&lines[i]) else { continue };
            let e = close(&lines, i);
            if e < 0 || e - 1 <= i as i64 || e + 1 >= lines.len() as i64 || lines[e as usize].trim() != "}" {
                continue;
            }
            let e = e as usize;
            if let Some((ib, bc)) = ifl(&lines[i + 1]) {
                if close(&lines, i + 1) == e as i64 - 1 && goto(&lines[e - 2]).is_some()
                    && !lines[i + 2..e - 1].iter().any(|x| x.starts_with(&format!("{}}} else", ib))) {
                    let mut new = vec![format!("{}if (({}) && ({})) {{", ind, ac, bc)];
                    new.extend(lines[i + 2..e - 1].iter().map(|x| x.get(4..).unwrap_or("").to_string()));
                    new.push(lines[e].clone());
                    lines.splice(i..e + 1, new);
                    changed = true;
                    break;
                }
            }
            let Some(l) = goto(&lines[e - 1]) else { continue };
            if lines[i + 1..e].iter().filter(|x| **x == lines[e - 1]).count() != 1 {
                continue;
            }
            let di = depth_of(&lines, i);
            if (i + 1..e).any(|k| lines[k].trim().starts_with("} else") && depth_of(&lines, k) == di) {
                continue;
            }
            let uses = refs(&lines, &l);
            let target = format!("{}:;", l);
            let Some(lab) = (e + 1..lines.len()).find(|&k| lines[k].trim() == target) else { continue };
            if lab == e + 1 {
                continue;
            }
            let mut seg: Vec<String> = lines[e + 1..lab].to_vec();
            let closers = (-seg.iter().map(|x| braces(x)).sum::<i64>()).max(0) as usize;
            if closers > 0 && seg[pyidx(seg.len(), seg.len() as i64 - closers as i64)..].iter().any(|x| x.trim() != "}") {
                continue;
            }
            let mut run_ = 0i64;
            let mut broke = false;
            for x in &seg[..pyidx(seg.len(), seg.len() as i64 - closers as i64)] {
                if run_ == 0 && x.trim().starts_with('}') {
                    broke = true;
                    break;
                }
                run_ += braces(x);
                if run_ < 0 {
                    broke = true;
                    break;
                }
            }
            if broke {
                continue;
            }
            if closers > 0 {
                let body_: Vec<String> = seg[..pyidx(seg.len(), seg.len() as i64 - closers as i64)].to_vec();
                if body_.iter().map(|x| braces(x)).sum::<i64>() != 0 || body_.is_empty() {
                    continue;
                }
                let mut ok = true;
                for q in 0..closers {
                    let k_ = e + 1 + body_.len() + q;
                    let (mut d, mut o) = (0i64, None);
                    for jj in (0..=k_).rev() {
                        d += cnt(&lines[jj], '}') - cnt(&lines[jj], '{');
                        if d == 0 {
                            o = Some(jj);
                            break;
                        }
                    }
                    let good = o.map(|o| {
                        re!(r"^\s*(?:\} else )?(?:if \(.*\) )?\{\s*$|^\s*\} else \{\s*$").is_match(&lines[o])
                            && (ifl(&lines[o]).is_some() || lines[o].trim().starts_with("} else"))
                    }).unwrap_or(false);
                    if !good {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    continue;
                }
                seg = body_;
            }
            let inner: Vec<String> = seg.iter().filter_map(|x| label(x)).collect();
            let segtext = seg.join("\n");
            let all = lines.join("\n");
            if inner.iter().any(|q| count_goto(&segtext, q) != count_goto(&all, q)) || seg.iter().map(|x| braces(x)).sum::<i64>() != 0 {
                continue;
            }
            if depth_of(&lines, i) != depth_of(&lines, lab) + closers as i64 {
                continue;
            }
            let mut new: Vec<String> = lines[i..e - 1].to_vec();
            new.push(format!("{}}} else {{", ind));
            new.extend(seg.iter().map(|x| format!("    {}", x)));
            new.push(format!("{}}}", ind));
            if uses == 1 && closers == 0 {
                lines.splice(i..lab + 1, new);
            } else {
                lines.splice(i..e + 1 + seg.len(), new);
                if uses == 1 {
                    let lab_ = (0..lines.len()).find(|&k| lines[k].trim() == target).expect("StopIteration");
                    lines.remove(lab_);
                }
            }
            changed = true;
            break;
        }
    }
    lines.join("\n")
}

// ------------------------------------------------------------------------------------------------ minimal parentheses

/// Python's recursion limit (1000 frames) reached in the parser: about 2 frames per nesting level above a caller
/// stack of roughly a dozen frames (an approximation: the Python depth depends on the caller).
const PARSE_DEPTH: usize = 990;

fn tokens(s: &str) -> Result<Vec<String>, NoParse> {
    let s = s.trim_end();
    let tok = re!(r"^\s*(->|<<|>>|<=|>=|==|!=|&&|\|\||0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?[fFuUlL]*|[A-Za-z_]\w*|[-+*/%&|^~!<>?:=,()\[\].])");
    let mut out = vec![];
    let mut i = 0;
    while i < s.len() {
        let Some(m) = tok.captures(&s[i..]) else { return Err(NoParse) };
        out.push(m[1].to_string());
        i += m[0].len();
    }
    Ok(out)
}

const TYPEW: [&str; 16] = ["unsigned", "signed", "int", "char", "short", "float", "double", "bool", "void", "long", "__int64",
    "const", "__cdecl", "__stdcall", "__thiscall", "__fastcall"];

fn binprec(op: &str) -> Option<i32> {
    Some(match op {
        "*" | "/" | "%" => 13,
        "+" | "-" => 12,
        "<<" | ">>" => 11,
        "<" | "<=" | ">" | ">=" => 10,
        "==" | "!=" => 9,
        "&" => 8,
        "^" => 7,
        "|" => 6,
        "&&" => 5,
        "||" => 4,
        _ => return None,
    })
}

fn typepat(x: &str) -> bool {
    re!(r"^(?:il2c_vc\d+|C_[0-9a-f]{8}|D_[0-9a-f]{8}|SF_\w+|S\d+|FUN_[0-9a-f]{8}|Fr\d_[0-9a-f]{8})$").is_match(x)
}

fn alnum_start(x: &str) -> bool {
    x.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c.is_numeric()).unwrap_or(false)
}

struct P {
    t: Vec<String>,
    i: usize,
    depth: usize,
}

impl P {
    fn new(t: Vec<String>) -> P {
        P { t, i: 0, depth: 0 }
    }

    fn peek(&self, k: usize) -> Option<&str> {
        self.t.get(self.i + k).map(|s| s.as_str())
    }

    fn eat(&mut self, x: Option<&str>) -> Result<String, NoParse> {
        let v = self.peek(0).ok_or(NoParse)?.to_string();
        if let Some(x) = x {
            if v != x {
                return Err(NoParse);
            }
        }
        self.i += 1;
        Ok(v)
    }

    fn type_end(&self, j: usize) -> Option<usize> {
        let (mut d, mut k, mut words) = (0i64, j, 0usize);
        while k < self.t.len() {
            let x = self.t[k].as_str();
            if x == "(" {
                d += 1;
            } else if x == ")" {
                d -= 1;
                if d == 0 {
                    break;
                }
            } else if d == 1 && !(x == "*" || TYPEW.contains(&x) || typepat(x)) {
                return None;
            } else if d >= 2 && !(x == "*" || x == "," || TYPEW.contains(&x) || typepat(x)) {
                return None;
            }
            if d >= 1 && x != "(" && x != ")" && x != "*" {
                words += 1;
            }
            k += 1;
        }
        if k >= self.t.len() || words == 0 {
            return None;
        }
        let nxt = self.t.get(k + 1)?;
        if !(alnum_start(nxt) || ["(", "*", "&", "-", "!", "~"].contains(&nxt.as_str())) {
            return None;
        }
        Some(k + 1)
    }

    fn expr(&mut self, minp: i32) -> Result<N, NoParse> {
        self.depth += 1;
        if self.depth > PARSE_DEPTH {
            return Err(NoParse);
        }
        let r = self.expr_(minp);
        self.depth -= 1;
        r
    }

    fn expr_(&mut self, minp: i32) -> Result<N, NoParse> {
        let mut left = self.unary()?;
        loop {
            let op = self.peek(0).map(|s| s.to_string());
            if op.as_deref() == Some("?") && minp <= 3 {
                self.eat(Some("?"))?;
                let a = self.expr(3)?;
                self.eat(Some(":"))?;
                let b = self.expr(3)?;
                left = N::Tern(Box::new(left), Box::new(a), Box::new(b));
                continue;
            }
            let p = op.as_deref().and_then(binprec);
            let Some(p) = p.filter(|p| *p >= minp) else { return Ok(left) };
            let op = self.eat(None)?;
            let right = self.expr(p + 1)?;
            left = N::Bin(op, Box::new(left), Box::new(right));
        }
    }

    fn unary(&mut self) -> Result<N, NoParse> {
        self.depth += 1;
        if self.depth > PARSE_DEPTH {
            return Err(NoParse);
        }
        let r = self.unary_();
        self.depth -= 1;
        r
    }

    fn unary_(&mut self) -> Result<N, NoParse> {
        let t = self.peek(0).map(|s| s.to_string());
        let t = t.as_deref();
        if matches!(t, Some("*" | "&" | "-" | "!" | "~" | "+")) {
            let op = self.eat(None)?;
            return Ok(N::Un(op, Box::new(self.unary()?)));
        }
        if t == Some("(") {
            if let Some(e) = self.type_end(self.i) {
                let typ = self.t[self.i + 1..e - 1].join(" ").replace("( ", "(").replace(" )", ")").replace(" *", "*");
                let typ = re!(r"\s+").replace_all(&typ, " ").replace(") (", ")(");
                self.i = e;
                return Ok(N::Cast(typ, Box::new(self.unary()?)));
            }
            self.eat(Some("("))?;
            let inner = self.expr(3)?;
            if self.peek(0) == Some(",") {
                self.eat(None)?;
                self.expr(3)?;
                return Err(NoParse);
            }
            self.eat(Some(")"))?;
            return self.post(N::Grp(Box::new(inner)));
        }
        let a = self.atom()?;
        self.post(a)
    }

    fn atom(&mut self) -> Result<N, NoParse> {
        let t = self.eat(None)?;
        if !alnum_start(&t) {
            return Err(NoParse);
        }
        Ok(N::Atom(t))
    }

    fn post(&mut self, mut node: N) -> Result<N, NoParse> {
        loop {
            let t = self.peek(0).map(|s| s.to_string());
            match t.as_deref() {
                Some("->") | Some(".") => {
                    let op = self.eat(None)?;
                    let nm = self.eat(None)?;
                    node = N::Mem(op, Box::new(node), nm);
                }
                Some("[") => {
                    self.eat(None)?;
                    let x = self.expr(3)?;
                    node = N::Idx(Box::new(node), Box::new(x));
                    self.eat(Some("]"))?;
                }
                Some("(") if !matches!(node, N::Atom(_)) || matches!(&node, N::Atom(a) if a.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)) => {
                    self.eat(Some("("))?;
                    let mut args = vec![];
                    if self.peek(0) != Some(")") {
                        args.push(self.expr(3)?);
                        while self.peek(0) == Some(",") {
                            self.eat(None)?;
                            args.push(self.expr(3)?);
                        }
                    }
                    self.eat(Some(")"))?;
                    node = N::Call(Box::new(node), args);
                }
                _ => return Ok(node),
            }
        }
    }
}

fn prec(n: &N) -> i32 {
    match n {
        N::Grp(x) => prec(x),
        N::Atom(_) => 20,
        N::Mem(..) | N::Idx(..) | N::Call(..) => 16,
        N::Un(..) | N::Cast(..) => 15,
        N::Tern(..) => 3,
        N::Bin(op, ..) => binprec(op).unwrap(),
    }
}

fn numeric(n: &N) -> bool {
    let mut n = n;
    loop {
        match n {
            N::Grp(x) | N::Cast(_, x) => n = x,
            N::Atom(a) => return a.chars().next().map(|c| c.is_numeric()).unwrap_or(false),
            _ => return false,
        }
    }
}

fn pr(n: &N, parent: i32) -> String {
    let s = match n {
        N::Grp(x) => return pr(x, parent),
        N::Atom(a) => a.clone(),
        N::Mem(op, x, nm) => format!("{}{}{}", pr(x, 16), op, nm),
        N::Idx(a, b) => format!("{}[{}]", pr(a, 16), pr(b, 0)),
        N::Call(f, args) => format!("{}({})", pr(f, 16), args.iter().map(|a| pr(a, 0)).collect::<Vec<_>>().join(", ")),
        N::Un(op, x) => format!("{}{}", op, pr(x, 15)),
        N::Cast(ty, x) => format!("({}){}", ty, pr(x, 15)),
        N::Tern(c, a, b) => format!("{} ? {} : {}", pr(c, 4), pr(a, 0), pr(b, 3)),
        N::Bin(op, l, r) => {
            let p = binprec(op).unwrap();
            if op != "&&" && op != "||" && numeric(l) && numeric(r) {
                KCONST.lock().unwrap().insert(1);
                format!("il2c_k({}) {} {}", pr(l, 0), op, pr(r, p + 1))
            } else {
                format!("{} {} {}", pr(l, p), op, pr(r, p + 1))
            }
        }
    };
    if prec(n) < parent { format!("({})", s) } else { s }
}

/// minparens: the expression with only the parentheses precedence needs (unchanged when it does not parse).
pub fn minparens(e: &str) -> String {
    let Ok(t) = tokens(e) else { return e.to_string() };
    let mut p = P::new(t);
    match p.expr(3) {
        Ok(n) if p.peek(0).is_none() => pr(&n, 0),
        _ => e.to_string(),
    }
}

fn split_top(s: &str, sep: char) -> Vec<String> {
    let (mut out, mut d, mut cur) = (vec![], 0i64, String::new());
    for ch in s.chars() {
        if ch == '(' || ch == '[' {
            d += 1;
        } else if ch == ')' || ch == ']' {
            d -= 1;
        }
        if ch == sep && d == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn fix_stmt(s: &str) -> String {
    let b = s.as_bytes();
    let mut d = 0i64;
    for i in 0..b.len() {
        let ch = b[i];
        if ch == b'(' || ch == b'[' {
            d += 1;
        } else if ch == b')' || ch == b']' {
            d -= 1;
        } else if d == 0 && b[i..].starts_with(b" = ") && i > 0 && !b"=!<>".contains(&b[i - 1]) {
            return format!("{} = {}", minparens(&s[..i]), minparens(&s[i + 3..]));
        }
    }
    minparens(s)
}

/// fix_line: one statement line with minimal parentheses.
pub fn fix_line(l: &str) -> String {
    let st = l.trim();
    let ind = &l[..l.len() - l.trim_start().len()];
    if let Some(m) = re!(r"^if \((.*)\) \{$").captures(st) {
        return format!("{}if ({}) {{", ind, minparens(&m[1]));
    }
    if let Some(m) = re!(r"^if \((.*)\) (goto L\w+;)$").captures(st) {
        return format!("{}if ({}) {}", ind, minparens(&m[1]), &m[2]);
    }
    if let Some(m) = re!(r"^while \((.*)\) \{$").captures(st) {
        return format!("{}while ({}) {{", ind, minparens(&m[1]));
    }
    if let Some(m) = re!(r"^for \(; (.*?); (.*)\) \{$").captures(st) {
        let incs = split_top(&m[2], ',');
        return format!("{}for (; {}; {}) {{", ind, minparens(&m[1]), incs.iter().map(|x| fix_stmt(x)).collect::<Vec<_>>().join(", "));
    }
    if let Some(m) = re!(r"^return (.*);$").captures(st) {
        return format!("{}return {};", ind, minparens(&m[1]));
    }
    if ["}", "goto", "struct", "#", "return"].iter().any(|p| st.starts_with(p)) || re!(r"^L\w+:;$").is_match(st)
        || re!(r"^[A-Za-z_]\w*[\w *]* [A-Za-z_]\w*(\[\d+\])?;$").is_match(st) {
        return l.to_string();
    }
    if let Some(x) = st.strip_suffix(';') {
        return format!("{}{};", ind, fix_stmt(x));
    }
    l.to_string()
}

fn bit_length(w: i128) -> u32 {
    128 - w.unsigned_abs().leading_zeros()
}

/// `_bitfield`: `x = x & M | (il2c_k(k) & w) << s` -> `il2c_bf_S_N(&(x), k);` (BITFIELDS).
pub fn bitfield(l: &str) -> String {
    let Some(m) = re!(r"^(\s+)(.+?) = (.+?) & (-?\d+) \| \(il2c_k\((\d+)\) & (\d+)\)(?: << (\d+))?;$").captures(l) else { return l.to_string() };
    if m[2] != m[3] {
        return l.to_string();
    }
    let (Ok(mk), Ok(w)) = (m[4].parse::<i128>(), m[6].parse::<i128>()) else { return l.to_string() };
    let Ok(sh) = m.get(7).map(|x| x.as_str()).unwrap_or("0").parse::<i128>() else { return l.to_string() };
    let n = bit_length(w) as i128;
    let shifted = if sh < 96 { (w << sh) & 0xFFFF_FFFF } else { 0 };
    if w != (1i128 << n) - 1 || (!mk) & 0xFFFF_FFFF != shifted || sh + n > 32 {
        return l.to_string();
    }
    BITFIELDS.lock().unwrap().insert((sh as i64, n as i64));
    format!("{}il2c_bf_{}_{}(&({}), {});", &m[1], sh, n, &m[2], &m[5])
}

/// od_parens: minimal parentheses on every statement line, and the bitfield setters.
pub fn od_parens(body: &str) -> String {
    let body = re!(r"(<<|>>) \(unsigned char\)").replace_all(body, "${1} ");
    body.split('\n').map(|l| if l.starts_with("    ") { bitfield(&fix_line(l)) } else { l.to_string() }).collect::<Vec<_>>().join("\n")
}

// ------------------------------------------------------------------------------------------------ od_postinc

fn strip(n: &N) -> &N {
    let mut n = n;
    loop {
        match n {
            N::Grp(x) | N::Cast(_, x) => n = x,
            _ => return n,
        }
    }
}

fn parse_expr(s: &str) -> Option<N> {
    let mut p = P::new(tokens(s).ok()?);
    let n = p.expr(3).ok()?;
    if p.peek(0).is_none() { Some(n) } else { None }
}

fn deref(n: &N) -> Option<(String, &N)> {
    let N::Un(op, q) = strip(n) else { return None };
    if op != "*" {
        return None;
    }
    let mut q: &N = q;
    while let N::Grp(x) = q {
        q = x;
    }
    let N::Cast(ty, x) = q else { return None };
    let ty = ty.strip_suffix('*')?.trim();
    if !["int", "unsigned int", "short", "unsigned short", "char", "unsigned char", "signed char"].contains(&ty) {
        return None;
    }
    Some((ty.to_string(), x))
}

fn base_off(p: &N) -> Result<Option<(String, i64)>, String> {
    let mut p = strip(p);
    let mut off = 0i64;
    if let N::Bin(op, l, r) = p {
        if op == "+" && numeric(r) {
            let N::Atom(k) = strip(r) else { unreachable!() };
            off = c2core::bincmd::py_int0(k).ok_or_else(|| format!("ValueError: invalid literal for int() with base 0: '{}'", k))?;
            p = l;
        }
    }
    let b = strip(p);
    let ok = match b {
        N::Atom(a) => re!(r"^(?:v_l\d+|a\d+|self|this|\d+)$").is_match(a),
        N::Call(f, args) => **f == N::Atom("il2c_k".into()) && args.len() == 1 && numeric(&args[0]),
        _ => false,
    };
    Ok(if ok && (0..4096).contains(&off) { Some((pr(p, 0), off)) } else { None })
}

fn subst(n: &N, key: &str, new: &N) -> (N, usize) {
    if let N::Atom(_) = n {
        return (n.clone(), 0);
    }
    if pr(n, 0) == key {
        return (new.clone(), 1);
    }
    let mut c = 0;
    let mut s = |x: &N| {
        let (y, k) = subst(x, key, new);
        c += k;
        Box::new(y)
    };
    let out = match n {
        N::Atom(_) => unreachable!(),
        N::Grp(x) => N::Grp(s(x)),
        N::Un(o, x) => N::Un(o.clone(), s(x)),
        N::Cast(o, x) => N::Cast(o.clone(), s(x)),
        N::Bin(o, a, b) => {
            let a = s(a);
            N::Bin(o.clone(), a, s(b))
        }
        N::Tern(a, b, d) => {
            let a = s(a);
            let b = s(b);
            N::Tern(a, b, s(d))
        }
        N::Mem(o, x, nm) => N::Mem(o.clone(), s(x), nm.clone()),
        N::Idx(a, b) => {
            let a = s(a);
            N::Idx(a, s(b))
        }
        N::Call(f, args) => {
            let f = s(f);
            N::Call(f, args.iter().map(|a| *s(a)).collect())
        }
    };
    (out, c)
}

fn leaves_const(n: &N) -> bool {
    match n {
        N::Atom(a) => a == "x++" || a == "x--" || a.chars().next().map(|c| c.is_numeric()).unwrap_or(false),
        N::Call(..) => false,
        _ => kids(n).into_iter().all(leaves_const),
    }
}

fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// od_postinc: `t = E(X); X = X + 1;` with t never read -> a call of an inlined `return x++ op k;` helper (POSTINC).
/// Err: Python's ValueError from `int(k, 0)` on an offset like `12u`.
pub fn od_postinc(body: &str) -> Result<String, String> {
    let mut lines = split_lines(body);
    for i in 0..lines.len().saturating_sub(1) {
        let Some((ind, t, e)) = defl(&lines[i]) else { continue };
        if count_word(body, &t) != 2 {
            continue;
        }
        let Some(u) = re!(r"^(\s+)(.+?) = (.+);$").captures(&lines[i + 1]) else { continue };
        if u[1] != ind {
            continue;
        }
        let (lhs, rhs, en) = (parse_expr(&u[2]), parse_expr(&u[3]), parse_expr(&e));
        let (Some(lhs), Some(rhs), Some(en)) = (lhs, rhs, en) else { continue };
        let Some((ty, base_n)) = deref(&lhs) else { continue };
        let N::Bin(rop, rl, rr) = strip(&rhs) else { continue };
        if (rop != "+" && rop != "-") || !numeric(rr) || !matches!(strip(rr), N::Atom(a) if a == "1") {
            continue;
        }
        let key = pr(strip(&lhs), 0);
        if pr(strip(rl), 0) != key {
            continue;
        }
        let Some((base, off)) = base_off(base_n)? else { continue };
        let (en2, c) = subst(&en, &key, &N::Atom(if rop == "+" { "x++" } else { "x--" }.into()));
        if c != 1 || !leaves_const(&en2) {
            continue;
        }
        let ret = pr(&en2, 0);
        let name = format!("il2c_pi_{}_{}_{:08x}", off, ty.replace(' ', ""), crc32(ret.as_bytes()));
        let pad = if off != 0 { format!("char pad[{}]; ", off) } else { String::new() };
        POSTINC.lock().unwrap().insert(name.clone(), format!("struct {} {{ {}{} x; __forceinline int f() {{ return {}; }} }};", name, pad, ty, ret));
        lines.splice(i..i + 2, [format!("{}(({}*)({}))->f();", ind, name, base)]);
        return od_postinc(&lines.join("\n"));
    }
    Ok(lines.join("\n"))
}
