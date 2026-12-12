//! tools/effectmine.py (agents R, S): `c2scope effectmine mine|query|table|stats` (and the `_loads` child). The x64
//! path (cl 17.00: the R model is NColor, read through realize::nrun) with every x64 feature: regs, slots (crates/slots'
//! trace + snapshot, realize's slot_table / SlotDelta here), keys (crates/symkeys' trace, realize.key_delta_f here),
//! loads (crates/loadcse in a child process) and frontend; the slot (uses: pos: conf:) and site[@P]: wants; table and
//! stats on any build. Not ported (exits with a "not ported" line): the x86 path (realize.Trace, Color). --jobs runs
//! one at a time (pool()). The generators are effectmine_gen.rs.

use crate::effectmine_gen::{self as gen, Cand, Ed, GenCtx};
use il2c::argp::{self, Parser};
use indexmap::IndexMap;
use lift2il::py::{catch, raise, PyErr};
use realize::nrun::{self, NRun};
use realize::x64::adiff;
use regex::Regex;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use trace::jobj;
use trace::pyjson::{self, J};

const PY: &str = include_str!("../../../../effectmine.py");

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

macro_rules! rx {
    ($s:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($s).unwrap())
    }};
}

fn doc() -> &'static str {
    let a = PY.find("\"\"\"").unwrap() + 3;
    let b = PY[a..].find("\"\"\"").unwrap() + a;
    &PY[a..b]
}

const X64_FEATURES: [&str; 5] = ["regs", "slots", "keys", "loads", "frontend"];

fn x64_no(f: &str) -> Option<&'static str> {
    match f {
        "scratch" => Some("the scratch picks are the x86 allocator's RegAssign (x64: NColor gives every register)"),
        "sched" => Some("the scheduler model is c2sched (x86); x64 has tools/c2sched17.py, not wired in here"),
        _ => None,
    }
}

fn model_of(f: &str) -> Option<&'static str> {
    Some(match f {
        "scratch" => "S", "slots" => "L", "keys" => "K", "sched" => "Q", "loads" => "M", "frontend" => "F",
        _ => return None,
    })
}

const TYPE_ORDER: [&str; 44] = ["R.ref+", "R.ref-", "R.P+", "R.P-", "R.tmp+", "R.var", "R.gone", "R.extend", "R.drop", "R.tie",
    "R.before", "R.pref+", "R.reg", "R.interf", "S.ins", "S.drop", "S.regs", "L.uses+", "L.uses-", "L.pos",
    "L.ord", "L.conf+", "L.conf-", "L.off", "K.frame+", "K.tmp+", "K.moved", "K.flips", "Q.flip", "M.load+",
    "M.load-", "C.regsonly", "C.bag0", "C.changed", "C.bdiff-",
    "R.app+", "R.app-", "R.live+", "R.live-", "R.index", "R.bucket", "R.range", "R.blocks", "R.new"];

fn dbdir() -> PathBuf {
    match std::env::var("EFFECTMINE_DIR") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => c2core::c2build::root().join("work").join("effectmine"),
    }
}

fn db_path() -> PathBuf {
    dbdir().join("effects.jsonl")
}

fn ps(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

/// s[:n] in characters
fn pre(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// s[-n:] in characters
fn suf(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(n)..].iter().collect()
}

fn md5(s: &str) -> String {
    il2c::w8::md5_hex(s.as_bytes())
}

// ------------------------------------------------------------------------------------------------- records (J)

fn g<'a>(r: &'a J, k: &str) -> Option<&'a J> {
    r.get(k)
}

fn tr(r: &J, k: &str) -> bool {
    g(r, k).is_some_and(|x| x.truthy())
}

fn gs(r: &J, k: &str) -> String {
    g(r, k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn gi(r: &J, k: &str) -> Option<i64> {
    match g(r, k) {
        Some(J::Int(i)) => Some(*i),
        Some(J::Bool(b)) => Some(*b as i64),
        _ => None,
    }
}

fn is0(x: Option<&J>) -> bool {
    matches!(x, Some(J::Int(0)) | Some(J::Bool(false))) || matches!(x, Some(J::Float(f)) if *f == 0.0)
}

fn code_of(r: &J) -> J {
    g(r, "code").cloned().unwrap_or_else(J::obj)
}

fn strs(x: Option<&J>) -> Vec<String> {
    match x {
        Some(J::List(l)) => l.iter().map(|v| v.py_str()).collect(),
        _ => vec![],
    }
}

fn eff_of(r: &J, m: &str) -> Vec<String> {
    strs(g(r, "eff").and_then(|e| e.get(m)))
}

fn jstrs(v: &[String]) -> J {
    J::List(v.iter().map(|s| J::Str(s.clone())).collect())
}

fn sorted_keys(j: &J) -> J {
    match j {
        J::Obj(m) => {
            let mut v: Vec<(String, J)> = m.iter().map(|(k, x)| (k.clone(), sorted_keys(x))).collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            J::Obj(v.into_iter().collect())
        }
        J::List(l) => J::List(l.iter().map(sorted_keys).collect()),
        x => x.clone(),
    }
}

fn edits_j(e: &[Ed]) -> J {
    J::List(e.iter().map(|(s, z, r)| J::List(vec![J::Int(*s as i64), J::Int(*z as i64), J::Str(r.clone())])).collect())
}

fn edits_of(j: Option<&J>) -> Vec<Ed> {
    match j {
        Some(J::List(l)) => l.iter().map(|e| {
            let x = e.list();
            (x[0].as_i64().unwrap_or(0) as usize, x[1].as_i64().unwrap_or(0) as usize, x[2].py_str())
        }).collect(),
        _ => vec![],
    }
}

/// repr(sorted(map(tuple, edits))) as a key
fn ekey(e: &[Ed]) -> Vec<Ed> {
    gen::sorted_edits(e)
}

// ------------------------------------------------------------------------------------------------- effect types

fn etype(model: &str, s: &str) -> String {
    let k = s.split(':').next().unwrap_or("");
    let sp: Vec<&str> = s.split(':').collect();
    let plus = |b: bool| if b { "+" } else { "-" };
    match model {
        "R" => {
            if k == "+app" || k == "-app" {
                return format!("R.app{}", &k[..1]);
            }
            if k == "live" {
                return format!("R.live{}", plus(!sp.get(2).unwrap_or_else(|| raise("IndexError", "list index out of range")).starts_with('-')));
            }
            if matches!(k, "ref" | "P" | "tmp") {
                return format!("R.{}{}", k, plus(s.trim_end().rsplit(':').next().unwrap().starts_with('+')));
            }
            if k == "pref" {
                return format!("R.pref{}", plus(sp.last().unwrap().starts_with('+')));
            }
            format!("R.{}", k)
        }
        "S" => format!("S.{}", k.split('(').next().unwrap()),
        "L" => {
            if k == "uses" {
                let (a, b) = sp.last().unwrap().split_once('>').unwrap_or_else(|| raise("ValueError", "not enough values to unpack"));
                let (a, b): (i64, i64) = (a.parse().unwrap_or_else(|_| raise("ValueError", "invalid literal")), b.parse().unwrap_or_else(|_| raise("ValueError", "invalid literal")));
                return format!("L.uses{}", plus(b > a));
            }
            format!("L.{}", k)
        }
        "K" => {
            if k == "keys" {
                return format!("K.{}{}", sp.get(1).unwrap_or(&""), plus(sp.get(2).unwrap_or(&"").starts_with('+')));
            }
            format!("K.{}", if k == "key" { "moved" } else { k })
        }
        "Q" => format!("Q.{}", if k == "sched" { "flip" } else { k }),
        "F" => {
            let rest = s.split_once(':').map(|x| x.1).unwrap_or_else(|| raise("IndexError", "list index out of range"));
            let op = rest.rsplit_once(':').map(|x| x.0).unwrap_or(rest).split('(').next().unwrap();
            let last = s.rsplit_once(':').map(|x| x.1).unwrap_or(s);
            format!("F.{}:{}{}", k, op, plus(last.starts_with('+')))
        }
        "M" => {
            if k == "load" {
                let last = s.rsplit_once(':').map(|x| x.1).unwrap_or(s);
                let (a, b) = last.split_once('>').unwrap_or_else(|| raise("ValueError", "not enough values to unpack"));
                return match (a.parse::<i64>(), b.parse::<i64>()) {
                    (Ok(a), Ok(b)) => format!("M.load{}", plus(b > a)),
                    _ => "M.load".into(),
                };
            }
            format!("M.{}", k)
        }
        _ => format!("{}.{}", model, k),
    }
}

/// (rdiff, bdiff) against the original
fn okey(code: &J, missing: i64) -> (i64, i64) {
    let Some(b) = gi(code, "bdo") else { return (missing, missing) };
    (gi(code, "rdo").unwrap_or(b), b)
}

type Osc = Option<(i64, Option<i64>)>;

fn ocmp(code: &J, base: Osc) -> Option<i64> {
    let (bb, br) = base?;
    let cb = gi(code, "bdo")?;
    let c = match (gi(code, "rdo"), br) {
        (Some(cr), Some(br)) => (cr, cb).cmp(&(br, bb)),
        _ => cb.cmp(&bb),
    };
    Some(c as i64)
}

fn ogain(code: &J, base: Osc) -> i64 {
    let Some((bb, br)) = base else { return 0 };
    let Some(cb) = gi(code, "bdo") else { return 0 };
    match (gi(code, "rdo"), br) {
        (Some(cr), Some(br)) => br - cr,
        _ => bb - cb,
    }
}

fn code_types(code: &J, base: Osc) -> Vec<String> {
    let mut t = vec![];
    let ident0 = is0(g(code, "ident"));
    t.push(if ident0 && tr(code, "bytes") {
        "C.frame"
    } else if ident0 {
        "C.same"
    } else if is0(g(code, "code")) {
        "C.regsonly"
    } else if is0(g(code, "bag")) {
        "C.bag0"
    } else {
        "C.changed"
    }.to_string());
    if let Some(c) = ocmp(code, base) {
        if c < 0 {
            t.push("C.bdiff-".into());
        } else if c > 0 {
            t.push("C.bdiff+".into());
        }
        if gi(code, "bdo") == Some(0) {
            t.push("C.match".into());
        }
    }
    t
}

fn f_types(eff: &[String]) -> BTreeSet<String> {
    let mut net: IndexMap<(String, String), i64> = IndexMap::new();
    for s in eff {
        let (st, b) = s.split_once(':').unwrap_or((s, ""));
        let (sh, c) = b.rsplit_once(':').unwrap_or(("", b));
        let n: i64 = c.trim().parse().unwrap_or_else(|_| raise("ValueError", format!("invalid literal for int() with base 10: {}", il2c::py_repr(c))));
        *net.entry((st.to_string(), sh.split('(').next().unwrap().to_string())).or_default() += n;
    }
    net.into_iter().map(|((st, op), n)| if n != 0 { format!("F.{}:{}{}", st, op, if n > 0 { "+" } else { "-" }) } else { format!("F.{}:kind", st) }).collect()
}

fn rec_types(rec: &J, base: Osc) -> Vec<String> {
    let mut ts: BTreeSet<String> = code_types(&code_of(rec), base).into_iter().collect();
    for m in ["R", "S", "L", "K", "Q", "M"] {
        for s in eff_of(rec, m) {
            ts.insert(etype(m, &s));
        }
    }
    ts.extend(f_types(&eff_of(rec, "F")));
    ts.into_iter().collect()
}

fn is_null(rec: &J) -> bool {
    let code = code_of(rec);
    tr(rec, "ok") && is0(g(&code, "ident")) && !tr(&code, "bytes")
        && !["R", "S", "L", "K", "Q", "M", "F"].iter().any(|m| g(rec, "eff").and_then(|e| e.get(m)).is_some_and(|x| x.truthy()))
}

// ------------------------------------------------------------------------------------------------- database

fn load_db(path: &Path) -> Vec<J> {
    let mut out = vec![];
    if !path.exists() {
        return out;
    }
    let rp = path.parent().unwrap_or(Path::new("")).join("retired.txt");
    let retired: HashSet<String> = std::fs::read(&rp).map(|b| String::from_utf8_lossy(&b).split_whitespace().map(String::from).collect()).unwrap_or_default();
    let text = String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).to_string();
    for ln in text.split_inclusive('\n') {
        let ln = ln.trim();
        if ln.is_empty() {
            continue;
        }
        let Ok(r) = pyjson::parse(ln) else { continue };
        let run = g(&r, "run").map(|x| x.py_str());
        if !matches!(&run, Some(x) if retired.contains(x) && matches!(g(&r, "run"), Some(J::Str(_)))) {
            out.push(r);
        }
    }
    out
}

#[derive(Default)]
struct Stat {
    n: i64,
    null: i64,
    fail: i64,
    types: IndexMap<String, i64>,
    neutral: IndexMap<String, i64>,
    funcs: HashSet<String>,
    traced: IndexMap<String, i64>,
}

fn class_stats(db: &[J], build: Option<&str>, by: Option<&str>) -> IndexMap<String, Stat> {
    let mut st: IndexMap<String, Stat> = IndexMap::new();
    for r in db {
        if gs(r, "cls").starts_with("pair") || build.is_some_and(|b| !b.is_empty() && g(r, "build").and_then(|x| x.as_str()) != Some(b)) {
            continue;
        }
        let mut key = g(r, "cls").unwrap_or_else(|| raise("KeyError", "'cls'")).py_str();
        if let Some(by) = by.filter(|b| !b.is_empty()) {
            let v = if by == "build" { g(r, "build").cloned().unwrap_or(J::Null) } else {
                g(r, "ctx").filter(|c| c.truthy()).and_then(|c| c.get(by)).cloned().unwrap_or(J::Null)
            };
            key += &format!("|{}", v.py_str());
        }
        let s = st.entry(key).or_default();
        if !tr(r, "ok") {
            s.fail += 1;
            continue;
        }
        s.n += 1;
        s.funcs.insert(pyjson::dumps(g(r, "fkey").unwrap_or(&J::Null), None));
        let traced = match g(r, "traced") {
            Some(x) if x.truthy() => strs(Some(x)),
            _ => vec!["regs".into()],
        };
        for f in traced {
            *s.traced.entry(model_of(&f).unwrap_or("R").to_string()).or_default() += 1;
        }
        if is_null(r) {
            s.null += 1;
        }
        let neutral = is0(g(&code_of(r), "code"));
        let mut types: Vec<String> = strs(g(r, "types")).into_iter().filter(|t| !t.starts_with("F.")).collect();
        types.extend(f_types(&eff_of(r, "F")));
        for t in types {
            *s.types.entry(t.clone()).or_default() += 1;
            if neutral {
                *s.neutral.entry(t).or_default() += 1;
            }
        }
    }
    st
}

fn denom(s: &Stat, t: &str) -> i64 {
    let m = t.split('.').next().unwrap();
    if m == "R" || m == "C" { s.n } else { s.traced.get(m).copied().unwrap_or(0) }
}

fn cmd_table(a: &argp::Ns) {
    let db = load_db(&db_path());
    let byk = a.get("by");
    let st = class_stats(&db, a.get("build"), byk);
    let min_n = a.int("min_n");
    let cls_re = a.get("cls").filter(|c| !c.is_empty()).map(re);
    let rows0: Vec<(&String, &Stat)> = st.iter().filter(|(c, s)| s.n >= min_n && cls_re.as_ref().is_none_or(|r| r.is_match(c))).collect();
    let mut seen: IndexMap<String, i64> = IndexMap::new();
    for (_c, s) in &rows0 {
        for (t, n) in &s.types {
            *seen.entry(t.clone()).or_default() += n;
        }
    }
    let types: Vec<String> = if let Some(ty) = a.get("type").filter(|t| !t.is_empty()) {
        let r = re(ty);
        let mut mc: Vec<(&String, &i64)> = seen.iter().collect();
        mc.sort_by(|x, y| y.1.cmp(x.1));
        let dynt: Vec<String> = mc.iter().filter(|(t, _)| !TYPE_ORDER.contains(&t.as_str()) && r.is_match(t)).take(8).map(|x| x.0.clone()).collect();
        let mut v: Vec<String> = TYPE_ORDER.iter().filter(|t| r.is_match(t)).map(|t| t.to_string()).collect();
        v.extend(dynt);
        if v.is_empty() { vec![ty.to_string()] } else { v }
    } else if !a.flag("all_types") {
        TYPE_ORDER.iter().filter(|t| seen.get(**t).is_some_and(|n| *n != 0)).map(|t| t.to_string()).collect()
    } else {
        TYPE_ORDER.iter().map(|t| t.to_string()).collect()
    };
    let nf: HashSet<String> = db.iter().map(|r| pyjson::dumps(g(r, "fkey").unwrap_or(&J::Null), None)).collect();
    let build = a.get("build").filter(|b| !b.is_empty());
    println!("effect database: {} records, {} functions (source+build+flags){}", db.len(), nf.len(),
             build.map_or(String::new(), |b| format!(", build {}", b)));
    println!("per class: n compiled, f functions, failed, null %; then per effect type the % of variants that showed it, \
              and in brackets the % that showed it with the instructions unchanged (registers masked). R and C types: \
              of all compiled variants; S L K Q M: of those where that model was traced");
    println!("{:<26} {:>5} {:>3} {:>5} {:>5}  {}", "class", "n", "f", "fail", "null", types.iter().map(|t| format!("{:<9}", t)).collect::<Vec<_>>().join("  "));
    let mut rows = rows0;
    rows.sort_by(|x, y| {
        let kx = -((x.1.n - x.1.null) as f64) / (x.1.n.max(1) as f64);
        let ky = -((y.1.n - y.1.null) as f64) / (y.1.n.max(1) as f64);
        kx.partial_cmp(&ky).unwrap().then_with(|| x.0.cmp(y.0))
    });
    for (c, s) in rows {
        let n = s.n;
        let cells: Vec<String> = types.iter().map(|t| {
            let (k, u) = (s.types.get(t).copied().unwrap_or(0), s.neutral.get(t).copied().unwrap_or(0));
            let d = denom(s, t);
            if k != 0 && d != 0 { format!("{:>3}({:>3})", 100 * k / d, 100 * u / d) } else { "    .    ".to_string() }
        }).collect();
        if n == 0 {
            raise("ZeroDivisionError", "integer division or modulo by zero");
        }
        println!("{:<26} {:>5} {:>3} {:>4}% {:>4}%  {}", pre(c, if byk.is_some_and(|b| !b.is_empty()) { 34 } else { 26 }), n, s.funcs.len(),
                 100 * s.fail / (n + s.fail).max(1), 100 * s.null / n, cells.iter().map(|x| format!("{:<9}", x)).collect::<Vec<_>>().join(" "));
    }
}

fn cmd_stats() {
    let db = load_db(&db_path());
    let mut items: Vec<((String, J), i64)> = vec![];
    for r in &db {
        let k = (pre(&g(r, "func").map(|x| x.py_str()).unwrap_or_else(|| "?".into()), 60), g(r, "build").cloned().unwrap_or(J::Null));
        match items.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 += 1,
            None => items.push((k, 1)),
        }
    }
   // sorted(by.items()): tuples; a None build against a str one with the same function is Python's TypeError
    items.sort_by(|(a, na), (b, nb)| a.0.cmp(&b.0).then_with(|| match (&a.1, &b.1) {
        (J::Str(x), J::Str(y)) => x.cmp(y),
        (J::Null, J::Null) => na.cmp(nb),
        _ => raise("TypeError", "'<' not supported between instances of 'NoneType' and 'str'"),
    }));
    for ((f, b), n) in items {
        println!("  {:<62} {:<12} {}", f, b.py_str(), n);
    }
    let sz = std::fs::metadata(db_path()).map(|m| m.len()).unwrap_or(0);
    println!("{} records, {:.1} MB", db.len(), sz as f64 / 1e6);
}

// ------------------------------------------------------------------------------------------------- x64: NColor

/// realize._norm
fn norm(op: &str, fname: &str) -> String {
    use regex::NoExpand;
    let op = rx!(r"\$L[A-Z]*\d+(?:@[\w@?$]+)?").replace_all(op, NoExpand("$L"));
    let op = rx!(r"\$T\d+").replace_all(&op, NoExpand("$T"));
    let op = rx!(r"\btv\d+").replace_all(&op, NoExpand("tv"));
    let mut op = rx!(r"\$\d+\b").replace_all(&op, NoExpand("$")).to_string();
    if !fname.is_empty() {
        op = op.replace(fname, "F");
    }
    if let Some(m) = rx!(r"^(.*\b(BYTE|WORD) PTR .*, )(-?\d+)\n?$").captures(&op) {
        if let Ok(v) = m[3].parse::<i128>() {
            let mask = if &m[2] == "BYTE" { 0xff } else { 0xffff };
            op = format!("{}{}", &m[1], v & mask);
        }
    }
    op
}

struct X64Fn {
    run: NRun,
    name: String,
    code: Vec<(String, String)>,
    masked: Vec<(String, String)>,
    bag: Vec<(String, String)>,
    regs: IndexMap<String, Vec<String>>,
    lines: BTreeMap<i64, Vec<i64>>,
}

impl X64Fn {
    fn new(run: NRun) -> X64Fn {
        let name = run.func.clone();
        let code: Vec<(String, String)> = run.instrs.raw.iter().map(|(m, o)| (m.clone(), norm(o, &name))).collect();
        let masked: Vec<(String, String)> = code.iter().map(|(m, o)| (m.clone(), c2core::listing::reg_regex(true).replace_all(o, "r").to_string())).collect();
        let mut bag: Vec<(String, String)> = masked.iter().filter(|(m, _)| m != "npad")
            .map(|(m, o)| (m.clone(), rx!(r"\[(r|rsp|esp)[+-]\d+\]").replace_all(o, "[$1]").to_string())).collect();
        bag.sort();
        let regs = nrun::regs_of(&run.f).into_iter().map(|(k, v)| (k, v.split('/').map(String::from).collect())).collect();
        let mut line0: Option<i64> = None;
        if let Ok(bytes) = std::fs::read(&run.asm) {
            let lt = trace::driver::read_cp1252(&bytes);
            if let Ok((i, _)) = c2core::listing::listing_proc(&lt, &name) {
                line0 = rx!(r"(?m)^; (\d+)\s+:").captures(&lt[i..]).and_then(|m| m[1].parse().ok());
            }
        }
        let lines = run.lines.iter().map(|(b, ls)| {
            let mut v: Vec<i64> = match line0 { Some(l0) if l0 != 0 => ls.iter().map(|l| l - l0 + 1).collect(), _ => vec![] };
            v.sort();
            (*b, v)
        }).collect();
        X64Fn { run, name, code, masked, bag, regs, lines }
    }

    fn lines_of(&self, b: i64) -> Vec<i64> {
        self.lines.get(&b).cloned().unwrap_or_default()
    }

    fn blocks(&self) -> Vec<(i64, Vec<i64>)> {
        self.lines.iter().map(|(b, l)| (*b, l.clone())).collect()
    }
}

fn ilsig_x64(f: &X64Fn) -> String {
    let mut s = String::new();
    for ln in &f.run.il_fn {
        if ln.starts_with("B ") || ln.starts_with("I ") {
            s += &rx!(r"^([BI]) [0-9a-f]+").replace(ln, "$1");
            s.push('\n');
        }
    }
    md5(&s)
}

fn bkeys(f: &X64Fn) -> Option<Vec<Vec<String>>> {
    catch(|| c2core::listing::bside(&f.run.instrs, None, true).0).ok()
}

fn regs_effects_x64(b: &X64Fn, v: &X64Fn) -> (Vec<String>, J) {
    let d = nrun::run_delta(&b.run.f, &b.run.il_fn, &v.run.f, &v.run.il_fn);
    let mut eff = d.edits.clone();
    if d.blocks {
        eff.push(format!("blocks:{}>{}", b.run.nblocks, v.run.nblocks));
    }
    eff.extend(d.ranges.iter().map(|x| format!("range:{}", x)));
    eff.extend(d.new.iter().map(|x| format!("new:{}", x)));
    eff.extend(d.gone.iter().map(|x| format!("gone:{}", x)));
    let (ga, gb) = (nrun::regs_of(&b.run.f), nrun::regs_of(&v.run.f));
    let mut both: Vec<&String> = ga.keys().filter(|k| gb.contains_key(*k)).collect();
    both.sort();
    for k in both {
        if nrun::named(k) && ga[k] != gb[k] {
            eff.push(format!("reg:{}:{}>{}", k, ga[k], gb[k]));
        }
    }
    let order = |f: &ncolsim::data::Rec| {
        let mut o: Vec<String> = vec![];
        for c in nrun::cands(f) {
            let s = nrun::short(&c.name).to_string();
            if nrun::named(&s) && !o.contains(&s) {
                o.push(s);
            }
        }
        o
    };
    let (oa, ob) = (order(&b.run.f), order(&v.run.f));
    let both: Vec<&String> = ob.iter().filter(|x| oa.contains(x)).collect();
    let mut flips = vec![];
    for (i, x) in both.iter().enumerate() {
        for y in &both[i + 1..] {
            if oa.iter().position(|q| q == *x) > oa.iter().position(|q| q == *y) {
                flips.push(format!("before:{}:{}", x, y));
            }
        }
    }
    flips.truncate(40);
    eff.extend(flips);
    let bytes = match (bkeys(b), bkeys(v)) {
        (Some(x), Some(y)) => J::Int(adiff(&x, &y)),
        _ => J::Null,
    };
    let code = jobj! {"code" => J::Int(adiff(&b.masked, &v.masked)), "bag" => J::Int(adiff(&b.bag, &v.bag)),
                      "ident" => J::Int(adiff(&b.code, &v.code)), "dn" => J::Int(v.code.len() as i64 - b.code.len() as i64),
                      "n" => J::Int(v.code.len() as i64), "bytes" => bytes};
    (eff, code)
}

// ------------------------------------------------------------------------------------------------- frontend (feshape)

type FeMap = IndexMap<String, IndexMap<String, i64>>;

fn base_ident(n: &str) -> String {
    rx!(r"^[@_?]*(\w+)").captures(n).map(|m| m[1].to_string()).unwrap_or_else(|| raise("AttributeError", "'NoneType' object has no attribute 'group'"))
}

/// feshape.collect on x64 (STAGES: reader <- MscRVO / Inline, inlined <- FgSimpleFoldCmps)
fn fe_collect(path: &str, func: &str, cl: &[String], keep: &str) -> Result<FeMap, String> {
    let b = c2core::Build::select(None);
    let root = c2core::repo_root().ok_or("c2scope: cannot locate repo root")?;
    let img = trace::runner::C2Image::load(&root, &b)?;
    let got: Vec<(String, u64)> = img.resolve_icount_passes(&b, false)?.into_iter().map(|(n, va, _)| (n, va)).collect();
    let spec = sched::front::il_spec(&b);
    let spec = if spec.ends_with('%') { format!("{}+", spec) } else { spec };
    let (mut texts, mut names): (Vec<String>, Vec<(&str, u64)>) = (vec![], vec![]);
    for (st, ps_) in [("reader", &["MscRVO", "Inline"][..]), ("inlined", &["FgSimpleFoldCmps"][..])] {
        if let Some(va) = ps_.iter().find_map(|p| got.iter().find(|(n, _)| n == p).map(|x| x.1)) {
            if !names.iter().any(|x| x.1 == va) {
                texts.push(format!("{:x}{}", va, spec));
                names.push((st, va));
            }
        }
    }
    if texts.is_empty() {
        return Err("no front-end passes on this build".into());
    }
    let hk = sched::front::hook_meta(path, &texts);
    let t = sched::front::trace_compile(path, &texts, cl, Some(keep), Some(func), func, None, true, "effectmine_fe_")?;
    let by_name: HashMap<String, &str> = hk.iter().enumerate().map(|(k, (n, _))| (base_ident(n), names[k].0)).collect();
    let mut events: Vec<(String, Vec<String>)> = vec![];
    let mut cur: Option<(String, Vec<String>)> = None;
    for ln in t.log.lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("T ") {
            if let Some(c) = cur.as_mut() {
                c.1.push(rest.to_string());
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        if let Some(p) = cur.take() {
            events.push(p);
        }
        let Some((head, rest)) = ln.split_once('|') else { continue };
        let hid = head.split_whitespace().nth(3).and_then(|s| s.parse::<usize>().ok());
        let name = rest.split('"').nth(1).unwrap_or("?");
        if let Some((hn, _)) = hid.and_then(|i| hk.get(i)) {
            if c2core::func_match(func, name) {
                cur = Some((hn.clone(), vec![]));
            }
        }
    }
    if let Some(p) = cur.take() {
        events.push(p);
    }
    let mut out: FeMap = IndexMap::new();
    for (pn, lines) in events {
        if let Some(st) = by_name.get(&base_ident(&pn)) {
            if !out.contains_key(*st) {
                out.insert(st.to_string(), icount::feshape::shapes(&lines, true).into_iter().map(|(k, v)| (k, v as i64)).collect());
            }
        }
    }
    if out.is_empty() {
        return Err(format!("function {} not seen at the front-end passes (rc {})", il2c::py_repr(func), t.rc));
    }
    Ok(out)
}

fn fe_delta(a: Option<&IndexMap<String, i64>>, b: Option<&IndexMap<String, i64>>, prefix: &str) -> Vec<String> {
    let e = IndexMap::new();
    let (a, b) = (a.unwrap_or(&e), b.unwrap_or(&e));
    let ks: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    ks.into_iter().filter_map(|s| {
        let d = b.get(s).copied().unwrap_or(0) - a.get(s).copied().unwrap_or(0);
        (d != 0).then(|| format!("{}:{}:{:+}", prefix, s, d))
    }).collect()
}

fn fe_effects(base: &FeMap, var: &FeMap) -> Vec<String> {
    let fe = fe_delta(base.get("reader"), var.get("reader"), "fe");
    let fi = fe_delta(base.get("inlined"), var.get("inlined"), "fi");
    let seen: HashSet<&str> = fe.iter().map(|s| &s[3..]).collect();
    let mut out = fe.clone();
    out.extend(fi.iter().filter(|s| !seen.contains(&s[3..])).cloned());
    out
}

// ------------------------------------------------------------------------------------------------- slots / keys / loads (agent S)

/// One traced feature of a compile (Ref.feat / trace_feat's value)
enum Feat {
    Fe(FeMap),
    /// the c2slots snapshot (slotlog::snapshot) plus `_asm`, as realize.slot_snap returns it
    Slots(J),
    Keys(symkeys::model::Func),
    /// the `_loads` child's {locs, rmw}
    Loads(J),
}

fn slots_of(f: &Feat) -> &J {
    match f {
        Feat::Slots(j) => j,
        _ => unreachable!(),
    }
}

fn serr(e: slots::model::Err) -> String {
    match e {
        slots::model::Err::Exit(s) | slots::model::Err::Crash(s) => s,
    }
}

/// catch() that lets SystemExit through, as Python's `except Exception` does
fn exc<R>(f: impl FnOnce() -> R) -> Result<R, PyErr> {
    match catch(f) {
        Err(e) if e.kind == "SystemExit" => raise(e.kind, e.msg),
        r => r,
    }
}

/// realize.slot_snap on x64: c2slots.trace (the slots hooks, kept in `keep`), the function's snapshot with our
/// listing's names, `_asm` = that compile's listing
fn slot_snap(path: &str, func: &str, cl: &[String], keep: &str) -> Result<J, String> {
    use slots::slotlog as sl;
    let info = sl::build_info(None).map_err(serr)?;
    let hooks: Vec<String> = info.hooks.iter().map(|h| sl::expand(h, &info)).collect();
    // c2trace.run_trace's default filter: C2TRACE_FUNC, else the tool's own --func
    let fpat = std::env::var("C2TRACE_FUNC").ok().or_else(|| trace::driver::ARGV_FUNC.lock().unwrap().clone());
    let d = Path::new(keep);
    let r = trace::runner::run_trace_inproc(&info.name, Path::new(path), d, fpat.as_deref(), &hooks, cl, false, None, false)?;
    if r.rc != 0 {
        print!("{}", r.cl_out);
    }
    let all = sl::parse(&r.log_text, &info).map_err(serr)?;
    let name = |f: &sl::Func| if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
    let mut fs: Vec<&sl::Func> = all.iter().filter(|f| c2core::func_match(func, &name(f))).collect();
    fs.sort_by_key(|f| name(f).trim_matches('"') != func);
    let Some(f) = fs.first() else { return Err(format!("no stack packing seen for {}", func)) };
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let asm = d.join(format!("{}.asm", stem));
    let mut lst = IndexMap::new();
    if asm.exists() {
        if let Ok(syms) = sl::listing_slots(&ps(&asm), &name(f)) {
            lst = sl::attach_listing(f, &syms).map_err(serr)?;
        }
    }
    let mut s = sl::snapshot(f, &info, &lst).map_err(serr)?;
    s.set("_asm", J::Str(ps(&asm)));
    Ok(s)
}

fn s_elems(s: &J) -> Vec<(i64, &J)> {
    match s.get("elems") {
        Some(J::Obj(m)) => m.iter().filter_map(|(k, v)| k.parse::<i64>().ok().map(|i| (i, v))).collect(),
        _ => vec![],
    }
}

fn s_elem(s: &J, i: i64) -> &J {
    s.get("elems").and_then(|e| e.get(&i.to_string())).unwrap_or_else(|| raise("KeyError", i.to_string()))
}

/// s["listing"].get(i) when truthy
fn s_lst(s: &J, i: i64) -> Option<&J> {
    s.get("listing").and_then(|l| l.get(&i.to_string())).filter(|x| x.truthy())
}

fn s_line(s: &J, i: i64) -> J {
    s_lst(s, i).and_then(|l| l.get("line")).cloned().unwrap_or(J::Null)
}

/// c2slots.ename
fn ename(s: &J, i: i64) -> String {
    if let Some(l) = s_lst(s, i) {
        return l.get("lname").map_or("None".into(), |x| x.py_str());
    }
    let e = s_elem(s, i);
    match e.get("name").filter(|x| x.truthy()) {
        Some(n) => n.py_str(),
        None => format!("tv{}", e.get("key").map_or("None".into(), |x| x.py_str())),
    }
}

/// c2slots.eline (no composed unit: str(line))
fn eline(s: &J, i: i64) -> String {
    match s_lst(s, i).and_then(|l| l.get("line")).filter(|x| x.truthy()) {
        Some(l) => format!("L{}", l.py_str()),
        None => String::new(),
    }
}

/// c2slots.resolve: an element named as the what-if names it (exits when it names not exactly one)
fn resolve(s: &J, name: &str) -> i64 {
    if let Some(n) = name.strip_prefix('#') {
        return il2c::argp::py_int(n, false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", il2c::py_repr(n))));
    }
    let ks: Vec<i64> = s_elems(s).into_iter().map(|x| x.0).collect();
    let mut hits: Vec<i64> = ks.iter().copied().filter(|&i| ename(s, i) == name).collect();
    if hits.is_empty() {
        hits = ks.iter().copied().filter(|&i| s_elem(s, i).get("name").filter(|x| x.truthy()).map_or(String::new(), |x| x.py_str()) == name
                                         || ename(s, i).split('$').next().unwrap() == name).collect();
    }
    if hits.is_empty() && rx!(r"^L\S+$").is_match(name) {
        hits = ks.iter().copied().filter(|&i| eline(s, i) == name).collect();
    }
    if hits.len() != 1 {
        let hint = if hits.is_empty() && name.starts_with("$T") {
            " ($T numbers can change between compiles of the same source: name the element by its idx column, #N, or by its source line, L<line>)"
        } else {
            ""
        };
        let hs = if hits.is_empty() { String::new() } else {
            format!(": {}", hits.iter().take(8).map(|&i| format!("#{}={}", i, ename(s, i))).collect::<Vec<_>>().join(", "))
        };
        raise("SystemExit", format!("what-if: {} names {} elements{}{}", il2c::py_repr(name), hits.len(), hs, hint));
    }
    hits[0]
}

struct SlotEl {
    i: i64,
    uses: J,
    size: J,
    vis: i64,
    ord: usize,
    off: J,
    lod: BTreeSet<String>,
}

/// realize.slot_table: {stable element key: (i, uses, size, vis, ord, off, lod)}
fn slot_table(s: &J) -> IndexMap<String, SlotEl> {
    let mut order: Vec<i64> = s_elems(s).into_iter().map(|x| x.0).collect();
    order.sort();
    let mut offs: HashMap<i64, J> = HashMap::new();
    for c in s.get("obs").and_then(|o| o.get("cols")).map(|c| c.list().clone()).unwrap_or_default() {
        for m in c.get("members").map(|x| x.list().clone()).unwrap_or_default() {
            let l = m.list();
            if let Some(i) = l.first().and_then(|x| x.as_i64()) {
                offs.insert(i, l.get(1).cloned().unwrap_or(J::Null));
            }
        }
    }
    let l0 = order.iter().filter_map(|&i| s_line(s, i).as_i64()).filter(|&x| x != 0).min().unwrap_or(0);
    let mut cnt: HashMap<String, i64> = HashMap::new();
    let mut key: HashMap<i64, String> = HashMap::new();
    for &i in &order {
        let e = s_elem(s, i);
        let nm = ename(s, i);
        let l = s_line(s, i).as_i64().filter(|&x| x != 0);
        let size = e.get("size").cloned().unwrap_or(J::Null);
        let base = if nm.is_empty() || nm.starts_with("tv") || nm.starts_with("$T") || rx!(r"^\$S\d+").is_match(&nm) {
            format!("{}@L{}/{}", if nm.starts_with("$T") { "$T" } else { "tv" }, l.map_or("None".into(), |l| (l - l0).to_string()), size.py_str())
        } else {
            rx!(r"\$\d*$").replace(&nm, "").to_string()
        };
        let c = cnt.entry(base.clone()).or_insert(0);
        key.insert(i, if *c != 0 { format!("{}#{}", base, c) } else { base.clone() });
        *c += 1;
    }
    let mut rank: HashMap<String, i64> = HashMap::new();
    let mut out: IndexMap<String, SlotEl> = IndexMap::new();
    for (n, &i) in order.iter().enumerate() {
        let e = s_elem(s, i);
        let size = e.get("size").cloned().unwrap_or(J::Null);
        let r = rank.entry(size.py_str()).or_insert(0);
        out.insert(key[&i].clone(), SlotEl { i, uses: e.get("uses").cloned().unwrap_or(J::Null), size, vis: *r, ord: n,
                                             off: offs.get(&i).cloned().unwrap_or(J::Null), lod: BTreeSet::new() });
        *r += 1;
    }
    for &i in &order {
        let lod: BTreeSet<String> = match s_elem(s, i).get("lod") {
            Some(J::List(l)) => l.iter().filter_map(|j| j.as_i64()).filter_map(|j| key.get(&j).cloned()).collect(),
            _ => BTreeSet::new(),
        };
        out.get_mut(&key[&i]).unwrap().lod = lod;
    }
    out
}

/// realize.slot_key_of
fn slot_key_of(s: &J, name: &str) -> String {
    let i = resolve(s, name);
    slot_table(s).into_iter().find(|(_, v)| v.i == i).map_or(name.to_string(), |x| x.0)
}

/// realize.SlotDelta(sa, sb).strings() plus effectmine.slot_effects' ord: / off: / T:
fn slot_effects(sa: &J, sb: &J) -> Vec<String> {
    let (a, b) = (slot_table(sa), slot_table(sb));
    let uses: BTreeMap<&String, (&J, &J)> = a.iter().filter_map(|(k, x)| b.get(k).filter(|y| x.uses != y.uses).map(|y| (k, (&x.uses, &y.uses)))).collect();
    let new: BTreeSet<&String> = b.keys().filter(|k| !a.contains_key(*k)).collect();
    let gone: BTreeSet<&String> = a.keys().filter(|k| !b.contains_key(*k)).collect();
    let both: Vec<&String> = a.keys().filter(|k| b.contains_key(*k)).collect();
    let mut pos: BTreeMap<&String, (usize, usize)> = BTreeMap::new();
    let mut sizes: Vec<&J> = vec![];
    for k in &both {
        if !sizes.contains(&&a[*k].size) {
            sizes.push(&a[*k].size);
        }
    }
    for sz in sizes {
        let mut ka: Vec<&String> = both.iter().copied().filter(|k| a[*k].size == *sz).collect();
        ka.sort_by_key(|k| a[*k].vis);
        let mut kb: Vec<&String> = both.iter().copied().filter(|k| b[*k].size == *sz && a[*k].size == *sz).collect();
        kb.sort_by_key(|k| b[*k].vis);
        for (n, k) in kb.iter().enumerate() {
            let ia = ka.iter().position(|x| x == k).unwrap();
            if ia != n && !uses.contains_key(k) {
                pos.insert(k, (ia, n));
            }
        }
    }
    let ks: HashSet<&String> = both.iter().copied().collect();
    let conf = |t: &IndexMap<String, SlotEl>| -> BTreeSet<(String, String)> {
        let mut o = BTreeSet::new();
        for x in &ks {
            for y in &t[*x].lod {
                if ks.contains(y) && *x != y {
                    let (p, q) = if *x < y { ((*x).clone(), y.clone()) } else { (y.clone(), (*x).clone()) };
                    o.insert((p, q));
                }
            }
        }
        o
    };
    let (ca, cb) = (conf(&a), conf(&b));
    let mut out: Vec<String> = uses.iter().map(|(k, (x, y))| format!("uses:{}:{}>{}", k, x.py_str(), y.py_str())).collect();
    out.extend(pos.iter().map(|(k, (x, y))| format!("pos:{}:{}>{}", k, x, y)));
    out.extend(new.iter().map(|k| format!("new:{}", k)));
    out.extend(gone.iter().map(|k| format!("gone:{}", k)));
    out.extend(cb.difference(&ca).map(|(p, q)| format!("conf+:{},{}", p, q)));
    out.extend(ca.difference(&cb).map(|(p, q)| format!("conf-:{},{}", p, q)));
    out.extend(a.iter().filter_map(|(k, x)| b.get(k).filter(|y| x.ord != y.ord).map(|y| format!("ord:{}:{}>{}", k, x.ord, y.ord))));
    let offs: BTreeMap<&String, (&J, &J)> = both.iter().filter(|k| a[**k].off != b[**k].off).map(|k| (*k, (&a[*k].off, &b[*k].off))).collect();
    out.extend(offs.iter().map(|(k, (x, y))| format!("off:{}:{}>{}", k, x.py_str(), y.py_str())));
    let t = |s: &J| s.get("fn").and_then(|f| f.get("T")).cloned().unwrap_or(J::Null);
    let (ta, tb) = (t(sa), t(sb));
    if ta != tb {
        out.push(format!("T:{}>{}", ta.py_str(), tb.py_str()));
    }
    out
}

/// symkeys.trace(path, cl) (every function), the first named function --func matches, as the export reads it
fn keys_trace(tp: &symkeys::traced::P, path: &str, cl: &[String], func: &str) -> Result<symkeys::model::Func, String> {
    let t = symkeys::traced::trace(tp, path, cl, false, "", false, false, &[], None, None);
    let Some(k) = t.funcs.iter().position(|f| f.name.as_deref().is_some_and(|n| !n.is_empty() && c2core::func_match(func, n))) else {
        return Err(format!("no symkeys trace for {}", func));
    };
    let text = pyjson::dumps(&symkeys::traced::to_json(&t.funcs[k..k + 1]), None);
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    symkeys::model::load(&v).into_iter().next().ok_or_else(|| format!("no symkeys trace for {}", func))
}

/// effectmine.key_effects (realize.key_delta_f: allocation counts per class, named keys moved, pass-2 operand orders
/// flipped; then the wanted sites judged on the variant's own trace)
fn key_effects(p: &symkeys::engine::Params, fa: &symkeys::model::Func, fb: &symkeys::model::Func, sites: &[(symkeys::cmd::Site, i64)]) -> Vec<String> {
    use symkeys::cmd::{sort_sig, stable_names};
    let (ma, mb) = (symkeys::engine::Model::new(fa, p.clone()), symkeys::engine::Model::new(fb, p.clone()));
    let counts = |f: &symkeys::model::Func| -> HashMap<&'static str, i64> {
        let mut n = HashMap::new();
        for s in &f.syms {
            if f.optidx.is_none_or(|o| s.idx < o) {
                *n.entry(s.cls.name()).or_insert(0) += 1;
            }
        }
        n
    };
    let (ca, cb) = (counts(fa), counts(fb));
    let n = |m: &HashMap<&'static str, i64>, c: &str| m.get(c).copied().unwrap_or(0);
    let mut cd: Vec<(&str, i64)> = symkeys::model::CLASSES.iter().map(|c| c.name())
        .filter(|c| n(&cb, c) != n(&ca, c)).map(|c| (c, n(&cb, c) - n(&ca, c))).collect();
    cd.sort();
    let (na, nb) = (stable_names(&ma, false), stable_names(&mb, false));
    let mut ka: IndexMap<&String, i64> = IndexMap::new();
    for (i, s) in fa.syms.iter().enumerate() {
        if let Some(n) = na.get(&i) {
            ka.insert(n, s.key);
        }
    }
    let kb: HashMap<&String, i64> = fb.syms.iter().enumerate().filter_map(|(i, s)| nb.get(&i).map(|n| (n, s.key))).collect();
    let moved: Vec<(&String, i64, i64)> = ka.iter().filter_map(|(n, &x)| kb.get(n).filter(|&&y| y != x).map(|&y| (*n, x, y))).collect();
    let (sa, sb) = (sort_sig(&ma, &na, None, 2), sort_sig(&mb, &nb, None, 2));
    let two = |v: &[String]| -> Vec<String> { v.iter().take(2).cloned().collect() };
    let set = |v: Vec<String>| -> BTreeSet<String> { v.into_iter().collect() };
    let flips = sa.iter().filter(|(k, v)| sb.get(*k).is_some_and(|w| set(two(&v.ord)) == set(two(&w.ord)) && two(&v.ord) != two(&w.ord))).count();
    let mut eff: Vec<String> = cd.iter().map(|(c, n)| format!("keys:{}:{:+}", c, n)).collect();
    eff.extend(moved.iter().take(30).map(|(n, x, y)| format!("key:{}:{:+}", n.split('~').next().unwrap(), y - x)));
    if flips != 0 {
        eff.push(format!("flips:{}", flips));
    }
    for (st, pass) in sites {
        let hits = symkeys::cmd::site_events(&mb, st, *pass);
        let state = if hits.is_empty() { "absent" } else if hits.iter().all(|(_, ia, ib)| ia < ib) { "ok" } else { "no" };
        eff.push(format!("site:{}:{}", st.text, state));
    }
    eff
}

/// symkeys.parse_site (the --site syntax LINE:A>B; LINE an offset, LO-HI or *)
fn parse_site(t: &str) -> symkeys::cmd::Site {
    let Some(m) = rx!(r"^([^:]+):(.+?)>(.+)$").captures(t) else {
        raise("SystemExit", format!("bad --site {} (LINE:A>B, e.g. '12:_vs>_p0' or '*:g_scene>t64')", il2c::py_repr(t)))
    };
    let ln = &m[1];
    let pi = |x: &str| il2c::argp::py_int(x, false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", il2c::py_repr(x))));
    let (lo, hi) = if ln == "*" { (0, 1 << 30) } else { (pi(ln.split('-').next().unwrap()), pi(ln.split('-').last().unwrap())) };
    symkeys::cmd::Site { text: t.to_string(), lo, hi, a: m[2].trim().to_string(), b: m[3].trim().to_string() }
}

/// effectmine.load_report: loadcse's report from a child process (`_loads`, C2TRACE_ILPAS=1 changes every trace
/// of the process that sets it)
fn load_report(path: &str, func: &str, cl: &[String], keep: &str) -> Result<J, String> {
    let _ = std::fs::create_dir_all(keep);
    let out = Path::new(keep).join("loads.json");
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let p = std::process::Command::new(exe).arg("effectmine").arg("_loads").args([path, func, &ps(&out), keep, "--"]).args(cl)
        .env("C2TRACE_ILPAS", "1").stdin(std::process::Stdio::null()).output().map_err(|e| e.to_string())?;
    if !p.status.success() || !out.exists() {
        let t = (String::from_utf8_lossy(&p.stdout).to_string() + &String::from_utf8_lossy(&p.stderr)).replace("\r\n", "\n");
        return Err(format!("loadcse failed: {}", suf(&t, 200)));
    }
    pyjson::parse(&std::fs::read_to_string(&out).map_err(|e| e.to_string())?).map_err(|e| format!("{:?}", e))
}

/// effectmine._loads_child: loadcse.run + analyse (crates/loadcse, its --json report), written as {locs, rmw}
fn loads_child(argv: &[String], cl: &[String]) -> i32 {
    if argv.len() < 4 {
        raise("ValueError", format!("not enough values to unpack (expected 4, got {})", argv.len()));
    }
    let (path, func, out, keep) = (&argv[0], &argv[1], &argv[2], &argv[3]);
    let rep = Path::new(keep).join("loadcse_report.json");
    let mut args: Vec<String> = vec![path.clone(), "--func".into(), func.clone(), "--keep".into(), keep.clone(), "--json".into(), ps(&rep), "--".into()];
    args.extend(cl.iter().cloned());
    let rc = loadcse::run(args);
    let Some(v) = std::fs::read_to_string(&rep).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else {
        return if rc != 0 { rc } else { 1 };
    };
    let to_j = |x: &serde_json::Value| x.as_u64().map_or(J::Null, |n| J::Int(n as i64));
    let mut locs: IndexMap<String, J> = IndexMap::new();
    for e in v["locations"].as_array().cloned().unwrap_or_default() {
        locs.insert(e["location"].as_str().unwrap_or("").to_string(), J::List(vec![to_j(&e["at_color"]), to_j(&e["final"])]));
    }
    let mut rmw: IndexMap<String, J> = IndexMap::new();
    for r in v["rmw"].as_array().cloned().unwrap_or_default() {
        let st = r["status"].as_str().unwrap_or("").split(" (").next().unwrap().to_string();
        rmw.entry(r["location"].as_str().unwrap_or("").to_string()).or_insert(J::List(vec![])).list_mut().push(J::Str(st));
    }
    let j = jobj! {"locs" => J::Obj(locs), "rmw" => J::Obj(rmw)};
    if let Err(e) = std::fs::write(out, pyjson::dumps(&j, None)) {
        eprintln!("{}: {}", out, e);
        return 1;
    }
    0
}

/// effectmine.load_effects
fn load_effects(a: &J, b: &J) -> Vec<String> {
    let mut eff = vec![];
    let m = |x: &J, k: &str| -> IndexMap<String, J> { match x.get(k) { Some(J::Obj(o)) => o.clone(), _ => IndexMap::new() } };
    let (la, lb) = (m(a, "locs"), m(b, "locs"));
    let ks: BTreeSet<&String> = la.keys().chain(lb.keys()).collect();
    let fin = |x: Option<&J>| x.filter(|v| v.truthy()).map_or("-".into(), |v| v.list().get(1).map_or("None".into(), |y| y.py_str()));
    for k in ks {
        let (x, y) = (la.get(k), lb.get(k));
        if x != y {
            eff.push(format!("load:{}:{}>{}", k, fin(x), fin(y)));
        }
    }
    let (ra, rb) = (m(a, "rmw"), m(b, "rmw"));
    let ks: BTreeSet<&String> = ra.keys().chain(rb.keys()).collect();
    let jn = |x: Option<&J>| match x.filter(|v| v.truthy()) {
        Some(v) => v.list().iter().map(|s| s.py_str()).collect::<Vec<_>>().join("/"),
        None => "-".into(),
    };
    for k in ks {
        let (x, y) = (ra.get(k), rb.get(k));
        if x != y {
            eff.push(format!("rmw:{}:{}>{}", k, jn(x), jn(y)));
        }
    }
    eff
}

// ------------------------------------------------------------------------------------------------- gzip (stored)

fn crc32(d: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// gzip.open(p, "wt").write(text): a gzip member of stored deflate blocks (the same text when read back; the
/// bytes are not Python's compressed ones)
fn write_gz(p: &Path, text: &str) -> std::io::Result<()> {
    let d = text.as_bytes();
    let mut o: Vec<u8> = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let chunks: Vec<&[u8]> = if d.is_empty() { vec![&d[..]] } else { d.chunks(65535).collect() };
    for (i, c) in chunks.iter().enumerate() {
        o.push((i + 1 == chunks.len()) as u8);
        let n = c.len() as u16;
        o.extend(n.to_le_bytes());
        o.extend((!n).to_le_bytes());
        o.extend_from_slice(c);
    }
    o.extend(crc32(d).to_le_bytes());
    o.extend((d.len() as u32).to_le_bytes());
    std::fs::write(p, o)
}

fn strftime_run() -> String {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct St([u16; 8]);
        extern "system" {
            fn GetLocalTime(st: *mut St);
        }
        let mut st = St([0; 8]);
        unsafe { GetLocalTime(&mut st) };
        let t = st.0;
        format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t[0], t[1], t[3], t[4], t[5], t[6])
    }
    #[cfg(not(windows))]
    {
        let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        format!("{}", s)
    }
}

/// f() with this process's stdout sent to NUL (realize._Mute's `on`; agent S). Rust's Windows stdout looks the
/// handle up on every write, so swapping the standard handle is enough; flushed on both sides.
/// ponytail: process-wide, not per thread (Python's is per thread); fine while variants are measured one at a time
fn muted<R>(f: impl FnOnce() -> R) -> R {
    use std::io::Write;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        extern "system" {
            fn GetStdHandle(n: u32) -> *mut std::ffi::c_void;
            fn SetStdHandle(n: u32, h: *mut std::ffi::c_void) -> i32;
        }
        const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
        let Ok(nul) = std::fs::OpenOptions::new().write(true).open("NUL") else { return f() };
        let _ = std::io::stdout().flush();
        let old = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        unsafe { SetStdHandle(STD_OUTPUT_HANDLE, nul.as_raw_handle() as *mut _) };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = std::io::stdout().flush();
        unsafe { SetStdHandle(STD_OUTPUT_HANDLE, old) };
        drop(nul);
        match r {
            Ok(x) => x,
            Err(p) => std::panic::resume_unwind(p),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = std::io::stdout().flush();
        f()
    }
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

// ------------------------------------------------------------------------------------------------- variants, refs, miner

#[derive(Clone)]
struct V {
    id: J,
    cls: String,
    fam: String,
    desc: String,
    edits: Vec<Ed>,
    tail: String,
    meta: J,
    helpers: Vec<String>,
    ctx: J,
    base_edits: J,
    base_tail: J,
}

fn v_of(c: Cand) -> V {
    V { id: J::Null, cls: c.cls, fam: c.fam, desc: c.desc, edits: c.edits, tail: c.tail,
        meta: J::Obj(c.meta.into_iter().map(|(k, v)| (k.to_string(), v)).collect()), helpers: vec![], ctx: J::Null,
        base_edits: J::Null, base_tail: J::Null }
}

fn line_of(v: &V) -> Option<i64> {
    g(&v.ctx, "line").and_then(|x| x.as_i64())
}

fn apply_edits(text: &str, edits: &[Ed], tail: &str) -> String {
    let mut e = edits.to_vec();
    e.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
    let mut t: Vec<u8> = text.as_bytes().to_vec();
    for (s, z, r) in e {
        let n = t.len();
        let (s, z) = (s.min(n), z.min(n).max(s.min(n)));
        let mut nt = t[..s].to_vec();
        nt.extend_from_slice(r.as_bytes());
        nt.extend_from_slice(&t[z..]);
        t = nt;
    }
    String::from_utf8_lossy(&t).to_string() + tail
}

struct Ref {
    tag: String,
    path: String,
    dir: String,
    fx: X64Fn,
    sig: String,
    feat: Mutex<HashMap<String, Result<Arc<Feat>, String>>>,
    alias: bool,
}

#[derive(Clone)]
struct A {
    src: String,
    func: String,
    asm_vs: Option<String>,
    want: Vec<String>,
    max_compiles: i64,
    features: String,
    focus: Option<String>,
    classes: Option<String>,
    skip: Option<String>,
    eager: bool,
    eager_feats: String,
    pairs: i64,
    depth: i64,
    depth_beam: i64,
    depth_compiles: i64,
    jobs: i64,
    keep_variants: i64,
    list: bool,
    fresh: bool,
}

struct Miner {
    a: A,
    cl: Vec<String>,
    text: String,
    have: HashSet<String>,
    build: String,
    sha: String,
    run: String,
    out: String,
    snap: trace::incsnap::Snapshot,
    orig: Option<c2core::listing::Instrs>,
    feats: Vec<String>,
    compiles: AtomicI64,
    per_feat: Mutex<BTreeMap<String, i64>>,
    funcpat: String,
    func: String,
    fkey: String,
    base: Option<Arc<Ref>>,
    base_bdo: Option<i64>,
    base_osc: Osc,
    ctl: Mutex<HashMap<String, Result<Arc<Ref>, String>>>,
    want_feats: HashSet<String>,
    eager_feats: HashSet<String>,
    pair_limit: Mutex<Option<i64>>,
    srcabs: String,
    /// agent S: symkeys' trace parameters, the site[@P]: wants (SITE_WANTS), the original's slots (orig_slot)
    tp: symkeys::traced::P,
    kp: symkeys::engine::Params,
    sites: Vec<(symkeys::cmd::Site, i64)>,
    orig_slot: Mutex<Option<Vec<(i64, String, String)>>>,
}

static SNAP_DEST: Mutex<Option<String>> = Mutex::new(None);

fn err_text(e: &PyErr) -> String {
    e.msg.clone()
}

impl Miner {
    fn new(a: A, cl: Vec<String>, b: &c2core::Build) -> Miner {
        let raw = il2c::read_text(&a.src).unwrap_or_else(|_| raise("FileNotFoundError", format!("[Errno 2] No such file or directory: {}", il2c::py_repr(&a.src))));
        let srcabs = ps(&std::path::absolute(&a.src).unwrap_or_else(|_| PathBuf::from(&a.src)));
        let hdr = Path::new(&srcabs).parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let text = rx!(r#"#include "([^"/][^"]*)""#).replace_all(&raw, |m: &regex::Captures| {
            let p = hdr.join(&m[1]);
            if p.exists() { format!("#include \"{}\"", p.to_string_lossy()) } else { m[0].to_string() }
        }).to_string();
        let have = gen::defined_helpers(&text);
        let build = if b.table.is_some() { b.name.clone() } else { "14.00".into() };
        let sha = c2core::hash::sha1_hex(text.as_bytes())[..16].to_string();
        let flags = cl.join(" ");
        let stem = Path::new(&a.src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let run = format!("{}-{}", strftime_run(), &sha[..6]);
        let out = dbdir().join("runs").join(format!("{}-{}{}", stem, &md5(&srcabs)[..6], if build != "14.00" { format!("@{}", build) } else { String::new() }))
            .join(format!("{}-{}", run, std::process::id()));
        std::fs::create_dir_all(&out).unwrap_or_else(|e| raise("OSError", e.to_string()));
        let snap = trace::incsnap::Snapshot::new(&a.src, &cl, &trace::incsnap::new_dest("effectmine_inc_"), Some(text.clone()));
        *SNAP_DEST.lock().unwrap() = Some(snap.dest.clone());
        let cl2 = snap.cl.clone();
        let texts = dbdir().join("texts");
        let _ = std::fs::create_dir_all(&texts);
        let tp = texts.join(format!("{}.cpp.gz", sha));
        if !tp.exists() {
            write_gz(&tp, &text).unwrap_or_else(|e| raise("OSError", e.to_string()));
        }
        let orig = a.asm_vs.as_ref().map(|p| c2core::listing::orig_instrs(Path::new(p), true).unwrap_or_else(|e| c2core::die(&e)));
        let feats: Vec<String> = a.features.split(',').filter(|f| !f.is_empty()).map(String::from).collect();
        let funcpat = func_decl(&a.func);
        let mut m = Miner { a, cl: cl2, text, have, build, sha, run, out: ps(&out), snap, orig, feats, compiles: AtomicI64::new(0),
                            per_feat: Mutex::new(BTreeMap::new()), funcpat, func: String::new(), fkey: String::new(), base: None,
                            base_bdo: None, base_osc: None, ctl: Mutex::new(HashMap::new()), want_feats: HashSet::new(),
                            eager_feats: HashSet::new(), pair_limit: Mutex::new(None), srcabs, tp: symkeys::traced::P::new(b),
                            kp: symkeys::engine::Params::from_build(b), sites: vec![], orig_slot: Mutex::new(None) };
        let base = m.new_ref("base", &m.text.clone()).unwrap_or_else(|e| raise(e.kind, e.msg));
        m.func = base.fx.name.clone();
        m.fkey = format!("{}|{}|{}|{}", m.func, m.sha, m.build, flags);
        m.base_bdo = m.bdo(&base.fx);
        m.base_osc = m.base_bdo.map(|b| (b, m.rdo(&base.fx)));
        m.base = Some(Arc::new(base));
        m
    }

    fn base(&self) -> &Arc<Ref> {
        self.base.as_ref().unwrap()
    }

    fn src_text(&self, t: &str) -> String {
        self.snap.text(t)
    }

    fn spend(&self) {
        self.compiles.fetch_add(1, Ordering::SeqCst);
    }

    fn ncomp(&self) -> i64 {
        self.compiles.load(Ordering::SeqCst)
    }

    fn left(&self) -> i64 {
        self.pair_limit.lock().unwrap().unwrap_or(self.a.max_compiles) - self.ncomp()
    }

    fn new_ref(&self, tag: &str, text: &str) -> Result<Ref, PyErr> {
        let dir = Path::new(&self.out).join(tag);
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("{}.cpp", tag));
        std::fs::write(&path, self.src_text(text)).unwrap_or_else(|e| raise("OSError", e.to_string()));
        let fx = self.trace_regs(&ps(&path), &ps(&dir))?;
        let sig = ilsig_x64(&fx);
        Ok(Ref { tag: tag.into(), path: ps(&path), dir: ps(&dir), fx, sig, feat: Mutex::new(HashMap::new()), alias: false })
    }

    fn trace_regs(&self, path: &str, d: &str) -> Result<X64Fn, PyErr> {
        self.spend();
        let func = if self.func.is_empty() { self.funcpat.clone() } else { self.func.clone() };
        // cl's error text of a variant that does not compile is not printed (Python's realize._Mute; the base's is)
        let r = if self.func.is_empty() { catch(|| NRun::new(path, &func, &self.cl, d)) } else { muted(|| catch(|| NRun::new(path, &func, &self.cl, d))) };
        match r {
            Ok(Ok(r)) => catch(|| X64Fn::new(r)),
            Ok(Err(e)) => Err(PyErr { kind: "RuntimeError", msg: e }),
            Err(e) => Err(e),
        }
    }

    fn trace_feat(&self, feat: &str, path: &str, d: &str) -> Result<Feat, String> {
        self.spend();
        *self.per_feat.lock().unwrap().entry(feat.to_string()).or_default() += 1;
        let sub = |n: &str| ps(&Path::new(d).join(n));
        let r = catch(|| match feat {
            "frontend" => fe_collect(path, &self.func, &self.cl, &sub("frontend")).map(Feat::Fe),
            "slots" => slot_snap(path, &self.func, &self.cl, &sub("slots")).map(Feat::Slots),
            "keys" => keys_trace(&self.tp, path, &self.cl, &self.func).map(Feat::Keys),
            "loads" => load_report(path, &self.func, &self.cl, &sub("loads")).map(Feat::Loads),
            f => raise("ValueError", f.to_string()),
        });
        match r {
            Ok(r) => r,
            Err(e) => Err(err_text(&e)),
        }
    }

    /// Miner.slot_agree: (elements at the original's offset, elements seen in both) of a slots snapshot
    fn slot_agree(&self, s: &J) -> Option<J> {
        let asm_vs = self.a.asm_vs.as_ref()?;
        self.orig.as_ref()?;
        let mut os_ = self.orig_slot.lock().unwrap();
        if os_.is_none() {
            *os_ = Some(slots::framefields::read_orig(Path::new(asm_vs)).unwrap_or_else(|e| raise("OSError", e)));
        }
        let ins = os_.as_ref().unwrap();
        let asm = s.get("_asm").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if asm.is_empty() || !Path::new(&asm).exists() {
            return None;
        }
        let r = catch(|| -> Option<(i64, usize)> {
            let v: serde_json::Value = serde_json::from_str(&pyjson::dumps(s, None)).ok()?;
            let order: Vec<i64> = s_elems(s).into_iter().map(|x| x.0).collect();
            let snap = slots::model::Snap::from_value_ordered(&v, Some(order));
            let (om, _) = slots::framefields::orig_map64(&snap, Path::new(&asm), ins).ok()?;
            let mut offs: HashMap<i64, J> = HashMap::new();
            for c in s.get("obs").and_then(|o| o.get("cols")).map(|c| c.list().clone()).unwrap_or_default() {
                for m in c.get("members").map(|x| x.list().clone()).unwrap_or_default() {
                    if let Some(i) = m.list().first().and_then(|x| x.as_i64()) {
                        offs.insert(i, m.list().get(1).cloned().unwrap_or(J::Null));
                    }
                }
            }
            Some((om.iter().filter(|(i, (o, _, _))| offs.get(i).and_then(|x| x.as_i64()) == Some(*o)).count() as i64, om.len()))
        });
        r.ok().flatten().map(|(a, n)| J::List(vec![J::Int(a), J::Int(n as i64)]))
    }

    /// Ref.get
    fn get(&self, r: &Ref, feat: &str) -> Result<Arc<Feat>, String> {
        let r = if r.alias { &**self.base() } else { r };
        let res = {
            let mut fm = r.feat.lock().unwrap();
            if !fm.contains_key(feat) {
                let v = self.trace_feat(feat, &r.path, &r.dir).map(Arc::new);
                fm.insert(feat.to_string(), v);
            }
            fm[feat].clone()
        };
        res.map_err(|e| format!("reference {} has no {} trace: {}", r.tag, feat, pre(&e, 200)))
    }

    fn bdo(&self, f: &X64Fn) -> Option<i64> {
        self.orig.as_ref().map(|o| c2core::tsweep::bdiff(&f.run.instrs, o, true))
    }

    fn rdo(&self, f: &X64Fn) -> Option<i64> {
        self.orig.as_ref().map(|o| c2core::tsweep::rdiff(&f.run.instrs, o, true))
    }

    fn text_of(&self, v: &V) -> String {
        let t = if !matches!(v.base_edits, J::Null) {
            apply_edits(&self.text, &edits_of(Some(&v.base_edits)), &v.base_tail.as_str().map(String::from).unwrap_or_default())
        } else {
            self.text.clone()
        };
        let t = apply_edits(&t, &v.edits, &v.tail);
        gen::prelude(&v.helpers, &self.have) + &t
    }

    /// The reference for a variant that needs the helper set hs: (ref, key)
    fn control(&self, hs: &[String]) -> Result<Arc<Ref>, String> {
        let mut ks: Vec<&String> = hs.iter().filter(|h| !self.have.contains(*h)).collect();
        ks.sort();
        let key = ks.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",");
        if key.is_empty() {
            return Ok(self.base().clone());
        }
        let mut ctl = self.ctl.lock().unwrap();
        if !ctl.contains_key(&key) {
            let tag = format!("ctl_{}", &md5(&key)[..6]);
            let hk: Vec<String> = key.split(',').map(String::from).collect();
            let r = catch(|| -> Result<Arc<Ref>, String> {
                let mut r = self.new_ref(&tag, &(gen::prelude(&hk, &self.have) + &self.text)).map_err(|e| err_text(&e))?;
                if r.sig == self.base().sig && adiff(&r.fx.code, &self.base().fx.code) == 0 {
                    r.alias = true;
                }
                let r = Arc::new(r);
                let mut sk = hk.clone();
                sk.sort();
                let v = V { id: J::Str("ctl".into()), cls: "decl.helpers".into(), fam: "decl".into(), desc: format!("helpers {} alone", key),
                            edits: vec![], tail: String::new(), meta: jobj! {"n" => J::Int(hk.len() as i64)}, helpers: sk, ctx: J::Null,
                            base_edits: J::Null, base_tail: J::Null };
                let mut rec = self.record(&v, Some(&r.fx), Some(self.base()), J::Null, jobj! {"where" => J::Str("unit".into()), "line" => J::Null});
                self.measure_more(&mut rec, &r.path, &r.dir, self.base(), &v);
                self.write(&mut rec);
                Ok(r)
            });
            let r = match r {
                Ok(x) => x,
                Err(e) => Err(err_text(&e)),
            };
            ctl.insert(key.clone(), r);
        }
        ctl[&key].clone().map_err(|e| format!("helper control {} failed: {}", key, pre(&e, 200)))
    }

    fn record(&self, v: &V, fx: Option<&X64Fn>, rf: Option<&Arc<Ref>>, err: J, ctx: J) -> J {
        let mut hs = v.helpers.clone();
        hs.sort();
        let mut rec = jobj! {"run" => J::Str(self.run.clone()), "ts" => J::Int(now() as i64), "build" => J::Str(self.build.clone()),
            "func" => J::Str(self.func.clone()), "fkey" => J::Str(self.fkey.clone()), "sha" => J::Str(self.sha.clone()),
            "src" => J::Str(self.srcabs.clone()), "cls" => J::Str(v.cls.clone()), "fam" => J::Str(v.fam.clone()), "desc" => J::Str(v.desc.clone()),
            "meta" => v.meta.clone(), "ctx" => ctx, "edits" => edits_j(&v.edits), "tail" => J::Str(v.tail.clone()), "helpers" => jstrs(&hs),
            "base_edits" => v.base_edits.clone(), "base_tail" => v.base_tail.clone(),
            "vs" => rf.map_or(J::Null, |r| J::Str(r.tag.clone())), "ok" => J::Bool(fx.is_some()), "err" => err, "eff" => J::obj(), "code" => J::obj()};
        let (Some(fx), Some(rf)) = (fx, rf) else { return rec };
        let (eff, mut code) = regs_effects_x64(&rf.fx, fx);
        code.set("bdo", self.bdo(fx).map_or(J::Null, J::Int));
        code.set("rdo", self.rdo(fx).map_or(J::Null, J::Int));
        rec.set("code", code);
        rec.get_mut("eff").unwrap().set("R", jstrs(&eff));
        rec.set("sig_same", J::Bool(ilsig_x64(fx) == rf.sig));
        rec
    }

    fn measure_more(&self, rec: &mut J, path: &str, d: &str, rf: &Arc<Ref>, v: &V) {
        let code = code_of(rec);
        let changed = !(tr(rec, "sig_same") && is0(g(&code, "ident")) && !tr(&code, "bytes") && !g(rec, "eff").and_then(|e| e.get("R")).is_some_and(|x| x.truthy()));
        rec.set("traced", jstrs(&["regs".to_string()]));
        let is_ctl = v.id == J::Str("ctl".into());
        for feat in &self.feats {
            if feat == "regs" {
                continue;
            }
            if !(changed || self.a.eager || self.want_feats.contains(feat) || self.eager_feats.contains(feat)) {
                continue;
            }
            if self.left() <= 0 && !is_ctl {
                if !rec.has("skipped") {
                    rec.set("skipped", J::List(vec![]));
                }
                rec.get_mut("skipped").unwrap().list_mut().push(J::Str(feat.clone()));
                continue;
            }
            if matches!(self.base().feat.lock().unwrap().get(feat), Some(Err(_))) {
                continue;
            }
            let r = self.get(rf, feat).and_then(|bf| self.trace_feat(feat, path, d).map(|vf| (bf, vf)));
            let (bf, vf) = match r {
                Ok(x) => x,
                Err(e) => {
                    if !rec.has("ferr") {
                        rec.set("ferr", J::obj());
                    }
                    rec.get_mut("ferr").unwrap().set(feat, J::Str(pre(&e, 200)));
                    continue;
                }
            };
            rec.get_mut("traced").unwrap().list_mut().push(J::Str(feat.clone()));
            let m = model_of(feat).unwrap();
            let r = exc(|| {
                let (eff, ag) = match (&*bf, &vf) {
                    (Feat::Fe(a), Feat::Fe(b)) => (fe_effects(a, b), None),
                    (Feat::Slots(a), Feat::Slots(b)) => {
                        let e = slot_effects(a, b);
                        rec.get_mut("eff").unwrap().set(m, jstrs(&e));
                        (e, Some(self.slot_agree(b)))
                    }
                    (Feat::Keys(a), Feat::Keys(b)) => (key_effects(&self.kp, a, b, &self.sites), None),
                    (Feat::Loads(a), Feat::Loads(b)) => (load_effects(a, b), None),
                    _ => raise("TypeError", "feature mismatch"),
                };
                rec.get_mut("eff").unwrap().set(m, jstrs(&eff));
                if let Some(Some(ag)) = ag {
                    rec.get_mut("code").unwrap().set("slot_agree", ag);
                }
            });
            if let Err(e) = r {
                if !rec.has("ferr") {
                    rec.set("ferr", J::obj());
                }
                rec.get_mut("ferr").unwrap().set(feat, J::Str(format!("compare: {}", pre(&e.msg, 200))));
            }
        }
    }

    fn write(&self, rec: &mut J) {
        let t = if tr(rec, "ok") { rec_types(rec, self.base_osc) } else { vec![] };
        rec.set("types", jstrs(&t));
        rec.set("null", J::Bool(is_null(rec)));
        static LK: Mutex<()> = Mutex::new(());
        let _l = LK.lock().unwrap();
        use std::io::Write;
        let line = pyjson::dumps(&sorted_keys(rec), None) + "\n";
        let p = db_path();
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap_or_else(|e| raise("OSError", e.to_string()));
        f.write_all(line.as_bytes()).unwrap_or_else(|e| raise("OSError", e.to_string()));
    }

    fn measure(&self, v: &V) -> J {
        let tag = match &v.id { J::Int(i) => format!("v{:04}", i), x => x.py_str() };
        let d = Path::new(&self.out).join(&tag);
        let _ = std::fs::create_dir_all(&d);
        let p = d.join(format!("{}.cpp", tag));
        let ctx = v.ctx.clone();
        let rf = match self.control(&v.helpers) {
            Ok(r) => r,
            Err(e) => {
                let mut rec = self.record(v, None, None, J::Str(format!("control: {}", pre(&e, 200))), ctx);
                self.write(&mut rec);
                return rec;
            }
        };
        std::fs::write(&p, self.src_text(&self.text_of(v))).unwrap_or_else(|e| raise("OSError", e.to_string()));
        let (fx, err) = match self.trace_regs(&ps(&p), &ps(&d)) {
            Ok(f) => (Some(f), J::Null),
            Err(e) => (None, J::Str(suf(&err_text(&e), 240))),
        };
        let mut rec = self.record(v, fx.as_ref(), Some(&rf), err, ctx);
        if fx.is_some() {
            self.measure_more(&mut rec, &ps(&p), &ps(&d), &rf, v);
        }
        rec.set("dir", J::Str(ps(&d)));
        rec.set("id", v.id.clone());
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let q = e.path();
                let f = e.file_name().to_string_lossy().to_string();
                if q.is_dir() {
                    let _ = std::fs::remove_dir_all(&q);
                } else if !f.ends_with(".cpp") && !f.ends_with(".asm") {
                    let _ = std::fs::remove_file(&q);
                }
            }
        }
        rec
    }
}

/// ThreadPoolExecutor(jobs).map(f, items), one at a time: a traced x64 run (ncolsim's Rec) is not shared between
/// threads, so --jobs N runs as --jobs 1 does (same records, in item order; slower)
/// ponytail: sequential on purpose (agent S): Python's --jobs N appends records in completion order and overshoots the
/// compile budget by up to N-1 variants, so no parallel order is "identical"; muted() is process-wide too. Parallel
/// when speed matters: workers over NRun + per-thread stdout muting, results re-sorted by item index.
fn pool<T>(jobs: i64, items: &[T], f: &dyn Fn(&T)) {
    if jobs <= 0 {
        raise("ValueError", "max_workers must be greater than 0");
    }
    items.iter().for_each(f);
}

// ------------------------------------------------------------------------------------------------- wanted effects

#[derive(Clone, Default)]
struct W {
    m: &'static str,
    kind: String,
    x: Option<String>,
    y: Option<String>,
    blk: Option<String>,
    n: Option<i64>,
    reg: Option<String>,
    cls: Option<String>,
    text: String,
    feat: Option<&'static str>,
    ty: String,
    /// site[@P]:LINE:A>B: the site's text (LINE:A>B) and pass
    site: Option<String>,
    pass: i64,
}

fn fm<'a>(p: &Regex, s: &'a str) -> Option<regex::Captures<'a>> {
    p.captures(s).filter(|c| c.get(0).unwrap().len() == s.len())
}

fn parse_want(s0: &str) -> W {
    let s = s0.trim();
    let w = |m: &'static str, kind: &str, feat: Option<&'static str>| W { m, kind: kind.into(), text: s.into(), feat, ..Default::default() };
    if s == "bdiff" || s == "smaller" {
        return w("C", "bdiff", None);
    }
    let c = fm(rx!(r"^([+-])app:(.+?):(\d+)(?::(\d+))?$"), s).or_else(|| fm(rx!(r"^(ref|unref):(.+?):(\d+)(?::[+-]?(\d+))?$"), s));
    if let Some(m) = c {
        let sg = if matches!(&m[1], "+" | "ref") { "+" } else { "-" };
        return W { x: Some(m[2].into()), blk: Some(m[3].into()), n: Some(m.get(4).map_or(0, |x| x.as_str().parse().unwrap_or(0))), ..w("R", &format!("app{}", sg), Some("regs")) };
    }
    if let Some(m) = fm(rx!(r"^live:(\d+):([+-]\d+)$"), s) {
        return W { blk: Some(m[1].into()), n: Some(m[2].parse().unwrap()), ..w("R", "live", Some("regs")) };
    }
    if fm(rx!(r"^(?:(ins|drop):\d+(?::\d+)?|sched:.+|pref:.+)$"), s).is_some() {
        raise("SystemExit", format!("effectmine on x64: {} is an x86 model's answer (scratch picks, c2sched, Color's \
                                     preferences); NColor's are +app:V:B[:N] -app:V:B[:N] live:B:+K before:A:B reg:V=REG", il2c::py_repr(s)));
    }
    if let Some(m) = fm(rx!(r"^uses:(.+?)=(\d+)\^?$"), s) {
        return W { x: Some(m[1].into()), n: Some(m[2].parse().unwrap()), ..w("L", "uses", Some("slots")) };
    }
    if let Some(m) = fm(rx!(r"^pos:(.+?)=(\d+)$"), s) {
        return W { x: Some(m[1].into()), n: Some(m[2].parse().unwrap()), ..w("L", "pos", Some("slots")) };
    }
    if let Some(m) = fm(rx!(r"^conf([+-]):(.+?),(.+)$"), s) {
        return W { x: Some(m[2].into()), y: Some(m[3].into()), ..w("L", &format!("conf{}", &m[1]), Some("slots")) };
    }
    if let Some(m) = fm(rx!(r"^reg:(.+?)=(\w+)$"), s) {
        return W { x: Some(m[1].into()), reg: Some(m[2].into()), ..w("R", "reg", Some("regs")) };
    }
    if let Some(m) = fm(rx!(r"^(?:before:(.+?):(.+)|tie:(.+?)>(.+)|after:(.+?):(.+))$"), s) {
        let gg = |i: usize| m.get(i).map(|x| x.as_str().to_string());
        let (a, b) = if gg(1).is_some_and(|x| !x.is_empty()) { (gg(1), gg(2)) } else if gg(3).is_some_and(|x| !x.is_empty()) { (gg(3), gg(4)) } else { (gg(6), gg(5)) };
        return W { x: a, y: b, ..w("R", "order", Some("regs")) };
    }
    if let Some(m) = fm(rx!(r"^(ref|unref|extend|drop|var):(.+?):(\w+)(?::[+-]?\d+)?$"), s) {
        return W { x: Some(m[2].into()), blk: Some(m[3].into()), ..w("R", &m[1], Some("regs")) };
    }
    if let Some(m) = fm(rx!(r"^P:(\w+):([+-]\d+)$"), s) {
        return W { blk: Some(m[1].into()), n: Some(m[2].parse().unwrap()), ..w("R", "P", Some("regs")) };
    }
    if let Some(m) = fm(rx!(r"^(add|sub):(frame|tmp|glob|other|hash)@(.+?)(?::(\d+))?$"), s) {
        let n = m.get(4).map_or(1, |x| x.as_str().parse().unwrap_or(1)) * if &m[1] == "add" { 1 } else { -1 };
        return W { cls: Some(m[2].into()), x: Some(m[3].into()), n: Some(n), ..w("K", "key", Some("keys")) };
    }
    if let Some(m) = fm(rx!(r"^keys:(\w+):([+-]\d+)$"), s) {
        return W { cls: Some(m[1].into()), n: Some(m[2].parse().unwrap()), ..w("K", "count", Some("keys")) };
    }
    if let Some(m) = fm(rx!(r"^site(?:@(\d))?:(.+>.+)$"), s) {
        let st = parse_site(&m[2]);
        return W { site: Some(st.text), pass: m.get(1).map_or(2, |x| x.as_str().parse().unwrap()), ..w("K", "site", Some("keys")) };
    }
    if let Some(m) = fm(rx!(r"^(fe|fi):(.+):([+-]\d+)$"), s) {
        return W { x: Some(m[2].into()), n: Some(m[3].parse().unwrap()), ..w("F", &m[1], Some("frontend")) };
    }
    if let Some(m) = fm(rx!(r"^load:(.+):(\d+)$"), s) {
        return W { x: Some(m[1].into()), n: Some(m[2].parse().unwrap_or(0)), ..w("M", "load", Some("loads")) };
    }
    if let Some(m) = fm(rx!(r"^([\w$@?#]+)>([\w$@?#]+)$"), s) {
        return W { x: Some(m[1].into()), y: Some(m[2].into()), ..w("R", "order", Some("regs")) };
    }
    raise("SystemExit", format!("cannot read the wanted effect {} (see --help: EFFECT)", il2c::py_repr(s)))
}

fn want_type(w: &W, m: &Miner) -> String {
    let k = w.kind.as_str();
    let pm = |b: bool| if b { "+" } else { "-" };
    match w.m {
        "C" => "C.bdiff-".into(),
        "L" if k == "uses" => {
            let cur = exc(|| {
                let sb = m.get(m.base(), "slots").unwrap_or_else(|e| raise("RuntimeError", e));
                let tab = slot_table(slots_of(&sb));
                let x = slot_key_of(slots_of(&sb), w.x.as_deref().unwrap_or(""));
                tab.get(&x).unwrap_or_else(|| raise("KeyError", il2c::py_repr(&x))).uses.as_i64()
            }).ok().flatten();
            format!("L.uses{}", if cur.is_some_and(|c| w.n.unwrap_or(0) < c) { "-" } else { "+" })
        }
        "L" => format!("L.{}", if k == "pos" { "ord" } else { k }),
        "K" if k == "site" => "K.flips".into(),
        "R" if matches!(k, "app+" | "app-") => format!("R.{}", k),
        "R" if k == "live" => format!("R.live{}", pm(w.n.unwrap_or(0) > 0)),
        "R" => match k {
            "pref" => "R.pref+".into(), "reg" => "R.reg".into(), "order" => "R.before".into(), "ref" => "R.ref+".into(),
            "unref" => "R.unref".into(), "extend" => "R.extend".into(), "drop" => "R.drop".into(), "var" => "R.var".into(),
            "P" => format!("R.P{}", pm(w.n.unwrap_or(1) > 0)),
            _ => raise("KeyError", il2c::py_repr(k)),
        },
        "K" => format!("K.{}{}", w.cls.clone().unwrap_or_default(), pm(w.n.unwrap_or(0) > 0)),
        "Q" => "Q.flip".into(),
        "M" => "M.load".into(),
        "F" => format!("F.{}:{}{}", k, w.x.as_deref().unwrap_or("").split('(').next().unwrap(), pm(w.n.unwrap_or(0) > 0)),
        _ => "?".into(),
    }
}

fn strip_var(n: &str) -> String {
    rx!(r"\$\d*$").replace(n, "").trim_start_matches('_').to_string()
}

fn want_hit(w: &W, rec: &J, m: &Miner) -> (bool, String) {
    let k = w.kind.as_str();
    match w.m {
        "C" => (ocmp(&code_of(rec), m.base_osc) == Some(-1), String::new()),
        "R" => {
            let r = eff_of(rec, "R");
            let x = strip_var(w.x.as_deref().unwrap_or(""));
            let ex = regex::escape(&x);
            let blk = w.blk.clone().unwrap_or_default();
            let hit: Vec<String> = match k {
                "pref" => { let p = re(&format!(r"^pref:{}:{}:\+", ex, w.reg.as_deref().unwrap_or(""))); r.into_iter().filter(|s| p.is_match(s)).collect() }
                "reg" => { let p = re(&format!(r"^reg:{}:.*>(.*/)?{}(/|$)", ex, w.reg.as_deref().unwrap_or(""))); r.into_iter().filter(|s| p.is_match(s)).collect() }
                "order" => {
                    let y = strip_var(w.y.as_deref().unwrap_or(""));
                    let (a, b) = (format!("before:{}:{}", x, y), format!("tie:{}>{}", x, y));
                    r.into_iter().filter(|s| *s == a || *s == b).collect()
                }
                "P" => { let t = format!("P:{}:{:+}", blk, w.n.unwrap_or(0)); r.into_iter().filter(|s| *s == t).collect() }
                "app+" | "app-" => {
                    let p = re(&format!(r"^{}app:{}:{}:(\d+)$", regex::escape(&k[k.len() - 1..]), ex, blk));
                    let n = w.n.unwrap_or(0);
                    r.into_iter().filter(|s| p.captures(s).is_some_and(|c| n == 0 || c[1].parse::<i64>().ok() == Some(n))).collect()
                }
                "live" => { let t = format!("live:{}:{:+}", blk, w.n.unwrap_or(0)); r.into_iter().filter(|s| *s == t).collect() }
                "ref" => {
                    let p = re(&format!(r"^ref:{}:{}:\+", ex, blk));
                    let e = format!("extend:{}:{}", x, blk);
                    r.into_iter().filter(|s| p.is_match(s) || *s == e).collect()
                }
                _ => { let t = format!("{}:{}:{}", k, x, blk); r.into_iter().filter(|s| s.starts_with(&t)).collect() }
            };
            (!hit.is_empty(), hit.iter().take(2).cloned().collect::<Vec<_>>().join(" "))
        }
        "L" => {
            let ll = eff_of(rec, "L");
            let sb = m.get(m.base(), "slots");
            let key = |n: &str| match &sb {
                Ok(f) => exc(|| slot_key_of(slots_of(f), n)).unwrap_or_else(|_| n.to_string()),
                Err(_) => n.to_string(),
            };
            let xx = key(w.x.as_deref().unwrap_or(""));
            if k == "uses" || k == "pos" {
                let p = if k == "uses" { rx!(r"^uses:(.+):(\d+)>(\d+)$") } else { rx!(r"^ord:(.+):(\d+)>(\d+)$") };
                for s in ll {
                    if p.captures(&s).is_some_and(|c| c[1] == xx && c[3].parse::<i64>().ok() == w.n) {
                        return (true, s);
                    }
                }
                return (false, String::new());
            }
            let yy = key(w.y.as_deref().unwrap_or(""));
            let (p, q) = if xx <= yy { (&xx, &yy) } else { (&yy, &xx) };
            let pair = format!("{}:{},{}", k, p, q);
            if ll.contains(&pair) { (true, pair) } else { (false, String::new()) }
        }
        "K" => {
            let kk = eff_of(rec, "K");
            if k == "site" {
                let t = format!("site:{}:ok", w.site.as_deref().unwrap_or(""));
                return if kk.contains(&t) { (true, t) } else { (false, String::new()) };
            }
            if k == "count" {
                return (kk.contains(&format!("keys:{}:{:+}", w.cls.as_deref().unwrap_or(""), w.n.unwrap_or(0))), String::new());
            }
            let x = strip_var(w.x.as_deref().unwrap_or(""));
            let p = re(&format!(r"^key:_?{}(@\S*)?:{:+}$", regex::escape(&x), w.n.unwrap_or(0)));
            let hit: Vec<String> = kk.into_iter().filter(|s| p.is_match(s)).collect();
            (!hit.is_empty(), hit.first().cloned().unwrap_or_default())
        }
        "F" => {
            let e = eff_of(rec, "F");
            let s = icount::feshape::hit(&e, &w.text).map(String::from);
            (s.is_some(), s.unwrap_or_default())
        }
        "M" => {
            for s in eff_of(rec, "M") {
                if let Some(c) = rx!(r"^load:(.+):(\S+)>(\S+)$").captures(&s) {
                    if c[1].contains(w.x.as_deref().unwrap_or("")) && c[3] == w.n.unwrap_or(0).to_string() {
                        return (true, s.clone());
                    }
                }
            }
            (false, String::new())
        }
        _ => (false, String::new()),
    }
}

fn want_lines(w: &W, m: &Miner, c: &GenCtx) -> BTreeSet<i64> {
    let r = exc(|| {
        let mut ls = BTreeSet::new();
        if w.m == "L" {
            let sb = m.get(m.base(), "slots").unwrap_or_else(|e| raise("RuntimeError", e));
            let s = slots_of(&sb);
            let i = resolve(s, w.x.as_deref().unwrap_or(""));
            let l = s_line(s, i);
            let nm = ename(s, i);
            let var = rx!(r"\$.*$").replace(&nm, "").trim_start_matches('_').to_string();
            if l.truthy() {
                ls.insert(l.as_i64().unwrap_or_else(|| raise("TypeError", "unsupported operand type(s) for -")) - 1 - c.line0);
            }
            if c.b.vars.contains_key(&var) {
                ls.extend(c.b.uses[&var].iter().map(|&q| c.lineoff(q)));
            }
        } else if w.m == "R" {
            for v in [&w.x, &w.y] {
                let v = strip_var(v.as_deref().unwrap_or(""));
                if c.b.vars.contains_key(&v) {
                    ls.extend(c.b.uses[&v].iter().map(|&q| c.lineoff(q)));
                }
            }
            if let Some(b) = w.blk.as_ref().filter(|b| !b.is_empty() && b.chars().all(|ch| ch.is_ascii_digit())) {
                ls.extend(m.base().fx.lines_of(b.parse().unwrap()));
            }
        } else if w.m == "K" {
            let v = strip_var(w.x.as_deref().unwrap_or(""));
            if c.b.vars.contains_key(&v) {
                ls.extend(c.b.uses[&v].iter().take(1).map(|&q| c.lineoff(q)));
            }
        }
        ls
    });
    r.unwrap_or_default()
}

// ------------------------------------------------------------------------------------------------- ordering

fn prior(stats: &IndexMap<String, Stat>, cls: &str, types: &[String]) -> f64 {
    let Some(s) = stats.get(cls).filter(|s| s.n != 0) else { return 0.5 };
    if !types.is_empty() {
        return types.iter().map(|t| (s.types.get(t).copied().unwrap_or(0) as f64 + 0.5) / (denom(s, t) as f64 + 1.0)).fold(f64::NEG_INFINITY, f64::max);
    }
    ((s.n - s.null) as f64 + 0.5) / (s.n as f64 + 1.0)
}

fn want_names(wants: &[W], m: &Miner) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for w in wants {
        for v in [&w.x, &w.y] {
            if let Some(v) = v.as_ref().filter(|v| !v.is_empty()) {
                if matches!(w.m, "R" | "K" | "L") {
                    names.insert(strip_var(v));
                }
            }
        }
        if w.m == "L" {
            let r = exc(|| {
                let sb = m.get(m.base(), "slots").unwrap_or_else(|e| raise("RuntimeError", e));
                let k = slot_key_of(slots_of(&sb), w.x.as_deref().unwrap_or(""));
                k.trim_start_matches('_').split('#').next().unwrap().split('@').next().unwrap().to_string()
            });
            if let Ok(n) = r {
                names.insert(n);
            }
        }
    }
    names.remove("");
    names.into_iter().filter(|n| rx!(r"^[A-Za-z_]\w*$").is_match(n)).collect()
}

fn round2(x: f64) -> f64 {
    format!("{:.2}", x).parse().unwrap()
}

fn order(cands: Vec<V>, stats: &IndexMap<String, Stat>, wants: &[W], wl: &BTreeSet<i64>, seed: u64, names: &BTreeSet<String>) -> Vec<V> {
    let mut rnd = c2core::bincmd::PyRandom::seed(seed);
    let wtypes: Vec<String> = wants.iter().map(|w| w.ty.clone()).collect();
    let mut by: IndexMap<String, Vec<V>> = IndexMap::new();
    for v in cands {
        by.entry(v.cls.clone()).or_default().push(v);
    }
    let dist = |v: &V| -> i64 {
        match line_of(v) {
            None => 50,
            Some(l) => wl.iter().map(|&q| ((if l != 0 { l } else { 999 }) - q).abs()).min().unwrap_or(999),
        }
    };
    for vs in by.values_mut() {
        for i in (1..vs.len()).rev() {
            let j = rnd.randbelow(i as u64 + 1) as usize;
            vs.swap(i, j);
        }
        if !wl.is_empty() {
            vs.sort_by_key(|v| dist(v));
        }
    }
    let pr: IndexMap<String, f64> = by.keys().map(|c| (c.clone(), prior(stats, c, &wtypes))).collect();
    let mut classes: Vec<String> = by.keys().cloned().collect();
    classes.sort_by(|a, b| {
        let (ka, kb) = (-round2(pr[a]), -round2(pr[b]));
        ka.partial_cmp(&kb).unwrap().then_with(|| md5(&format!("{}{}", seed, a)).cmp(&md5(&format!("{}{}", seed, b))))
    });
    let mut out = vec![];
    if !wl.is_empty() {
        let near = |v: &V| line_of(v).is_some_and(|l| wl.iter().map(|&q| (l - q).abs()).min().unwrap_or(i64::MAX) <= 1);
        let pats: Vec<Regex> = names.iter().map(|n| re(&format!(r"\b{}\b", regex::escape(n)))).collect();
        let named = |v: &V| pats.iter().any(|p| p.is_match(&v.desc));
        let mut foc: IndexMap<String, std::collections::VecDeque<V>> = IndexMap::new();
        for c in &classes {
            let mut f: Vec<V> = by[c].iter().filter(|v| near(v)).cloned().collect();
            f.sort_by_key(|v| !named(v));
            foc.insert(c.clone(), f.into());
            let rest: Vec<V> = by[c].iter().filter(|v| !near(v)).cloned().collect();
            by.insert(c.clone(), rest);
        }
        while foc.values().any(|q| !q.is_empty()) {
            for c in &classes {
                if let Some(v) = foc.get_mut(c).unwrap().pop_front() {
                    out.push(v);
                }
            }
        }
    }
    let mut by: IndexMap<String, std::collections::VecDeque<V>> = by.into_iter().map(|(k, v)| (k, v.into())).collect();
    while classes.iter().any(|c| !by[c].is_empty()) {
        for c in &classes {
            let take = 1 + (3.0 * pr[c]) as i64;
            for _ in 0..take {
                if let Some(v) = by.get_mut(c).unwrap().pop_front() {
                    out.push(v);
                }
            }
        }
    }
    out
}

fn overlap(e1: &[Ed], e2: &[Ed]) -> bool {
    e1.iter().any(|a| e2.iter().any(|b| (a.0 < b.1 && b.0 < a.1) || a.0 == b.0))
}

fn score_rec(rec: &J, m: &Miner, wants: &[W]) -> (i64, i64, i64, i64) {
    let hits = wants.iter().filter(|w| want_hit(w, rec, m).0).count() as i64;
    let code = code_of(rec);
    let (a, b) = okey(&code, 0);
    (-hits, a, b, gi(&code, "code").unwrap_or(999))
}

// ------------------------------------------------------------------------------------------------- mining

fn x_cls(r: &J) -> String {
    gs(r, "cls")
}

fn run_mine(a: A, cl: Vec<String>, b: &c2core::Build) {
    let db = load_db(&db_path());
    let stats = class_stats(&db, None, None);
    let mut m = match catch(|| Miner::new(a.clone(), cl.clone(), b)) {
        Ok(m) => m,
        Err(e) if e.kind == "RuntimeError" || e.kind == "SystemExit" =>
            raise("SystemExit", format!("base: the source does not compile or {} is not in it: {}", a.func, pre(&e.msg, 300))),
        Err(e) => raise(e.kind, e.msg),
    };
    let mtype = Rc::new(RefCell::new(HashMap::new()));
    let mut c = match catch(|| GenCtx::new(&m.text, &m.func, m.base().fx.blocks(), m.base().fx.regs.clone(), mtype.clone())) {
        Ok(c) => c,
        Err(e) if e.kind == "RuntimeError" || e.kind == "SystemExit" =>
            raise("SystemExit", format!("base: the source does not compile or {} is not in it: {}", a.func, pre(&e.msg, 300))),
        Err(e) => raise(e.kind, e.msg),
    };
    m.eager_feats = a.eager_feats.split(',').filter(|f| !f.is_empty()).map(String::from).collect();
    let mut wants: Vec<W> = a.want.iter().map(|s| parse_want(s)).collect();
    m.sites = wants.iter().filter_map(|w| w.site.as_ref().map(|t| (parse_site(t), w.pass))).collect();
    for w in &wants {
        if let Some(f) = w.feat.filter(|f| *f != "regs") {
            m.want_feats.insert(f.to_string());
            if !m.feats.iter().any(|x| x == f) {
                m.feats.push(f.to_string());
            }
        }
    }
    for w in wants.iter_mut() {
        w.ty = want_type(w, &m);
    }
    let base_n = m.base().fx.code.len();
    println!("{}: {} instructions, {} blocks, build {}{}; base compiled ({})", m.func, base_n, m.base().fx.lines.len(), m.build,
             match m.base_osc { None => String::new(), Some((bb, br)) => format!(", rdiff {}, bdiff {} against the original", br.map_or("None".into(), |x| x.to_string()), bb) },
             m.out);
    let mut cands: Vec<V> = gen::generate(&mut c).into_iter().map(v_of).collect();
    for v in cands.iter_mut() {
        v.helpers = gen::helpers_used(&v.edits, &v.tail);
        v.ctx = gen::site_context(&c, &v.edits, g(&v.meta, "i").and_then(|x| x.as_i64()));
    }
    if let Some(cr) = a.classes.as_ref().filter(|x| !x.is_empty()) {
        let r = re(cr);
        cands.retain(|v| r.is_match(&v.cls));
    }
    if let Some(sk) = a.skip.as_ref().filter(|x| !x.is_empty()) {
        let r = re(sk);
        cands.retain(|v| !r.is_match(&v.cls));
    }
    let mut cnt: BTreeMap<String, i64> = BTreeMap::new();
    for v in &cands {
        *cnt.entry(v.cls.split('.').next().unwrap().to_string()).or_default() += 1;
    }
    println!("{} mutations generated ({})", cands.len(), cnt.iter().map(|(k, n)| format!("{} {}", k, n)).collect::<Vec<_>>().join(", "));
    let mut wl: BTreeSet<i64> = BTreeSet::new();
    for w in &wants {
        wl.extend(want_lines(w, &m, &c));
    }
    for rg in a.focus.as_deref().unwrap_or("").split(',') {
        if rg.trim().is_empty() {
            continue;
        }
        let (lo, hi) = if rg.starts_with('-') { (rg, "") } else { rg.split_once('-').unwrap_or((rg, "")) };
        let p = |s: &str| il2c::argp::py_int(s.trim(), false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", il2c::py_repr(s))));
        let (lo, hi) = (p(lo), p(if hi.is_empty() { lo } else { hi }));
        wl.extend(lo..=hi);
    }
    let names = want_names(&wants, &m);
    let mut cands = order(cands, &stats, &wants, &wl, 1, &names);
    for (i, v) in cands.iter_mut().enumerate() {
        v.id = J::Int(i as i64);
    }
    if a.list {
        for v in &cands {
            println!("  {:>4} {:<24} {:<5} {}", v.id.py_str(), v.cls, g(&v.ctx, "line").map_or("None".into(), |x| x.py_str()), pre(&v.desc, 100));
        }
        let _ = std::fs::remove_dir_all(&m.out);
        return;
    }
    let mut known: HashMap<(Vec<Ed>, String), J> = HashMap::new();
    if !a.fresh {
        for r in &db {
            if gs(r, "fkey") == m.fkey && g(r, "ok").is_some_and(|x| *x != J::Null) && !matches!(x_cls(r).as_str(), "decl.helpers" | "chain" | "pair") {
                known.insert((ekey(&edits_of(g(r, "edits"))), gs(r, "tail")), r.clone());
            }
        }
    }
    let t0 = now();
    let mut recs: Vec<J> = vec![];
    let mut todo: Vec<V> = vec![];
    for v in cands {
        if let Some(r) = known.get(&(ekey(&v.edits), v.tail.clone())) {
            let mut r = r.clone();
            r.set("id", v.id.clone());
            recs.push(r);
        } else {
            todo.push(v);
        }
    }
    if !recs.is_empty() {
        println!("{} of them were measured before (database): not compiled again", recs.len());
    }
    let budget_main = a.max_compiles;
    for f in m.feats.clone() {
        if f != "regs" {
            if let Err(e) = m.get(m.base(), &f) {
                println!("  base: no {} trace ({})", f, pre(&e, 120));
            }
        }
    }
    let measured: Mutex<Vec<J>> = Mutex::new(vec![]);
    let bad = AtomicI64::new(0);
    {
        let mm = &m;
        pool(a.jobs, &todo, &|v: &V| {
            if mm.ncomp() >= budget_main || bad.load(Ordering::SeqCst) > 20 {
                return;
            }
            let mut r = mm.measure(v);
            {
                let mut ms = measured.lock().unwrap();
                ms.push(r.clone());
                if !tr(&r, "ok") && gs(&r, "err").contains("declined") {
                    bad.fetch_add(1, Ordering::SeqCst);
                }
            }
            mm.write(&mut r);
        });
    }
    let mut measured = measured.into_inner().unwrap();
    for r in measured.iter_mut() {
        let t = if tr(r, "ok") { rec_types(r, m.base_osc) } else { vec![] };
        r.set("types", jstrs(&t));
        let n = is_null(r);
        r.set("null", J::Bool(n));
    }
    let nmeasured = measured.len();
    recs.extend(measured);
    let dt = now() - t0;
    report(&m, &recs, &wants, &stats);
    if a.depth >= 2 && a.depth_compiles > 0 {
        let d = deep_search(&m, &recs, &wants, &wl, &stats, &a, &mtype);
        recs.extend(d);
    }
    if (!wants.is_empty() || m.orig.is_some()) && a.pairs != 0 {
        *m.pair_limit.lock().unwrap() = Some(m.ncomp() + a.pairs * (1 + m.want_feats.len() as i64));
        let p = pair_search(&m, &recs, &wants, &a);
        recs.extend(p);
    }
    prune(&m, &recs, &wants);
    println!("compiles: {} traced ({}; {} variants measured, {} from the database); {:.0}s", m.ncomp(),
             m.per_feat.lock().unwrap().iter().map(|(k, n)| format!("{} {}", k, n)).collect::<Vec<_>>().join(", "),
             nmeasured, recs.len() - nmeasured, dt);
}

fn most_common(c: &IndexMap<String, i64>, n: usize) -> Vec<(String, i64)> {
    let mut v: Vec<(String, i64)> = c.iter().map(|(k, x)| (k.clone(), *x)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1));
    v.truncate(n);
    v
}

fn os(x: Option<&J>) -> String {
    x.map_or("None".into(), |v| v.py_str())
}

fn report(m: &Miner, recs: &[J], wants: &[W], stats: &IndexMap<String, Stat>) {
    let ok: Vec<&J> = recs.iter().filter(|r| tr(r, "ok")).collect();
    let nfail = recs.len() - ok.len();
    let nnull = ok.iter().filter(|r| is_null(r)).count();
    println!("\n{} variants: {} compiled, {} failed, {} null (regs trace identical to the reference)", recs.len(), ok.len(), nfail, nnull);
    let mut by: BTreeMap<String, Vec<&J>> = BTreeMap::new();
    for r in recs {
        by.entry(x_cls(r)).or_default().push(r);
    }
    println!("\n## per class (this function): n ok null | neutral-with-effect | effect types seen");
    for (cls, rs) in &by {
        let o: Vec<&&J> = rs.iter().filter(|r| tr(r, "ok")).collect();
        let nn = o.iter().filter(|r| is_null(r)).count();
        let neu = o.iter().filter(|r| !is_null(r) && is0(g(&code_of(r), "code"))).count();
        let mut tc: IndexMap<String, i64> = IndexMap::new();
        for r in &o {
            for t in strs(g(r, "types")) {
                if !t.starts_with("C.same") {
                    *tc.entry(t).or_default() += 1;
                }
            }
        }
        println!("  {:<26} {:>3} {:>3} {:>3} | {:>3} | {}", cls, rs.len(), o.len(), nn, neu,
                 most_common(&tc, 8).iter().map(|(k, n)| format!("{}:{}", k, n)).collect::<Vec<_>>().join(" "));
    }
    if m.orig.is_some() {
        let mut best: Vec<&J> = ok.clone();
        best.sort_by_key(|r| { let c = code_of(r); let (x, y) = okey(&c, 1 << 30); (x, y, gi(&c, "code").unwrap_or(0)) });
        println!("\n## best against the original (base rdiff {}, bdiff {})", m.base_osc.and_then(|x| x.1).map_or("None".into(), |x| x.to_string()),
                 m.base_bdo.map_or("None".into(), |x| x.to_string()));
        for r in best.iter().take(10) {
            let c = code_of(r);
            println!("  rdiff {:>4} bdiff {:>4}  code {:>3}  {:<24} {}", os(g(&c, "rdo")), os(g(&c, "bdo")), gi(&c, "code").unwrap_or(-1), x_cls(r), pre(&gs(r, "desc"), 90));
        }
    }
    for w in wants {
        answer(m, recs, w, stats);
    }
}

fn answer(m: &Miner, recs: &[J], w: &W, stats: &IndexMap<String, Stat>) {
    println!("\n## want {}  (effect type {})", w.text, w.ty);
    let mut hits: Vec<(&J, String)> = vec![];
    for r in recs {
        if !tr(r, "ok") {
            continue;
        }
        let (h, note) = want_hit(w, r, m);
        if h {
            hits.push((r, note));
        }
    }
    hits.sort_by_key(|(r, _)| { let c = code_of(r); let (x, y) = okey(&c, 0); (x, y, gi(&c, "code").unwrap_or(999), eff_of(r, w.m).len()) });
    println!("  this function: {} measured variants produce it", hits.len());
    for (r, note) in hits.iter().take(12) {
        let c = code_of(r);
        let side: Vec<String> = eff_of(r, w.m).into_iter().filter(|s| s != note).take(4).collect();
        println!("   {:<24} code {:>3} bag {:>3}{}  {}\n{}     {}{}", x_cls(r), gi(&c, "code").unwrap_or(-1), gi(&c, "bag").unwrap_or(-1),
                 match gi(&c, "bdo") { None => String::new(), Some(b) => format!(" rdiff {} bdiff {}", os(g(&c, "rdo")), b) },
                 pre(&gs(r, "desc"), 80), " ".repeat(3), note, if side.is_empty() { String::new() } else { format!("   also: {}", side.join(" ")) });
    }
    let mut rows: Vec<(f64, f64, i64, String, usize)> = vec![];
    for (cls, s) in stats {
        let d = denom(s, &w.ty);
        if d >= 2 && s.types.get(&w.ty).is_some_and(|n| *n != 0) {
            rows.push((s.types[&w.ty] as f64 / d as f64, s.neutral.get(&w.ty).copied().unwrap_or(0) as f64 / d as f64, d, cls.clone(), s.funcs.len()));
        }
    }
    rows.sort_by(|a, b| b.partial_cmp(a).unwrap());
    println!("  classes that produced {} elsewhere (database, before this run): rate, rate with code unchanged, n, functions", w.ty);
    for (rate, neu, n, cls, nf) in rows.iter().take(10) {
        println!("   {:<26} {:>4.0}% {:>4.0}%  n={} f={}", cls, 100.0 * rate, 100.0 * neu, n, nf);
    }
}

fn all_eff_len(r: &J) -> usize {
    ["R", "S", "L", "K", "Q", "M", "F"].iter().map(|x| eff_of(r, x).len()).sum()
}

fn deep_search(m: &Miner, recs: &[J], wants: &[W], wl: &BTreeSet<i64>, stats: &IndexMap<String, Stat>, a: &A,
               mtype: &Rc<RefCell<HashMap<String, Option<String>>>>) -> Vec<J> {
    let names = want_names(wants, m);
    let mut models: Vec<&str> = wants.iter().filter(|w| w.m != "C").map(|w| w.m).collect();
    if models.is_empty() {
        models = vec!["R", "S", "L", "K", "Q", "M", "F"];
    }
    models.sort();
    models.dedup();
    let pats: Vec<Regex> = names.iter().map(|n| re(&format!(r"\b_?{}\b", regex::escape(n)))).collect();
    let mention = |r: &J| -> i64 {
        models.iter().map(|mm| eff_of(r, mm).iter().map(|e| pats.iter().filter(|p| p.is_match(e)).count() as i64).sum::<i64>()).sum()
    };
    let mut ok: Vec<&J> = recs.iter().filter(|r| tr(r, "ok") && !tr(r, "null") && is0(g(&code_of(r), "code")) && tr(r, "edits")
        && !["pair", "chain", "decl", "deffn", "move"].iter().any(|p| x_cls(r).starts_with(p))
        && g(r, "base_edits").is_none_or(|x| *x == J::Null)).collect();
    ok.sort_by_key(|r| (-mention(r), -ogain(&code_of(r), m.base_osc), all_eff_len(r)));
    let beams: Vec<&J> = ok.into_iter().take(a.depth_beam.max(0) as usize).collect();
    if beams.is_empty() {
        return vec![];
    }
    println!("\n## depth 2: second edits on {} code-neutral variants ({})", beams.len(),
             beams.iter().map(|b| format!("{} {}", x_cls(b), pre(&gs(b, "desc"), 30))).collect::<Vec<_>>().join(", "));
    let limit = m.ncomp() + a.depth_compiles;
    let mut jobs: Vec<V> = vec![];
    for (bi, b) in beams.iter().enumerate() {
        let bt = g(b, "tail").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let t2 = apply_edits(&m.text, &edits_of(g(b, "edits")), &bt);
        let bh = strs(g(b, "helpers"));
        let r = catch(|| {
            let d = Path::new(&m.out).join(format!("deep{}", bi));
            let _ = std::fs::create_dir_all(&d);
            let p = d.join(format!("deep{}.cpp", bi));
            let hs: Vec<String> = bh.clone();
            std::fs::write(&p, m.src_text(&(gen::prelude(&hs, &m.have) + &t2))).unwrap_or_else(|e| raise("OSError", e.to_string()));
            let fn2 = m.trace_regs(&ps(&p), &ps(&d)).unwrap_or_else(|e| raise(e.kind, e.msg));
            let mut c2 = GenCtx::new(&t2, &m.func, fn2.blocks(), fn2.regs.clone(), mtype.clone());
            let cs = gen::generate(&mut c2);
            (c2, cs)
        });
        let (c2, cs) = match r {
            Ok(x) => x,
            Err(e) => {
                println!("  beam {}: {}", bi, pre(&e.msg, 120));
                continue;
            }
        };
        for cd in cs {
            if ["decl", "deffn", "move"].iter().any(|p| cd.cls.starts_with(p)) {
                continue;
            }
            let mut v = v_of(cd);
            v.ctx = gen::site_context(&c2, &v.edits, g(&v.meta, "i").and_then(|x| x.as_i64()));
            if !wl.is_empty() && line_of(&v).is_none_or(|l| wl.iter().map(|&q| (l - q).abs()).min().unwrap() > 3) {
                continue;
            }
            let mut hs: BTreeSet<String> = gen::helpers_used(&v.edits, &v.tail).into_iter().collect();
            hs.extend(bh.iter().cloned());
            v.helpers = hs.into_iter().collect();
            v.meta.set("parts", jstrs(&[x_cls(b), v.cls.clone()]));
            v.meta.set("first", J::Str(pre(&gs(b, "desc"), 80)));
            v.base_edits = g(b, "edits").cloned().unwrap_or(J::Null);
            v.base_tail = g(b, "tail").cloned().unwrap_or(J::Null);
            v.desc = format!("{} THEN {}", pre(&gs(b, "desc"), 50), pre(&v.desc, 70));
            v.cls = "chain".into();
            jobs.push(v);
        }
    }
    // Python's filter of jobs already in recs compares repr(base_edits): a job's is never None, a kept record's always
    // is (chain records are not reused from the database), so it removes nothing
    let mut jobs = order(jobs, stats, wants, wl, 1, &names);
    for (i, v) in jobs.iter_mut().enumerate() {
        v.id = J::Str(format!("d{}", i));
    }
    let out: Mutex<Vec<J>> = Mutex::new(vec![]);
    let saved = *m.pair_limit.lock().unwrap();
    *m.pair_limit.lock().unwrap() = Some(limit);
    pool(a.jobs, &jobs, &|v: &V| {
        if m.ncomp() >= limit {
            return;
        }
        let mut r = m.measure(v);
        let t = if tr(&r, "ok") { rec_types(&r, m.base_osc) } else { vec![] };
        r.set("types", jstrs(&t));
        let n = is_null(&r);
        r.set("null", J::Bool(n));
        m.write(&mut r);
        out.lock().unwrap().push(r);
    });
    *m.pair_limit.lock().unwrap() = saved;
    let out = out.into_inner().unwrap();
    println!("  {} second edits measured", out.len());
    for w in wants {
        let mut hits: Vec<&J> = out.iter().filter(|r| tr(r, "ok") && want_hit(w, r, m).0).collect();
        hits.sort_by_key(|r| { let c = code_of(r); let (x, y) = okey(&c, 0); (x, y, gi(&c, "code").unwrap_or(999)) });
        println!("  want {}: {}", w.text, hits.len());
        for r in hits.iter().take(6) {
            let c = code_of(r);
            println!("    code {:>3}{}  {}", gi(&c, "code").unwrap_or(-1),
                     match gi(&c, "bdo") { None => String::new(), Some(b) => format!(" rdiff {} bdiff {}", os(g(&c, "rdo")), b) }, pre(&gs(r, "desc"), 140));
        }
    }
    if m.orig.is_some() {
        let mut best: Vec<&J> = out.iter().filter(|r| tr(r, "ok")).collect();
        best.sort_by_key(|r| okey(&code_of(r), 1 << 30));
        for r in best.iter().take(5) {
            let c = code_of(r);
            println!("    best: rdiff {} bdiff {} code {}  {}", os(g(&c, "rdo")), os(g(&c, "bdo")), os(g(&c, "code")), pre(&gs(r, "desc"), 140));
        }
    }
    out
}

fn pair_search(m: &Miner, recs: &[J], wants: &[W], a: &A) -> Vec<J> {
    let ok: Vec<&J> = recs.iter().filter(|r| tr(r, "ok") && g(r, "edits").is_some_and(|x| *x != J::Null)).collect();
    let gain = |r: &J| -> f64 { ogain(&code_of(r), m.base_osc) as f64 + 3.0 * wants.iter().filter(|w| want_hit(w, r, m).0).count() as f64 };
    let mut good: Vec<(&J, f64)> = ok.iter().map(|r| (*r, gain(r))).filter(|x| x.1 > 0.0).collect();
    good.sort_by(|x, y| (-x.1).partial_cmp(&-y.1).unwrap());
    good.truncate(14);
    if good.len() < 2 || a.pairs == 0 {
        return vec![];
    }
    let mut combos: Vec<(f64, &J, &J)> = vec![];
    for i in 0..good.len() {
        for j in i + 1..good.len() {
            let (x, y) = (good[i].0, good[j].0);
            let (ex, ey) = (edits_of(g(x, "edits")), edits_of(g(y, "edits")));
            if overlap(&ex, &ey) || (tr(x, "tail") && tr(y, "tail")) || (x_cls(x) == x_cls(y) && x_cls(y) == "move.end") {
                continue;
            }
            combos.push((-(good[i].1 + good[j].1), x, y));
        }
    }
    combos.sort_by(|p, q| p.0.partial_cmp(&q.0).unwrap());
    println!("\n## pairs of independently helpful variants ({} helpful singles, {} pairs possible)", good.len(), combos.len());
    let out: Mutex<Vec<J>> = Mutex::new(vec![]);
    let take: Vec<(f64, &J, &J)> = combos.into_iter().take(a.pairs.max(0) as usize).collect();
    pool(a.jobs, &take, &|t: &(f64, &J, &J)| {
        let (_g, x, y) = *t;
        if m.ncomp() >= m.pair_limit.lock().unwrap().unwrap_or(0) {
            return;
        }
        let mut edits = edits_of(g(x, "edits"));
        edits.extend(edits_of(g(y, "edits")));
        let mut hs: BTreeSet<String> = strs(g(x, "helpers")).into_iter().collect();
        hs.extend(strs(g(y, "helpers")));
        let st = |r: &J| match g(r, "tail") { Some(t) if t.truthy() => t.py_str(), _ => String::new() };
        let v = V { id: J::Str(format!("p{}_{}", os(g(x, "id")), os(g(y, "id")))), cls: "pair".into(), fam: "pair".into(),
                    desc: format!("{} + {}", pre(&gs(x, "desc"), 60), pre(&gs(y, "desc"), 60)), edits, tail: st(x) + &st(y),
                    meta: jobj! {"parts" => jstrs(&[x_cls(x), x_cls(y)])}, helpers: hs.into_iter().collect(),
                    ctx: jobj! {"where" => J::Str("pair".into())}, base_edits: J::Null, base_tail: J::Null };
        let mut r = m.measure(&v);
        let t = if tr(&r, "ok") { rec_types(&r, m.base_osc) } else { vec![] };
        r.set("types", jstrs(&t));
        let n = is_null(&r);
        r.set("null", J::Bool(n));
        m.write(&mut r);
        out.lock().unwrap().push(r);
    });
    let out = out.into_inner().unwrap();
    let mut so: Vec<&J> = out.iter().collect();
    so.sort_by_key(|r| score_rec(r, m, wants));
    for r in so {
        let c = code_of(r);
        let hs: Vec<String> = wants.iter().filter(|w| want_hit(w, r, m).0).map(|w| w.text.clone()).collect();
        println!("  {}  code {}{}  {}{}", if tr(r, "ok") { "ok  " } else { "fail" }, g(&c, "code").map_or("-".into(), |x| x.py_str()),
                 match gi(&c, "bdo") { None => String::new(), Some(b) => format!(" bdiff {}", b) }, pre(&gs(r, "desc"), 120),
                 if hs.is_empty() { String::new() } else { format!("  wants: {}", hs.join(",")) });
    }
    out
}

fn prune(m: &Miner, recs: &[J], wants: &[W]) {
    let mut ok: Vec<&J> = recs.iter().filter(|r| tr(r, "ok") && tr(r, "dir")).collect();
    ok.sort_by_key(|r| score_rec(r, m, wants));
    let keep: BTreeSet<String> = ok.iter().take(m.a.keep_variants.max(0) as usize).map(|r| gs(r, "dir")).collect();
    for r in recs {
        let d = gs(r, "dir");
        if d.is_empty() || !Path::new(&d).is_dir() {
            continue;
        }
        if keep.contains(&d) {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                let f = e.file_name().to_string_lossy().to_string();
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(&p);
                } else if !f.ends_with(".cpp") && !f.ends_with(".asm") {
                    let _ = std::fs::remove_file(&p);
                }
            }
        } else {
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    fn walk(d: &Path) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            let f = e.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                walk(&p);
            } else if f == "c2trace.log" || f.ends_with(".obj") || f.ends_with(".pdb") {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    walk(Path::new(&m.out));
    if !keep.is_empty() {
        let mut b: Vec<String> = keep.iter().map(|d| Path::new(d).file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default()).collect();
        b.sort();
        println!("kept: {}", b.join(", "));
    }
}

// ------------------------------------------------------------------------------------------------- CLI

fn func_decl(pat: &str) -> String {
    let p = c2core::func_pat(pat);
    match rx!(r"^(\w+)@(\w+)$").captures(&p) {
        Some(m) => format!("?{}@{}@", &m[1], &m[2]),
        None => p,
    }
}

const MINE_HELP: &str = "
positional arguments:
  src

options:
  -h, --help            show this help message and exit
  --func FUNC
  --asm-vs ASM_VS
  --want WANT [WANT ...]
  --max-compiles MAX_COMPILES
  --features FEATURES   default: all (x64: regs,slots,keys,loads,frontend)
  --focus FOCUS         line offsets in the function (LO-HI,..) measured
                        first, as wanted lines
  --classes CLASSES
  --skip SKIP
  --eager               every feature for every variant
  --eager-feats EAGER_FEATS
                        these features for every variant (e.g. keys)
  --pairs PAIRS
  --depth DEPTH         2: second edits on the best code-neutral variants
  --depth-beam DEPTH_BEAM
  --depth-compiles DEPTH_COMPILES
  --jobs JOBS
  --keep-variants KEEP_VARIANTS
  --list
  --fresh               measure again what the database already has
  --verify VERIFY
";

const TABLE_HELP: &str = "
options:
  -h, --help            show this help message and exit
  --build BUILD
  --type TYPE
  --class CLS
  --min-n MIN_N
  --all-types
  --by {build,vtype,vkind,stmt,loop,where}
";

const STATS_HELP: &str = "
options:
  -h, --help  show this help message and exit
";

fn parser(cmd: &str) -> Parser {
    let usage = format!("usage: {}\n", doc().replace("\r\n", "\n").trim_matches('\n'));
    let prog: &'static str = Box::leak(format!("effectmine.py {}", cmd).into_boxed_str());
    let (help, args) = match cmd {
        "mine" | "query" => (MINE_HELP, vec![argp::pos("src"), argp::opt(&["--func"], "func").req(), argp::opt(&["--asm-vs"], "asm_vs"),
            argp::opt(&["--want"], "want"), argp::opt(&["--max-compiles"], "max_compiles").int(Some(400)), argp::opt(&["--features"], "features"),
            argp::opt(&["--focus"], "focus"), argp::opt(&["--classes"], "classes"), argp::opt(&["--skip"], "skip"), argp::flag(&["--eager"], "eager"),
            argp::opt(&["--eager-feats"], "eager_feats").dflt(""), argp::opt(&["--pairs"], "pairs").int(Some(16)), argp::opt(&["--depth"], "depth").int(Some(2)),
            argp::opt(&["--depth-beam"], "depth_beam").int(Some(4)), argp::opt(&["--depth-compiles"], "depth_compiles").int(Some(60)),
            argp::opt(&["--jobs"], "jobs").int(Some(24)), argp::opt(&["--keep-variants"], "keep_variants").int(Some(12)), argp::flag(&["--list"], "list"),
            argp::flag(&["--fresh"], "fresh"), argp::opt(&["--verify"], "verify").int(None)]),
        "table" => (TABLE_HELP, vec![argp::opt(&["--build"], "build"), argp::opt(&["--type"], "type"), argp::opt(&["--class"], "cls"),
            argp::opt(&["--min-n"], "min_n").int(Some(3)), argp::flag(&["--all-types"], "all_types"),
            argp::opt(&["--by"], "by").choices(&["build", "vtype", "vkind", "stmt", "loop", "where"])]),
        _ => (STATS_HELP, vec![]),
    };
    Parser { prog, usage: usage.clone(), help: format!("{}{}", usage, help), args }
}

/// argparse's nargs="+" for --want: the values after it (up to the next option string) joined by \0
fn take_want(argv: &[String], usage: &str, prog: &str) -> Vec<String> {
    let is_opt = |s: &str| s.starts_with('-') && s != "-" && !rx!(r"^-\d+$|^-\d*\.\d+$").is_match(s) && !s.contains(' ');
    let mut out = vec![];
    let mut i = 0;
    let mut dd = false;
    while i < argv.len() {
        let s = &argv[i];
        if dd {
            out.push(s.clone());
            i += 1;
            continue;
        }
        if s == "--" {
            dd = true;
            out.push(s.clone());
            i += 1;
            continue;
        }
        if s.len() >= 3 && "--want".starts_with(s.as_str()) {
            let mut vals = vec![];
            let mut j = i + 1;
            while j < argv.len() && !is_opt(&argv[j]) && argv[j] != "--" {
                vals.push(argv[j].clone());
                j += 1;
            }
            if vals.is_empty() {
                eprint!("{}{}: error: argument --want: expected at least one argument\n", usage, prog);
                std::process::exit(2);
            }
            out.push(format!("--want={}", vals.join("\0")));
            i = j;
            continue;
        }
        out.push(s.clone());
        i += 1;
    }
    out
}

fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let b = c2core::Build::select(None);
    if b.table.is_some() {
        let _ = c2core::c2build::hooks(&b, "regs", true);
        let _ = c2core::c2build::hooks(&b, "scratch", true);
    }
    ncolsim::model::set_walk(vec![]);
    let (mut argv, cl) = match argv.iter().position(|x| x == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    if argv.is_empty() || argv[0] == "-h" || argv[0] == "--help" {
        println!("{}", doc().replace("\r\n", "\n"));
        return 0;
    }
    let cmd = argv.remove(0);
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");
    match cmd.as_str() {
        "_loads" => return loads_child(&argv, &cl),
        "mine" | "query" => {
            let p = parser(&cmd);
            let argv = take_want(&argv, &p.usage, p.prog);
            let ns = p.parse(&argv);
            let mut a = A {
                src: ns.get("src").unwrap().to_string(), func: ns.get("func").unwrap().to_string(), asm_vs: ns.get("asm_vs").map(String::from),
                want: ns.get("want").map(|w| w.split('\0').map(String::from).collect()).unwrap_or_default(), max_compiles: ns.int("max_compiles"),
                features: String::new(), focus: ns.get("focus").map(String::from), classes: ns.get("classes").map(String::from),
                skip: ns.get("skip").map(String::from), eager: ns.flag("eager"), eager_feats: ns.get("eager_feats").unwrap_or("").to_string(),
                pairs: ns.int("pairs"), depth: ns.int("depth"), depth_beam: ns.int("depth_beam"), depth_compiles: ns.int("depth_compiles"),
                jobs: ns.int("jobs"), keep_variants: ns.int("keep_variants"), list: ns.flag("list"), fresh: ns.flag("fresh"),
            };
            match ns.get("features") {
                None => a.features = if x64 { X64_FEATURES.join(",") } else { "regs,scratch,slots,keys,sched,loads,frontend".into() },
                Some(f) => {
                    a.features = f.to_string();
                    if x64 {
                        if let Some(no) = f.split(',').find(|x| x64_no(x).is_some()) {
                            raise("SystemExit", format!("effectmine {} on {} (x64): no {} feature: {}", cmd, b.name, no, x64_no(no).unwrap()));
                        }
                    }
                }
            }
            if cmd == "query" {
                if a.want.is_empty() {
                    raise("SystemExit", "query needs --want");
                }
                match ns.get("verify") {
                    None => {
                        a.max_compiles = 1 + a.features.split(',').count() as i64;
                        a.pairs = 0;
                        a.depth = 1;
                    }
                    Some(_) => a.max_compiles = ns.int("verify"),
                }
            }
            if !x64 {
                eprintln!("effectmine: not ported: x86 path (realize.Trace / Color, build {}); use tools/effectmine.py", b.name);
                return 1;
            }
            run_mine(a, cl, &b);
        }
        "table" => cmd_table(&parser("table").parse(&argv)),
        "stats" => {
            parser("stats").parse(&argv);
            cmd_stats();
        }
        _ => raise("SystemExit", format!("unknown command {} (mine, query, table, stats)", il2c::py_repr(&cmd))),
    }
    0
}

/// `c2scope effectmine ARGS..`: an uncaught exception prints as Python's (the traceback's last line), exit 1
pub fn run(argv: Vec<String>) -> i32 {
    c2core::die_raises(true);
    let r = catch(|| main(argv));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    if let Some(d) = SNAP_DEST.lock().unwrap().take() {
        let _ = std::fs::remove_dir_all(d);
    }
    match r {
        Ok(rc) => rc,
        Err(e) if e.kind == "SystemExit" => {
            eprintln!("{}", e.msg);
            1
        }
        Err(e) => {
            eprintln!("Traceback (most recent call last):");
            eprintln!("{}: {}", e.kind, e.msg);
            1
        }
    }
}
