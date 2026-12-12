//! tools/l2c_search.py: a rewrite search on il2c_lift's near misses (swap, cmp/comm, decl/sign, ref/bind), each
//! variant compiled and scored by crates/il2c/src/w8.rs (w8_score.compile_one, lbench.score, w8_diff). A hidden
//! `--variants FILE [FAMILIES]` prints every variant of a lifted text (one JSON list [kind, at, text] a line), for the
//! parity test of the rewrites. Rows of a 13.x and a 15.x build in one run stop with NotImplementedError (the lifter
//! reads its build once per process).

use crate::re;
use crate::unit::{jget, jstr, open_image, truthy, unit, unpack, int16, rx};
use lift2il::py::{catch, raise};
use std::collections::BTreeSet;
use std::io::Write;
use trace::pyjson::{dumps, J};

const BIND: &str = "template<class HsT> __forceinline HsT& hs_bind(HsT& x) { HsT& r = x; return r; }\n";

/// A variant's tag: (kind, line number) or (kind, name).
#[derive(Clone, Debug)]
pub enum At {
    N(usize),
    X(String),
}
type Variant = ((&'static str, At), Vec<String>);

fn lead(s: &str) -> usize {
    s.chars().take_while(|c| c.is_whitespace()).count()
}
fn is_ctrl(s: &str) -> bool {
    re!(r"^\s*(if|else|while|do|for|switch|case|default|return|goto|break|continue|L\w+:|\}|\{)").is_match(s)
}
fn is_stmt(s: &str) -> bool {
    re!(r"^(\s*)(.*;)\s*$").is_match(s)
}
fn ids(s: &str) -> BTreeSet<String> {
    re!(r"\b(t\d+|v_l\d+|a\d+|self)\b").find_iter(s).map(|m| m.as_str().to_string()).collect()
}
fn has_call(s: &str) -> bool {
    re!(r"\bFUN_|->|\b__lift|\b(memcpy|memset|strlen|_Interlocked\w+|__rdtsc|sqrt|fabs|sin|cos|atan2?|exp|log|pow|fmod)\s*\(|\)\)\(|\(\*\(il2c|\bil2c_\w+\*").is_match(s)
}

/// stmt_info(s): (defined name, names read, writes memory, reads memory, has a call) of one simple statement.
fn stmt_info(s: &str) -> Option<(Option<String>, BTreeSet<String>, bool, bool, bool)> {
    let (lhs, rhs, store);
    match re!(r"^\s*([A-Za-z_]\w*) = (.*);$").captures(s).filter(|m| re!(r"^(?:t\d+|v_l\d+|a\d+|self)$").is_match(&m[1])) {
        Some(m) => {
            lhs = Some(m[1].to_string());
            rhs = m[2].to_string();
            store = false;
        }
        None => {
            let m = re!(r"^\s*(\*.*?) = (.*);$").captures(s)?;
            lhs = None;
            rhs = format!("{} {}", &m[1], &m[2]);
            store = true;
        }
    }
    let reads = rhs.contains("*(") || rhs.contains("g_") || store;
    Some((lhs, ids(&rhs), store, reads, has_call(s)))
}

fn swaps(lines: &[String]) -> Vec<Variant> {
    let mut out = vec![];
    for n in 0..lines.len().saturating_sub(1) {
        let (a, b) = (&lines[n], &lines[n + 1]);
        if is_ctrl(a) || is_ctrl(b) || !is_stmt(a) || !is_stmt(b) || lead(a) != lead(b) {
            continue;
        }
        let (Some(ia), Some(ib)) = (stmt_info(a), stmt_info(b)) else { continue };
        if ia.4 || ib.4 {
            continue;
        }
        if ia.0.as_ref().is_some_and(|x| ib.1.contains(x) || Some(x) == ib.0.as_ref()) || ib.0.as_ref().is_some_and(|x| ia.1.contains(x)) {
            continue;
        }
        if (ia.2 && ib.3) || (ib.2 && ia.3) {
            continue;
        }
        let mut v = lines.to_vec();
        v.swap(n, n + 1);
        out.push((("swap", At::N(n)), v));
    }
    out
}

/// top_split(e, ops): e split at its last top-level binary operator among ops.
fn top_split<'a>(e: &'a str, ops: &[&str]) -> Option<(&'a str, String, &'a str)> {
    let (mut depth, mut best) = (0i64, None);
    for (i, c) in e.char_indices() {
        if "([".contains(c) {
            depth += 1;
        } else if ")]".contains(c) {
            depth -= 1;
        } else if depth == 0 {
            if let Some(op) = ops.iter().find(|op| e[i..].starts_with(&format!(" {} ", op))) {
                best = Some((i, *op));
            }
        }
    }
    let (i, op) = best?;
    Some((&e[..i], op.to_string(), &e[i + op.len() + 2..]))
}

fn flip(op: &str) -> &'static str {
    match op { "<" => ">", ">" => "<", "<=" => ">=", ">=" => "<=", "==" => "==", _ => "!=" }
}

fn commutes(lines: &[String]) -> Vec<Variant> {
    let mut out = vec![];
    for (n, l) in lines.iter().enumerate() {
        if let Some(m) = re!(r"^(\s*(?:if|while|\} while) \()(.*)(\)(?: goto \w+;| \{|;)?)\s*$").captures(l) {
            let g2 = &m[2];
            if let Some((a, op, b)) = top_split(g2, &["<=", ">=", "==", "!=", "<", ">"]) {
                if !g2.contains("&&") && !g2.contains("||") {
                    let mut v = lines.to_vec();
                    v[n] = format!("{}{} {} {}{}", &m[1], b, flip(&op), a, &m[3]);
                    out.push((("cmp", At::N(n)), v));
                }
            }
            continue;
        }
        if let Some(m) = re!(r"^(\s*\S.* = \(\w[\w ]*\)\()(.*)(\);)$").captures(l) {
            if let Some((a, op, b)) = top_split(&m[2], &["+", "*", "&", "|", "^"]) {
                if !a.ends_with(['<', '>', '=']) {
                    let mut v = lines.to_vec();
                    v[n] = format!("{}{} {} {}{}", &m[1], b, op, a, &m[3]);
                    out.push((("comm", At::N(n)), v));
                }
            }
        }
    }
    out
}

fn decls(lines: &[String]) -> Vec<Variant> {
    let d = re!(r"^    ((?:unsigned )?(?:int|char|short|bool|float|double|__int64)) (t\d+|v_l\d+)(\[\d+\])?;$");
    let ds: Vec<usize> = (0..lines.len()).filter(|&n| d.is_match(&lines[n])).collect();
    let mut out = vec![];
    for p in ds.windows(2) {
        let (x, y) = (p[0], p[1]);
        if y == x + 1 {
            let mut v = lines.to_vec();
            v.swap(x, y);
            out.push((("decl", At::X(String::new())), v));
            if let Some(o) = out.last_mut() {
                o.0 .1 = At::N(x);
            }
        }
    }
    for &n in &ds {
        let m = d.captures(&lines[n]).unwrap();
        if (&m[1] == "int" || &m[1] == "unsigned int") && m.get(3).is_none() && m[2].starts_with('t') {
            let ty = if &m[1] == "int" { "unsigned int" } else { "int" };
            let mut v = lines.to_vec();
            v[n] = format!("    {} {};", ty, &m[2]);
            out.push((("sign", At::N(n)), v));
        }
    }
    out
}

fn aliases(lines: &[String], first: usize) -> Vec<Variant> {
    let mut names: Vec<String> = vec![];
    for l in lines {
        for m in re!(r"\b(t\d{4,}|a\d+)\b").find_iter(l) {
            if !names.iter().any(|x| x == m.as_str()) {
                names.push(m.as_str().to_string());
            }
        }
    }
    let mut out = vec![];
    for x in names.iter().take(first) {
        let def = rx(&format!(r"^\s+{} = ", x));
        if let Some(d) = lines.iter().position(|l| def.is_match(l)) {
            if re!(r"^    \S").is_match(&lines[d]) {
                let w = rx(&format!(r"\b{}\b", x));
                let mut v = lines[..d + 1].to_vec();
                v.push(format!("    int& {}_r = {};", x, x));
                v.extend(lines[d + 1..].iter().map(|l| w.replace_all(l, regex::NoExpand(&format!("{}_r", x))).to_string()));
                out.push((("ref", At::X(x.clone())), v));
            }
        }
        let par = format!("({})", x);
        if let Some(u) = lines.iter().position(|l| l.contains(&par) && !def.is_match(l)) {
            let mut v = lines.to_vec();
            v[u] = lines[u].replacen(&par, &format!("(hs_bind({}))", x), 1);
            out.push((("bind", At::X(x.clone())), v));
        }
    }
    out
}

/// variants(text, families): (tag, text) of every single rewrite.
pub fn variants(text: &str, families: &[String]) -> Vec<((&'static str, At), String)> {
    let Some((head, body)) = text.split_once("\n{\n") else { return vec![] };
    let lines: Vec<String> = body.split('\n').map(String::from).collect();
    let fam = |f: &str| families.iter().any(|x| x == f);
    let mut gens = vec![];
    if fam("swap") {
        gens.extend(swaps(&lines));
    }
    if fam("cmp") {
        gens.extend(commutes(&lines));
    }
    if fam("decl") {
        gens.extend(decls(&lines));
    }
    if fam("alias") {
        let mut a = aliases(&lines, 4);
        a.extend(gens);
        gens = a;
    }
    gens.into_iter().map(|(tag, vl)| {
        let mut h = head.to_string();
        if tag.0 == "bind" {
            // h.rfind("\n", 0, h.rfind("FUN_")): before the signature line (no FUN_: end -1, the last char left out)
            let end = h.rfind("FUN_").unwrap_or_else(|| h.char_indices().last().map(|x| x.0).unwrap_or(0));
            let i = h[..end].rfind('\n').map(|p| p + 1).unwrap_or(0);
            h.insert_str(i, BIND);
        }
        (tag, format!("{}\n{{\n{}", h, vl.join("\n")))
    }).collect()
}

/// rank(res)
fn rank(res: &J) -> (bool, f64, f64, f64) {
    let num = |k: &str, d: f64| match res.get(k) { Some(J::Int(i)) => *i as f64, Some(J::Float(f)) => *f, Some(J::Bool(b)) => *b as i64 as f64, _ => d };
    (res.get("status").and_then(|s| s.as_str()) == Some("MATCH"), num("exact", -1.0), num("ins", -1.0), -(num("osz", 0.0) - num("size", 0.0)).abs())
}

/// exact(theirs, mine, va): the aligned share of instructions with registers kept, addresses (0x + 5 or more hex
/// digits) read as A.
pub fn exact(theirs: &[u8], mine: &[u8], va: i64) -> f64 {
    thread_local! {
        static CS: c2core::capstone::Disassembler = c2core::capstone::Disassembler::new(false).unwrap_or_else(|e| c2core::die(&e));
    }
    let f = |b: &[u8]| -> Vec<String> {
        CS.with(|d| d.disasm_all(b, va as u64).iter()
            .map(|i| re!(r"0x[0-9a-f]{5,}").replace_all(&format!("{} {}", i.mnemonic, i.op_str), "A").into_owned()).collect())
    };
    let (a, b) = (f(theirs), f(mine));
    let (ia, ib) = metrics::intern(&a, &b);
    let same: usize = metrics::matching_blocks(&ia, &ib).iter().map(|x| x.2).sum();
    crate::w8::py_round(100.0 * same as f64 / a.len().max(b.len()).max(1) as f64, 2)
}

/// score_text: compile at the corpus flags (/Z7), lbench's score, `exact` on w8_diff's bytes.
fn score_text(text: &str, path: &str, head: &J, r: &J, tag: &str) -> J {
    let out = crate::w8::root().join("work").join("scratch").join("l2c_search");
    let _ = std::fs::create_dir_all(&out);
    let va_s = jstr(jget(r, "va"));
    let src = out.join(format!("{}_{}.cpp", va_s, tag)).to_string_lossy().into_owned();
    crate::write_text(&src, text).unwrap_or_else(|_| crate::no_file(&src));
    let fl = truthy(r.get("flags")).unwrap_or_else(|| jget(head, "flags"));
    let (obj, _log) = crate::w8::compile_one(&src, &format!("{} /Z7", jstr(fl)), &format!("l2s_{}_{}_{}", jstr(jget(head, "corpus")), va_s, tag));
    let Some(obj) = obj else {
        let mut o = J::obj();
        o.set("status", J::Str("CL-ERROR".into()));
        o.set("size", jget(r, "size").clone());
        return o;
    };
    thread_local! {
        static CORP: std::cell::RefCell<Option<(String, std::rc::Rc<crate::w8::Corpus>)>> = const { std::cell::RefCell::new(None) };
    }
    let corp = CORP.with(|c| {
        let mut c = c.borrow_mut();
        if c.as_ref().is_none_or(|x| x.0 != path) {
            *c = Some((path.to_string(), std::rc::Rc::new(crate::w8::Corpus::new(path))));
        }
        c.as_ref().unwrap().1.clone()
    });
    let img = corp.image();
    let mut res = crate::w8::lbench_score(&obj, r, img, None);
    res.set("size", jget(r, "size").clone());
    let va = int16(&va_s);
    if let Ok(e) = catch(|| {
        let theirs = img.bytes_at(va, jget(r, "size").as_i64().unwrap_or(0).max(0) as usize);
        exact(&theirs, &crate::w8::ours_bytes(&obj, va).0, va)
    }) {
        res.set("exact", J::Float(e));
    }
    res
}

/// search(args): lift, then the hill-climb.
fn search(path: &str, head: &J, r: &J, rounds: i64, budget: i64, families: &[String]) -> J {
    let va = jget(r, "va").clone();
    let got = catch(|| {
        let img = open_image(&jstr(jget(head, "image")));
        let v = int16(&jstr(jget(r, "va")));
        let size = jget(r, "size").as_i64().unwrap_or(0);
        let mask = unpack(jget(r, "mask"));
        let fl = truthy(r.get("flags")).cloned().unwrap_or_else(|| jget(head, "flags").clone());
        let fl = fl.as_str().map(String::from);
        unit(img, v, size, Some(mask), fl.as_deref(), None, None).text
    });
    let mut text = match got {
        Ok(t) => t,
        Err(e) if e.kind == "SystemExit" => std::panic::panic_any(e),
        Err(e) => {
            let mut o = J::obj();
            o.set("va", va);
            o.set("status", J::Str("UNSUPPORTED".into()));
            o.set("why", J::Str(e.msg.chars().take(100).collect()));
            return o;
        }
    };
    let mut best = score_text(&text, path, head, r, "base");
    let start = best.clone();
    let (mut steps, mut tried): (Vec<String>, i64) = (vec![], 0);
    for _ in 0..rounds.max(0) {
        if best.get("status").and_then(|s| s.as_str()) == Some("MATCH") || tried >= budget {
            break;
        }
        let mut cand: Option<(J, String, (&'static str, At))> = None;
        for (k, (tag, vt)) in variants(&text, families).into_iter().enumerate() {
            if tried >= budget {
                break;
            }
            tried += 1;
            let res = score_text(&vt, path, head, r, &format!("v{}", k));
            if rank(&res) > rank(&best) && cand.as_ref().is_none_or(|c| rank(&res) > rank(&c.0)) {
                let m = res.get("status").and_then(|s| s.as_str()) == Some("MATCH");
                cand = Some((res, vt, tag));
                if m {
                    break;
                }
            }
        }
        let Some((res, vt, tag)) = cand else { break };
        best = res;
        text = vt;
        steps.push(format!("{}@{}", tag.0, match tag.1 { At::N(n) => n.to_string(), At::X(x) => x }));
    }
    let g = |j: &J, k: &str| j.get(k).cloned().unwrap_or(J::Null);
    let mut o = J::obj();
    o.set("va", va);
    o.set("size", jget(r, "size").clone());
    o.set("start", g(&start, "status"));
    o.set("start_ins", g(&start, "ins"));
    o.set("status", g(&best, "status"));
    o.set("ins", g(&best, "ins"));
    o.set("osz", g(&best, "osz"));
    o.set("start_exact", g(&start, "exact"));
    o.set("exact", g(&best, "exact"));
    o.set("steps", J::List(steps.iter().map(|s| J::Str(s.clone())).collect()));
    o.set("tried", J::Int(tried));
    o.set("text", if steps.is_empty() { J::Null } else { J::Str(text) });
    o
}

fn parser() -> crate::argp::Parser {
    use crate::argp::*;
    Parser {
        prog: "l2c_search.py",
        usage: "usage: l2c_search.py [-h] [--from FRM] [--rounds ROUNDS] [--budget BUDGET]\n                     [--jobs JOBS] [--min-ins MIN_INS] [--json JSON]\n                     [--families FAMILIES]\n                     corpus [vas ...]\n".into(),
        help: "usage: l2c_search.py [-h] [--from FRM] [--rounds ROUNDS] [--budget BUDGET]\n                     [--jobs JOBS] [--min-ins MIN_INS] [--json JSON]\n                     [--families FAMILIES]\n                     corpus [vas ...]\n\npositional arguments:\n  corpus\n  vas\n\noptions:\n  -h, --help           show this help message and exit\n  --from FRM\n  --rounds ROUNDS\n  --budget BUDGET      compiles per function\n  --jobs JOBS\n  --min-ins MIN_INS\n  --json JSON\n  --families FAMILIES\n".into(),
        args: vec![
            pos("corpus"),
            pos_many("vas"),
            opt(&["--from"], "frm"),
            opt(&["--rounds"], "rounds").int(Some(3)),
            opt(&["--budget"], "budget").int(Some(120)),
            opt(&["--jobs"], "jobs").int(Some(4)),
            opt(&["--min-ins"], "min_ins").float(None),          // default 0, an int
            opt(&["--json"], "json"),
            opt(&["--families"], "families").dflt("alias,swap,cmp,decl"),
        ],
    }
}

fn type_name(j: &J) -> &'static str {
    match j { J::Null => "NoneType", J::Bool(_) => "bool", J::Int(_) => "int", J::Float(_) => "float", J::Str(_) => "str", J::List(_) => "list", J::Obj(_) => "dict" }
}

fn main_(argv: Vec<String>) -> i32 {
    if argv.first().map(String::as_str) == Some("--variants") {
        let p = argv.get(1).cloned().unwrap_or_default();
        let fam: Vec<String> = argv.get(2).map(String::as_str).unwrap_or("alias,swap,cmp,decl").split(',').map(String::from).collect();
        let text = crate::read_text(&p).unwrap_or_else(|_| crate::no_file(&p));
        for ((k, at), v) in variants(&text, &fam) {
            let at = match at { At::N(n) => J::Int(n as i64), At::X(x) => J::Str(x) };
            println!("{}", dumps(&J::List(vec![J::Str(k.into()), at, J::Str(v)]), None));
        }
        return 0;
    }
    let a = parser().parse(&argv);
    let families: Vec<String> = a.get("families").unwrap_or("").split(',').map(String::from).collect();
    let corpus = a.get("corpus").unwrap().to_string();
    let text = crate::read_text(&corpus).unwrap_or_else(|_| crate::no_file(&corpus));
    let mut ls = text.split_inclusive('\n');
    let head = crate::json_loads(ls.next().unwrap_or(""));
    // {row["va"]: row}: a repeated va keeps its first place and its last row
    let mut rows: Vec<(String, J)> = vec![];
    for l in ls {
        let r = crate::json_loads(l);
        let k = dumps(jget(&r, "va"), None);
        match rows.iter_mut().find(|x| x.0 == k) { Some(x) => x.1 = r, None => rows.push((k, r)) }
    }
    let key = |v: &str| dumps(&J::Str(v.to_string()), None);
    let mut vas: Vec<String> = a.list("vas");
    let mut vas_keys: Vec<String> = vas.iter().map(|v| key(v)).collect();
    if let Some(frm) = a.get("frm") {
        let t = crate::read_text(frm).unwrap_or_else(|_| crate::no_file(frm));
        let min_ins = a.float("min_ins");
        let mt = if a.get("min_ins").is_some() { "float" } else { "int" };
        for l in t.split_inclusive('\n') {
            let x = crate::json_loads(l);
            if x.get("status").and_then(|s| s.as_str()) != Some("DIFF") {
                continue;
            }
            let ins = x.get("ins").cloned().unwrap_or(J::Int(0));
            let ge = match &ins {
                J::Int(i) => *i as f64 >= min_ins,
                J::Float(f) => *f >= min_ins,
                J::Bool(b) => (*b as i64) as f64 >= min_ins,
                o => raise("TypeError", format!("'>=' not supported between instances of '{}' and '{}'", type_name(o), mt)),
            };
            if !ge {
                continue;
            }
            let k = dumps(jget(&x, "va"), None);
            if rows.iter().any(|r| r.0 == k) {
                vas.push(jstr(jget(&x, "va")));
                vas_keys.push(k);
            }
        }
    }
    let jobs: Vec<&J> = vas_keys.iter().zip(&vas).map(|(k, v)| &rows.iter().find(|r| &r.0 == k).unwrap_or_else(|| raise("KeyError", crate::py_repr(v))).1).collect();
    let mut out = a.get("json").map(|p| std::fs::File::create(p).unwrap_or_else(|_| crate::no_file(p)));
    let build_of = |r: &J| truthy(r.get("c2")).map(jstr).unwrap_or_else(|| jstr(jget(&head, "c2")));
    let builds: BTreeSet<String> = jobs.iter().map(|r| build_of(r)).collect();
    let mut won = 0;
    for b in &builds {
        if a.int("jobs") < 1 {
            raise("ValueError", "Number of processes must be at least 1");
        }
        // a pool per build in the Python (fresh workers); here the lifter's build is read once per process
        std::env::set_var("C2_BUILD", b);
        if lift2il::lifter::f48().0 != if b.starts_with("13") { "4004" } else { "5004" } {
            raise("NotImplementedError", "l2c_search: rows of a 13.x and a 15.x build in one run (run them apart)");
        }
        for r in jobs.iter().filter(|r| &build_of(r) == b) {
            let res = search(&corpus, &head, r, a.int("rounds"), a.int("budget"), &families);
            let s = |k: &str| res.get(k).map(|v| v.py_str()).unwrap_or_else(|| "None".into());
            won += (s("status") == "MATCH" && s("start") != "MATCH") as i64;
            let steps = res.get("steps").map(|v| v.list().iter().map(jstr).collect::<Vec<_>>().join(" ")).unwrap_or_default();
            println!("{} {:<6} -> {:<6} exact {} -> {} ({} tried) {}", jstr(jget(&res, "va")), s("start"), s("status"), s("start_exact"), s("exact"),
                     res.get("tried").and_then(|v| v.as_i64()).unwrap_or(0), steps);
            if let Some(f) = out.as_mut() {
                let line = format!("{}\n", dumps(&res, None));
                let _ = f.write_all(if cfg!(windows) { line.replace('\n', "\r\n") } else { line }.as_bytes());
            }
        }
    }
    println!("{} of {} now MATCH", won, jobs.len());
    0
}

/// `c2scope l2c_search ..` = tools/l2c_search.py
pub fn run(argv: Vec<String>) -> i32 {
    match catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "il2c"),
    }
}
