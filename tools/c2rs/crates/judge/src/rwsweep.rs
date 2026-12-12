//! `c2scope rwsweep ..`: tools/rwsweep.py's front (argparse, explicit_this, the families, --list, the include snapshot)
//! and its cl 17.00 x64 sweep (XRun, sweep_x64, main_x64), agent O. The families, Body and the lexer are realize::rw
//! (agent M). Not ported (no traced x86 compiler to test them here): the x86 path (Run, plan_combos, the cheap units,
//! --budget / --order / --jobs) and --ci; each exits with a "not ported" line.

use il2c::argp::{self, Parser};
use indexmap::IndexMap;
use lift2il::py::{catch, raise};
use ncolsim::data::Rec;
use ncolsim::why::{edited_prio, named, whatif_edits};
use realize::nrun::{self, NRun};
use realize::rw::{self, Body, Key};
use realize::x64::adiff;
use std::path::Path;
use std::sync::Mutex;
use trace::pyjson::J;

const PY: &str = include_str!("../../../../rwsweep.py");
const FAMILIES: [&str; 16] = ["const", "guard", "paren", "cflow", "touch", "wrap", "alias", "swap", "split", "reread", "recompute", "cmp",
                              "unalias", "byval", "subst", "repair"];
type Ed = (usize, usize, String);
type Variant = (String, String, Vec<Ed>);
type Pred = IndexMap<String, Option<String>>;

/// the include snapshot's folder, removed at exit (the Python's atexit rmtree)
static SNAP_DEST: Mutex<Option<String>> = Mutex::new(None);

fn doc() -> &'static str {
    let a = PY.find("\"\"\"").unwrap() + 3;
    let b = PY[a..].find("\"\"\"").unwrap() + a;
    &PY[a..b]
}

fn re(p: &str) -> regex::Regex {
    regex::Regex::new(p).unwrap()
}

/// str(e)[-n:]
fn tail(s: &str, n: usize) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(n)..].iter().collect()
}

fn on(x: Option<i64>) -> String {
    x.map_or("None".into(), |v| v.to_string())
}

fn func_decl(pat: &str) -> String {
    let p = c2core::func_pat(pat);
    match re(r"^(\w+)@(\w+)$").captures(&p) {
        Some(m) => format!("?{}@{}@", &m[1], &m[2]),
        None => p,
    }
}

/// cheapunit._name_cls: (name, class or template name, is a template member) from a decorated name
fn name_cls(sym: &str) -> (String, Option<String>, bool) {
    if let Some(m) = re(r"^\?\?([01])(?:\?\$)?(\w+)@").captures(sym) {
        let tm = sym.chars().take(5).collect::<String>().contains("?$");
        return (format!("{}{}", if &m[1] == "1" { "~" } else { "" }, &m[2]), Some(m[2].to_string()), tm);
    }
    if let Some(o) = re(r"^\?\?(_[0-6]|[2-9A-Z])(\?\$)?(\w+)@").captures(sym) {
        if let Some((_, op)) = il2c::il2c::OPCODES.iter().find(|(k, _)| *k == &o[1]) {
            return (format!("operator{}", op), Some(o[3].to_string()), o.get(2).is_some());
        }
    }
    if let Some(t) = re(r"^\?(\w+)@\?\$(\w+)@").captures(sym) {
        return (t[1].to_string(), Some(t[2].to_string()), true);
    }
    if let Some(m) = re(r"^\?(\w+)@@").captures(sym) {
        return (m[1].to_string(), None, false);
    }
    if let Some(m) = re(r"^\?(\w+)@(\w+)@").captures(sym) {
        return (m[1].to_string(), Some(m[2].to_string()), false);
    }
    (sym.trim_matches(|c| c == '?' || c == '_' || c == '@').to_string(), None, false)
}

/// cheapunit.body_location: where the definition of `sym` is when the unit does not define it (header or None, what).
/// Deviation: the include closure skips work/toolchain (trace::incsnap::closure has no TOOLDIRS override), so a body
/// in a toolchain header is reported as not found.
fn body_location(tu: &str, text: &str, sym: &str, cl: &[String]) -> (Option<String>, String) {
    let (name, cls, tmpl) = name_cls(sym);
    let idirs: Vec<String> = cl.iter().filter(|a| (a.starts_with("/I") || a.starts_with("-I")) && a.len() > 2)
        .map(|a| std::path::absolute(&a[2..]).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| a[2..].to_string())).collect();
    let files = trace::incsnap::closure(tu, Some(text.to_string()), &idirs);
    let nm = match name.strip_prefix("operator") {
        Some(op) => format!(r"operator\s*{}", op.chars().map(|c| regex::escape(&c.to_string())).collect::<Vec<_>>().join(r"\s*")),
        None => regex::escape(&name),
    };
    let read = |f: &String| std::fs::read(f).ok().map(|b| b.iter().map(|&c| c as char).collect::<String>());
    match &cls {
        Some(cls) => {
            let cdef = re(&format!(r"\b(?:class|struct)\s+{}\b[^;{{(]*\{{", regex::escape(cls)));
            let mdef = re(&format!(r"\b{}\s*(?:<[^;{{}}]*>)?\s*::\s*{}\s*\(", regex::escape(cls), nm));
            for f in files.iter().skip(1) {
                if read(f).is_some_and(|b| mdef.is_match(&b)) {
                    return (Some(f.clone()), format!("{}::{} defined there", cls, name));
                }
            }
            for f in files.iter().skip(1) {
                let Some(body) = read(f) else { continue };
                if let Some(m) = cdef.find(&body) {
                    let pre: Vec<char> = body[..m.start()].chars().collect();
                    let head: String = pre[pre.len().saturating_sub(300)..].iter().collect();
                    let what = if tmpl || re(r"template\s*<[^;{}]*>\s*$").is_match(&head) { "template " } else { "" };
                    return (Some(f.clone()), format!("{}class {} (the member {} is inside the class body)", what, cls, name));
                }
            }
        }
        None => {
            let fdef = re(&format!(r"\b{}\s*\([^;{{}}]*\)\s*(?:const\s*)?\{{", nm));
            for f in files.iter().skip(1) {
                if read(f).is_some_and(|b| fdef.is_match(&b)) {
                    return (Some(f.clone()), format!("{} defined there", name));
                }
            }
        }
    }
    (None, format!("no definition of {} found in the unit or its headers", cls.map_or(name.clone(), |c| format!("{}::{}", c, name))))
}

/// Insert `this->` before calls of the class's own members written without an object.
fn explicit_this(text: &str, f: &il2c::il2c::Def, cls: Option<&str>) -> (String, usize) {
    let Some(cls) = cls else { return (text.to_string(), 0) };
    let Some(m) = re(&format!(r"\b(?:class|struct)\s+{}\b[^;{{]*\{{", regex::escape(cls))).find(text) else { return (text.to_string(), 0) };
    let cbody = &text[m.end()..il2c::il2c::match_brace(text, m.end() - 1)];
    let mut members: std::collections::HashSet<String> = re(r"\b([A-Za-z_]\w*)\s*\(").captures_iter(cbody).map(|c| c[1].to_string()).collect();
    members.retain(|x| !rw::KEYWORDS.contains(&x.as_str()) && x != cls);
    let toks = rw::lex(text, f.2, f.3);
    let n = toks.len().saturating_sub(1);
    let ins: Vec<usize> = (0..n).filter(|&i| members.contains(&toks[i].0) && toks[i + 1].0 == "("
        && (i == 0 || !matches!(toks[i - 1].0.as_str(), "." | "->" | "::"))).map(|i| toks[i].1).collect();
    let mut t = text.to_string();
    for &s in ins.iter().rev() {
        t.insert_str(s, "this->");
    }
    (t, ins.len())
}

fn apply(text: &str, edits: &[Ed]) -> String {
    let pre = rw::prelude_for(text);
    let mut es = edits.to_vec();
    es.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
    let mut t = text.to_string();
    for (s, e, r) in &es {
        t = format!("{}{}{}", &t[..*s], r, &t[*e..]);
    }
    pre + &t
}

/// itertools.combinations(range(n), k), in its order
fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = vec![];
    if k > n {
        return out;
    }
    let mut c: Vec<usize> = (0..k).collect();
    loop {
        out.push(c.clone());
        let Some(i) = (0..k).rev().find(|&i| c[i] != i + n - k) else { return out };
        c[i] += 1;
        for j in i + 1..k {
            c[j] = c[j - 1] + 1;
        }
    }
}

// ------------------------------------------------------------------------------------------------- the x64 sweep

/// One traced x64 compile (ncolsim.NRun) with the measures rwsweep compares: shape (registers masked), keys.
struct XRun {
    r: NRun,
    shape: Vec<Key>,
    keys: Vec<Key>,
}

/// XRun(src, func, cl, work); Err((exception type, str(e)))
fn xrun(src: &str, func: &str, cl: &[String], work: &str) -> Result<XRun, (&'static str, String)> {
    let keep = Path::new(work).join("r").to_string_lossy().to_string();
    let r = match catch(|| NRun::new(src, func, cl, &keep)) {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(("RuntimeError", e)),
        Err(e) => return Err((e.kind, e.msg)),
    };
    let shape = r.instrs.raw.iter().map(|x| rw::mask(x, true)).collect();
    let keys = r.instrs.raw.iter().map(|x| rw::key(x, true)).collect();
    Ok(XRun { r, shape, keys })
}

/// ncolsim.gap: prio(b) - prio(a) as traced, the lifetime-index tie folded in; None when either is missing
fn gap(f: &Rec, a: &str, b: &str) -> Option<i64> {
    let (ca, cb) = (nrun::cand(f, a)?, nrun::cand(f, b)?);
    let (pa, pb) = (nrun::traced_prio(f, a)?, nrun::traced_prio(f, b)?);
    let mut g = pb - pa;
    if g == 0 && ca.index.unwrap_or(0) > cb.index.unwrap_or(0) {
        g = 1;
    }
    Some(g)
}

/// all(pred[k] == got.get(k, pred[k]) for k in pred if named(k))
fn pred_ok(pred: &Pred, got: &IndexMap<String, String>) -> bool {
    pred.iter().filter(|(k, _)| named(k)).all(|(k, v)| got.get(k).is_none_or(|g| v.as_deref() == Some(g.as_str())))
}

struct Row {
    i: usize,
    r: XRun,
    shape: i64,
    regs: i64,
    d: nrun::Delta,
    chg: IndexMap<String, (String, String)>,
    ok: Option<bool>,
    dgap: Option<i64>,
    sc: Option<(i64, i64)>,
}

struct Sweep<'a> {
    out: String,
    make: &'a dyn Fn(&[usize]) -> String,
    func: String,
    cl: Vec<String>,
}

impl Sweep<'_> {
    fn build(&self, t: &str, ids: &[usize]) -> Result<XRun, (&'static str, String)> {
        let d = Path::new(&self.out).join(t);
        let _ = std::fs::create_dir_all(&d);
        let p = d.join(format!("{}.cpp", t)).to_string_lossy().to_string();
        if let Err(e) = il2c::write_text(&p, &(self.make)(ids)) {
            return Err(("OSError", e.to_string()));
        }
        xrun(&p, &self.func, &self.cl, &d.to_string_lossy())
    }
}

/// The x64 measuring loop of rwsweep (sweep_x64): every single compiled and traced, its NColor inputs read as whatif
/// edits and the model's registers checked; combinations of the code-neutral singles predicted, the best `verify`
/// compiled. Prints as the Python does (the returned dict is not used by rwsweep's main).
#[allow(clippy::too_many_arguments)]
fn sweep_x64(sw: &Sweep, descs: &[(String, String)], ab: Option<(&str, &str)>, want: &IndexMap<String, String>, max_combo: i64, verify: i64,
             orig: Option<&c2core::listing::Instrs>, conflict: &dyn Fn(usize, usize) -> bool, show_all: bool, tag: &str) {
    let out = &sw.out;
    let _ = std::fs::create_dir_all(out);
    let sc = |r: &XRun| orig.map(|o| (c2core::tsweep::rdiff(&r.r.instrs, o, true), c2core::tsweep::bdiff(&r.r.instrs, o, true)));
    let base = sw.build("base", &[]).unwrap_or_else(|(k, m)| raise(k, m));
    let bf = &base.r.f;
    let g0 = ab.and_then(|(a, b)| gap(bf, a, b));
    let breg = nrun::regs_of(bf);
    let regs_txt: Vec<String> = breg.iter().filter(|(k, _)| named(k)).map(|(k, v)| format!("{}={}", k, v)).collect();
    println!("baseline: {} instructions, registers {}{}{}", base.r.instrs.raw.len(), regs_txt.join(" "),
             match (ab, g0) {
                 (Some((a, b)), Some(g)) => format!(", gap {:+} ({} {}, {} {})", g, a, on(nrun::traced_prio(bf, a)), b, on(nrun::traced_prio(bf, b))),
                 _ => String::new(),
             },
             sc(&base).map(|s| format!(", rdiff {}, bdiff {}", s.0, s.1)).unwrap_or_default());
    if !want.is_empty() {
        let miss: Vec<&str> = want.keys().filter(|k| !breg.contains_key(*k)).map(|k| k.as_str()).collect();
        if !miss.is_empty() {
            println!("  (not NColor candidates of the baseline: {})", miss.join(", "));
        }
    }
    let mut rows: Vec<Row> = vec![];
    let mut failed = 0;
    for i in 0..descs.len() {
        let r = match sw.build(&format!("{}{:04}", tag, i), &[i]) {
            Ok(r) => r,
            Err((_, e)) => {
                failed += 1;
                if show_all {
                    println!("  {}{:04} failed: {} | {}", tag, i, descs[i].1, tail(&e, 160));
                }
                continue;
            }
        };
        let d = nrun::run_delta(bf, &base.r.il_fn, &r.r.f, &r.r.il_fn);
        let rr = nrun::regs_of(&r.r.f);
        let chg: IndexMap<String, (String, String)> = breg.iter().filter(|(k, _)| named(k)).filter_map(|(k, v)| match rr.get(k) {
            Some(w) if w != v => Some((k.clone(), (v.clone(), w.clone()))),
            _ => None,
        }).collect();
        let pred = if d.blocks { None } else { Some(nrun::predict(bf, &d.edits).unwrap_or_else(|e| raise("SystemExit", e))) };
        let ok = pred.as_ref().map(|p| pred_ok(p, &rr));
        let dgap = match (ab, g0) {
            (Some((a, b)), Some(g0)) => gap(&r.r.f, a, b).map(|g| g - g0),
            _ => None,
        };
        rows.push(Row { i, shape: adiff(&r.shape, &base.shape), regs: adiff(&r.keys, &base.keys), sc: sc(&r), r, d, chg, ok, dgap });
    }
    let inert = |x: &Row| x.regs == 0 && x.chg.is_empty() && x.d.edits.is_empty() && !x.d.blocks && x.dgap.unwrap_or(0) == 0;
    println!("{} measured, {} failed to compile, {} changed nothing (code, registers, NColor inputs)", rows.len(), failed,
             rows.iter().filter(|x| inert(x)).count());
    let flags = |d: &nrun::Delta| {
        let f: Vec<&str> = [("blocks", d.blocks), ("ranges", !d.ranges.is_empty()), ("live", d.live), ("new", !d.new.is_empty()), ("gone", !d.gone.is_empty())]
            .iter().filter(|x| x.1).map(|x| x.0).collect();
        if f.is_empty() { "-".to_string() } else { f.join(",") }
    };
    println!("   id   family shape regs {}{} inputs  predicted  edits / registers / rewrite", if orig.is_some() { "rdiff bdiff " } else { "" },
             if ab.is_some() { "dgap " } else { "" });
    let mut shown: Vec<&Row> = rows.iter().filter(|x| show_all || !inert(x)).collect();
    shown.sort_by_key(|x| (x.sc.unwrap_or((0, 0)), x.shape, x.dgap.unwrap_or(0), x.i));
    for x in shown {
        let (fam, desc) = &descs[x.i];
        let chg: Vec<String> = x.chg.iter().map(|(k, (a, b))| format!("{}:{}->{}", k, a, b)).collect();
        println!("  {}{:04} {:<6} {:5} {:4} {}{} {:<12} {:<5}  {} | {} | {}", tag, x.i, fam, x.shape, x.regs,
                 x.sc.map(|s| format!("{:5} {:5} ", s.0, s.1)).unwrap_or_default(),
                 if ab.is_none() { String::new() } else { x.dgap.map_or("   ? ".to_string(), |g| format!("{:+4} ", g)) },
                 flags(&x.d), match x.ok { Some(true) => "ok", Some(false) => "MISS", None => "-" },
                 if x.d.edits.is_empty() { "-".to_string() } else { x.d.edits.join(" ") },
                 if chg.is_empty() { "-".to_string() } else { chg.join(" ") }, desc);
    }
    let pr: Vec<&Row> = rows.iter().filter(|x| x.ok.is_some() && (!x.d.edits.is_empty() || !x.chg.is_empty())).collect();
    let outside = |x: &Row| !x.d.ranges.is_empty() || !x.d.new.is_empty() || !x.d.gone.is_empty();
    let okn = |v: &mut dyn Iterator<Item = &&Row>| v.filter(|x| x.ok == Some(true)).count();
    println!("model: {} of {} singles that moved an input or a register have the predicted registers; {} of {} among those whose inputs \
              are all edits (no moved range, no new or gone candidate)", okn(&mut pr.iter()), pr.len(),
             okn(&mut pr.iter().filter(|x| !outside(x))), pr.iter().filter(|x| !outside(x)).count());
    let nb = rows.iter().filter(|x| x.d.blocks && !x.chg.is_empty()).count();
    if nb > 0 {
        println!("{} singles changed the block structure at NColor (not predicted; measured only)", nb);
    }
    let hit = |regs: &IndexMap<String, String>| !want.is_empty() && want.iter().all(|(k, v)| regs.get(k) == Some(v));
    let mut found = 0;
    for x in &rows {
        if x.shape == 0 && hit(&nrun::regs_of(&x.r.r.f)) {
            found += 1;
            let t = format!("{}{:04}", tag, x.i);
            println!("FOUND {} ({}): the wanted registers, code-neutral -> {}", t, descs[x.i].1, Path::new(out).join(&t).display());
        }
    }
    // combinations: code-neutral singles whose inputs or registers moved, blocks unchanged
    let mut pool: Vec<usize> = (0..rows.len()).filter(|&k| rows[k].shape == 0 && !rows[k].d.blocks && (!rows[k].d.edits.is_empty() || !rows[k].chg.is_empty())).collect();
    if let Some(b0) = sc(&base) {
        let more: Vec<usize> = (0..rows.len()).filter(|&k| rows[k].shape != 0 && !rows[k].d.blocks && rows[k].sc.unwrap() < b0 && !pool.contains(&k)).take(8).collect();
        pool.extend(more);
    }
    pool.truncate(16);
    let mut combos: Vec<(i64, i64, usize, usize, Vec<usize>, Pred)> = vec![];
    for n in 2..=max_combo.max(1) as usize {
        for c in combinations(pool.len(), n) {
            let ids: Vec<usize> = c.iter().map(|&k| rows[pool[k]].i).collect();
            if combinations(ids.len(), 2).iter().any(|p| conflict(ids[p[0]], ids[p[1]])) {
                continue;
            }
            let edits: Vec<String> = c.iter().flat_map(|&k| rows[pool[k]].d.edits.iter().cloned()).collect();
            let Ok(pred) = nrun::predict(bf, &edits) else { continue };
            let nw = want.iter().filter(|(k, v)| pred.get(*k).is_some_and(|p| p.as_deref() == Some(v.as_str()))).count() as i64;
            let pg = ab.and_then(|(a, b)| {
                let p = catch(|| edited_prio(nrun::cands(bf), bf.st(), &whatif_edits(&edits))).ok()?.ok()?;
                let (ca, cb) = (nrun::cand(bf, a)?, nrun::cand(bf, b)?);
                let pa = p.get(&ca.name).copied().or(nrun::traced_prio(bf, a))?;
                let pb = p.get(&cb.name).copied().or(nrun::traced_prio(bf, b))?;
                Some(pb - pa)
            });
            let side = pred.iter().filter(|(k, v)| named(k) && v.as_deref() != breg.get(*k).map(|s| s.as_str()) && !want.contains_key(*k)).count();
            combos.push((-nw, pg.unwrap_or(0), side, n, ids, pred));
        }
    }
    combos.sort_by_key(|c| (c.0, c.1, c.2, c.3));
    let nv = (verify.max(0) as usize).min(combos.len());
    println!("{} code-neutral singles combinable; {} combinations predicted, verifying {}", pool.len(), combos.len(), nv);
    for (_nw, pg, _side, _n, ids, pred) in &combos[..nv] {
        let t = format!("c_{}", ids.iter().map(|i| format!("{:04}", i)).collect::<Vec<_>>().join("_"));
        let r = match sw.build(&t, ids) {
            Ok(r) => r,
            Err((_, e)) => {
                println!("  {} failed: {}", t, tail(&e, 120));
                continue;
            }
        };
        let got = nrun::regs_of(&r.r.f);
        let ok = pred_ok(pred, &got);
        let ks: Vec<&String> = if want.is_empty() { pred.keys().collect() } else { want.keys().collect() };
        let ks: Vec<&String> = ks.into_iter().filter(|k| pred.contains_key(*k) && named(k)).collect();
        let shape = adiff(&r.shape, &base.shape);
        println!("  {:<18} shape {} regs {}{}  predicted {}  traced {}  {}{}",
                 ids.iter().map(|i| format!("{}{:04}", tag, i)).collect::<Vec<_>>().join("+"), shape, adiff(&r.keys, &base.keys),
                 sc(&r).map(|s| format!("  rdiff {} bdiff {}", s.0, s.1)).unwrap_or_default(),
                 ks.iter().map(|k| format!("{}={}", k, pred[*k].as_deref().unwrap_or("None"))).collect::<Vec<_>>().join(" "),
                 ks.iter().map(|k| format!("{}={}", k, got.get(*k).map_or("None", |s| s.as_str()))).collect::<Vec<_>>().join(" "),
                 if ok { "ok" } else { "MISS" },
                 match ab {
                     Some((a, b)) => format!("  gap predicted {:+} real {}", pg, on(gap(&r.r.f, a, b))),
                     None => String::new(),
                 });
        if shape == 0 && hit(&got) {
            found += 1;
            println!("FOUND {}: the wanted registers, code-neutral -> {}", t, Path::new(out).join(&t).display());
        }
    }
    if !want.is_empty() && found == 0 {
        println!("NOT FOUND: no single or verified combination gives {} with the same code",
                 want.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" "));
    }
}

// ------------------------------------------------------------------------------------------------- main

fn split_want(w: Option<&str>) -> Option<(String, String)> {
    let w = w.filter(|s| !s.is_empty())?;
    let p: Vec<&str> = w.split('>').collect();
    if p.len() != 2 {
        raise("ValueError", if p.len() > 2 { "too many values to unpack (expected 2)".to_string() } else { "not enough values to unpack (expected 2, got 1)".to_string() });
    }
    Some((p[0].to_string(), p[1].to_string()))
}

fn parser() -> Parser {
    let usage = format!("usage: {}\n", doc().replace("\r\n", "\n").trim());
    Parser { prog: "rwsweep.py", usage: usage.clone(), help: usage,
        args: vec![argp::pos("tu"), argp::opt(&["--func"], "func").req(), argp::opt(&["--asm-vs"], "asm_vs"), argp::opt(&["--want"], "want"),
                   argp::opt(&["--pass"], "k").int(Some(2)),
                   argp::opt(&["--families"], "families").dflt("wrap,alias,swap,split,reread,touch,cflow,cmp,paren,guard,const,unalias,byval,subst"),
                   argp::opt(&["--vars"], "vars"), argp::opt(&["--jobs"], "jobs").int(Some(8)), argp::opt(&["--max-combo"], "max_combo").int(Some(2)),
                   argp::opt(&["--verify"], "verify").int(Some(8)), argp::opt(&["--limit"], "limit").int(None), argp::flag(&["--list"], "list"),
                   argp::flag(&["--all"], "all"), argp::opt(&["--want-regs"], "want_regs"), argp::opt(&["--cheap"], "cheap").dflt("auto"),
                   argp::opt(&["--budget"], "budget").float(None), argp::opt(&["--order"], "order").choices(&["auto", "ids", "spread"]).dflt("auto"),
                   argp::opt(&["--stage"], "stage"), argp::opt(&["--ci"], "ci")] }
}

fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let b = c2core::Build::select(None);
    let _ = c2core::c2build::hooks(&b, "regs", true);
    let _ = c2core::c2build::hooks(&b, "scratch", true);
    ncolsim::model::set_walk(vec![]);
    let (argv, mut cl) = match argv.iter().position(|x| x == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let a = parser().parse(&argv);
    if a.get("ci").is_some() {
        // the row check and ci_verify: the CI rule compiles the full unit by the row's own (x86) compiler
        eprintln!("rwsweep: not ported: --ci (lbench.ci_verify, the x86 path); use tools/rwsweep.py");
        return 1;
    }
    let _ = split_want(a.get("want"));
    let tu = a.get("tu").unwrap().to_string();
    let raw0 = il2c::read_text(&tu).unwrap_or_else(|_| il2c::no_file(&tu));
    let hdr = std::path::absolute(&tu).unwrap_or_else(|_| tu.clone().into()).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut text = re(r#"#include "([^"/][^"]*)""#).replace_all(&raw0, |m: &regex::Captures| {
        let p = hdr.join(&m[1]);
        if p.exists() { format!("#include \"{}\"", p.to_string_lossy()) } else { m[0].to_string() }
    }).to_string();
    let func0 = a.get("func").unwrap().to_string();
    let func = func_decl(&func0);
    let defined = match catch(|| il2c::il2c::body_of(&text, &func)) {
        Ok(_) => true,
        Err(e) if e.kind == "SystemExit" => false,
        Err(e) => raise(e.kind, e.msg),
    };
    if !defined {
        let (wh, what) = body_location(&tu, &text, &func0, &cl);
        raise("SystemExit", match wh {
            Some(w) => format!("not rewritable here: body in {} ({}); the unit defines no {}", w, what, func0),
            None => format!("not rewritable here: {}; definition of {} not found in the TU", what, func0),
        });
    }
    let list = a.flag("list");
    let mut snap = None;
    if !list {
        let s = trace::incsnap::Snapshot::new(&tu, &cl, &trace::incsnap::new_dest("rwsweep_inc_"), Some(text.clone()));
        *SNAP_DEST.lock().unwrap() = Some(s.dest.clone());
        text = s.text(&text);
        cl = s.cl.clone();
        snap = Some(s);
    }
    let tfunc = if re(r"^\?\w+@\w+@@$").is_match(&func) { func[..func.len() - 1].to_string() } else { func.clone() };
    let cls = re(r"^\?(\w+)@(\w+)@").captures(&func).map(|m| m[2].to_string());
    let raw = text.clone();
    let (text, nthis) = explicit_this(&text, &il2c::il2c::body_of(&text, &func), cls.as_deref());
    let f = il2c::il2c::body_of(&text, &func);
    let mut body = Body::new(&text, &f, cls.as_deref());
    let fams = a.get("families").unwrap().to_string();
    let mut variants: Vec<Variant> = vec![];
    for fam in fams.split(',') {
        if fam == "this" {
            continue;
        }
        let Some(g) = rw::family(fam) else {
            raise("SystemExit", format!("unknown family {} (families: this, {})", il2c::py_repr(fam), FAMILIES.join(", ")));
        };
        variants.extend(g(&mut body));
    }
    if let Some(v) = a.get("vars") {
        let pat = re(&format!(r"\b({})\b", v.split(',').map(regex::escape).collect::<Vec<_>>().join("|")));
        variants.retain(|x| pat.is_match(&x.1));
    }
    if let Some(n) = a.get("limit").map(|_| a.int("limit")).filter(|&n| n != 0) {
        // variants[:n] (a negative n drops from the end)
        let k = if n < 0 { variants.len().saturating_sub((-n) as usize) } else { (n as usize).min(variants.len()) };
        variants.truncate(k);
    }
    let mut count: IndexMap<&str, usize> = IndexMap::new();
    for v in &variants {
        *count.entry(v.0.as_str()).or_default() += 1;
    }
    println!("{} variables, {} statements, {} variants ({})", body.vars.len(), body.starts.len(), variants.len(),
             count.iter().map(|(k, n)| format!("{} {}", k, n)).collect::<Vec<_>>().join(", "));
    if list {
        for (i, v) in variants.iter().enumerate() {
            println!("  v{:04} {:<6} {}", i, v.0, v.1);
        }
        return 0;
    }
    if variants.is_empty() {
        println!("no variant: the families {} have no site in the body; nothing compiled", fams);
        return 0;
    }
    println!("include snapshot: {}", snap.as_ref().unwrap().summary());
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64") && b.get("hooks").is_some_and(|h| h.get("ncol").is_some());
    if !x64 {
        eprintln!("rwsweep: not ported: x86 path (Run, the cheap units, --budget/--order); use tools/rwsweep.py for {}", b.name);
        return 1;
    }
    main_x64(&a, &b, &tu, &func, &cl, &text, &raw, &variants, &tfunc, nthis);
    0
}

/// rwsweep under cl 17.00 x64: the same families and variants, measured on NColor (sweep_x64).
#[allow(clippy::too_many_arguments)]
fn main_x64(a: &argp::Ns, b: &c2core::Build, tu: &str, func: &str, cl: &[String], text: &str, raw: &str, variants: &[Variant], tfunc: &str, nthis: usize) {
    let ab = split_want(a.get("want"));
    // variant_dir: work/rwsweep/<unit>@<build>[/<stage>], emptied
    let mut out = c2core::c2build::root().join("work").join("rwsweep").join(sweep::tsweep::out_name(tu, Some(func), b) + "@" + &b.name);
    if let Some(s) = a.get("stage").filter(|s| !s.is_empty()) {
        out = out.join(s);
    }
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap_or_else(|e| raise("FileExistsError", e.to_string()));
    let out = out.to_string_lossy().to_string();
    // write_variants: <out>/variants.jsonl
    let mut jl = String::new();
    for (i, (fam, desc, edits)) in variants.iter().enumerate() {
        let mut m = IndexMap::new();
        m.insert("id".to_string(), J::Str(format!("v{:04}", i)));
        m.insert("family".to_string(), J::Str(fam.clone()));
        m.insert("rewrite".to_string(), J::Str(desc.clone()));
        m.insert("line".to_string(), edits.first().map_or(J::Null, |e| J::Int(text[..e.0].matches('\n').count() as i64 + 1)));
        jl += &trace::pyjson::dumps(&J::Obj(m), None);
        jl.push('\n');
    }
    il2c::write_text(&Path::new(&out).join("variants.jsonl").to_string_lossy(), &jl).unwrap_or_else(|e| raise("OSError", e.to_string()));
    let orig = a.get("asm_vs").map(|p| c2core::listing::orig_instrs(Path::new(p), true).unwrap_or_else(|e| c2core::die(&e)));
    let pre = rw::prelude_for(raw);
    if !pre.is_empty() {
        let one = |t: &str, src: &str| -> Result<XRun, (&'static str, String)> {
            let d = Path::new(&out).join(t);
            let _ = std::fs::create_dir_all(&d);
            let p = d.join(format!("{}.cpp", t)).to_string_lossy().to_string();
            il2c::write_text(&p, src).map_err(|e| ("OSError", e.to_string()))?;
            xrun(&p, tfunc, cl, &d.to_string_lossy())
        };
        match one("raw", raw).and_then(|r0| one("orig", &(pre.clone() + raw)).map(|r1| (r0, r1))) {
            Ok((r0, r1)) => {
                if r0.keys != r1.keys {
                    println!("WARNING: the helper prelude alone changes the code; variants are measured against the baseline with it");
                }
            }
            Err((_, e)) => println!("raw baseline failed: {}", tail(&e, 160)),
        }
    }
    if nthis > 0 {
        println!("{} member calls given `this->`", nthis);
    }
    let make = |ids: &[usize]| apply(text, &ids.iter().flat_map(|&i| variants[i].2.iter().cloned()).collect::<Vec<_>>());
    let sw = Sweep { out: out.clone(), make: &make, func: tfunc.to_string(), cl: cl.to_vec() };
    let descs: Vec<(String, String)> = variants.iter().map(|v| (v.0.clone(), v.1.clone())).collect();
    let want = rw::parse_want_regs(a.get("want_regs").unwrap_or(""));
    sweep_x64(&sw, &descs, ab.as_ref().map(|(x, y)| (x.as_str(), y.as_str())), &want, a.int("max_combo"), a.int("verify"), orig.as_ref(),
              &|i, j| rw::overlap(&variants[i].2, &variants[j].2), a.flag("all"), "v");
    println!("variants: {}/v<id>/v<id>.cpp", out);
}

/// `c2scope rwsweep ARGS..`: an uncaught exception prints as Python's (the traceback's last line), exit 1
pub fn run(argv: Vec<String>) -> i32 {
    c2core::die_raises(true);
    let r = catch(|| main(argv));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    if let Some(d) = SNAP_DEST.lock().unwrap().take() {
        let _ = std::fs::remove_dir_all(d);
    }
    report(r)
}

/// helpersweep.main_x64 (sweep::helpersweep::X64 hook): the sites as `bind` variants, measured by sweep_x64 (tag s)
pub fn helpersweep_x64(j: &sweep::helpersweep::X64Job) -> i32 {
    c2core::die_raises(true);
    ncolsim::model::set_walk(vec![]);
    let r = catch(|| {
        let b = j.build;
        let out = c2core::c2build::root().join("work").join("helpersweep").to_string_lossy().to_string() + "\\"
            + &sweep::tsweep::out_name(j.tu, Some(j.func), b) + "@" + &b.name;
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(&out).unwrap_or_else(|e| raise("FileExistsError", e.to_string()));
        let orig = j.asm_vs.map(|p| c2core::listing::orig_instrs(Path::new(p), true).unwrap_or_else(|e| c2core::die(&e)));
        let make = |ids: &[usize]| sweep::helpersweep::apply_sites(j.text, &ids.iter().map(|&i| (j.sites[i].1, j.sites[i].2, j.sites[i].3.clone())).collect::<Vec<_>>());
        let sw = Sweep { out: out.clone(), make: &make, func: j.func.to_string(), cl: j.cl.to_vec() };
        let descs: Vec<(String, String)> = j.sites.iter().map(|s| ("bind".to_string(), format!("{}: &{} -> &hs_bind({})", s.0, s.3, s.3))).collect();
        sweep_x64(&sw, &descs, Some(j.want), &rw::parse_want_regs(j.want_regs.unwrap_or("")), j.max_combo, j.verify, orig.as_ref(), &|_, _| false, false, "s");
        println!("variants: {}/s<id>/s<id>.cpp", out);
        0
    });
    use std::io::Write;
    let _ = std::io::stdout().flush();
    report(r)
}

fn report(r: Result<i32, lift2il::py::PyErr>) -> i32 {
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
