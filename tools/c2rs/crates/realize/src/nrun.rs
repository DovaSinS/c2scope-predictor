//! What realize.py's x64 path takes from tools/ncolsim.py besides the model (crates/ncolsim): NRun (one traced
//! 17.00 compile of a function), app_delta / run_delta (NColor's inputs moved between two runs), temp_sigs / regs_as
//! (compiler temporaries matched across compiles), il_predict, lists_of with the `il_fn` branch, the small readers.

use c2core::listing::Instrs;
use indexmap::IndexMap;
use ncolsim::data::{Cand, Rec, RecX};
use ncolsim::model::{alias, blockof};
use ncolsim::why;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use trace::pyjson::J;

pub use why::{is_temp, named, short};

/// One traced 17.00 compile of `src`, function `func`.
pub struct NRun {
    pub f: Rec,
    pub fx: RecX,
    pub il_fn: Vec<String>,
    pub func: String,
    pub asm: String,
    pub instrs: Instrs,
    pub lines: BTreeMap<i64, Vec<i64>>,
    pub nblocks: usize,
}

/// {function name: {NColor block: [line words]}} from the IL dumped at NColor's entry
fn il_line_blocks(text: &str) -> IndexMap<String, BTreeMap<i64, Vec<i64>>> {
    let mut out: IndexMap<String, BTreeMap<i64, Vec<i64>>> = IndexMap::new();
    let mut cur: Option<String> = None;
    let mut b = -1i64;
    for ln in text.split('\n') {
        if let Some(_r) = ln.strip_prefix("E ") {
            let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
            let kind: i64 = head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).unwrap_or(-1);
            if kind == 6 {
                let nm = if rest.contains('"') { rest.split('"').nth(1).unwrap_or("").to_string() } else { "?".to_string() };
                out.entry(nm.clone()).or_default();
                cur = Some(nm);
                b = -1;
            } else {
                cur = None;
            }
            continue;
        }
        let Some(c) = &cur else { continue };
        let Some(r) = ln.strip_prefix("T ") else { continue };
        let f: Vec<&str> = r.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        let m = out.get_mut(c).unwrap();
        if f[0] == "B" {
            b += 1;
            if f.get(1) != Some(&"0") {
                m.entry(b).or_default();
            }
        } else if f[0] == "I" && f.len() > 3 && b >= 0 {
            if let Ok(w) = f[3].parse::<i64>() {
                m.entry(b).or_default().push(w);
            }
        }
    }
    out
}

/// The T lines dumped at NColor's entry event of `func`, without the `T ` prefix.
pub fn il_fn_lines(text: &str, func: &str) -> Vec<String> {
    let (mut out, mut cur) = (vec![], false);
    let q = format!("\"{}\"", func);
    for ln in text.split('\n') {
        if ln.starts_with("E ") {
            let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
            let kind: i64 = head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).unwrap_or(-1);
            cur = kind == 6 && rest.contains(&q);
            if cur {
                out = vec![];
            }
            continue;
        }
        if cur {
            if let Some(r) = ln.strip_prefix("T ") {
                out.push(r.to_string());
            }
        }
    }
    out
}

fn errors_of(out: &str) -> String {
    let v: Vec<&str> = crate::rw::re!(r"error C\d+:[^\n]*").find_iter(out).map(|m| m.as_str()).collect();
    crate::rw::pfx(&v.join(" "), 200).to_string()
}

impl NRun {
    /// Err: the RuntimeError's text (compile error / not allocated by NColor)
    pub fn new(src: &str, func: &str, cl: &[String], keep: &str) -> Result<NRun, String> {
        let c = trace::driver::Ctx::new();
        let hk = ncolsim::c2ncol::nrun_hooks(&c.b).unwrap_or_else(|e| c2core::die(&e));
        let cl: Vec<String> = if cl.is_empty() { vec!["/O2".into()] } else { cl.to_vec() };
        let t = trace::driver::run_trace(&c, src, &hk, &cl, None, Some(keep), false, true, Some(func), None);
        let text = t.text.replace("\r\n", "\n");
        let all = ncolsim::c2ncol::parse_all_j(&text).unwrap_or_else(|e| lift2il::py::raise("Exception", e));
        let mut fns: Vec<J> = all.into_iter().filter(|f| f.get("cands").map(|x| x.truthy()).unwrap_or(false)
            && c2core::func_match(func, &f.get("func").and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or_default())).collect();
        if hk.iter().any(|h| h == ncolsim::c2ncol::regset_hook()) {
            for f in fns.iter_mut() {
                if !f.has("regsets") {
                    f.set("regsets", J::List(vec![]));
                }
            }
        }
        if fns.is_empty() {
            let err = errors_of(&t.out);
            return Err(if !err.is_empty() { format!("compile error: {}", err) } else { format!("function {} not allocated by NColor", func) });
        }
        let (f, fx) = ncolsim::data::rec_of(&fns[0]);
        let fname = f.func.clone();
        let il_fn = il_fn_lines(&text, &fname);
        let stem = Path::new(src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let asm = Path::new(&trace::driver::keep_path(keep)).join(format!("{}.asm", stem)).to_string_lossy().to_string();
        let instrs = c2core::listing::listing_instrs(Path::new(&asm), func, true).unwrap_or_default();
        let lb = il_line_blocks(&text);
        let words = match lb.get(&fname).filter(|m| !m.is_empty()) {
            Some(m) => m.clone(),
            None => lb.values().next().cloned().unwrap_or_default(),
        };
        let mut line0: Option<i64> = None;
        if let Ok(bytes) = std::fs::read(&asm) {
            let lt = trace::driver::read_cp1252(&bytes);
            if let Ok((i, _j)) = c2core::listing::listing_proc(&lt, func) {
                line0 = crate::rw::re!(r"(?m)^; (\d+)\s+:").captures(&lt[i..]).and_then(|m| m[1].parse().ok());
            }
        }
        let lines = words.iter().map(|(b, ws)| {
            let v: Vec<i64> = match line0 {
                Some(l0) if l0 != 0 => ws.iter().filter(|&&w| w > 0).map(|w| l0 + w - 1).collect::<BTreeSet<_>>().into_iter().collect(),
                _ => vec![],
            };
            (*b, v)
        }).collect();
        Ok(NRun { f, fx, il_fn, func: fname, asm, instrs, nblocks: words.len(), lines })
    }
}

pub fn cands(f: &Rec) -> &[Cand] {
    f.cands.as_deref().unwrap_or(&[])
}

/// ncolsim._cand: by full name, then by short name
pub fn cand<'a>(f: &'a Rec, name: &str) -> Option<&'a Cand> {
    cands(f).iter().find(|c| c.name == name).or_else(|| cands(f).iter().find(|c| short(&c.name) == name))
}

pub fn traced_prio(f: &Rec, name: &str) -> Option<i64> {
    let c = cand(f, name)?;
    let p = c.prio?;
    Some(if p & 0x8000_0000 != 0 { p - (1 << 32) } else { p })
}

pub fn regs_of(f: &Rec) -> IndexMap<String, String> {
    why::regs_of(cands(f))
}

/// {short name: {block: appearances}}
fn apps_by_block(f: &Rec) -> IndexMap<String, BTreeMap<i64, i64>> {
    let st = f.st();
    let mut out: IndexMap<String, BTreeMap<i64, i64>> = IndexMap::new();
    for c in cands(f) {
        let d = out.entry(short(&c.name).to_string()).or_default();
        for &a in &c.apps {
            if let Some(b) = blockof(st, a) {
                *d.entry(b).or_insert(0) += 1;
            }
        }
    }
    out
}

fn nblk(f: &Rec) -> i64 {
    let st = f.st();
    st.blk.iter().take(st.ntup.max(0) as usize).copied().max().unwrap_or(0)
}

fn app_delta(fa: &Rec, fb: &Rec) -> Option<Vec<String>> {
    if nblk(fa) != nblk(fb) {
        return None;
    }
    let (a, b) = (apps_by_block(fa), apps_by_block(fb));
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let mut out = vec![];
    for v in names {
        if !named(v) {
            continue;
        }
        let (Some(av), Some(bv)) = (a.get(v), b.get(v)) else {
            out.push(if a.contains_key(v) { format!("gone:{}", v) } else { format!("new:{}", v) });
            continue;
        };
        let blocks: BTreeSet<i64> = av.keys().chain(bv.keys()).copied().collect();
        for bl in blocks {
            let d = bv.get(&bl).copied().unwrap_or(0) - av.get(&bl).copied().unwrap_or(0);
            if d != 0 {
                out.push(format!("{}app:{}:{}:{}", if d > 0 { "+" } else { "-" }, v, bl, d.abs()));
            }
        }
    }
    Some(out)
}

/// run_delta's result
#[derive(Clone, Default, Debug)]
pub struct Delta {
    pub edits: Vec<String>,
    pub blocks: bool,
    pub ranges: Vec<String>,
    pub live: bool,
    pub new: Vec<String>,
    pub gone: Vec<String>,
}

/// lists_of with ncolsim.py's `il_fn` branch (a record without `il`: the class from the IL of NColor's entry)
pub fn lists_of(f: &Rec, il_fn: &[String]) -> HashMap<String, i64> {
    let cs = cands(f);
    if f.il.is_some() || il_fn.is_empty() {
        return why::lists_of(f, cs);
    }
    let mut out = why::traced_lists(f, cs);
    let tu = ncolsim::il::il_parse(il_fn).unwrap_or_else(|_| lift2il::py::raise("Exception", "il_parse"));
    let ty = why::il_types(&tu);
    let mut byname: HashMap<String, i64> = HashMap::new();
    for t in &tu {
        let pairs = t.dst.iter().zip(t.dstr.iter()).chain(t.src.iter().zip(t.srcr.iter()));
        for (txt, r) in pairs {
            if let Some(r) = r {
                if let Some(&tt) = ty.get(r) {
                    if !txt.starts_with('[') {
                        let nm = txt.split(':').next().unwrap_or("").rsplit('=').next().unwrap_or("");
                        byname.entry(short(nm).to_string()).or_insert(tt);
                    }
                }
            }
        }
    }
    let st = f.st();
    for c in cs {
        let t = c.sym.and_then(|s| ty.get(&s).copied()).or_else(|| byname.get(short(&c.name)).copied());
        let Some(t) = t else { continue };
        if c.ranges.is_empty() {
            continue;
        }
        let loc = blockof(st, c.first.unwrap_or(0)) == blockof(st, c.last.unwrap_or(0));
        if !why::type_is_int(t) {
            out.insert(c.name.clone(), if loc { 0 } else { 1 });
        } else if out.get(&c.name).copied().unwrap_or_else(|| lift2il::py::raise("KeyError", c.name.clone())) < 2 {
            out.insert(c.name.clone(), if loc { 2 } else { 3 });
        }
    }
    out
}

pub fn run_delta(fa: &Rec, fa_il_fn: &[String], fb: &Rec, fb_il_fn: &[String]) -> Delta {
    let mut out = Delta::default();
    let na = nblk(fa);
    let Some(d) = app_delta(fa, fb) else {
        out.blocks = true;
        return out;
    };
    out.new = d.iter().filter_map(|e| e.strip_prefix("new:").map(|s| s.to_string())).collect();
    out.gone = d.iter().filter_map(|e| e.strip_prefix("gone:").map(|s| s.to_string())).collect();
    out.edits = d.iter().filter(|e| e.starts_with("+app:") || e.starts_with("-app:")).cloned().collect();
    let (sa, sb) = (fa.st(), fb.st());
    let nb = (na + 1).max(0) as usize;
    let pre = |v: &[i64]| v.iter().take(nb).copied().collect::<Vec<_>>();
    out.live = pre(&sa.live) != pre(&sb.live) || sa.maxlive != sb.maxlive;
    for b in 0..nb.min(sa.live.len()).min(sb.live.len()) {
        if sb.live[b] != sa.live[b] {
            out.edits.push(format!("live:{}:{:+}", b, sb.live[b] - sa.live[b]));
        }
    }
    let by = |f: &Rec| -> IndexMap<String, Cand> {
        let mut m = IndexMap::new();
        for c in cands(f) {
            if named(short(&c.name)) {
                m.insert(short(&c.name).to_string(), c.clone());
            }
        }
        m
    };
    let (ca, cb) = (by(fa), by(fb));
    let both: Vec<String> = ca.keys().filter(|v| cb.contains_key(*v)).cloned().collect();
    for v in &both {
        let (a, b) = (&ca[v], &cb[v]);
        let ba: Vec<Option<i64>> = a.ranges.iter().flat_map(|r| [r.0, r.1]).map(|t| blockof(sa, t)).collect();
        let bb: Vec<Option<i64>> = b.ranges.iter().flat_map(|r| [r.0, r.1]).map(|t| blockof(sb, t)).collect();
        let (af, al, bf, bl) = (a.first.unwrap_or(0), a.last.unwrap_or(0), b.first.unwrap_or(0), b.last.unwrap_or(0));
        if ba != bb || (blockof(sa, af) == blockof(sa, al) && (al - af) != (bl - bf)) {
            out.ranges.push(v.clone());
        }
    }
    if !fa_il_fn.is_empty() && !fb_il_fn.is_empty() {
        let (la, lb) = (lists_of(fa, fa_il_fn), lists_of(fb, fb_il_fn));
        for v in &both {
            if la.get(&ca[v].name) != lb.get(&cb[v].name) {
                let l = lb.get(&cb[v].name).copied().unwrap_or_else(|| lift2il::py::raise("KeyError", cb[v].name.clone()));
                out.edits.push(format!("bucket:{}={}", v, l));
            }
        }
    }
    let ix = |c: &Cand| c.index.unwrap_or(0);
    let mut ia = both.clone();
    ia.sort_by_key(|v| ix(&ca[v]));
    let mut ib = both.clone();
    ib.sort_by_key(|v| ix(&cb[v]));
    if ia != ib {
        let mut vals: Vec<i64> = both.iter().map(|v| ix(&ca[v])).collect();
        vals.sort();
        for (v, k) in ib.iter().zip(vals.iter()) {
            if ix(&ca[v]) != *k {
                out.edits.push(format!("index:{}={}", v, k));
            }
        }
    }
    out
}

/// {short name: register or None} the model gives after the edits (ncolsim.predict; realize's walk: the empty one)
pub fn predict(f: &Rec, edits: &[String]) -> Result<IndexMap<String, Option<String>>, String> {
    let p = why::predict(f, edits, None)?;
    Ok(p.got.into_iter().map(|(k, v)| (k, v.map(|s| s.to_string()))).collect())
}

pub const WALK_FULL_PY: [&str; 14] = ["extra", "cut", "extend", "r15b", "strict", "used", "cover", "bound", "pwlink", "minreg",
    "swcase", "remainder", "uniq", "loadedmem"];

/// ncolsim.il_predict: the registers from the function's IL alone (walk WALK_FULL, the read rules)
pub fn il_predict(f: &Rec, fx: &RecX) -> IndexMap<String, Option<String>> {
    use ncolsim::ilmodel::{IL_FOLD, IL_MODEL, IL_READ, IL_SIM};
    ncolsim::model::set_walk(WALK_FULL_PY.iter().map(|s| s.to_string()).collect());
    let mut use_: Vec<&str> = ncolsim::ilcmd::IL_USE.to_vec();
    for p in [&IL_MODEL[..], &IL_READ[..], &IL_FOLD[..], &IL_SIM[..]] {
        use_.extend_from_slice(p);
    }
    let r = lift2il::py::catch(|| {
        let (mut g, mut h) = ncolsim::ilmodel::il_model_state(f, fx, &use_);
        let mut cs = ncolsim::model::prepare(&mut g);
        if ncolsim::model::walk_has("uniq") {
            ncolsim::model::uniq_names(&mut cs);
        }
        let (po, ls) = (h.prio_of.clone(), h.lists.clone());
        let got = ncolsim::model::simulate_with(&g, &mut cs, po.as_ref(), ls.as_ref(), None, Some(&mut h));
        got.into_iter().map(|(k, v)| (short(&k).to_string(), v.map(|s| s.to_string()))).collect::<IndexMap<_, _>>()
    });
    ncolsim::model::set_walk(vec![]);
    r.unwrap_or_else(|e| std::panic::panic_any(e))
}

/// replace every maximal [\w$] run for which `hit` holds by `to`
fn sub_runs(s: &str, hit: &dyn Fn(&str) -> bool, to: &str) -> String {
    let w = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let (mut out, mut run) = (String::new(), String::new());
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            out.push_str(if hit(run) { to } else { run });
            run.clear();
        }
    };
    for c in s.chars() {
        if w(c) {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

fn sig_drop(s: &str) -> String {
    crate::rw::re!(r"@\d+|\$\d+").replace_all(s, "").to_string()
}

fn is_tmp_tok(r: &str) -> bool {
    crate::rw::re!(r"^[ts]\d+$").is_match(r)
}

/// {temporary's short name: signature} from the IL NColor numbered
pub fn temp_sigs(f: &Rec) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    let Some(il) = f.il.as_ref() else { return out };
    let tups = ncolsim::il::il_parse(il).unwrap_or_else(|_| lift2il::py::raise("Exception", "il_parse"));
    let temps: Vec<String> = cands(f).iter().filter(|c| is_temp(&c.name)).map(|c| short(&c.name).to_string()).collect();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for t0 in temps {
        let has = |x: &str| sub_runs(sig_drop(x).split(':').next().unwrap_or(""), &|r| r == t0, "\u{1}").contains('\u{1}');
        let norm = |x: &str| sub_runs(&sub_runs(&sig_drop(x), &|r| r == t0, "%"), &is_tmp_tok, "T");
        let mut hit = None;
        'sides: for side in ["dst", "src"] {
            for t in &tups {
                let ops = if side == "dst" { &t.dst } else { &t.src };
                if t.kind == "I" && ops.iter().filter(|x| !x.starts_with('[')).any(|x| has(x)) {
                    let d: Vec<String> = t.dst.iter().map(|x| norm(x)).collect();
                    let s: Vec<String> = t.src.iter().map(|x| norm(x)).collect();
                    hit = Some(format!("{}{} {} <- {}", if side == "dst" { "" } else { "use:" }, t.op, d.join(" "), s.join(" ")));
                    break 'sides;
                }
            }
        }
        let Some(h) = hit else { continue };
        let k = seen.get(&h).copied().unwrap_or(0);
        seen.insert(h.clone(), k + 1);
        out.insert(t0, format!("{}#{}", h, k));
    }
    out
}

/// regs_of(run) with the run's temporaries renamed to the base's of the same signature (`~tN` without one)
pub fn regs_as(base: &Rec, run: &Rec) -> IndexMap<String, String> {
    let got = regs_of(run);
    let (sb, sr) = (temp_sigs(base), temp_sigs(run));
    let inv: HashMap<&String, &String> = sb.iter().map(|(k, v)| (v, k)).collect();
    let mut out = IndexMap::new();
    for (k, v) in got {
        let k = if is_temp(&k) {
            match sr.get(&k).and_then(|s| inv.get(s)) {
                Some(b) => (*b).clone(),
                None => format!("~{}", k),
            }
        } else { k };
        out.insert(k, v);
    }
    out
}

/// ncolsim.ALIAS.get(r, r)
pub fn master(r: &str) -> String {
    alias(r).unwrap_or(r).to_string()
}
