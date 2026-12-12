//! realize.py's x64 path (cl 17.00, NColor): X64Ctx, x64_cmd_edit, x64_pipeline (--from-ncol / --from-rasim),
//! x64_pair_search, x64_cmd_pairs, x64_cmd_measure. Same output as the Python.

use crate::nrun::{self, il_predict, is_temp, named, predict, regs_as, short, Delta, NRun};
use crate::rw::{self, re, Body, Cons, Key};
use crate::A;
use c2core::listing::Instrs;
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

type Ed = (usize, usize, String);
type PM = IndexMap<String, Option<String>>;
type Regs = IndexMap<String, String>;

const X64_FAMS: [&str; 13] = ["wrap", "alias", "swap", "split", "cflow", "cmp", "paren", "subst", "unalias", "touch", "const", "guard",
    "reread"];
const KEYS_NOSTMT: [&str; 15] = ["case", "default", "return", "break", "continue", "goto", "if", "while", "for", "do", "switch", "else",
    "try", "catch", "throw"];
const INT_TY: &str = r"\b(int|long|short|char|unsigned|signed|size_t|__int64|bool)\b";

fn os(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or("None")
}

/// realize.adiff: len(a) + len(b) - 2 * the matching blocks' sizes
pub fn adiff<T: Eq + std::hash::Hash>(a: &[T], b: &[T]) -> i64 {
    (a.len() + b.len()) as i64 - 2 * c2core::listing::matching_blocks(a, b).iter().map(|m| m.size as i64).sum::<i64>()
}

fn masks(i: &Instrs) -> Vec<Key> {
    i.raw.iter().map(|x| rw::mask(x, true)).collect()
}

fn keys(i: &Instrs) -> Vec<Key> {
    i.raw.iter().map(|x| rw::key(x, true)).collect()
}

/// all(pm[k] == got.get(k, pm[k]) for k in pm if named(k))
fn agree(pm: &PM, got: &Regs) -> bool {
    pm.iter().filter(|(k, _)| named(k)).all(|(k, v)| match got.get(k) {
        Some(g) => v.as_deref() == Some(g.as_str()),
        None => true,
    })
}

fn pred_or_die(f: &ncolsim::data::Rec, e: &[String]) -> PM {
    predict(f, e).unwrap_or_else(|m| c2core::die(&m))
}

fn last100(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    c[c.len().saturating_sub(100)..].iter().collect()
}

/// An edit of the command line -> ncolsim edits (None: not an x64 edit).
fn x64_edit(s: &str) -> Option<Vec<String>> {
    let f: Vec<&str> = s.split(':').collect();
    let p5 = rw::pfx(s, 5);
    if (p5 == "+app:" || p5 == "-app:") && f.len() >= 3 {
        return Some(vec![format!("{}:{}:{}:{}", f[0], f[1], f[2], if f.len() > 3 { f[3] } else { "1" })]);
    }
    if (f[0] == "ref" || f[0] == "unref") && f.len() >= 3 && !f[2].is_empty() && f[2].chars().all(|c| c.is_ascii_digit()) {
        let v = f[1].split("@p").next().unwrap().split('#').next().unwrap();
        return Some(vec![format!("{}app:{}:{}:1", if f[0] == "ref" { "+" } else { "-" }, v, f[2])]);
    }
    if f[0] == "before" && f.len() >= 3 {
        return Some(vec![format!("before:{}:{}", f[1], f[2])]);
    }
    if s.starts_with("index:") || s.starts_with("prio:") || s.starts_with("bucket:") {
        return Some(vec![s.to_string()]);
    }
    if s == "fpflag" || s == "fpflag:1" {
        return Some(vec!["fpflag:1".into()]);
    }
    None
}

/// One measured variant (realize.py's dict m).
#[derive(Clone)]
pub struct M {
    r: Rc<NRun>,
    path: String,
    d: Delta,
    shape: i64,
    regs: i64,
    got: Regs,
    sc: Option<(i64, i64)>,
    want_list: HashMap<String, i64>,
    lea_folds0: i64,
    src_edits: Vec<Ed>,
    tag: String,
    desc: String,
    verdict: String,
    for_: Option<String>,
}

fn sorted_key(e: &[Ed]) -> Vec<Ed> {
    let mut k = e.to_vec();
    k.sort();
    k
}

type Tried = IndexMap<Vec<Ed>, Option<M>>;

// ------------------------------------------------------------------------------------------------- find_def

fn classes(text: &str) -> Vec<(String, usize, usize)> {
    re!(r"\b(?:class|struct)\s+(\w+)[^;{()]*\{").captures_iter(text)
        .map(|m| { let e = m.get(0).unwrap().end() - 1; (m[1].to_string(), e, il2c::il2c::match_brace(text, e)) }).collect()
}

fn spaces(text: &str) -> Vec<(String, usize, usize)> {
    re!(r"\bnamespace\s+(\w+)\s*\{").captures_iter(text)
        .map(|m| { let e = m.get(0).unwrap().end() - 1; (m[1].to_string(), e, il2c::il2c::match_brace(text, e)) }).collect()
}

/// realize.find_def: (the definition, its class or None)
pub fn find_def(text: &str, deco: &str) -> (rw::Def, Option<String>) {
    if let Some(mt) = re!(r"^\?\?\$(\w+)@").captures(deco) {
        let name = &mt[1];
        let e = regex::escape(name);
        for pat in [format!(r"template\s*<\s*>[^;{{}}()]*?\b{}\s*<[^;{{}}()]*>\s*\(([^;{{}}]*)\)\s*(?:const\s*)?\{{", e),
                    format!(r"template\s*<[^;{{}}()]+>[^;{{}}()]*?\b{}\s*\(([^;{{}}]*)\)\s*(?:const\s*)?\{{", e)] {
            if let Some(d) = regex::Regex::new(&pat).unwrap().captures(text) {
                let (s, en) = (d.get(0).unwrap().start(), d.get(0).unwrap().end());
                let k = s + text[s..en].rfind(name).unwrap();
                return ((name.to_string(), d[1].to_string(), en - 1, il2c::il2c::match_brace(text, en - 1), k), None);
            }
        }
        c2core::die(&format!("definition of the template function {} not found in the TU", name));
    }
    let Some(m) = re!(r"^\?(\w+)((?:@\w+)*)@@(\w)").captures(deco) else {
        let n = if deco.starts_with('?') { deco.to_string() } else { deco.trim_start_matches(['_', '@']).split('@').next().unwrap().to_string() };
        return (il2c::il2c::body_of(text, &n), None);
    };
    let name = m[1].to_string();
    let quals: Vec<String> = m[2].split('@').filter(|q| !q.is_empty()).map(String::from).collect();
    let kind = m[3].to_string();
    let cls = if !quals.is_empty() && !"YZ".contains(kind.as_str()) { Some(quals[0].clone()) } else { None };
    let cands: Vec<rw::Def> = il2c::il2c::functions(text).into_iter().filter(|f| f.0 == name).collect();
    if cands.is_empty() {
        c2core::die(&format!("definition of {} not found in the TU", deco));
    }
    let (sp, cl) = (spaces(text), classes(text));
    let en = regex::escape(&name);
    let score = |f: &rw::Def| -> i64 {
        let head = &text[f.4.saturating_sub(120)..f.2];
        let mut sc = 0;
        if let Some(c) = &cls {
            if regex::Regex::new(&format!(r"\b{}\s*::\s*{}\s*\(", regex::escape(c), en)).unwrap().is_match(head) {
                sc += 4;
            }
            if cl.iter().any(|(cn, a, z)| cn == c && *a < f.4 && f.4 < *z) {
                sc += 4;
            }
        } else {
            let w = &text[f.4.saturating_sub(40)..(f.4 + name.len() + 1).min(text.len())];
            if !regex::Regex::new(&format!(r"::\s*{}\s*\($", en)).unwrap().is_match(w.rsplit('\n').next().unwrap()) {
                sc += 1;
            }
        }
        let ns: Vec<&String> = sp.iter().filter(|(_, a, z)| *a < f.4 && f.4 < *z).map(|x| &x.0).collect();
        sc + quals.iter().filter(|q| ns.contains(q)).count() as i64
    };
    let mut best = 0;
    let mut bs = score(&cands[0]);
    for (i, f) in cands.iter().enumerate().skip(1) {
        let s = score(f);
        if s > bs {
            (best, bs) = (i, s);
        }
    }
    (cands[best].clone(), cls)
}

fn func_decl(pat: &str) -> String {
    let p = c2core::func_pat(pat);
    match re!(r"^(\w+)@(\w+)$").captures(&p) {
        Some(m) => format!("?{}@{}@", &m[1], &m[2]),
        None => p,
    }
}

/// Python's uncaught RuntimeError from NRun: the traceback's last line, exit 1
fn runtime_error(e: &str) -> ! {
    lift2il::py::raise("RuntimeError", e.to_string())
}

// ------------------------------------------------------------------------------------------------- X64Ctx

pub struct X64Ctx {
    a: A,
    cl: Vec<String>,
    text: String,
    prelude: String,
    plines: i64,
    out: String,
    n: usize,
    orig: Option<Instrs>,
    qfunc: String,
    base: Rc<NRun>,
    b: Body,
    shape0: Vec<Key>,
    keys0: Vec<Key>,
    breg: Regs,
    cons: Option<Vec<Cons>>,
}

fn build_in(out: &str, text: &str, prelude: &str, qfunc: &str, cl: &[String], tag: &str, edits: &[Ed]) -> (Result<NRun, String>, String) {
    let d = Path::new(out).join(tag);
    let _ = std::fs::create_dir_all(&d);
    let p = d.join(format!("{}.cpp", tag)).to_string_lossy().to_string();
    let mut t = text.to_string();
    let mut es = edits.to_vec();
    es.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
    for (s, e, r) in &es {
        t = format!("{}{}{}", &t[..*s], r, &t[*e..]);
    }
    il2c::write_text(&p, &(prelude.to_string() + &t)).unwrap_or_else(|e| lift2il::py::raise("OSError", e.to_string()));
    (NRun::new(&p, qfunc, cl, &d.join("r").to_string_lossy()), p)
}

impl X64Ctx {
    pub fn new(a: &A, cl: &[String], b: &c2core::Build) -> X64Ctx {
        let raw = il2c::read_text(&a.src).unwrap_or_else(|_| lift2il::py::raise("FileNotFoundError", format!("[Errno 2] No such file or directory: {}", il2c::py_repr(&a.src))));
        let abs = std::path::absolute(&a.src).unwrap_or_else(|_| a.src.clone().into());
        let hdr = abs.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let text = re!(r#"#include "([^"/][^"]*)""#).replace_all(&raw, |m: &regex::Captures| {
            let p = hdr.join(&m[1]);
            if p.exists() { format!("#include \"{}\"", p.to_string_lossy()) } else { m[0].to_string() }
        }).to_string();
        let mut prelude = rw::prelude_for(&text);
        if !re!(r"\brz_(g|keep)\b").is_match(&text) {
            for ln in crate::PRELUDE_RZ.lines().take(2) {
                prelude += ln;
                prelude.push('\n');
            }
        }
        let plines = prelude.matches('\n').count() as i64;
        let out = match &a.keep {
            Some(k) if !k.is_empty() => k.clone(),
            _ => c2core::c2build::root().join("work").join("realize")
                .join(sweep::tsweep::out_name(&a.src, Some(&a.func), b)).to_string_lossy().to_string() + "@" + &b.name,
        };
        let _ = std::fs::remove_dir_all(&out);
        std::fs::create_dir_all(&out).unwrap_or_else(|e| lift2il::py::raise("FileExistsError", e.to_string()));
        let orig = a.asm_vs.as_ref().map(|p| c2core::listing::orig_instrs(Path::new(p), true).unwrap_or_else(|e| c2core::die(&e)));
        let qfunc = func_decl(&a.func);
        let (base, _) = build_in(&out, &text, &prelude, &qfunc, cl, "base", &[]);
        let base = base.unwrap_or_else(|e| runtime_error(&e));
        let (fd, cls) = find_def(&text, &base.func);
        let body = Body::new(&text, &fd, cls.as_deref());
        let breg = nrun::regs_of(&base.f);
        X64Ctx { a: a.clone(), cl: cl.to_vec(), shape0: masks(&base.instrs), keys0: keys(&base.instrs), text, prelude, plines, out, n: 0,
                 orig, qfunc, base: Rc::new(base), b: body, breg, cons: None }
    }

    fn build(&self, tag: &str, edits: &[Ed]) -> (Result<NRun, String>, String) {
        build_in(&self.out, &self.text, &self.prelude, &self.qfunc, &self.cl, tag, edits)
    }

    /// Block b's source lines in the text's numbering (1-based; the listing's minus the prelude).
    fn text_lines(&self, b: i64) -> BTreeSet<i64> {
        self.base.lines.get(&b).map(|v| v.iter().map(|l| l - self.plines).collect()).unwrap_or_default()
    }

    fn line_of(&self, pos: usize) -> i64 {
        self.text[..pos].matches('\n').count() as i64 + 1
    }

    fn constructs(&mut self) -> Vec<Cons> {
        if self.cons.is_none() {
            let a = &self.a;
            let cs = a.constructs.clone().filter(|s| !s.is_empty());
            let fams: Vec<String> = cs.clone().unwrap_or_else(|| X64_FAMS.join(",")).split(',').map(String::from).collect();
            let none = cs.is_none();
            let mut out = vec![];
            for fam in &fams {
                if fam == "eqif" {
                    continue;
                }
                if let Some(g) = rw::family(fam) {
                    out.extend(g(&mut self.b));
                }
            }
            let has = |k: &str| fams.iter().any(|f| f == k);
            if has("eqif") || none {
                out.extend(self.eqif());
            }
            if has("box") || none {
                out.extend(self.boxed());
            }
            if has("fpleaf") || none {
                out.extend(self.fpleaf());
            }
            if has("store") || (none && (a.cmd == "edit" && !(a.from_ncol || a.from_rasim.as_deref().is_some_and(|s| !s.is_empty())) || a.with_store)) {
                out.extend(self.store());
            }
            self.cons = Some(out);
        }
        self.cons.clone().unwrap()
    }

    fn scalar(ty: &str) -> bool {
        ty.contains('*') || regex::Regex::new(INT_TY).unwrap().is_match(ty)
    }

    fn inited(b: &Body, decl: i64) -> bool {
        decl + 1 < b.toks.len() as i64 && b.toks[(decl + 1) as usize].0 == "="
    }

    fn used_before(b: &Body, v: &str, st: usize) -> bool {
        b.uses.get(v).is_some_and(|u| u.iter().any(|&i| i < st))
    }

    fn eqif(&self) -> Vec<Cons> {
        let b = &self.b;
        let mut out = vec![];
        for (v, (ty, decl)) in &b.vars {
            let decl = *decl;
            if v == "this" || ty.trim_end().ends_with('&') || !Self::scalar(ty) {
                continue;
            }
            for &st in &b.starts {
                if decl >= st as i64 || KEYS_NOSTMT.contains(&b.toks[st].0.as_str()) {
                    continue;
                }
                if decl >= 0 && !Self::used_before(b, v, st) && !Self::inited(b, decl) {
                    continue;
                }
                let mut j = st;
                while j < b.toks.len() && !(b.toks[j].0 == ";" && b.paren[j] == b.paren[st]) {
                    if b.toks[j].0 == "{" || b.toks[j].0 == "}" {
                        break;
                    }
                    j += 1;
                }
                if j >= b.toks.len() || b.toks[j].0 != ";" || rw::decl_at(&b.text, b.toks[st].1).is_some() {
                    continue;
                }
                let (s, e) = (b.toks[st].1, b.toks[j].2);
                let ss = &b.text[s..e];
                out.push(("eqif".into(), format!("eqif {} at line {}", v, self.line_of(s)),
                          vec![(s, e, format!("if ((__int64)({}) & 1) {{ {} }} else {{ {} }}", v, ss, ss))]));
            }
        }
        out
    }

    fn boxed(&self) -> Vec<Cons> {
        let b = &self.b;
        let mut out = vec![];
        for (v, (ty, decl)) in &b.vars {
            let decl = *decl;
            if decl < 0 || v == "this" || ty.trim_end().ends_with('&') || ty.contains('[') || !Self::scalar(ty) {
                continue;
            }
            let Some(&st) = b.starts.iter().filter(|&&i| i as i64 <= decl).max() else { continue };
            let decl = decl as usize;
            let mut j = decl;
            while j < b.toks.len() && !(b.toks[j].0 == ";" && b.paren[j] == b.paren[st]) {
                if b.toks[j].0 == "," && b.paren[j] == b.paren[st] {
                    break;
                }
                j += 1;
            }
            if j >= b.toks.len() || b.toks[j].0 != ";" {
                continue;
            }
            let mut ed = vec![(b.toks[st].1, b.toks[decl].2, format!("struct {{ {} rz_v; }} {}", ty, v))];
            if decl + 1 < j && b.toks[decl + 1].0 == "=" {
                ed.push((b.toks[decl + 1].1, b.toks[j].1, format!("= {{ {} }}", rw::py_strip(&b.text[b.toks[decl + 2].1..b.toks[j].1]))));
            }
            for &i in b.uses.get(v).map(|u| u.as_slice()).unwrap_or(&[]) {
                ed.push((b.toks[i].1, b.toks[i].2, format!("{}.rz_v", v)));
            }
            out.push(("box".into(), format!("{} held in a one-member struct (line {})", v, self.line_of(b.toks[st].1)), ed));
        }
        out
    }

    fn fpleaf(&self) -> Vec<Cons> {
        let b = &self.b;
        if b.starts.is_empty() {
            return vec![];
        }
        let pos = b.toks[b.starts[0]].1;
        vec![("fpleaf".into(), format!("dead float local before line {} (FUNC+0xe4 & 0x80)", self.line_of(pos)),
              vec![(pos, pos, "float rz_f = 0.0f; (void)rz_f; ".into())])]
    }

    fn store(&self) -> Vec<Cons> {
        let b = &self.b;
        let mut out = vec![];
        for (v, (ty, decl)) in &b.vars {
            let decl = *decl;
            if v == "this" || ty.trim_end().ends_with('&') || ty.contains('[') {
                continue;
            }
            for &st in &b.starts {
                if decl >= st as i64 || ["case", "default", "else"].contains(&b.toks[st].0.as_str()) {
                    continue;
                }
                if decl >= 0 && !Self::used_before(b, v, st) && !Self::inited(b, decl) {
                    continue;
                }
                if decl >= 0 {
                    let bl = b.block[decl as usize];
                    if bl != 0 && !(bl < st && st < b.close.get(&bl).copied().unwrap_or(1 << 30)) {
                        continue;
                    }
                }
                let pos = b.toks[st].1;
                out.push(("store".into(), format!("rz_keep({}); at line {}", v, self.line_of(pos)), vec![(pos, pos, format!("rz_keep({}); ", v))]));
            }
        }
        out
    }

    fn mentions(&self, c: &Cons, names: &[&str]) -> bool {
        let pat = regex::Regex::new(&format!(r"\b({})\b", names.iter().map(|n| regex::escape(n)).collect::<Vec<_>>().join("|"))).unwrap();
        c.2.iter().any(|(s, e, r)| pat.is_match(r) || pat.is_match(&self.text[*s..*e]))
    }

    /// The constructs that may realise one ncolsim edit.
    fn select(&mut self, edit: &str) -> Vec<Cons> {
        let f: Vec<&str> = edit.split(':').collect();
        let all = self.constructs();
        if f[0] == "+app" || f[0] == "-app" {
            let v = f[1];
            let b: i64 = f.get(2).and_then(|x| x.parse().ok()).unwrap_or_else(|| lift2il::py::raise("ValueError", "invalid literal for int()"));
            let lines = self.text_lines(b);
            let rx = regex::Regex::new(&format!(r"^(eqif |rz_keep\(){}\b", regex::escape(v))).unwrap();
            let sel: Vec<Cons> = all.into_iter().filter(|c| self.mentions(c, &[v]) && c.2.iter().any(|(s, _, _)| lines.contains(&self.line_of(*s)))
                && c.0 != "box" && (!(c.0 == "eqif" || c.0 == "store") || rx.is_match(&c.1))).collect();
            let share = |l: i64| -> Vec<i64> { self.base.lines.keys().filter(|&&k| k != b && self.text_lines(k).contains(&l)).copied().collect() };
            let mut ranked: Vec<((usize, i64), Cons)> = sel.into_iter().map(|c| {
                let pos = c.2.iter().map(|x| x.0).min().unwrap();
                let sh = share(self.line_of(pos));
                ((sh.len(), if !sh.is_empty() && *sh.iter().min().unwrap() < b { -(pos as i64) } else { pos as i64 }), c)
            }).collect();
            ranked.sort_by(|x, y| x.0.cmp(&y.0));
            return ranked.into_iter().map(|x| x.1).collect();
        }
        if f[0] == "before" {
            let fam = ["swap", "split", "alias", "eqif", "wrap"];
            let names: Vec<&str> = f[1..f.len().min(3)].to_vec();
            let mut sel: Vec<Cons> = all.into_iter().filter(|c| fam.contains(&c.0.as_str()) && self.mentions(c, &names)).collect();
            sel.sort_by_key(|c| fam.iter().position(|x| *x == c.0).unwrap());
            return sel;
        }
        if f[0] == "bucket" {
            let v = f[1].split('=').next().unwrap();
            return all.into_iter().filter(|c| c.0 == "box" && c.1.split_whitespace().next() == Some(v)).collect();
        }
        if f[0] == "fpflag" {
            return all.into_iter().filter(|c| c.0 == "fpleaf").collect();
        }
        vec![]
    }

    fn measure(&mut self, tag: &str, edits: &[Ed]) -> M {
        let (r, p) = self.build(tag, edits);
        let r = r.unwrap_or_else(|e| runtime_error(&e));
        let d = nrun::run_delta(&self.base.f, &self.base.il_fn, &r.f, &r.il_fn);
        let shape = adiff(&masks(&r.instrs), &self.shape0);
        let regs = adiff(&keys(&r.instrs), &self.keys0);
        let got = regs_as(&self.base.f, &r.f);
        let sc = self.orig.as_ref().map(|o| (c2core::tsweep::rdiff(&r.instrs, o, true), c2core::tsweep::bdiff(&r.instrs, o, true)));
        M { r: Rc::new(r), path: p, d, shape, regs, got, sc, want_list: HashMap::new(), lea_folds0: 0, src_edits: vec![], tag: String::new(),
            desc: String::new(), verdict: String::new(), for_: None }
    }

    /// measure under `except (Exception, SystemExit)`: Err(str(ex))
    fn try_measure(&mut self, tag: &str, edits: &[Ed]) -> Result<M, String> {
        lift2il::py::catch(|| self.measure(tag, edits)).map_err(|e| e.msg)
    }

    /// the `build` closures of x64_cmd_edit / x64_pipeline (compiles outside --max-compiles)
    fn build_tried(&mut self, tried: &mut Tried, tag: &str, edits: Vec<Ed>) -> Option<M> {
        let key = sorted_key(&edits);
        if !tried.contains_key(&key) {
            let m = match self.try_measure(tag, &edits) {
                Ok(mut m) => {
                    m.src_edits = edits;
                    m.tag = tag.to_string();
                    Some(m)
                }
                Err(ex) => {
                    println!("  {:<8} failed: {}", tag, last100(&ex));
                    None
                }
            };
            tried.insert(key.clone(), m);
        }
        tried[&key].clone()
    }
}

/// x64_lea_folds: lea definitions in il_pre that are op577 in il
fn lea_folds(f: &ncolsim::data::Rec) -> i64 {
    let ops = |v: &Option<Vec<String>>| -> Vec<String> {
        v.as_deref().unwrap_or(&[]).iter().filter(|l| l.starts_with("I ") && l.split_whitespace().count() > 2)
            .map(|l| l.split_whitespace().nth(2).unwrap().to_string()).collect()
    };
    ops(&f.il_pre).iter().zip(ops(&f.il).iter()).filter(|(a, b)| *a == "lea" && *b == "op577").count() as i64
}

fn has_il_pre(r: &NRun) -> bool {
    r.f.il_pre.as_ref().is_some_and(|v| !v.is_empty())
}

fn x64_verdict(req: &[String], m: &M) -> (String, Vec<String>) {
    let d = &m.d;
    if d.blocks {
        return ("blocks".into(), vec![]);
    }
    let mut got = d.edits.clone();
    let mut ok = true;
    for e in req {
        if e.starts_with("before:") {
            let p: Vec<&str> = e.split(':').collect();
            let (x, y) = (p[1], p[2]);
            let mut cs: Vec<&ncolsim::data::Cand> = nrun::cands(&m.r.f).iter().collect();
            cs.sort_by_key(|c| c.index.unwrap_or(0));
            let order: Vec<&str> = cs.iter().map(|c| c.name.split('$').next().unwrap()).collect();
            let (ix, iy) = (order.iter().position(|o| *o == x), order.iter().position(|o| *o == y));
            ok = ok && matches!((ix, iy), (Some(a), Some(b)) if a < b);
            got.retain(|g| !g.starts_with("index:"));
        } else if e == "fpflag:1" {
            ok = ok && lea_folds(&m.r.f) > m.lea_folds0;
        } else if let Some(rest) = e.strip_prefix("bucket:") {
            let v = rest.split('=').next().unwrap();
            let want = m.want_list.get(e);
            let pre = format!("bucket:{}=", v);
            let hit: Vec<String> = got.iter().filter(|g| g.starts_with(&pre) && want.is_none_or(|w| g.ends_with(&format!("={}", w)))).cloned().collect();
            ok = ok && !hit.is_empty();
            got.retain(|g| !hit.contains(g));
        } else if let Some(k) = got.iter().position(|g| g == e) {
            got.remove(k);
        } else {
            ok = false;
        }
    }
    if !ok {
        return ("no".into(), got);
    }
    let mut also = got;
    if !d.ranges.is_empty() {
        also.push(format!("ranges:{}", d.ranges.join(",")));
    }
    if d.live {
        also.push("live".into());
    }
    also.extend(d.new.iter().map(|v| format!("new:{}", v)));
    also.extend(d.gone.iter().map(|v| format!("gone:{}", v)));
    ((if also.is_empty() { "exact" } else { "yes" }).into(), also)
}

fn x64_inputs(c: &X64Ctx, m: &M) -> String {
    let d = &m.d;
    if d.blocks {
        if has_il_pre(&m.r) {
            let pm = il_predict(&m.r.f, &m.r.fx);
            return format!("the block structure (ncolsim from the variant's IL: {})", if agree(&pm, &m.got) { "as traced" } else { "differs" });
        }
        return "the block structure (not predicted)".into();
    }
    let pm = pred_or_die(&c.base.f, &d.edits);
    format!("{} (ncolsim from them: {})", if d.edits.is_empty() { "no appearance / order change".to_string() } else { d.edits.join(" ") },
            if agree(&pm, &m.got) { "as traced" } else { "differs" })
}

fn okstr(o: Option<bool>) -> &'static str {
    match o {
        Some(true) => "ok",
        Some(false) => "MISS",
        None => "-",
    }
}

fn x64_show(c: &X64Ctx, tag: &str, desc: &str, m: &M, verdict: &str, also: &[String], pred: Option<&PM>) -> (Option<bool>, Option<bool>) {
    let got = &m.got;
    let chg: Vec<String> = c.breg.iter().filter(|(k, v)| (named(k) || is_temp(k)) && got.get(*k).is_some_and(|g| g != *v))
        .map(|(k, v)| format!("{}:{}->{}", k, v, got[k])).collect();
    let pm = if !m.d.blocks { Some(pred_or_die(&c.base.f, &m.d.edits)) } else if has_il_pre(&m.r) { Some(il_predict(&m.r.f, &m.r.fx)) } else { None };
    let okreq = pred.map(|p| agree(p, got));
    let okm = pm.as_ref().map(|p| agree(p, got));
    println!("  {:<8} {:<6} code {} regs {}{}  {:<6} pred(req) {:<4} pred(meas) {:<4}  {}  | {}{}", tag, verdict, m.shape, m.regs,
             m.sc.map(|s| format!("  rdiff {} bdiff {}", s.0, s.1)).unwrap_or_default(), "", okstr(okreq), okstr(okm),
             if chg.is_empty() { "(registers unchanged)".to_string() } else { chg.join(" ") }, desc,
             if also.is_empty() { String::new() } else { format!("  also: {}", also.join(" ")) });
    (okreq, okm)
}

pub fn x64_cmd_edit(c: &mut X64Ctx, a: &A) {
    let mut reqs = vec![];
    for s in &a.edits {
        let Some(e) = x64_edit(s) else {
            c2core::die(&format!("realize (x64): {} is not an NColor edit (+app:V:B[:N], -app:V:B[:N], ref:V:B, unref:V:B, \
                                  before:A:B, bucket:V=aggr|local|global|const|N, fpflag:1)", il2c::py_repr(s)));
        };
        reqs.push((s.clone(), e));
    }
    println!("base: registers {}", c.breg.iter().filter(|(k, _)| named(k)).map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" "));
    let bl: Vec<String> = c.base.lines.iter().filter(|(_, v)| !v.is_empty())
        .map(|(b, _)| format!("B{}:{}", b, c.text_lines(*b).iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))).collect();
    println!("blocks -> source lines: {}", bl.join("  "));
    let (mut n, mut exact, mut req_ok, mut req_n, mut meas_ok, mut meas_n) = (0, 0, 0, 0, 0, 0);
    let mut meas: Vec<M> = vec![];
    let mut tried: Tried = IndexMap::new();
    for (s, e) in &reqs {
        let pred = pred_or_die(&c.base.f, e);
        let pc: Vec<String> = pred.iter().filter(|(k, v)| named(k) && v.as_deref() != c.breg.get(*k).map(|x| x.as_str()))
            .map(|(k, v)| format!("{}={}", k, os(v))).collect();
        println!("## {}  (ncolsim: {})", s, if pc.is_empty() { "no register change predicted".to_string() } else { pc.join(" ") });
        let mut cons: Vec<Cons> = vec![];
        for x in e {
            let add: Vec<Cons> = c.select(x).into_iter().filter(|k| !cons.contains(k)).collect();
            cons.extend(add);
        }
        if let Some(l) = a.limit.filter(|&l| l != 0) {
            cons.truncate(py_slice_end(cons.len(), l));
        }
        if a.list {
            for k in &cons {
                println!("  {:<6} {}", k.0, k.1);
            }
            continue;
        }
        println!("  {} constructs", cons.len());
        for k in &cons {
            c.n += 1;
            let tag = format!("v{:04}", c.n);
            let mut m = match c.try_measure(&tag, &k.2) {
                Ok(m) => m,
                Err(ex) => {
                    println!("  {:<8} failed: {} | {}", tag, last100(&ex), k.1);
                    continue;
                }
            };
            let lists = nrun::lists_of(&c.base.f, &c.base.il_fn);
            for x in e.iter().filter(|x| x.starts_with("bucket:")) {
                let l = ncolsim::why::bucket_edit(&c.base.f, nrun::cands(&c.base.f), &lists, x).unwrap_or_else(|m| c2core::die(&m)).1;
                m.want_list.insert(x.clone(), l);
            }
            m.lea_folds0 = lea_folds(&c.base.f);
            let (v, also) = x64_verdict(e, &m);
            m.src_edits = k.2.clone();
            m.tag = tag.clone();
            m.desc = format!("{} {}", k.0, k.1);
            m.verdict = v.clone();
            m.for_ = Some(s.clone());
            tried.insert(sorted_key(&k.2), Some(m.clone()));
            meas.push(m.clone());
            if v == "no" && !a.all_variants && m.regs == 0 && m.d.edits.is_empty() {
                continue;
            }
            let (okreq, okm) = x64_show(c, &tag, &format!("{} {}", k.0, k.1), &m, &v, &also, if v == "exact" { Some(&pred) } else { None });
            n += 1;
            exact += (v == "exact") as i64;
            if let Some(o) = okreq {
                req_n += 1;
                req_ok += o as i64;
            }
            if let Some(o) = okm {
                if !m.d.edits.is_empty() || m.regs != 0 {
                    meas_n += 1;
                    meas_ok += o as i64;
                }
            }
        }
    }
    if !a.list {
        println!("summary: {} variants shown, {} exact; predicted registers of the requested edit = traced on {} of {} \
                  exact variants; of the measured edits on {} of {} variants that moved an input or a register", n, exact, req_ok, req_n, meas_ok, meas_n);
    }
    if !a.list && reqs.len() >= 2 && a.pairs != 0 {
        let want = a.want_regs.as_deref().filter(|s| !s.is_empty()).map(rw::parse_want_regs).unwrap_or_default();
        let pool: Vec<M> = meas.into_iter().filter(|m| m.verdict == "exact" || m.verdict == "yes").collect();
        if let Some(r) = x64_pair_search(c, a, pool, &want, &mut tried, Some(a.pair_code)) {
            println!("FOUND (pair search): {} -> {}", r.desc, r.path);
        }
    }
}

/// Python's x[:l] end for a possibly negative l
fn py_slice_end(len: usize, l: i64) -> usize {
    if l >= 0 { (l as usize).min(len) } else { len.saturating_sub((-l) as usize) }
}

pub fn x64_pipeline(c: &mut X64Ctx, a: &A) {
    let want = a.want_regs.as_deref().map(rw::parse_want_regs).unwrap_or_default();
    if want.is_empty() {
        c2core::die("realize (x64): --from-ncol needs --want-regs v=reg,..");
    }
    println!("base: registers {}; wanted {}", c.breg.iter().filter(|(k, _)| named(k)).map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" "),
             want.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" "));
    for (k, v) in &want {
        if is_temp(k) {
            if nrun::cand(&c.base.f, k).is_none() {
                let mut t: Vec<&String> = c.breg.keys().filter(|x| is_temp(x)).collect();
                t.sort();
                c2core::die(&format!("realize (x64): no candidate {} in the base run (temporaries: {})", k,
                                     t.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ")));
            }
            let sig = nrun::temp_sigs(&c.base.f).get(k).cloned().unwrap_or_else(|| "?".into());
            let sig = match sig.rfind('#') { Some(i) => sig[..i].to_string(), None => sig };
            println!("## {}={}: a compiler temporary ({})", k, v, sig);
            for ln in ncolsim::why::explain(&c.base.f, k, Some(v), &[]) {
                println!("  {}", ln);
            }
        }
    }
    let wv: Vec<(&str, &str)> = want.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut answers = ncolsim::why::need(&c.base.f, &wv, 4, true, (8 * a.max_answers.max(12)) as usize);
    answers.sort_by_key(|x| x.0.iter().filter(|e| { let p = rw::pfx(e, 5); p == "+app:" || p == "-app:" }).count());
    answers.truncate(py_slice_end(answers.len(), a.max_answers));
    if answers.is_empty() {
        println!("NOT FOUND: ncolsim has no appearance / order edit (singles, pairs) that gives the wanted registers{}",
                 if want.keys().any(|k| is_temp(k)) { " (the temporaries' registers: see the levers above)" } else { "" });
        return;
    }
    for (ed, got, side) in &answers {
        let pg: Vec<String> = want.keys().map(|k| format!("{}={}", k, got.get(k).copied().flatten().unwrap_or("None"))).collect();
        let sd: Vec<String> = side.iter().map(|(n, b, a)| format!("{} {}->{}", n, b.unwrap_or("None"), a.unwrap_or("None"))).collect();
        println!("  answer: {:<34} predicted {}{}", ed.join(" "), pg.join(" "), if sd.is_empty() { String::new() } else { format!("  side: {}", sd.join(" ")) });
    }
    let (mut compiled, mut pok, mut pn) = (0i64, 0i64, 0i64);
    let mut tried: Tried = IndexMap::new();
    let hit = |m: &Option<M>| m.as_ref().is_some_and(|m| (m.shape == 0 && want.iter().all(|(k, v)| m.got.get(k) == Some(v))) || m.sc.is_some_and(|s| s.1 == 0));
    for (ai, (ed, _got, _side)) in answers.iter().enumerate() {
        let mut units: Vec<(String, i64)> = vec![];
        for e in ed {
            let f: Vec<&str> = e.split(':').collect();
            units.push(if f[0] == "+app" || f[0] == "-app" {
                (format!("{}:{}:{}:1", f[0], f[1], f[2]), f[3].parse().unwrap_or_else(|_| lift2il::py::raise("ValueError", "int")))
            } else {
                (e.clone(), 1)
            });
        }
        let mut real: IndexMap<String, Vec<(Cons, M, i64, String)>> = IndexMap::new();
        for (u, un) in &units {
            real.insert(u.clone(), vec![]);
            for k in c.select(u) {
                let r = &real[u];
                if r.len() >= 3 || r.iter().any(|x| x.3 == "exact" && x.1.shape == 0) {
                    break;
                }
                c.n += 1;
                let tag = format!("v{:04}", c.n);
                // run(): within --max-compiles, failures silent
                let key = sorted_key(&k.2);
                let m = if let Some(m) = tried.get(&key) {
                    m.clone()
                } else if compiled >= a.max_compiles {
                    None
                } else {
                    compiled += 1;
                    let m = c.try_measure(&tag, &k.2).ok().map(|mut m| {
                        m.src_edits = k.2.clone();
                        m.tag = tag.clone();
                        m
                    });
                    tried.insert(key, m.clone());
                    m
                };
                let Some(m) = m else { continue };
                let (v, also) = x64_verdict(std::slice::from_ref(u), &m);
                if v == "exact" || v == "yes" {
                    let mut gained = 1;
                    let p5 = rw::pfx(u, 5);
                    if p5 == "+app:" || p5 == "-app:" {
                        let p: Vec<&str> = u.split(':').collect();
                        let want3 = [&u[..4], p[1], p[2]];
                        gained = m.d.edits.iter().filter(|x| x.split(':').take(3).eq(want3.iter().copied()))
                            .map(|x| x.split(':').nth(3).and_then(|n| n.parse::<i64>().ok()).unwrap_or(0)).sum();
                    }
                    real.get_mut(u).unwrap().push((k.clone(), m.clone(), gained, v.clone()));
                    if ed.len() == 1 && *un == 1 {
                        let pr = pred_or_die(&c.base.f, ed);
                        let ok = agree(&pr, &m.got);
                        pn += 1;
                        pok += ok as i64;
                        x64_show(c, &format!("v{:04}", c.n), &format!("{} {}", k.0, k.1), &m, &v, &also, if v == "exact" { Some(&pr) } else { None });
                    }
                }
                if hit(&Some(m.clone())) {
                    println!("FOUND (while realising answer {}, {}): {} {}; measured {} -> {}", ai, ed.join(" "), k.0, k.1, x64_inputs(c, &m), m.path);
                    return;
                }
            }
        }
        if units.iter().all(|(u, _)| !real[u].is_empty()) {
            let mut pick: Vec<Cons> = vec![];
            for (u, n) in &units {
                let (mut acc, mut got_n): (Vec<Cons>, i64) = (vec![], 0);
                let mut rs: Vec<&(Cons, M, i64, String)> = real[u].iter().collect();
                rs.sort_by_key(|x| (x.1.shape, -x.2));
                for (k, _m, g, _v) in rs {
                    if *g <= 0 || pick.iter().chain(acc.iter()).any(|q| rw::overlap(&k.2, &q.2)) {
                        continue;
                    }
                    acc.push(k.clone());
                    got_n += g;
                    if got_n >= *n {
                        break;
                    }
                }
                pick.extend(acc);
            }
            if !pick.is_empty() && (pick.len() > 1 || units.len() > 1 || units[0].1 > 1) {
                c.n += 1;
                let tag = format!("c{:04}", c.n);
                let m = c.build_tried(&mut tried, &tag, pick.iter().flat_map(|k| k.2.iter().cloned()).collect());
                if let Some(m) = m {
                    let pr = pred_or_die(&c.base.f, ed);
                    let (v, also) = x64_verdict(ed, &m);
                    let ok = agree(&pr, &m.got);
                    pn += 1;
                    pok += ok as i64;
                    x64_show(c, &tag, &pick.iter().map(|k| format!("{} {}", k.0, k.1)).collect::<Vec<_>>().join(" + "), &m, &v, &also,
                             if v == "exact" { Some(&pr) } else { None });
                    if hit(&Some(m.clone())) {
                        println!("FOUND answer {} ({}): {}; measured {} -> {}", ai, ed.join(" "), pick.iter().map(|k| k.1.as_str()).collect::<Vec<_>>().join(" + "),
                                 x64_inputs(c, &m), m.path);
                        return;
                    }
                }
            }
        } else {
            println!("  answer {}: no construct realises {}", ai, units.iter().filter(|(u, _)| real[u].is_empty()).map(|(u, _)| u.as_str()).collect::<Vec<_>>().join(", "));
        }
    }
    let mut descs: HashMap<Vec<Ed>, String> = HashMap::new();
    for (ed, _, _) in &answers {
        for e in ed {
            let f: Vec<&str> = e.split(':').collect();
            let u = if f[0] == "+app" || f[0] == "-app" { format!("{}:{}:{}:1", f[0], f[1], f[2]) } else { e.clone() };
            for k in c.select(&u) {
                descs.entry(sorted_key(&k.2)).or_insert_with(|| format!("{} {}", k.0, k.1));
            }
        }
    }
    let pool: Vec<M> = tried.iter().filter_map(|(key, m)| m.as_ref().map(|m| {
        let mut m = m.clone();
        m.desc = descs.get(key).cloned().unwrap_or_else(|| m.tag.clone());
        m
    })).collect();
    if let Some(r) = x64_pair_search(c, a, pool, &want, &mut tried, None) {
        println!("FOUND (pair search): {}; measured {} -> {}", r.desc, x64_inputs(c, &r), r.path);
        return;
    }
    println!("NOT FOUND: {} answers, {} compiles; predictions of the realised answers: {} of {} as traced", answers.len(), compiled, pok, pn);
}

fn combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    let mut out = vec![];
    let mut idx: Vec<usize> = (0..k).collect();
    if k > n {
        return out;
    }
    loop {
        out.push(idx.clone());
        let mut i = k;
        loop {
            if i == 0 {
                return out;
            }
            i -= 1;
            if idx[i] != i + n - k {
                break;
            }
            if i == 0 {
                return out;
            }
        }
        idx[i] += 1;
        for j in i + 1..k {
            idx[j] = idx[j - 1] + 1;
        }
    }
}

fn x64_pair_search(c: &mut X64Ctx, a: &A, pool: Vec<M>, want: &Regs, tried: &mut Tried, lim: Option<i64>) -> Option<M> {
    if a.pairs == 0 || a.pair_compiles <= 0 {
        return None;
    }
    let b0 = c.orig.as_ref().map(|o| (c2core::tsweep::rdiff(&c.base.instrs, o, true), c2core::tsweep::bdiff(&c.base.instrs, o, true)));
    let breg = c.breg.clone();
    let named_chg = |got: &Regs| -> Vec<String> { breg.iter().filter(|(k, v)| named(k) && got.get(*k).is_some_and(|g| g != *v)).map(|(k, _)| k.clone()).collect() };
    let lim = lim.unwrap_or(if c.orig.is_some() { a.pair_code } else { 0 });
    let mut pool = pool;
    pool.sort_by(|x, y| (x.sc.unwrap_or((0, 0)), x.shape, &x.tag).cmp(&(y.sc.unwrap_or((0, 0)), y.shape, &y.tag)));
    let mut p: Vec<M> = vec![];
    let mut seen: HashSet<Vec<Ed>> = HashSet::new();
    for m in pool {
        let key = sorted_key(&m.src_edits);
        if seen.contains(&key) || m.shape > lim || !(!m.d.edits.is_empty() || !named_chg(&m.got).is_empty()) {
            continue;
        }
        if let Some(b0) = b0 {
            if m.sc.unwrap().0 > b0.0 + a.pair_slack {
                continue;
            }
        }
        seen.insert(key);
        p.push(m);
    }
    let whit = |got: &Regs| want.iter().filter(|(k, v)| got.get(*k) == Some(*v)).count() as i64;
    let w0 = whit(&breg);
    p.sort_by_key(|m| (-(whit(&m.got) - w0), m.sc.unwrap_or((0, 0)), m.shape));
    p.truncate(py_slice_end(p.len(), a.pair_top));
    type Combo = ((i64, i64, i64, bool, usize, i64), Vec<usize>, Option<PM>);
    let mut combos: Vec<Combo> = vec![];
    for n in [2usize, 3].iter().take(py_slice_end(2, a.pairs)) {
        for ms in combinations(p.len(), *n) {
            let mm: Vec<&M> = ms.iter().map(|&i| &p[i]).collect();
            if combinations(mm.len(), 2).iter().any(|ij| rw::overlap(&mm[ij[0]].src_edits, &mm[ij[1]].src_edits)) {
                continue;
            }
            let fors: Vec<&String> = mm.iter().filter_map(|m| m.for_.as_ref().filter(|s| !s.is_empty())).collect();
            if fors.iter().collect::<HashSet<_>>().len() < fors.len() {
                continue;
            }
            let mut pred: Option<PM> = None;
            if !mm.iter().any(|m| m.d.blocks) {
                let es: Vec<String> = mm.iter().flat_map(|m| m.d.edits.iter().cloned()).collect();
                pred = lift2il::py::catch(|| predict(&c.base.f, &es)).ok().and_then(|r| r.ok());
            }
            let (nw, side) = match &pred {
                Some(pr) => (want.iter().filter(|(k, v)| pr.get(*k).map(|x| x.as_deref()) == Some(Some(v.as_str()))).count() as i64,
                             pr.iter().filter(|(k, v)| named(k) && !want.contains_key(*k) && v.as_deref() != breg.get(*k).map(|s| s.as_str())).count() as i64),
                None => (want.iter().filter(|(k, v)| mm.iter().any(|m| m.got.get(*k) == Some(*v))).count() as i64,
                         mm.iter().flat_map(|m| named_chg(&m.got)).filter(|k| !want.contains_key(k)).collect::<HashSet<_>>().len() as i64),
            };
            let gain = match b0 { Some(b0) => mm.iter().map(|m| b0.0 - m.sc.unwrap().0).sum(), None => 0 };
            combos.push(((-nw, -gain, side, pred.is_none(), *n, mm.iter().map(|m| m.shape).sum()), ms, pred));
        }
    }
    combos.sort_by(|x, y| x.0.cmp(&y.0));
    let ncomp = (a.pair_compiles.max(0) as usize).min(combos.len());
    println!("## pair search: {} combinations of the {} closest variants ({} predicted by ncolsim), compiling the best {}",
             combos.len(), p.len(), combos.iter().filter(|t| t.2.is_some()).count(), (a.pair_compiles as usize).min(combos.len()));
    let (mut sn, mut sok, mut spn) = (0, 0, 0);
    for (k, (_key, ms, pred)) in combos.iter().take(ncomp).enumerate() {
        let tag = format!("pr{:03}", k);
        let m = c.build_tried(tried, &tag, ms.iter().flat_map(|&i| p[i].src_edits.iter().cloned()).collect());
        sn += 1;
        let Some(m) = m else { continue };
        let got = &m.got;
        let ok = pred.as_ref().map(|pr| agree(pr, got));
        if let Some(o) = ok {
            spn += 1;
            sok += o as i64;
        }
        let ch: Vec<String> = named_chg(got).iter().map(|q| format!("{}:{}->{}", q, breg[q], got[q])).collect();
        let desc = ms.iter().map(|&i| p[i].desc.as_str()).collect::<Vec<_>>().join(" + ");
        println!("  {:<6} code {} regs {}{}  pred {:<4}  {}  | {}", tag, m.shape, m.regs, m.sc.map(|s| format!("  rdiff {} bdiff {}", s.0, s.1)).unwrap_or_default(),
                 okstr(ok), if ch.is_empty() { "(registers unchanged)".to_string() } else { ch.join(" ") }, desc);
        if (!want.is_empty() && m.shape == 0 && want.iter().all(|(q, v)| got.get(q) == Some(v))) || m.sc.is_some_and(|s| s.1 == 0) {
            println!("  pair search: {} compiled, ncolsim's registers for the pair = traced on {} of {}", sn, sok, spn);
            let mut r = m.clone();
            r.desc = desc;
            return Some(r);
        }
    }
    if !combos.is_empty() {
        println!("  pair search: {} compiled, ncolsim's registers for the pair = traced on {} of {}; no match", sn, sok, spn);
    }
    None
}

fn hooks_or_die(b: &c2core::Build) -> Vec<String> {
    ncolsim::c2ncol::nrun_hooks(b).unwrap_or_else(|e| c2core::die(&e))
}

pub fn x64_cmd_pairs(a: &A, cl: &[String]) {
    let d = match &a.keep {
        Some(k) if !k.is_empty() => k.clone(),
        _ => trace::mkdtemp(&std::env::temp_dir(), "realize_x64p_"),
    };
    let _ = std::fs::create_dir_all(&d);
    let ctx = trace::driver::Ctx::new();
    let hk = hooks_or_die(&ctx.b);
    let cl: Vec<String> = if cl.is_empty() { vec!["/O2".into()] } else { cl.to_vec() };
    let t = trace::driver::run_trace(&ctx, &a.src, &hk, &cl, None, Some(&d), false, true, None, None);
    let text = t.text.replace("\r\n", "\n");
    let stem = Path::new(&a.src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let asm = Path::new(&d).join(format!("{}.asm", stem));
    let mut fns: IndexMap<String, (ncolsim::data::Rec, Vec<String>)> = IndexMap::new();
    for mut j in ncolsim::c2ncol::parse_all_j(&text).unwrap_or_else(|e| lift2il::py::raise("Exception", e)) {
        let fname = j.get("func").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if !j.get("cands").is_some_and(|x| x.truthy()) || fname.is_empty() || fns.contains_key(&fname) {
            continue;
        }
        if !j.has("regsets") {
            j.set("regsets", trace::pyjson::J::List(vec![]));
        }
        let (f, _fx) = ncolsim::data::rec_of(&j);
        let il = nrun::il_fn_lines(&text, &fname);
        fns.insert(fname, (f, il));
    }
    if fns.is_empty() {
        let v: Vec<&str> = re!(r"error C\d+:[^\n]*").find_iter(&t.out).map(|m| m.as_str()).collect();
        let err = rw::pfx(&v.join(" "), 200).to_string();
        c2core::die(&format!("realize (x64) pairs: {}", if !err.is_empty() { format!("compile error: {}", err) } else { "no function allocated by NColor".into() }));
    }
    let mut by: IndexMap<String, IndexMap<String, &(ncolsim::data::Rec, Vec<String>)>> = IndexMap::new();
    for (name, f) in &fns {
        if let Some(m) = re!(r"\??_?(\w+?)__(\w+?)(?:@|$)").captures(name) {
            by.entry(m[1].to_string()).or_default().insert(m[2].to_string(), f);
        }
    }
    let rx = a.only.as_deref().filter(|s| !s.is_empty()).map(|s| regex::Regex::new(s).unwrap_or_else(|e| c2core::die(&e.to_string())));
    let code = |f: &ncolsim::data::Rec| -> (Vec<Key>, Vec<Key>, Vec<(String, String)>) {
        let ins = if asm.exists() { c2core::listing::listing_instrs(&asm, &f.func, true).unwrap_or_else(|e| c2core::die(&e)) } else { Instrs::default() };
        (masks(&ins), keys(&ins), ins.raw)
    };
    let (mut sn, mut moved, mut spn, mut spok, mut sblocks) = (0, 0, 0, 0, 0);
    for (cx, vs) in &by {
        let Some(base) = vs.get("base") else { continue };
        if rx.as_ref().is_some_and(|r| !r.is_match(cx)) {
            continue;
        }
        let cb = code(&base.0);
        let ga = nrun::regs_of(&base.0);
        println!("## {}: {} candidates, {} instructions; registers {}", cx, nrun::cands(&base.0).len(), cb.2.len(),
                 ga.iter().filter(|(k, _)| named(k)).map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join(" "));
        for (v, f) in vs {
            if v == "base" {
                continue;
            }
            let dl = nrun::run_delta(&base.0, &base.1, &f.0, &f.1);
            let gb = nrun::regs_of(&f.0);
            let chg: Vec<String> = ga.iter().filter(|(k, x)| named(k) && gb.get(*k).is_some_and(|y| y != *x)).map(|(k, x)| format!("{}:{}->{}", k, x, gb[k])).collect();
            let cv = code(&f.0);
            let mut pred = "-";
            if dl.blocks {
                sblocks += 1;
            } else if !dl.edits.is_empty() || !chg.is_empty() {
                let pm = pred_or_die(&base.0, &dl.edits);
                let ok = agree(&pm, &gb);
                pred = if ok { "ok" } else { "MISS" };
                spn += 1;
                spok += ok as i64;
            }
            sn += 1;
            moved += (!dl.edits.is_empty() || !chg.is_empty() || dl.blocks) as i64;
            let fl: Vec<&str> = [("blocks", dl.blocks), ("ranges", !dl.ranges.is_empty()), ("live", dl.live), ("new", !dl.new.is_empty()), ("gone", !dl.gone.is_empty())]
                .iter().filter(|x| x.1).map(|x| x.0).collect();
            println!("  {:<10} code {} (regs {}, {:+} instr)  inputs {}  [{}]  pred {:<4}  {}", v, adiff(&cb.0, &cv.0), adiff(&cb.1, &cv.1),
                     cv.2.len() as i64 - cb.2.len() as i64,
                     if dl.edits.is_empty() { "(no appearance / order change)".to_string() } else { dl.edits.join(" ") },
                     if fl.is_empty() { "-".to_string() } else { fl.join(",") }, pred,
                     if chg.is_empty() { "(registers unchanged)".to_string() } else { chg.join(" ") });
            if a.diff && adiff(&cb.1, &cv.1) != 0 {
                let la: Vec<String> = cb.2.iter().map(|x| format!("{} {}", x.0, x.1)).collect();
                let lb: Vec<String> = cv.2.iter().map(|x| format!("{} {}", x.0, x.1)).collect();
                let ud = trace::c2il::unified_diff(&la, &lb, 1);
                if !ud.is_empty() {
                    println!("        --- ");
                    println!("        +++ ");
                }
                for ln in ud {
                    println!("        {}", ln);
                }
            }
        }
    }
    println!("summary: {} variants, {} moved an input or a register ({} the block structure); ncolsim's registers from \
              the measured edits = traced on {} of {}", sn, moved, sblocks, spok, spn);
    if a.keep.as_deref().is_none_or(|k| k.is_empty()) {
        let _ = std::fs::remove_dir_all(&d);
    }
}

pub fn x64_cmd_measure(a: &A, cl: &[String]) {
    let d = trace::mkdtemp(&std::env::temp_dir(), "realize_x64_");
    let func = func_decl(&a.func);
    let ra = NRun::new(&a.src, &func, cl, &Path::new(&d).join("a").to_string_lossy()).unwrap_or_else(|e| runtime_error(&e));
    let rb = NRun::new(&a.edits[0], &func, cl, &Path::new(&d).join("b").to_string_lossy()).unwrap_or_else(|e| runtime_error(&e));
    let dl = nrun::run_delta(&ra.f, &ra.il_fn, &rb.f, &rb.il_fn);
    let mut extra = String::new();
    if dl.blocks {
        extra += "  blocks: True";
    }
    let pl = |v: &[String]| format!("[{}]", v.iter().map(|s| il2c::py_repr(s)).collect::<Vec<_>>().join(", "));
    if !dl.ranges.is_empty() {
        extra += &format!("  ranges: {}", pl(&dl.ranges));
    }
    if dl.live {
        extra += "  live: True";
    }
    if !dl.new.is_empty() {
        extra += &format!("  new: {}", pl(&dl.new));
    }
    if !dl.gone.is_empty() {
        extra += &format!("  gone: {}", pl(&dl.gone));
    }
    println!("inputs: {}{}", if dl.edits.is_empty() { "(no appearance / order change)".to_string() } else { dl.edits.join(" ") }, extra);
    let (ga, gb) = (nrun::regs_of(&ra.f), nrun::regs_of(&rb.f));
    let ch: Vec<String> = ga.iter().filter(|(k, x)| named(k) && gb.get(*k).is_some_and(|y| y != *x)).map(|(k, x)| format!("{}:{}->{}", k, x, gb[k])).collect();
    println!("registers: {}", if ch.is_empty() { "unchanged".to_string() } else { ch.join(" ") });
    if !dl.blocks {
        let pm = pred_or_die(&ra.f, &dl.edits);
        let bad: Vec<String> = pm.iter().filter(|(k, v)| named(k) && gb.get(*k).is_some_and(|g| v.as_deref() != Some(g.as_str())))
            .map(|(k, v)| format!("{} model {} traced {}", k, os(v), gb[k])).collect();
        println!("ncolsim from the measured edits: {}", if bad.is_empty() { "as traced".to_string() } else { format!("differs: {}", bad.join(" ")) });
    }
    let prios = |r: &NRun| -> IndexMap<String, Option<i64>> { nrun::cands(&r.f).iter().map(|c| (short(&c.name).to_string(), nrun::traced_prio(&r.f, &c.name))).collect() };
    let (pa, pb) = (prios(&ra), prios(&rb));
    let po = |v: &Option<i64>| v.map(|x| x.to_string()).unwrap_or_else(|| "None".into());
    let ch: Vec<String> = pa.iter().filter(|(k, x)| named(k) && pb.get(*k).is_some_and(|y| y != *x)).map(|(k, x)| format!("{}:{}->{}", k, po(x), po(&pb[k]))).collect();
    println!("priorities: {}", if ch.is_empty() { "unchanged".to_string() } else { ch.join(" ") });
    println!("code: shape {} regs {}", adiff(&masks(&ra.instrs), &masks(&rb.instrs)), adiff(&keys(&ra.instrs), &keys(&rb.instrs)));
    let _ = std::fs::remove_dir_all(&d);
}
