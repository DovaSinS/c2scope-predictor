//! tools/symkeys.py's traced mode: trace() (one compile with the symkeys hooks, crates/trace's driver), parse() of
//! its log (_select, _parse, _sortx_srcs, _def_tree, the weight-tree records, _parse_order, _parse_imm, name_syms)
//! and to_json(): the export the --from commands read. `symkeys CMD <src> [-- cl]` and opsites' trace_bundle.
use trace::pyjson::J;
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub const IMM_ROLES: [&str; 4] = ["immnew", "immwalk", "immfree", "newgr"];
const DEF_FIELDS: usize = 18;
const WT_AT: usize = 12;
const WT_FIELDS: usize = 69;
const WT_SRC: usize = 16;

// ------------------------------------------------------------------------------------------------- progress

fn t0() -> &'static std::time::Instant {
    static T: OnceLock<std::time::Instant> = OnceLock::new();
    T.get_or_init(std::time::Instant::now)
}

/// symkeys.progress: one `symkeys: [N s] ...` line on stderr (the command line's SHOW_PROGRESS).
pub fn progress(msg: &str) {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("symkeys: [{} s] {}", t0().elapsed().as_secs(), msg);
}

/// Start the clock (symkeys' T0, at import: call early).
pub fn start_clock() {
    let _ = t0();
}

// ------------------------------------------------------------------------------------------------- build parameters

/// The module constants symkeys.py reads from the build table.
pub struct P {
    pub hooks: IndexMap<String, String>,
    kind_class: HashMap<i64, String>,
    sort_ret: i64,
    skip: HashMap<String, i64>,
    free_by: String,
    free_map: HashMap<i64, String>,
    free_default: String,
    kind_shift: Option<(i64, i64)>,
    mem_src: bool,
    sort_disp: bool,
    equiv_rel: bool,
    opnames: HashMap<String, String>,
    hash_op0: i64,
    wt_op0: i64,
    wt_idx: String,
}

fn default_hooks() -> IndexMap<String, String> {
    let sortx = "@OptLeftWeightTree@4/xeax>0x28>0x28>8,eax>0x28>0x28>0x18>0x1c,eax>0x28>0x28>0x2c>0x18>0x1c,\
eax>0x28>0x28>0x28,eax>0x28>0x28>0>8,eax>0x28>0x28>0>0x18>0x1c,\
eax>0x28>0>0x28>8,eax>0x28>0>0x28>0x18>0x1c,eax>0x28>0>0x28>0x2c>0x18>0x1c,eax>0x28>0>0x28>0x28,\
eax>0x28>0>0x28>0>8,eax>0x28>0>0x28>0>0x18>0x1c,\
eax,eax>4,eax>8,eax>0x10,eax>0x28,eax>0x28>8,eax>0x28>0x10,eax>0x28>4,eax>0x28>0x18>0x1c,eax>0x28>0x18>4,eax>0x28>0x18>0x14,eax>0x28>0x18,eax>0x28>0x2c,eax>0x28>0x2c>8,eax>0x28>0x2c>0x18>0x1c,eax>0x28>0x2c>0x18>4,eax>0x28>0x2c>0x18>0x14,eax>0x28>0x28,eax>0x28>0x30>8,eax>0x28>0x30>0x18>0x14,eax>0x28>0,eax>0x28>0>8,eax>0x28>0>0x10,eax>0x28>0>4,eax>0x28>0>0x18>0x1c,eax>0x28>0>0x18>4,eax>0x28>0>0x18>0x14,eax>0x28>0>0x18,eax>0x28>0>0x2c,eax>0x28>0>0x2c>8,eax>0x28>0>0x2c>0x18>0x1c,eax>0x28>0>0x2c>0x18>4,eax>0x28>0>0x2c>0x18>0x14,eax>0x28>0>0x28,eax>0x28>0>0x30>8,eax>0x28>0>0x30>0x18>0x14,eax>0x28>0>0,eax>0x28>0>0>8,eax>0x28>0>0>0x10,eax>0x28>0>0>4,eax>0x28>0>0>0x18>0x1c,eax>0x28>0>0>0x18>4,eax>0x28>0>0>0x18>0x14,eax>0x28>0>0>0x18,eax>0x28>0>0>0x2c,eax>0x28>0>0>0x2c>8,eax>0x28>0>0>0x2c>0x18>0x1c,eax>0x28>0>0>0x2c>0x18>4,eax>0x28>0>0>0x2c>0x18>0x14,eax>0x28>0>0>0x28,eax>0x28>0>0>0x30>8,eax>0x28>0>0>0x30>0x18>0x14,eax>0x28>0>0>0,eax>0x28>0>0>0>8,eax>0x28>0>0>0>0x10,eax>0x28>0>0>0>4,eax>0x28>0>0>0>0x18>0x1c,eax>0x28>0>0>0>0x18>4,eax>0x28>0>0>0>0x18>0x14,eax>0x28>0>0>0>0x18,eax>0x28>0>0>0>0x2c,eax>0x28>0>0>0>0x2c>8,eax>0x28>0>0>0>0x2c>0x18>0x1c,eax>0x28>0>0>0>0x2c>0x18>4,eax>0x28>0>0>0>0x2c>0x18>0x14,eax>0x28>0>0>0>0x28,eax>0x28>0>0>0>0x30>8,eax>0x28>0>0>0>0x30>0x18>0x14,eax>0x28>0>0>0>0";
    [("init", "@SymInit@0"),
     ("alloc", "@SymAlloc@4=eax,g10d0d6fc>0,a0,a1,a2,a3,a4,a5,a6,a7,a8/xeax>0x1c,eax"),
     ("free", "@SymFree@4+0x33=esi>0x1c,s4"),
     ("uservar", "@SymMakeUserVar@4=eax>4$,eax,eax>0x28/xeax"),
     ("equiv", "@SymNewEquiv@16=ecx,ecx>8,eax/xeax,eax>0x10,eax>0x20"),
     ("splice", "@InlineInlinee@28=s5>0x28>0x18>4$,s5>0x14/xeax"),
     ("read", "@RdrReadProc@4/xeax"),
     ("opt", "@OptFuncExpr@8=g10d123ac>0>0>4$"),
     ("gc", "@SymGarbageCollection@4"),
     ("pool", "@SymAllocPool@0/xeax>4>0x1c"),
     ("getinl", "@GetInlinee@28=ebx>4>0x28>0x18>4$,ebx>4>0x14/xeax"),
     ("sort", "@MscMergeSort@8=a0/xebp>4~10ceb3d8$,ebp>0x14,eax>8,eax>0x10,eax>0x18>0x1c,eax>0x28>8,eax>0x28>0x18>0x1c,\
eax>0>8,eax>0>0x10,eax>0>0x18>0x1c,eax>0>0x28>8,eax>0>0x28>0x18>0x1c"),
     ("sortx", sortx),
     ("sort3", "10bb6635=ebp>0x28>0>0>8,ebp>0x28>0>0>0x10,ebp>0x28>0>0>0x18>0x1c,ebp>0x28>0>0>0x28>8,\
ebp>0x28>0>0>0x28>0x18>0x1c,ebp>0x28>0>0>0x2c>0x18>0x1c,ebp>0x28>0>0>0x28,ebp>0x28>0>0>0>8,\
ebp>0x28>0>0>0>0x10,ebp>0x28>0>0>0>0x18>0x1c,ebp>0x28>0>0>0>0x2c>0x18>0x1c,ebp>0x28>0>0>0>0>8"),
     ("hshwalk", "@HshBuildTable@4/xeax"),
     ("hshasg", "@HshEnterAssign@8/xeax")]
        .iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn hex(s: &str) -> i64 {
    trace::py_hex(s).unwrap_or_else(|| c2core::die(&format!("invalid literal for int() with base 16: '{}'", s)))
}

impl P {
    pub fn new(b: &c2core::Build) -> P {
        let g = |k: &str| b.get(k);
        let gs = |k: &str, d: &str| g(k).and_then(|v| v.as_str()).unwrap_or(d).to_string();
        let gb = |k: &str| g(k).map(|v| match v { Value::Bool(x) => *x, Value::Null => false, Value::Number(n) => n.as_f64() != Some(0.0),
                                                     Value::String(s) => !s.is_empty(), Value::Array(a) => !a.is_empty(), Value::Object(o) => !o.is_empty() });
        // c2build.hooks("symkeys", HOOKS): the table's dict in its own key order
        let hooks = if b.table.is_none() {
            default_hooks()
        } else {
            let root = c2core::repo_root().unwrap_or_else(|| c2core::die("c2scope: cannot find the repository (tools/c2builds)"));
            let p = root.join("tools").join("c2builds").join(format!("{}.json", b.name));
            let t = trace::pyjson::parse(&String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default())).unwrap_or(J::Null);
            match t.get("hooks").and_then(|h| h.get("symkeys")) {
                Some(J::Obj(m)) => m.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect(),
                _ => c2core::die(&format!("c2 {}: no 'symkeys' hooks in the build table (not ported; see docs/c2/port-1310.md)", b.name)),
            }
        };
        let mut kind_class: HashMap<i64, String> = g("symkeys_kind_class").and_then(|v| v.as_object())
            .map(|o| o.iter().map(|(k, v)| (k.parse().unwrap_or(0), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
        if kind_class.is_empty() {
            kind_class = [(0, "tmp"), (1, "tmp"), (2, "tmp"), (3, "tmp"), (6, "tmp"), (4, "frame"), (5, "frame"), (13, "frame"),
                          (7, "glob"), (8, "glob"), (9, "other"), (10, "other"), (11, "other"), (15, "hash")]
                .iter().map(|(k, v)| (*k, v.to_string())).collect();
        }
        let skip: HashMap<String, i64> = match g("symkeys_skip").and_then(|v| v.as_object()) {
            Some(o) => o.iter().map(|(k, v)| (k.clone(), v.as_i64().unwrap_or(0))).collect(),
            None => [("@SymMakeTmpReg@4", 4), ("@SymMakeHashVar@4", 4), ("@TupMakeTmpReg@4", 4), ("@TupMakeTmpVar@4", 4)]
                .iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        };
        let free_map = g("symkeys_free_map").and_then(|v| v.as_object())
            .map(|o| o.iter().map(|(k, v)| (k.parse().unwrap_or(0), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
        let kind_shift = g("symkeys_kind_shift").and_then(|v| v.as_array()).filter(|a| a.len() >= 2)
            .map(|a| (a[0].as_i64().unwrap_or(0), a[1].as_i64().unwrap_or(0)));
        let mem_src = match g("symkeys_mem_src") { Some(_) => gb("symkeys_mem_src").unwrap_or(false), None => kind_shift.is_some() };
        let opnames = g("opnames").and_then(|v| v.as_object())
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
        P {
            hooks, kind_class, skip, free_map, kind_shift, mem_src, opnames,
            sort_ret: hex(&gs("symkeys_sort_ret", "10bb6632")),
            free_by: gs("symkeys_free_by", "headkind"),
            free_default: gs("symkeys_free_default", "frame"),
            sort_disp: gb("symkeys_sort_disp").unwrap_or(false),
            equiv_rel: gb("symkeys_equiv_rel").unwrap_or(false),
            hash_op0: hex(&gs("symkeys_hash_op0", "4f6")),
            wt_op0: hex(&gs("symkeys_wt_op0", "274")),
            wt_idx: gs("symkeys_wt_idx", "else"),
        }
    }

    pub fn sort_ret(&self) -> i64 {
        self.sort_ret
    }

    fn tkind(&self, k: i64) -> i64 {
        match self.kind_shift {
            Some((a, d)) if k >= a => k + d,
            _ => k,
        }
    }
    fn opn(&self, op: Option<i64>) -> Option<String> {
        op.and_then(|o| self.opnames.get(&format!("{:x}", o)).cloned())
    }
}

fn h16(key: i64) -> i64 {
    let e = ((key >> 16) ^ (key & 0xffff)) & 0xffffffff;
    ((((e << 5) & 0xffffffff) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff
}

fn wt_fn(f: &str, k: i64) -> i64 {
    match f {
        "h16" => h16(k),
        "t6" => (k << 6) & 0xffff,
        _ => ((k >> 16) ^ k) & 0xffff,
    }
}

fn s32(x: i64) -> i64 {
    if x >= 1 << 31 { x - (1 << 32) } else { x }
}

// ------------------------------------------------------------------------------------------------- the parsed model

#[derive(Clone, Default)]
pub struct Sym {
    pub idx: usize,
    pub cls: String,
    pub kind: i64,
    pub key: i64,
    pub ptr: String,
    pub name: Option<String>,
    pub creator: String,
    pub line: i64,
    pub inl: Option<String>,
    pub base: Option<usize>,
    pub off: Option<i64>,
    pub phase: String,
    pub freed: Option<usize>,
    pub user: bool,
    pub ssr: Option<String>,
    pub fe: Option<String>,
    pub hph: Option<String>,
}

/// An event: ("sort", nopt, opn, line, ops) keeps its operands (dicts in Python's key order, symbols as indexes into
/// syms, weight trees as `wt` arena ids) apart; every other event is its JSON list already.
pub enum Ev {
    Alloc(usize),
    Sort(i64, String, i64, Vec<J>),
    Other(J),
}

/// A weight-tree node (_wt_record's dicts).
#[derive(Clone)]
struct Wt {
    t: &'static str,
    w: Option<i64>,
    s: Option<usize>,
    f: &'static str,
    c: i64,
    a: Vec<usize>,
    srt: bool,
    k: i64,
    op: i64,
    more: bool,
    ok: Option<bool>,
    kd: bool,
}

impl Wt {
    fn simple(t: &'static str, w: Option<i64>) -> Wt {
        Wt { t, w, s: None, f: "", c: 0, a: vec![], srt: false, k: 0, op: 0, more: false, ok: None, kd: false }
    }
}

#[derive(Default)]
pub struct Func {
    pub name: Option<String>,
    pub events: Vec<Ev>,
    pub syms: Vec<Sym>,
    pub optidx: Option<usize>,
    pub line0: i64,
    pub imms: Vec<J>,
    pub orders: Vec<J>,
    pub order: usize,
    wt: Vec<Wt>,
    grpend: Option<J>,
}

fn sv(v: &[String], i: usize) -> &str {
    v.get(i).map(|s| s.as_str()).unwrap_or("?")
}

/// int(x, 16) if x != "?" else None
fn num(x: &str) -> Option<i64> {
    if x == "?" { None } else { trace::py_hex(x) }
}

/// _str: a quoted value without its quotes (v[1:-1]), else None
fn pstr(v: &str) -> Option<String> {
    if !v.starts_with('"') {
        return None;
    }
    let c: Vec<char> = v.chars().collect();
    Some(if c.len() < 2 { String::new() } else { c[1..c.len() - 1].iter().collect() })
}

fn ji(v: Option<i64>) -> J {
    v.map(J::Int).unwrap_or(J::Null)
}
fn js(v: Option<&str>) -> J {
    v.map(|s| J::Str(s.to_string())).unwrap_or(J::Null)
}
fn jsym(v: Option<usize>) -> J {
    v.map(|i| J::Int(i as i64)).unwrap_or(J::Null)
}
fn obj(kv: Vec<(&str, J)>) -> J {
    let mut o = J::obj();
    for (k, v) in kv {
        o.set(k, v);
    }
    o
}
fn geti(o: &J, k: &str) -> Option<i64> {
    o.get(k).and_then(|v| v.as_i64())
}

// ------------------------------------------------------------------------------------------------- parse

pub struct Parser<'a> {
    pub p: &'a P,
    pub role: Vec<String>,
    /// SEEN_NAMES: the function names _select saw (cleared per call, as the Python's global)
    pub seen: Vec<String>,
}

impl<'a> Parser<'a> {
    fn role_of(&self, i: usize) -> Option<&str> {
        self.role.get(i).map(|s| s.as_str())
    }
    fn role_idx(&self, r: &str) -> Option<usize> {
        self.role.iter().position(|x| x == r)
    }

    /// symkeys.parse(text, hooks, img, want)
    pub fn parse(&mut self, text: &str, c: &trace::driver::Ctx, img: &c2core::image::Image, want: Option<&dyn Fn(&str) -> bool>) -> Vec<Func> {
        let lines = trace::driver::py_splitlines(text);
        if !lines.iter().any(|l| l.starts_with("# thread ")) {
            let numbered: Vec<(usize, &str)> = lines.iter().copied().enumerate().collect();
            let sel = self.select(numbered, want);
            return self.parse_lines(&sel, c, img);
        }
        let mut groups: IndexMap<String, Vec<(usize, &str)>> = IndexMap::new();
        let mut head = vec![];
        let mut thr = "0".to_string();
        for (i, ln) in lines.iter().enumerate() {
            if ln.starts_with("# thread ") {
                thr = ln.split_whitespace().nth(2).unwrap_or("").to_string();
            } else if ln.starts_with("# c2trace base ") {
                head.push((i, *ln));
            } else {
                groups.entry(thr.clone()).or_default().push((i, *ln));
            }
        }
        let mut funcs = vec![];
        for (_t, g) in groups {
            let mut all = head.clone();
            all.extend(g);
            let sel = self.select(all, want);
            funcs.extend(self.parse_lines(&sel, c, img));
        }
        funcs.sort_by_key(|f| f.order);
        funcs
    }

    fn select<'t>(&mut self, lines: Vec<(usize, &'t str)>, want: Option<&dyn Fn(&str) -> bool>) -> Vec<(usize, &'t str)> {
        let Some(want) = want else { return lines };
        let (Some(init), Some(opt)) = (self.role_idx("init"), self.role_idx("opt")) else { return lines };
        let pi = Regex::new(&format!(r"^E \S+ \S+ {}\b", init)).unwrap();
        let po = Regex::new(&format!(r"^E \S+ \S+ {}\b", opt)).unwrap();
        let mut out = vec![];
        let mut cur: Option<Vec<(usize, &str)>> = None;
        let mut name: Option<String> = None;
        self.seen.clear();
        for item in lines {
            let ln = item.1;
            if ln.starts_with("E ") && pi.is_match(ln) {
                if let (Some(c), Some(n)) = (cur.take(), name.as_ref()) {
                    if want(n) {
                        out.extend(c);
                    }
                }
                cur = Some(vec![item]);
                name = None;
            } else if let Some(c) = cur.as_mut() {
                c.push(item);
                if name.is_none() && ln.starts_with("E ") && po.is_match(ln) {
                    let v = trace::split(ln.split_once('|').map(|x| x.1).unwrap_or(""));
                    name = v.first().and_then(|x| pstr(x));
                    if let Some(n) = &name {
                        self.seen.push(n.clone());
                    }
                }
            } else {
                out.push(item);
            }
        }
        if let (Some(c), Some(n)) = (cur, name.as_ref()) {
            if want(n) {
                out.extend(c);
            }
        }
        out
    }

    fn parse_lines(&self, lines: &[(usize, &str)], c: &trace::driver::Ctx, img: &c2core::image::Image) -> Vec<Func> {
        let p = self.p;
        let mut funcs: Vec<Func> = vec![];
        let mut stack: Vec<(i64, String, i64)> = vec![];
        let mut uvar: Vec<(Option<String>, String, String)> = vec![];
        let mut equiv: Vec<(String, i64)> = vec![];
        let mut inl: Vec<(String, i64)> = vec![];
        let mut sorts: Vec<(i64, Vec<[Option<i64>; 5]>)> = vec![];
        let mut nopt = 0i64;
        let mut lastsort: Option<usize> = None;
        let mut wrec: HashMap<i64, usize> = HashMap::new();
        let mut bykeys: HashMap<BTreeSet<i64>, usize> = HashMap::new();
        let mut pend3: Option<usize> = None;
        let mut live: HashMap<String, usize> = HashMap::new();
        let mut bykey: HashMap<i64, usize> = HashMap::new();
        let mut counts: HashMap<String, i64> = HashMap::new();
        let mut names: HashMap<i64, (String, String, String)> = HashMap::new();
        let mut delta = 0i64;
        let mut hsh = (0i64, 0i64, self.role.iter().any(|r| r == "hshwalk"));
        let re1 = Regex::new(r"^\?(\w+)@@").unwrap();
        let re2 = Regex::new(r"^\?(\w+)@(\w+)@@").unwrap();

        for &(lno, ln) in lines {
            if ln.starts_with("# c2trace base ") {
                delta = hex(ln.split_whitespace().nth(3).unwrap_or("0")) - img.base as i64;
                continue;
            }
            if !(ln.starts_with("E ") || ln.starts_with("X ")) {
                continue;
            }
            let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
            let hd: Vec<&str> = head.split_whitespace().collect();
            let hk = hd.get(3).and_then(|x| x.parse::<usize>().ok()).and_then(|i| self.role_of(i)).unwrap_or("");
            let v = trace::split(rest);
            let ent = hd[0] == "E";
            if hk == "init" && ent {
                funcs.push(Func { order: lno, ..Default::default() });
                live.clear();
                bykey.clear();
                stack.clear();
                uvar.clear();
                equiv.clear();
                inl.clear();
                sorts.clear();
                nopt = 0;
                lastsort = None;
                wrec.clear();
                bykeys.clear();
                pend3 = None;
                counts.clear();
                continue;
            }
            let Some(f) = funcs.last_mut() else { continue };
            match hk {
                "alloc" | "alloc2" => {
                    if ent {
                        let kind = if hk == "alloc" { hex(sv(&v, 0)) & 0xff } else { 3 };
                        // creator(v[2:])
                        let a: Vec<i64> = v.iter().skip(2).map(|x| if x != "?" { (hex(x) - delta) & 0xffffffff } else { 0 }).collect();
                        let mut k = 0usize;
                        let mut fname = "?".to_string();
                        while k < a.len() {
                            let hit = names.entry(a[k]).or_insert_with(|| {
                                let r = trace::driver::containing(c, img, a[k] as u64);
                                let nm = r.as_ref().map(|r| r.symbol.clone()).unwrap_or_else(|| format!("{:08x}", a[k]));
                                let short = if let Some(m) = re1.captures(&nm) { m[1].to_string() }
                                            else if let Some(m) = re2.captures(&nm) { format!("{}::{}", &m[2], &m[1]) } else { nm.clone() };
                                (short, nm, r.map(|r| format!("{:08x}", r.va)).unwrap_or_default())
                            }).clone();
                            fname = hit.0.clone();
                            let step = [&hit.1, &hit.2, &hit.0].iter().filter_map(|x| p.skip.get(x.as_str())).copied().find(|s| *s != 0);
                            match step {
                                Some(s) => k += s as usize,
                                None => break,
                            }
                        }
                        let line = if sv(&v, 1) != "?" { hex(sv(&v, 1)) & 0xffff } else { 0 };
                        stack.push((kind, fname, line));
                    } else if let Some((kind, cr, line)) = stack.pop() {
                        let ev_len = f.events.len();
                        let mut s = Sym {
                            idx: ev_len, cls: p.kind_class.get(&kind).cloned().unwrap_or_else(|| "tmp".into()), kind,
                            key: hex(sv(&v, 0)), ptr: sv(&v, 1).to_string(), creator: cr, line,
                            inl: inl.last().map(|(n, k)| format!("{}#{}", n, k)),
                            phase: if f.optidx.is_some() { "opt" } else if !inl.is_empty() { "inline" } else { "reader" }.into(),
                            ..Default::default()
                        };
                        if !uvar.is_empty() {
                            s.user = true;
                        }
                        if let Some((b, off)) = equiv.last() {
                            s.base = live.get(b).copied();
                            s.off = Some(*off);
                        }
                        if s.cls == "hash" && hsh.2 {
                            s.hph = Some(if hsh.0 != 0 && hsh.1 != 0 { "assign" } else if hsh.0 != 0 { "walk" } else { "later" }.into());
                        }
                        let si = f.syms.len();
                        live.insert(s.ptr.clone(), si);
                        bykey.insert(s.key, si);
                        f.syms.push(s);
                        f.events.push(Ev::Alloc(si));
                    }
                }
                "free" | "free2" | "free3" | "free4" | "free5" => {
                    let k = hex(sv(&v, 0));
                    let v1 = sv(&v, 1);
                    let cls: Option<String> = match p.free_by.as_str() {
                        "kind" => Some(if v1 != "?" && hex(v1) & 0xff == 3 { "tmp" } else { "frame" }.into()),
                        "kindmap" => Some(if v1 != "?" { p.free_map.get(&(hex(v1) & 0xff)).cloned().unwrap_or_else(|| p.free_default.clone()) }
                                          else { p.free_default.clone() }),
                        _ => match num(v1) {
                            Some(0) => Some("tmp".into()),
                            Some(1) | Some(2) => Some("frame".into()),
                            Some(4) | Some(5) => Some("glob".into()),
                            Some(6) | Some(7) | Some(8) => Some("other".into()),
                            _ => None,
                        },
                    };
                    f.events.push(Ev::Other(J::List(vec![J::Str("free".into()), J::Int(k), js(cls.as_deref()), J::Str(hd.get(1).unwrap_or(&"").to_string())])));
                    if let Some(si) = bykey.remove(&k) {
                        f.syms[si].freed = Some(f.events.len() - 1);
                        let ptr = f.syms[si].ptr.clone();
                        live.remove(&ptr);
                    }
                }
                "uservar" => {
                    if ent {
                        uvar.push((pstr(sv(&v, 0)), sv(&v, 1).to_string(), if v.len() > 2 { v[2].clone() } else { "?".into() }));
                    } else if let Some((name, ssr, fek)) = uvar.pop() {
                        if let Some(&si) = live.get(sv(&v, 0)) {
                            if f.syms[si].name.is_none() {
                                f.syms[si].name = name.filter(|n| !n.is_empty()).or_else(|| if fek != "?" { Some(format!("$T{}", hex(&fek))) } else { None });
                                f.syms[si].ssr = Some(ssr);
                            }
                        }
                    }
                }
                "equiv" => {
                    if ent {
                        let mut off = hex(sv(&v, 2));
                        if p.equiv_rel && v.len() > 3 && v[3] != "?" {
                            off = s32((off - hex(&v[3])) & 0xffffffff);
                        }
                        equiv.push((sv(&v, 1).to_string(), off));
                    } else if equiv.pop().is_some() {
                        if let Some(&si) = live.get(sv(&v, 0)) {
                            if v.len() > 2 && v[2] != "?" {
                                f.syms[si].fe = Some(format!("{:x}/{}", hex(&v[1]) & 0xffff, hex(&v[2])));
                            }
                        }
                    }
                }
                "equivp" => {
                    if let Some(&si) = live.get(sv(&v, 0)) {
                        if f.syms[si].base.is_none() {
                            f.syms[si].base = live.get(sv(&v, 1)).copied();
                            f.syms[si].off = Some(if sv(&v, 2) != "?" { hex(&v[2]) } else { 0 });
                            if v.len() > 4 && v[3] != "?" && v[4] != "?" {
                                f.syms[si].fe = Some(format!("{:x}/{}", hex(&v[3]) & 0xffff, hex(&v[4])));
                            }
                        }
                    }
                }
                "splice" | "getinl" => {
                    if ent {
                        let nm = pstr(sv(&v, 0)).filter(|s| !s.is_empty()).unwrap_or_else(|| "?".into());
                        if hk == "getinl" || !counts.contains_key(&nm) {
                            *counts.entry(nm.clone()).or_insert(0) += 1;
                        }
                        let cn = counts[&nm];
                        inl.push((nm.clone(), cn));
                        let line = if sv(&v, 1) != "?" { hex(&v[1]) & 0xffff } else { 0 };
                        f.events.push(Ev::Other(J::List(vec![J::Str(if hk == "getinl" { "inl+" } else { "spl+" }.into()), J::Str(nm), J::Int(cn), J::Int(line)])));
                    } else if inl.pop().is_some() {
                        f.events.push(Ev::Other(J::List(vec![J::Str(if hk == "getinl" { "inl-" } else { "spl-" }.into())])));
                    }
                }
                "read" => f.events.push(mark(if ent { "read" } else { "read-end" })),
                "opt" => {
                    if f.name.is_none() {
                        f.name = pstr(sv(&v, 0));
                        f.line0 = if v.len() > 1 && v[1] != "?" { hex(&v[1]) } else { 0 };
                    }
                    if f.optidx.is_none() {
                        f.optidx = Some(f.events.len());
                    }
                    nopt += 1;
                    wrec.clear();
                    f.events.push(mark("OptFuncExpr"));
                }
                "gc" => f.events.push(mark("GC")),
                h if IMM_ROLES.contains(&h) => parse_imm(f, h, ent, &v),
                "order" => parse_order(p, f, nopt, &v, &bykey),
                "hshwalk" | "hshasg" => {
                    let d = if ent { 1 } else { -1 };
                    if hk == "hshwalk" {
                        hsh.0 = (hsh.0 + d).max(0);
                        f.events.push(mark(if ent { "HshBuildTable" } else { "HshBuildTable-end" }));
                    } else {
                        hsh.1 = (hsh.1 + d).max(0);
                    }
                }
                "pool" if !ent => f.events.push(Ev::Other(J::List(vec![J::Str("pool".into()), J::Int(hex(sv(&v, 0)))]))),
                "sort" => {
                    if ent {
                        let mut pre = vec![];
                        for (k, j) in [1usize, 5].iter().enumerate() {
                            if v.len() >= j + 4 {
                                pre.push([num(&v[*j]), num(&v[j + 1]), num(&v[j + 2]), num(&v[j + 3]),
                                          if v.len() > 9 + k { num(&v[9 + k]) } else { None }]);
                            }
                        }
                        let ret = if sv(&v, 0) != "?" { (hex(&v[0]) - delta) & 0xffffffff } else { 0 };
                        sorts.push((ret, pre));
                    } else if sorts.last().map_or(false, |s| s.0 == p.sort_ret) {
                        let mut pre = sorts.pop().unwrap().1;
                        let mut ops: Vec<J> = vec![];
                        for j in [2usize, 7] {
                            let n = |i: usize| num(sv(&v, j + i));
                            let (kind, w, key, skind, skey) = (n(0), n(1), n(2), n(3), n(4));
                            let Some(kind) = kind else { break };
                            let kind = p.tkind(kind & 0xff);
                            let skind = skind.map(|s| p.tkind(s & 0xff));
                            let leaf = if kind == 1 || kind == 2 { key } else { None };
                            let sub = if kind == 13 && skind.map_or(false, |s| matches!(s & 0xff, 1 | 2)) { skey } else { None };
                            let mut o = obj(vec![("kind", J::Int(kind)), ("w", ji(w)), ("key", ji(leaf)), ("dkey", ji(sub)), ("op", J::Null),
                                                 ("sym", jsym(leaf.and_then(|l| bykey.get(&l).copied()))),
                                                 ("dsym", jsym(sub.and_then(|l| bykey.get(&l).copied())))]);
                            if p.mem_src && kind == 6 && matches!(skind, Some(1) | Some(2)) && skey.is_some() {
                                let dv = if p.sort_disp && v.len() > 13 { num(sv(&v, 12 + ops.len())) } else { None };
                                let dv = dv.map(|d| J::Int(s32(d))).unwrap_or(J::Str("?".into()));
                                o.set("mem", J::List(vec![ji(skey), dv, jsym(skey.and_then(|k| bykey.get(&k).copied()))]));
                            }
                            if let Some(q) = pre.iter().position(|e| e[1].map_or(false, |pk| pk & 0xff == kind) && e[0] == w) {
                                let [_pw, _pk, pb, pd, pb2] = pre[q];
                                if kind == 6 {
                                    if let Some(pb) = pb {
                                        o.set("mem", J::List(vec![J::Int(pb), ji(pd), jsym(bykey.get(&pb).copied())]));
                                    }
                                }
                                if kind == 13 {
                                    if let Some(b2) = pb2 {
                                        o.set("b2", J::Int(b2));
                                    }
                                }
                                pre.remove(q);
                            }
                            ops.push(o);
                        }
                        if v.len() >= 14 + 2 * DEF_FIELDS {
                            let nops = ops.len();
                            for (oi, j) in (0..nops).zip([14usize, 14 + DEF_FIELDS]) {
                                let d: Vec<Option<i64>> = (j..j + DEF_FIELDS).map(|i| num(sv(&v, i))).collect();
                                if let Some(t) = def_tree(p, &ops[oi], &d, &f.syms, &bykey, &bykeys, &f.events) {
                                    ops[oi].set("tree", t);
                                }
                            }
                        }
                        let opn = pstr(sv(&v, 0)).filter(|s| !s.is_empty())
                            .or_else(|| p.opnames.get(&format!("{:x}", num(sv(&v, 0)).unwrap_or(0))).cloned().filter(|s| !s.is_empty()))
                            .unwrap_or_else(|| format!("op{}", sv(&v, 0)));
                        let keys: Option<BTreeSet<i64>> = ops.iter().map(|o| geti(o, "key")).collect();
                        let two = ops.len() == 2;
                        f.events.push(Ev::Sort(nopt, opn, num(sv(&v, 1)).unwrap_or(0) & 0xffff, ops));
                        let ei = f.events.len() - 1;
                        if let Some(k) = keys {
                            bykeys.insert(k, ei);
                        }
                        lastsort = Some(ei);
                        pend3 = if two { Some(ei) } else { None };
                    } else {
                        sorts.pop();
                    }
                }
                "sort3" if pend3.is_some() => {
                    let ei = pend3.take().unwrap();
                    let mut vals: Vec<Option<i64>> = v.iter().map(|x| num(x)).collect();
                    vals.extend([None; 12]);
                    let Ev::Sort(_, _, _, ops) = &mut f.events[ei] else { unreachable!() };
                    let g2: Vec<Option<i64>> = vals[7..11].iter().copied().chain([None, None, None]).collect();
                    for g in [&vals[0..7], &g2[..]] {
                        let (kind, w, key, skind, skey, mb, md) = (g[0], g[1], g[2], g[3], g[4], g[5], g[6]);
                        let (Some(kind), Some(_)) = (kind, w) else { break };
                        let kind = p.tkind(kind & 0xff);
                        let skind = skind.map(|s| p.tkind(s & 0xff));
                        if ![1, 2, 6, 7, 8, 9, 13, 3, 4, 5].contains(&kind) {
                            break;
                        }
                        let lk = if kind == 1 || kind == 2 { key } else { None };
                        let mut o = obj(vec![("kind", J::Int(kind)), ("w", ji(w)), ("key", ji(lk)), ("dkey", J::Null), ("op", J::Null),
                                             ("sym", jsym(lk.and_then(|k| bykey.get(&k).copied()))), ("dsym", J::Null), ("nth", J::Bool(true))]);
                        if kind == 13 && skind.map_or(false, |s| matches!(s & 0xff, 1 | 2)) && skey.is_some() {
                            o.set("dkey", ji(skey));
                            o.set("dsym", jsym(skey.and_then(|k| bykey.get(&k).copied())));
                        }
                        if kind == 6 {
                            if let Some(mb) = mb {
                                o.set("mem", J::List(vec![J::Int(mb), ji(md), jsym(bykey.get(&mb).copied())]));
                            }
                        }
                        ops.push(o);
                    }
                    if let Some(v11) = vals[11] {
                        if ops.len() == 4 {
                            ops.push(obj(vec![("kind", J::Int(p.tkind(v11 & 0xff))), ("w", J::Null), ("key", J::Null), ("dkey", J::Null),
                                              ("op", J::Null), ("sym", J::Null), ("dsym", J::Null), ("nth", J::Bool(true))]));
                        }
                    }
                }
                "sortx" if !ent && v.len() >= WT_AT + WT_FIELDS => {
                    let rec = wt_record(p, f, &v, &mut wrec, &bykey, lastsort.is_some());
                    if let Some(ei) = lastsort.take() {
                        let ch: Vec<usize> = match rec { Some(r) if f.wt[r].t == "op" => f.wt[r].a.clone(), _ => vec![] };
                        let Ev::Sort(_, _, _, ops) = &mut f.events[ei] else { unreachable!() };
                        for (o, c) in ops.iter_mut().zip(ch) {
                            o.set("wt", J::Int(c as i64));
                        }
                        sortx_srcs(p, ops, &v, &bykey);
                    }
                }
                "sortx" if !ent && lastsort.is_some() => {
                    let ei = lastsort.take().unwrap();
                    let Ev::Sort(_, _, _, ops) = &mut f.events[ei] else { unreachable!() };
                    sortx_srcs(p, ops, &v, &bykey);
                }
                _ => {}
            }
        }
        for f in funcs.iter_mut() {
            name_syms(f);
        }
        funcs
    }
}

fn mark(what: &str) -> Ev {
    Ev::Other(J::List(vec![J::Str("mark".into()), J::Str(what.into())]))
}

fn sortx_srcs(p: &P, ops: &mut [J], v: &[String], bykey: &HashMap<i64, usize>) {
    for (o, j) in ops.iter_mut().zip([0usize, 6]) {
        if geti(o, "kind") != Some(13) {
            continue;
        }
        let n = |i: usize| num(sv(v, j + i));
        let (sk, key, base, disp, sk2, key2) = (n(0), n(1), n(2), n(3), n(4), n(5));
        let sk = sk.map(|s| p.tkind(s & 0xff));
        let sk2 = sk2.map(|s| p.tkind(s & 0xff));
        if sk2.map_or(false, |s| matches!(s & 0xff, 1 | 2)) && key2.is_some() {
            o.set("dkey2", ji(key2));
            o.set("dsym2", jsym(key2.and_then(|k| bykey.get(&k).copied())));
        } else if sk2.map_or(false, |s| s & 0xff == 6) && o.get("b2").map_or(false, |b| *b != J::Null) {
            let b2 = geti(o, "b2");
            o.set("mem2", J::List(vec![ji(b2), J::Null, jsym(b2.and_then(|k| bykey.get(&k).copied()))]));
        }
        let sk = sk.map(|s| s & 0xff);
        if matches!(sk, Some(1) | Some(2)) && key.is_some() {
            o.set("dkey", ji(key));
            o.set("dsym", jsym(key.and_then(|k| bykey.get(&k).copied())));
        } else if sk == Some(6) && base.is_some() {
            o.set("mem", J::List(vec![ji(base), ji(disp), jsym(base.and_then(|k| bykey.get(&k).copied()))]));
        }
    }
}

// ---------------------------------------------------------------- def trees (17.00 x64: a temp's single definition)

/// _leaf: a leaf of a def tree (by its hash when the logged SYM is stale).
fn leaf(p: &P, kind: Option<i64>, key: Option<i64>, w: Option<i64>, syms: &[Sym], bykey: &HashMap<i64, usize>) -> J {
    let kind = kind.map(|k| p.tkind(k & 0xff));
    if !matches!(kind, Some(1) | Some(2)) {
        return obj(vec![("key", J::Null), ("sym", J::Null)]);
    }
    let mut s = key.and_then(|k| bykey.get(&k).copied());
    let lo = w.map(|w| w & 0xffff);
    if let Some(lo) = lo {
        if s.map_or(true, |i| g_hash(&syms[i], syms[i].key) != Some(lo)) {
            let hit: Vec<usize> = bykey.values().copied().filter(|&i| matches!(syms[i].cls.as_str(), "frame" | "glob") && h16(syms[i].key) == lo).collect();
            s = if hit.len() == 1 { Some(hit[0]) } else { None };
        }
    }
    obj(vec![("key", ji(s.map(|i| syms[i].key).or(key))), ("sym", jsym(s))])
}

/// symkeys._g
fn g_hash(s: &Sym, key: i64) -> Option<i64> {
    match s.cls.as_str() {
        "frame" | "glob" => Some(h16(key)),
        "tmp" | "hash" => Some((key << 6) & 0xffff),
        _ => None,
    }
}

fn node(p: &P, op: Option<i64>, args: Vec<J>, key: Option<i64>, more: bool, sev: Option<usize>) -> J {
    obj(vec![("op", js(p.opn(op).as_deref())), ("c", J::Int((op.unwrap_or(0) - p.hash_op0) & 0xffff)), ("t", ji(key)),
             ("args", J::List(args)), ("more", J::Bool(more)), ("sev", sev.map(|s| J::Int(s as i64)).unwrap_or(J::Null))])
}

fn tkey(t: &J) -> Option<i64> {
    if t.has("op") { geti(t, "t") } else { geti(t, "key") }
}

#[allow(clippy::too_many_arguments)]
fn def_tree(p: &P, o: &J, d: &[Option<i64>], syms: &[Sym], bykey: &HashMap<i64, usize>, bykeys: &HashMap<BTreeSet<i64>, usize>,
            ev: &[Ev]) -> Option<J> {
    let kind = geti(o, "kind");
    let sym = geti(o, "sym").map(|i| i as usize);
    if !matches!(kind, Some(1) | Some(2)) || sym.map_or(true, |i| !matches!(syms[i].cls.as_str(), "tmp" | "hash")) {
        return None;
    }
    let (dop, sk, skey, sw, iop) = (d[0], d[1], d[2], d[3], d[4]);
    if p.opn(dop).as_deref() != Some("OPARG") {
        return None;
    }
    if p.opn(iop).as_deref() == Some("OPINTRINSIC") && skey.is_some() {
        let mut args = vec![];
        for j in [5usize, 11] {
            let (ak, akey, adop, ask, askey, asw) = (d[j], d[j + 1], d[j + 2], d[j + 3], d[j + 4], d[j + 5]);
            if p.opn(adop).as_deref() == Some("OPARG") {
                args.push(node(p, adop, vec![leaf(p, ask, askey, asw, syms, bykey)], akey, false, None));
            } else {
                args.push(leaf(p, ak, akey, None, syms, bykey));
            }
        }
        // frozenset(_tkey(a) for a in args): a None key never equals a logged sort's set of ints
        let set: Option<BTreeSet<i64>> = args.iter().map(tkey).collect();
        let none_in = args.iter().any(|a| tkey(a).is_none());
        let sev = if none_in { None } else { set.and_then(|s| bykeys.get(&s).copied()) };
        if let Some(sev) = sev {
            if let Ev::Sort(_, _, _, prev) = &ev[sev] {
                let byk: HashMap<Option<i64>, &J> = prev.iter().map(|q| (geti(q, "key"), q)).collect();
                for a in args.iter_mut() {
                    if let Some(q) = byk.get(&tkey(a)) {
                        if let Some(t) = q.get("tree").filter(|t| **t != J::Null) {
                            *a = t.clone();
                        }
                    }
                }
            }
        }
        let inner = node(p, iop, args, skey, d[17].is_some(), sev);
        return Some(node(p, dop, vec![inner], geti(o, "key"), false, None));
    }
    Some(node(p, dop, vec![leaf(p, sk, skey, sw, syms, bykey)], geti(o, "key"), false, None))
}

// ---------------------------------------------------------------- weight trees (_wt_record)

fn wt_push(f: &mut Func, n: Wt) -> usize {
    f.wt.push(n);
    f.wt.len() - 1
}

fn wt_leaf(f: &mut Func, kind: Option<i64>, key: Option<i64>, skb: Option<i64>, w: Option<i64>, bykey: &HashMap<i64, usize>) -> usize {
    let Some(s) = key.and_then(|k| bykey.get(&k).copied()) else { return wt_push(f, Wt::simple("unk", w)) };
    let fnm = if kind == Some(3) { "fold" } else if skb.map_or(false, |b| b & 0xff == 3) { "t6" } else { "h16" };
    wt_push(f, Wt { s: Some(s), f: fnm, ..Wt::simple("sym", w) })
}

fn wt_ref(f: &mut Func, wrec: &HashMap<i64, usize>, ptr: Option<i64>, w: Option<i64>) -> usize {
    let r = ptr.filter(|p| *p != 0).and_then(|p| wrec.get(&p).copied());
    match r {
        Some(r) if !(w.is_some() && f.wt[r].w != w) => r,
        _ => wt_push(f, Wt::simple("unk", w)),
    }
}

fn truthy(x: Option<i64>) -> bool {
    x.map_or(false, |v| v != 0)
}

fn wt_src(p: &P, f: &mut Func, s: &[Option<i64>], wrec: &HashMap<i64, usize>, bykey: &HashMap<i64, usize>) -> usize {
    let (pp, k, pw, popc, key, skb, sdef) = (s[0], s[1], s[2], s[3], s[4], s[5], s[6]);
    let (bk, bkey, bskb, bsdef, disp, ik, isdef) = (s[9], s[10], s[11], s[12], s[13], s[14], s[15]);
    let tk = |x: Option<i64>| x.map(|v| p.tkind(v & 0xff));
    let (k, bk, ik) = (tk(k), tk(bk), tk(ik));
    let in12 = |x: Option<i64>| matches!(x, Some(1) | Some(2));
    if in12(k) {
        return if truthy(sdef) { wt_ref(f, wrec, sdef, pw) } else { wt_leaf(f, k, key, skb, pw, bykey) };
    }
    if k == Some(3) {
        return wt_leaf(f, Some(3), key, skb, pw, bykey);
    }
    if matches!(k, Some(5) | Some(6)) {
        if p.wt_idx == "both" && in12(bk) && truthy(bsdef) {
            if ik.is_none() || (in12(ik) && truthy(isdef)) {
                return wt_ref(f, wrec, bsdef, pw);
            }
            return wt_push(f, Wt::simple("unk", pw));
        }
        if in12(bk) && truthy(bsdef) {
            return wt_ref(f, wrec, bsdef, pw);
        }
        if p.wt_idx != "both" && in12(ik) && truthy(isdef) {
            return wt_ref(f, wrec, isdef, pw);
        }
        if matches!(bk, Some(1) | Some(2) | Some(3)) && popc.is_some() && disp.is_some() {
            let disp = disp.unwrap();
            let c = ((s32(disp) >> 16) ^ (disp & 0xffff)) + (popc.unwrap() & 0xffff) - p.wt_op0;
            let a = wt_leaf(f, bk, bkey, bskb, None, bykey);
            return wt_push(f, Wt { c: c & 0xffff, a: vec![a], ..Wt::simple("mem", pw) });
        }
        return wt_push(f, Wt::simple("unk", pw));
    }
    if matches!(k, Some(4) | Some(7) | Some(8) | Some(9) | Some(10) | Some(11) | Some(12)) {
        return wt_push(f, Wt::simple("fix", pw));
    }
    if k.map_or(false, |k| k >= 13) {
        return wt_ref(f, wrec, pp, pw);
    }
    wt_push(f, Wt::simple("unk", pw))
}

fn wt_check(f: &mut Func, n: usize) {
    let (t, w) = (f.wt[n].t, f.wt[n].w);
    let (ok, kd) = match t {
        "sym" => {
            let s = f.wt[n].s.unwrap();
            (w.is_none() || wt_fn(f.wt[n].f, f.syms[s].key) == w.unwrap() & 0xffff, true)
        }
        "fix" => (w.is_some(), false),
        "unk" => (false, false),
        "mem" => {
            let b = f.wt[n].a[0];
            if f.wt[b].ok.is_none() {
                wt_check(f, b);
            }
            let bok = f.wt[b].ok == Some(true);
            let ok = bok && w.is_some() && (f.wt[n].c + (wt_fn(f.wt[b].f, f.syms[f.wt[b].s.unwrap()].key) << 8)) & 0xffff == w.unwrap() & 0xffff;
            (ok, f.wt[b].kd)
        }
        _ => {
            let a = f.wt[n].a.clone();
            let mut ok = !f.wt[n].more && w.is_some() && a.iter().all(|&x| f.wt[x].ok == Some(true) && f.wt[x].w.is_some());
            if ok {
                let mut h = f.wt[n].c;
                for (i, &x) in a.iter().enumerate() {
                    h += (f.wt[x].w.unwrap() & 0xffff) << (i & 7);
                }
                ok = h & 0xffff == w.unwrap() & 0xffff && (!f.wt[n].srt || a.windows(2).all(|p| f.wt[p[0]].w >= f.wt[p[1]].w));
            }
            (ok, a.iter().any(|&x| f.wt[x].kd))
        }
    };
    f.wt[n].ok = Some(ok);
    f.wt[n].kd = kd;
}

fn wt_record(p: &P, f: &mut Func, v: &[String], wrec: &mut HashMap<i64, usize>, bykey: &HashMap<i64, usize>, srt: bool) -> Option<usize> {
    let x: Vec<Option<i64>> = v[WT_AT..WT_AT + WT_FIELDS].iter().map(|y| num(y)).collect();
    let (ptr, opc, kind, w) = (x[0], x[1], x[2], x[3]);
    let (Some(ptr), Some(w0), Some(kind)) = (ptr, w, kind) else { return None };
    if ptr == 0 {
        return None;
    }
    let kind = p.tkind(kind & 0xff);
    let mut srcs = vec![];
    for i in 0..4 {
        let s = &x[4 + WT_SRC * i..4 + WT_SRC * (i + 1)];
        if !truthy(s[0]) {
            break;
        }
        srcs.push(s.to_vec());
    }
    let n = if kind < 13 || srcs.is_empty() || opc.is_none() {
        wt_push(f, Wt::simple("unk", Some(w0)))
    } else {
        let a: Vec<usize> = srcs.iter().map(|s| wt_src(p, f, s, wrec, bykey)).collect();
        let opc = opc.unwrap();
        let n = wt_push(f, Wt { c: ((opc & 0xffff) - p.wt_op0) & 0xffff, a: a.clone(), srt, k: kind, op: opc & 0xffff,
                                more: truthy(x[4 + 4 * WT_SRC]), ..Wt::simple("op", Some(w0)) });
        for c in a {
            if f.wt[c].ok.is_none() {
                wt_check(f, c);
            }
        }
        n
    };
    wt_check(f, n);
    wrec.insert(ptr, n);
    Some(n)
}

// ---------------------------------------------------------------- 13.00.9044 roles

fn parse_order(p: &P, f: &mut Func, nopt: i64, v: &[String], bykey: &HashMap<i64, usize>) {
    let mut vals: Vec<Option<i64>> = v.iter().map(|x| num(x)).collect();
    vals.extend([None; 12]);
    let g = |i: usize| vals.get(i).copied().flatten();
    let (op, line, ty) = (g(0), g(1), g(2));
    let mut ops: Vec<J> = vec![];
    for b in [3usize, 7] {
        let (kind, w, key, dop) = (g(b), g(b + 1), g(b + 2), g(b + 3));
        let kind = kind.map(|k| p.tkind(k & 0xff));
        let leaf = if matches!(kind, Some(1) | Some(2)) { key } else { None };
        ops.push(obj(vec![("kind", ji(kind)), ("w", ji(w)), ("key", ji(leaf)), ("sym", jsym(leaf.and_then(|k| bykey.get(&k).copied()))),
                          ("dop", js(dop.and_then(|d| p.opnames.get(&format!("{:x}", d)).cloned()).as_deref()))]));
    }
    for (j, o) in ops.iter_mut().enumerate() {
        let mut srcs = vec![];
        for k in 0..2 {
            let b = 11 + 8 * j + 4 * k;
            let (sk, key, sk2, key2) = (g(b), g(b + 1), g(b + 2), g(b + 3));
            let sk = sk.map(|s| p.tkind(s & 0xff));
            let sk2 = sk2.map(|s| p.tkind(s & 0xff));
            let dop = o.get("dop").map_or(false, |d| d.truthy());
            if matches!(sk, Some(1) | Some(2)) && key.is_some() && matches!(sk2, Some(1) | Some(2) | Some(3)) && key2.is_some() && dop {
                srcs.push(J::List(vec![ji(sk2), ji(key2), jsym(key2.and_then(|k| bykey.get(&k).copied()))]));
            } else if matches!(sk, Some(1) | Some(2) | Some(3)) && key.is_some() {
                srcs.push(J::List(vec![ji(sk), ji(key), jsym(key.and_then(|k| bykey.get(&k).copied()))]));
            } else {
                srcs.push(J::List(vec![ji(sk), J::Null, J::Null]));
            }
        }
        o.set("srcs", J::List(srcs));
    }
    let (w0, w1) = (geti(&ops[0], "w"), geti(&ops[1], "w"));
    let (Some(w0), Some(w1)) = (w0, w1) else { return };
    let swap = ty.unwrap_or(0) & 0xf000 != 0x4000 && w0 < w1;
    let opname = p.opnames.get(&format!("{:x}", op.unwrap_or(0))).cloned().filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("op{:x}", op.unwrap_or(0)));
    f.orders.push(obj(vec![("npass", J::Int(nopt)), ("op", J::Str(opname)), ("line", J::Int(line.unwrap_or(0) & 0xffff)),
                           ("ops", J::List(ops)), ("swap", J::Bool(swap))]));
}

fn parse_imm(f: &mut Func, hk: &str, ent: bool, v: &[String]) {
    let n = |i: usize| v.get(i).and_then(|x| num(x));
    let st = |i: usize| v.get(i).and_then(|x| pstr(x));
    match hk {
        "immnew" => {
            let kind = n(0).map(|k| k & 0xff);
            let val = n(1);
            let (name, fe) = match kind { Some(3) => (st(2), n(3)), Some(4) => (st(4), n(5)), _ => (None, None) };
            let (what, bucket) = if kind == Some(7) && val.is_some() {
                (s32(val.unwrap()).to_string(), Some(val.unwrap() & 0x3f))
            } else {
                (format!("{}{}", if kind == Some(3) { "&" } else { "" }, name.filter(|s| !s.is_empty()).unwrap_or_else(|| "?".into())), fe.map(|f| f & 0x3f))
            };
            f.imms.push(obj(vec![("ev", J::Str("imm".into())), ("kind", ji(kind)), ("what", J::Str(what)),
                                 ("fe", ji(if matches!(kind, Some(3) | Some(4)) { fe } else { None })), ("bucket", ji(bucket)), ("gr", J::Null)]));
        }
        "immwalk" => f.imms.push(obj(vec![("ev", J::Str("walk".into())), ("sym", J::Str(sv(v, 0).into())),
                                          ("bucket", J::Int(n(1).unwrap_or(0).div_euclid(4))), ("refs", ji(n(2)))])),
        "immfree" => f.imms.push(obj(vec![("ev", J::Str("free".into())), ("gr", ji(n(0)))])),
        "newgr" => {
            if ent {
                f.grpend = Some(obj(vec![("ev", J::Str("gr".into())), ("sym", J::Str(sv(v, 0).into())), ("kind", ji(n(1))), ("ikind", ji(n(2))),
                                         ("val", ji(n(3))), ("name", js(st(4).as_deref())), ("top", ji(n(5)))]));
                return;
            }
            let Some(mut g) = f.grpend.take() else { return };
            let gr = n(0);
            g.set("gr", ji(gr));
            let top = geti(&g, "top");
            g.set("reused", J::Bool(top.is_some() && top == gr));
            let walked = f.imms.iter().any(|x| x.get("ev").and_then(|e| e.as_str()) == Some("walk"));
            if !walked {
                if geti(&g, "kind").unwrap_or(0) & 0xff == 0xd {
                    if let Some(last) = f.imms.last_mut() {
                        if last.get("ev").and_then(|e| e.as_str()) == Some("imm") && last.get("gr") == Some(&J::Null) {
                            last.set("gr", ji(gr));
                        }
                    }
                }
                return;
            }
            f.imms.push(g);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- names

fn tyname(p: &HashMap<i64, String>, ty: i64) -> String {
    let (c, n) = (ty >> 12, ty & 0xfff);
    format!("{}{}", p.get(&c).cloned().unwrap_or_else(|| format!("t{:x}_", c)), n)
}

fn tycls() -> HashMap<i64, String> {
    let b = c2core::Build::select(None);
    let m: HashMap<i64, String> = b.get("symkeys_tycls").and_then(|v| v.as_object())
        .map(|o| o.iter().map(|(k, v)| (k.parse().unwrap_or(0), v.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
    if !m.is_empty() {
        return m;
    }
    [(1, "i"), (2, "u"), (3, "p"), (4, "p"), (5, "f"), (6, "b"), (7, "b")].iter().map(|(k, v)| (*k, v.to_string())).collect()
}

fn name_syms(f: &mut Func) {
    let ty = tycls();
    let mut nopt = 0;
    for i in 0..f.syms.len() {
        if f.syms[i].phase == "opt" {
            nopt += 1;
        }
        let bname = f.syms[i].base.and_then(|b| f.syms[b].name.clone()).filter(|n| !n.is_empty());
        let s = &f.syms[i];
        if s.name.as_deref().map_or(false, |n| !n.is_empty()) {
            continue;
        }
        let name = if s.phase == "opt" && bname.is_none() {
            format!("$o{}", nopt)
        } else if let Some(bn) = &bname {
            let mut n = format!("{}+{}", bn, s.off.unwrap_or(0));
            if let Some(fe) = s.fe.as_deref().filter(|x| !x.is_empty()) {
                n += &format!(".{}", tyname(&ty, hex(fe.split('/').next().unwrap())));
            }
            n
        } else if s.cls == "frame" {
            format!("$f{}", s.key)
        } else if s.cls == "glob" {
            format!("$g{}", s.key)
        } else {
            format!("$t{}", s.key)
        };
        f.syms[i].name = Some(name);
    }
    for i in 0..f.syms.len() {
        let Some(b) = f.syms[i].base else { continue };
        let bn = f.syms[b].name.clone().unwrap_or_default();
        if f.syms[i].name.as_deref().unwrap_or("").starts_with('$') && !bn.is_empty() && !bn.starts_with('$') {
            f.syms[i].name = Some(format!("{}+{}", bn, f.syms[i].off.unwrap_or(0)));
        }
    }
}

// ---------------------------------------------------------------- to_json

fn wnode(f: &Func, n: usize, wn: &mut Vec<J>, wix: &mut HashMap<usize, usize>) -> usize {
    if let Some(&i) = wix.get(&n) {
        return i;
    }
    let x = &f.wt[n];
    let ok = x.ok == Some(true);
    let d = if !(ok && x.kd) {
        obj(vec![("t", J::Str(if ok { "fix" } else { "unk" }.into())), ("w", ji(x.w))])
    } else {
        let mut d = obj(vec![("t", J::Str(x.t.into())), ("w", ji(x.w))]);
        if x.t == "sym" {
            d.set("s", jsym(x.s));
            d.set("f", J::Str(x.f.into()));
        } else {
            d.set("c", J::Int(x.c));
            let a: Vec<J> = x.a.clone().into_iter().map(|c| J::Int(wnode(f, c, wn, wix) as i64)).collect();
            d.set("a", J::List(a));
            if x.srt {
                d.set("srt", J::Int(1));
            }
            if x.t == "op" {
                d.set("k", J::Int(x.k));
                d.set("op", J::Int(x.op));
            }
        }
        d
    };
    let mut d = d;
    if ok {
        d.set("ok", J::Int(1));
    }
    if x.kd && ok {
        d.set("kd", J::Int(1));
    }
    wix.insert(n, wn.len());
    wn.push(d);
    wix[&n]
}

/// symkeys.to_json(funcs)
pub fn to_json(funcs: &[Func]) -> J {
    let mut out = vec![];
    for f in funcs {
        let mut wn: Vec<J> = vec![];
        let mut wix: HashMap<usize, usize> = HashMap::new();
        let syms: Vec<J> = f.syms.iter().map(|s| obj(vec![
            ("idx", J::Int(s.idx as i64)), ("cls", J::Str(s.cls.clone())), ("kind", J::Int(s.kind)), ("key", J::Int(s.key)),
            ("ptr", J::Str(s.ptr.clone())), ("name", js(s.name.as_deref())), ("creator", J::Str(s.creator.clone())),
            ("line", J::Int(s.line)), ("inl", js(s.inl.as_deref())), ("off", ji(s.off)), ("phase", J::Str(s.phase.clone())),
            ("freed", s.freed.map(|x| J::Int(x as i64)).unwrap_or(J::Null)), ("user", if s.user { J::Bool(true) } else { J::Null }),
            ("ssr", js(s.ssr.as_deref())), ("fe", js(s.fe.as_deref())), ("hph", js(s.hph.as_deref())), ("base", jsym(s.base))])).collect();
        let mut evs = vec![];
        for e in &f.events {
            evs.push(match e {
                Ev::Alloc(i) => J::List(vec![J::Str("alloc".into()), J::Int(*i as i64)]),
                Ev::Other(j) => j.clone(),
                Ev::Sort(np, opn, line, ops) => {
                    let ops: Vec<J> = ops.iter().map(|o| {
                        let mut o = o.clone();
                        if let Some(w) = geti(&o, "wt") {
                            o.set("wt", J::Int(wnode(f, w as usize, &mut wn, &mut wix) as i64));
                        }
                        o
                    }).collect();
                    J::List(vec![J::Str("sort".into()), J::Int(*np), J::Str(opn.clone()), J::Int(*line), J::List(ops)])
                }
            });
        }
        let mut d = obj(vec![("name", js(f.name.as_deref())), ("optidx", f.optidx.map(|x| J::Int(x as i64)).unwrap_or(J::Null)),
                             ("line0", J::Int(f.line0)), ("syms", J::List(syms)), ("events", J::List(evs)),
                             ("imms", J::List(f.imms.clone())), ("orders", J::List(f.orders.clone()))]);
        if !wn.is_empty() {
            d.set("wn", J::List(wn));
        }
        out.push(d);
    }
    J::List(out)
}

// ---------------------------------------------------------------- trace()

/// _watch_log: every 30 s while the compile runs, the log's size and the functions c2 has started (SymInit entries).
fn watch_log(path: std::path::PathBuf, init_idx: usize, stop: std::sync::mpsc::Receiver<()>) {
    let pat = Regex::new(&format!(r"(?m)^E \S+ \S+ {}\b", init_idx)).unwrap();
    let (mut pos, mut nfun, mut rest) = (0u64, 0usize, Vec::<u8>::new());
    let t = std::time::Instant::now();
    while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = stop.recv_timeout(std::time::Duration::from_secs(30)) {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut fp) = std::fs::File::open(&path) else {
            progress(&format!("compiling ({} s; no log yet: the front end is reading the unit)", t.elapsed().as_secs()));
            continue;
        };
        let _ = fp.seek(SeekFrom::Start(pos));
        let mut chunk = vec![];
        let _ = fp.read_to_end(&mut chunk);
        pos += chunk.len() as u64;
        let mut all = std::mem::take(&mut rest);
        all.extend(chunk);
        let cut = all.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        nfun += pat.find_iter(&String::from_utf8_lossy(&all[..cut])).count();
        rest = all[cut..].to_vec();
        progress(&format!("compiling ({} s): {} functions started by c2, log {:.1} MB", t.elapsed().as_secs(), nfun, pos as f64 / 1e6));
    }
}

/// The traced compile and its parse: funcs, the parser's SEEN_NAMES, the log text, the roles (hook ids), the c2 image.
pub struct Traced {
    pub funcs: Vec<Func>,
    pub seen: Vec<String>,
    pub text: String,
    pub roles: Vec<String>,
    pub img: c2core::image::Image,
    /// the compile directory (removed already for symkeys' own temporary one)
    pub dir: String,
    pub own: bool,
}

/// symkeys.trace(src, cl, imm, func): every function's Func (only those --func matches, when given), progress on
/// stderr when `show`. `bundle`: opsites.trace_bundle's compile instead (its progress lines, no log watcher, the cl
/// output before the parse note), with `extra` hook texts after the roles (the IL dumps), `sort_add` appended to the
/// sort role's spec (the node register) and `keep` the directory to compile in (kept), else a temporary one.
#[allow(clippy::too_many_arguments)]
pub fn trace(p: &P, src: &str, cl: &[String], imm: bool, func: &str, show: bool, bundle: bool, extra: &[String],
             sort_add: Option<&str>, keep: Option<&str>) -> Traced {
    trace_with(p, src, cl, imm, func, show, bundle, extra, sort_add, keep, false)
}

/// trace() with symkeys' --trim (agent M): the unit compiled without the file-scope definitions `func` does not
/// reach by name (cheapunit's trim unit, symkeys.trimmed)
#[allow(clippy::too_many_arguments)]
pub fn trace_with(p: &P, src: &str, cl: &[String], imm: bool, func: &str, show: bool, bundle: bool, extra: &[String],
                  sort_add: Option<&str>, keep: Option<&str>, trim: bool) -> Traced {
    let roles: Vec<String> = p.hooks.keys().filter(|r| imm || !IMM_ROLES.contains(&r.as_str())).cloned().collect();
    let mut texts: Vec<String> = roles.iter().map(|r| p.hooks[r].clone()).collect();
    if let Some(add) = sort_add {
        if let Some(si) = roles.iter().position(|r| r == "sort") {
            texts[si] = format!("{},{}", texts[si], add);
        }
    }
    texts.extend(extra.iter().cloned());
    let (dir, own) = match keep {
        Some(k) => (k.to_string(), false),
        None => (trace::mkdtemp(&std::env::temp_dir(), if bundle { "opsites_" } else { "symkeys_" }), true),
    };
    let base = std::path::Path::new(src).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let tr = if trim { crate::cheapunit::trimmed(src, func, &dir) } else { None };
    if trim && tr.is_none() {
        progress(&format!("--trim: {} names no single definition of the unit (or none can be removed): the whole unit",
                          if func.is_empty() { "no --func" } else { func }));
    }
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let mut w = None;
    if show && bundle {
        progress(&format!("tracing {} (one compile of the whole unit, every function logged, IL dumps)", base));
    } else if show {
        match &tr {
            Some(t) => progress(&format!("tracing {} (trimmed: {})", base, t.2)),
            None => progress(&format!("tracing {} (one compile of the whole unit, every function logged{})", base,
                                      if trim || func.is_empty() { "" } else { "; --trim compiles only what --func reaches" })),
        }
        let init = roles.iter().position(|r| r == "init").unwrap_or(0);
        let lp = std::path::Path::new(&dir).join("c2trace.log");
        w = Some(std::thread::spawn(move || watch_log(lp, init, rx)));
    }
    let c = trace::driver::Ctx::new();
    // unfiltered (func=False): keys are assigned before _CurFunc names the function
    let cl2: Vec<String> = match &tr { Some(t) => t.1.iter().chain(cl.iter()).cloned().collect(), None => cl.to_vec() };
    let t = trace::driver::run_trace(&c, tr.as_ref().map_or(src, |t| t.0.as_str()), &texts, &cl2, None, Some(&dir), false, true, Some(""), None);
    drop(tx);
    if let Some(w) = w {
        let _ = w.join();
    }
    if own && !bundle {
        let _ = std::fs::remove_dir_all(&dir);
    }
    let hit = trace::driver::STATS.lock().unwrap().1 > 0;
    let mb = t.text.chars().count() as f64 / 1e6;
    if bundle {
        if t.rc != 0 {
            trace::driver::write_out(&t.out);
        }
        if show {
            progress(&format!("traced: log {:.1} MB; parsing", mb));
        }
    } else {
        if show {
            progress(&format!("traced{}: log {:.1} MB; parsing", if hit { " (from the compile cache)" } else { "" }, mb));
        }
        if t.rc != 0 {
            trace::driver::write_out(&t.out);
        }
    }
    let mut ps = Parser { p, role: roles.clone(), seen: vec![] };
    let wf = |n: &str| c2core::func_match(func, n);
    let want: Option<&dyn Fn(&str) -> bool> = if func.is_empty() { None } else { Some(&wf) };
    let funcs = ps.parse(&t.text, &c, &t.img, want);
    if show {
        progress(&format!("parsed {} function{}{}", funcs.len(), if funcs.len() == 1 { "" } else { "s" },
                          if func.is_empty() || bundle { "" } else { " (those matching --func; the others skipped unparsed)" }));
    }
    Traced { funcs, seen: ps.seen, text: t.text, roles, img: t.img, dir, own }
}
