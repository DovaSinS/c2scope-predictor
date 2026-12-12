//! tools/il2c_lift.py's LiftEmitter: il2c's Emitter with the names and calls of lifted IL (no source). The Emitter
//! dispatches its overridable methods here when `em.lift` is set; `super()` is the Emitter's `base_*`.
//! The module's functions (unit, the EH writers, the CLI) are in crate::unit.

use crate::il2c::{base, ctype, strip_reg, Emitter, Item, Line, St};
use crate::{py_repr, py_split, re};
use lift2il::py::{catch, raise, unsup};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

pub use crate::unit::{run, run_search};

/// One callee's declaration facts (`calls[va]`).
#[derive(Clone, Debug, Default)]
pub struct CallInfo {
    pub sigs: BTreeSet<Vec<String>>,
    pub this_sigs: BTreeSet<Vec<String>>,
    pub ret: bool,
    pub noreturn: bool,
    pub std: bool,
    pub fret: Option<String>,
}

/// LiftEmitter's own state (LiftEmitter.__init__ and the attributes unit() sets).
pub struct LiftX {
    pub gl: BTreeSet<i64>,
    pub fnaddr: BTreeSet<i64>,
    pub calls: BTreeMap<i64, CallInfo>,
    pub needs_string: bool,
    pub needs_math: bool,
    pub intrin: BTreeSet<String>,
    pub lang_c: bool,
    pub argty: HashMap<String, String>,
    pub copyof: HashMap<String, String>,
    pub tls: BTreeSet<i64>,
    pub ptypes: HashMap<String, String>,
    pub cc_helpers: BTreeSet<(String, bool)>,
    pub inl: bool,
    pub od: bool,
    pub defsrc: HashMap<String, String>,
    pub addk: Vec<(String, (String, String))>,
    pub vc_this: HashMap<String, (String, String)>,
    pub self_assigned: bool,
    pub partial: bool,
    pub img: Option<Rc<lift2il::image::Image>>,
    pub self_va: Option<i64>,
    pub nz_helper: bool,
    pub sse_helpers: bool,
    pub this_alias: HashSet<String>,
}

impl Default for LiftX {
    fn default() -> Self {
        LiftX {
            gl: BTreeSet::new(), fnaddr: BTreeSet::new(), calls: BTreeMap::new(), needs_string: false, needs_math: false,
            intrin: BTreeSet::new(), lang_c: false, argty: HashMap::new(), copyof: HashMap::new(), tls: BTreeSet::new(),
            ptypes: HashMap::new(), cc_helpers: BTreeSet::new(), inl: true, od: false, defsrc: HashMap::new(),
            addk: vec![], vc_this: HashMap::new(), self_assigned: false, partial: false, img: None, self_va: None,
            nz_helper: false, sse_helpers: false, this_alias: HashSet::new(),
        }
    }
}

/// LiftEmitter(il, params, ret, set(), {})
pub fn new_emitter(il: &[String], params: Vec<String>, ret: &str) -> Emitter {
    let mut em = Emitter::new(il, params, ret, false);
    em.lift = true;
    em
}

fn ct(t: Option<&str>) -> &'static str {
    t.and_then(ctype).unwrap_or("int")
}

/// `CTYPE[t]` (KeyError)
fn ctk(t: &str) -> &'static str {
    ctype(t).unwrap_or_else(|| raise("KeyError", py_repr(t)))
}

fn rx(p: &str) -> regex::Regex {
    regex::Regex::new(p).unwrap()
}

/// LiftEmitter.canon
pub fn canon(em: &Emitter, t: &str, depth: usize) -> String {
    if depth > 12 {
        return t.to_string();
    }
    re!(r"\bt\d+\b").replace_all(t, |c: &regex::Captures| {
        let x = &c[0];
        if let Some(y) = em.lx.copyof.get(x) {
            return canon(em, y, depth + 1);
        }
        if let Some(y) = em.lx.defsrc.get(x) {
            return y.clone();
        }
        if let Some(y) = em.loads.get(x) {
            return format!("({})", canon(em, strip_reg(y), depth + 1));
        }
        x.to_string()
    }).to_string()
}

pub fn name_of(em: &mut Emitter, n: &str) -> String {
    if n == "_this" {
        return "self".into();
    }
    if n.starts_with("_a") && em.params.iter().any(|p| p == &n[1..]) {
        return n[1..].to_string();
    }
    em.base_name_of(n)
}

fn gva(n: &str) -> Option<i64> {
    re!(r"^\?g_([0-9a-f]{8})@@3HA$").captures(n).map(|m| i64::from_str_radix(&m[1], 16).unwrap())
}

pub fn var(em: &mut Emitter, n: &str, ty: &str) -> String {
    if let Some(mt) = re!(r"^\?gt_([0-9a-f]+)@@3HA$").captures(n) {
        let o = i64::from_str_radix(&mt[1], 16).unwrap();
        em.lx.tls.insert(o);
        return format!("({})(*({}*)&tls_{:x})", ct(Some(ty)), ct(Some(ty)), o);
    }
    if let Some(m) = re!(r"^\?ga_([0-9a-f]{8})@@3HA$").captures(n) {
        let va = i64::from_str_radix(&m[1], 16).unwrap();
        if em.lx.img.as_ref().is_some_and(|i| i.is_code(va)) && !em.lx.lang_c {
            em.lx.fnaddr.insert(va);
            return format!("({})@@FA{:08x}@@", ct(Some(ty)), va);
        }
        em.lx.gl.insert(va);
        return format!("({})g_{:08x}", ct(Some(ty)), va);
    }
    if let Some(va) = gva(n) {
        em.lx.gl.insert(va);
        return format!("({})(*({}*)g_{:08x})", ct(Some(ty)), ct(Some(ty)), va);
    }
    let nm = em.name_of(n);
    if nm == "self" {
        return format!("({})(self)", ct(Some(ty)));
    }
    if n.starts_with("_a") && (ty == "1004" || ty == "2004") && em.lx.ptypes.get(&nm).map(String::as_str) == Some("float") {
        return format!("({})(*({}*)&{})", ctk(ty), ctk(ty), nm);
    }
    if n.starts_with("_a") && matches!(ctype(ty), Some("float") | Some("double")) && em.lx.ptypes.contains_key(&nm)
        && !matches!(em.lx.ptypes.get(&nm).map(String::as_str), Some("float") | Some("double")) {
        return format!("(*({}*)&{})", ctk(ty), nm);
    }
    if n.starts_with("_l") && (ty == "1008" || ty == "2008") {
        em.decl.setdefault(&nm, "int".into());
        return format!("(*({}*)&{})", ctk(ty), nm);
    }
    em.base_var(n, ty)
}

pub fn lvalue(em: &mut Emitter, tok: &str) -> String {
    let t = strip_reg(tok);
    let m = re!(r"^([^:\[]+):([0-9a-f]+)$").captures(t);
    if let Some(mt) = re!(r"^\?gt_([0-9a-f]+)@@3HA:([0-9a-f]+)$").captures(t) {
        let o = i64::from_str_radix(&mt[1], 16).unwrap();
        em.lx.tls.insert(o);
        return format!("*({}*)&tls_{:x}", ct(Some(&mt[2])), o);
    }
    if let Some(m) = m {
        if let Some(va) = gva(&m[1]) {
            em.lx.gl.insert(va);
            return format!("*({}*)g_{:08x}", ct(Some(&m[2])), va);
        }
        if &m[1] == "_this" {
            em.lx.self_assigned = true;
            return "self".into();
        }
    }
    em.base_lvalue(tok)
}

pub fn rvalue(em: &mut Emitter, tok: &str, line: &Line, want: Option<&str>) -> String {
    let t = strip_reg(tok);
    if line.notes.get("s0") == Some("&") && re!(r"^_[al]\d+:").is_match(t) {
        let n = base(t).to_string();
        let nm = em.name_of(&n);
        if n.starts_with("_l") {
            em.decl.setdefault(&nm, "int".into());
        }
        return format!("({})&{}", ct(want), nm);
    }
    em.base_rvalue(tok, line, want)
}

fn text_word(l: &Line, i: usize) -> String {
    py_split(&l.text, None).get(i).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range"))
}

fn stmt0(em: &mut Emitter, l: &Line) -> St {
    if !em.lx.partial {
        return stmt1(em, l);
    }
    match catch(|| stmt1(em, l)) {
        Ok(r) => r,
        Err(e) if e.kind == "SystemExit" => std::panic::panic_any(e),
        Err(e) => {
            let kind = e.kind.rsplit('.').next().unwrap_or(e.kind);
            St::Stmt(format!("/* lift2il: not emitted ({}: {}) at {} */", kind, crate::head(&e.msg, 60).replace("*/", "* /"), text_word(l, 1)))
        }
    }
}

pub fn stmt(em: &mut Emitter, l: &Line) -> St {
    let r = stmt0(em, l);
    if l.op == "OPCALL" && l.notes.get("nested") == Some("1") {
        match &r {
            St::Text(s) if s.ends_with(';') => return St::Text(format!("{}/*nested*/", s)),
            St::Stmt(s) if s.ends_with(';') => return St::Stmt(format!("{}/*nested*/", s)),
            _ => {}
        }
    }
    r
}

fn cmp_op(cc: &str) -> &'static str {
    match cc {
        "e" => "==", "ne" => "!=", "l" => "<", "le" => "<=", "g" => ">", "ge" => ">=", "b" => "<", "be" => "<=", "a" => ">",
        "ae" => ">=", _ => raise("KeyError", py_repr(cc)),
    }
}

fn gi(v: &[String], i: usize) -> String {
    v.get(i).cloned().unwrap_or_else(|| raise("IndexError", "list index out of range"))
}

fn stmt1(em: &mut Emitter, l: &Line) -> St {
    if l.op == "OPBRANCH" && l.notes.get("fneg") == Some("1") {
        if let St::Br(a, b, c) = em.base_stmt(l) {
            return St::Br(b, a, c);
        }
    }
    if l.op == "OPASSIGN" && !l.dsts.is_empty() && l.srcs.len() == 1 {
        let dn = base(strip_reg(&l.dsts[0])).to_string();
        let sn = base(strip_reg(&l.srcs[0])).to_string();
        if re!(r"^(t\d+|_this)$").is_match(&sn) && re!(r"^t\d+$").is_match(&dn) {
            em.lx.copyof.insert(dn, sn);
        } else if em.lx.od && re!(r"^_[al]\d+$").is_match(&sn) && re!(r"^t\d+$").is_match(&dn) {
            em.lx.defsrc.insert(dn, sn);
        }
    }
    for w in &l.dsts {
        let w = base(strip_reg(w)).to_string();
        if !w.starts_with('[') && !em.lx.addk.is_empty() {
            em.lx.addk.retain(|(t, (b, _))| !(t == &w || b == &w));
        }
    }
    if (l.op == "add" || l.op == "OPADD") && !l.dsts.is_empty() && l.srcs.len() == 2 {
        let dn = base(strip_reg(&l.dsts[0])).to_string();
        let sn = base(strip_reg(&l.srcs[0])).to_string();
        if let Some(mk) = re!(r"^(-?\d+):1004$").captures(strip_reg(&l.srcs[1])) {
            if re!(r"^(t\d+|_this)$").is_match(&sn) && re!(r"^t\d+$").is_match(&dn) {
                let v = (sn, mk[1].to_string());
                match em.lx.addk.iter_mut().find(|(t, _)| t == &dn) {
                    Some(x) => x.1 = v,
                    None => em.lx.addk.push((dn, v)),
                }
            }
        }
    }
    let op = l.op.as_str();
    if op == "OPEHSTATE" {
        return St::Stmt(format!("__EH({});", gi(&l.srcs, 0).split(':').next().unwrap()));
    }
    if op == "OPEHRESUME" {
        return St::Stmt("__EHRESUME;".into());
    }
    if op == "OPINLINE" {
        let t = l.notes.idx("tys").to_string();
        let tys: Vec<String> = if t != "-" { t.split(',').map(|x| x.replace('_', " ")).collect() } else { vec![] };
        let f = l.notes.idx("fn").to_string();
        let mut args = vec![];
        for (t, a) in tys.iter().zip(l.srcs.iter()) {
            let r = em.rvalue(a, l, None);
            args.push(format!("({})({})", t, r));
        }
        let e = format!("{}({})", f, args.join(", "));
        let d: Vec<&String> = l.dsts.iter().filter(|x| !x.is_empty()).collect();
        if let Some(d0) = d.first() {
            let lv = em.lvalue(d0);
            return St::Stmt(format!("{} = ({}){};", lv, em.ctype_of(d0), e));
        }
        return St::Stmt(e + ";");
    }
    if op == "OPSETCC" {
        let cc = l.notes.idx("cc").to_string();
        let uns = ["b", "be", "a", "ae"].contains(&cc.as_str());
        let ty = if uns { "unsigned int" } else { "int" };
        if l.srcs.len() < 2 {
            raise("ValueError", format!("not enough values to unpack (expected 2, got {})", l.srcs.len()));
        }
        let a = em.rvalue(&l.srcs[0], l, None);
        let b = em.rvalue(&l.srcs[1], l, None);
        let o = cmp_op(&cc);
        if l.notes.get("pre0") == Some("1") && em.lx.od && em.lx.inl {
            em.lx.cc_helpers.insert((cc.clone(), uns));
            let lv = em.lvalue(&gi(&l.dsts, 0));
            return St::Stmt(format!("{} = (unsigned char)(il2c_cc_{}{}(({})({}), ({})({})));", lv, cc, if uns { "u" } else { "" }, ty, a, ty, b));
        }
        if l.notes.get("nsn") == Some("1") && em.lx.od && !em.lx.lang_c {
            em.lx.nz_helper = true;
            let lv = em.lvalue(&gi(&l.dsts, 0));
            return St::Stmt(format!("{} = (unsigned char)il2c_nz((int)({}));", lv, a));
        }
        if l.notes.get("neg") == Some("1") {
            let lv = em.lvalue(&gi(&l.dsts, 0));
            return St::Stmt(format!("{} = (int)(-(int)(({})({}) {} ({})({})));", lv, ty, a, o, ty, b));
        }
        let lv = em.lvalue(&gi(&l.dsts, 0));
        return St::Stmt(format!("{} = (unsigned char)(({})({}) {} ({})({}));", lv, ty, a, o, ty, b));
    }
    if op == "OPSELECT" {
        let cc = l.notes.idx("cc").to_string();
        let ty = if ["b", "be", "a", "ae"].contains(&cc.as_str()) { "unsigned int" } else { "int" };
        if l.srcs.len() < 4 {
            raise("ValueError", format!("not enough values to unpack (expected 4, got {})", l.srcs.len()));
        }
        let v: Vec<String> = l.srcs[..4].iter().map(|t| em.rvalue(t, l, None)).collect();
        let o = cmp_op(&cc);
        let lv = em.lvalue(&gi(&l.dsts, 0));
        return St::Stmt(format!("{} = (int)((({})({}) {} ({})({})) ? (int)({}) : (int)({}));", lv, ty, v[0], o, ty, v[1], v[2], v[3]));
    }
    if op == "OPUNSUP" {
        let w = text_word(l, 1);
        let a = i64::from_str_radix(&w, 16).unwrap_or_else(|_| raise("ValueError", format!("invalid literal for int() with base 16: {}", py_repr(&w))));
        return St::Stmt(format!("/* lift2il: unsupported {} at {:x} */", l.notes.get("why").unwrap_or("?").replace("*/", "* /"), a));
    }
    if op == "OPARG" && !l.dsts.is_empty() && !l.srcs.is_empty() {
        let t = em.ty(strip_reg(&l.srcs[0])).unwrap_or_else(|| "1004".into());
        em.lx.argty.insert(base(strip_reg(&l.dsts[0])).to_string(), t);
    }
    if op == "OPSWITCH" {
        let idx = em.rvalue(&gi(&l.srcs, 0), l, Some("2004"));
        let mut byt: Vec<(String, Vec<i64>)> = vec![];
        for c in l.notes.idx("sw").split(',') {
            let p: Vec<&str> = c.split(':').collect();
            if p.len() != 2 {
                raise("ValueError", if p.len() < 2 { format!("not enough values to unpack (expected 2, got {})", p.len()) } else { "too many values to unpack (expected 2)".to_string() });
            }
            let v: i64 = crate::argp::py_int(p[0], false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", py_repr(p[0]))));
            match byt.iter_mut().find(|(k, _)| k == p[1]) {
                Some(x) => x.1.push(v),
                None => byt.push((p[1].to_string(), vec![v])),
            }
        }
        let def = l.notes.idx("def").to_string();
        let mut lines = vec![format!("switch ({}) {{", idx)];
        for (lab, vs) in &byt {
            let mut vs = vs.clone();
            vs.sort();
            lines.push(format!("{}goto {};", vs.iter().map(|v| format!("case {}: ", v)).collect::<String>(), lab));
        }
        lines.push(format!("default: goto {};", def));
        lines.push("}".into());
        let mut labs: BTreeSet<String> = byt.iter().map(|x| x.0.clone()).collect();
        labs.insert(def);
        return St::Switch(lines.join(" "), labs.into_iter().collect());
    }
    em.base_stmt(l)
}

pub fn body(em: &mut Emitter) -> String {
    let pending: std::cell::RefCell<Vec<(String, Vec<String>)>> = std::cell::RefCell::new(vec![]);
    let mut stmt2 = |e: &mut Emitter, l: &Line| -> St {
        match e.stmt(l) {
            St::Switch(t, labs) => {
                let mut p = pending.borrow_mut();
                p.push((t, labs));
                St::Stmt(format!("__SWITCH{}__", p.len() - 1))
            }
            r => r,
        }
    };
    let mut structure2 = |items: Vec<Item>| -> Vec<String> {
        let p = pending.borrow();
        let mut out = vec![];
        for it in items {
            match &it {
                Item::Stmt(s) if s.starts_with("__SWITCH") => {
                    let n: usize = s.get(8..s.len().saturating_sub(2)).and_then(|x| x.parse().ok())
                        .unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", py_repr(s))));
                    out.push(Item::Stmt(p[n].0.clone()));
                    out.extend(p[n].1.iter().map(|l| Item::Goto(l.clone())));
                }
                _ => out.push(it),
            }
        }
        crate::il2c::structure(out)
    };
    em.base_body(&mut stmt2, &mut structure2)
}

/// LiftEmitter.arg_ctype
pub fn arg_ctype(em: &mut Emitter, tok: &str) -> String {
    let mut t = em.ty(strip_reg(tok)).unwrap_or_else(|| "1004".into());
    if t == "args" {
        return "unsigned int".into();
    }
    let b = base(strip_reg(tok)).to_string();
    if em.args.has(&b) {
        if let Some(x) = em.lx.argty.get(&b) {
            t = x.clone();
        }
    }
    match t.as_str() {
        "5004" | "4004" | "e004" => "float", "5008" | "4008" | "e008" => "double", "1008" => "__int64", _ => "unsigned int",
    }.to_string()
}

fn ab(c: char) -> &'static str {
    if c == 'f' { "float" } else { "int" }
}

/// LiftEmitter.bn_collapse
fn bn_collapse(em: &mut Emitter, l: &Line, mut argv: Vec<String>, mut tys: Vec<Option<String>>) -> (Vec<String>, Vec<Option<String>>) {
    for (key, n) in l.notes.0.clone() {
        let Some(mb) = re!(r"^bn(\d+)$").captures(&key) else { continue };
        let q: usize = mb[1].parse().unwrap_or(usize::MAX);
        if q >= argv.len() {
            continue;
        }
        if em.lx.lang_c {
            unsup("a by-value object built in place in a C unit");
        }
        let p: Vec<&str> = n.split('_').collect();
        if p.len() != 2 {
            raise("ValueError", if p.len() < 2 { format!("not enough values to unpack (expected 2, got {})", p.len()) } else { "too many values to unpack (expected 2)".to_string() });
        }
        let (so, si) = (p[0], p[1]);
        let inn = format!("il2c_bvni_{}", si);
        let st = format!("il2c_bvn_{}", n);
        if !em.prelude.iter().any(|x| x.contains(&format!("struct {} ", inn))) {
            em.prelude.push(format!("struct {} {{ {} {}(const {}& o) : {} {{}} }};\n", inn,
                si.chars().enumerate().map(|(j, c)| format!("{} m{};", ab(c), j)).collect::<Vec<_>>().join(" "), inn, inn,
                (0..si.chars().count()).map(|j| format!("m{}(o.m{})", j, j)).collect::<Vec<_>>().join(", ")));
        }
        if !em.prelude.iter().any(|x| x.contains(&format!("struct {} ", st))) {
            em.prelude.push(format!("struct {} {{ {} {} n; {}(const {}& o) : {}, n(o.n) {{}} }};\n", st,
                so.chars().enumerate().map(|(j, c)| format!("{} m{};", ab(c), j)).collect::<Vec<_>>().join(" "), inn, st, st,
                (0..so.chars().count()).map(|j| format!("m{}(o.m{})", j, j)).collect::<Vec<_>>().join(", ")));
        }
        tys[q] = Some(st.clone());
        argv[q] = format!("*({}*)({})", st, argv[q]);
    }
    (argv, tys)
}

/// LiftEmitter.bi_collapse: (argv, tys)
pub fn bi_collapse(em: &mut Emitter, l: &Line, argv: Vec<String>, tys: Vec<Option<String>>) -> (Vec<String>, Vec<Option<String>>) {
    let (mut argv, mut tys) = bn_collapse(em, l, argv, tys);
    let mut notes = l.notes.0.clone();
    notes.sort_by_key(|(k, _)| if re!(r"^bi\d+$").is_match(k) { -k[2..].parse::<i64>().unwrap_or(0) } else { 0 });
    for (key, n) in notes {
        let Some(mb) = re!(r"^bi(\d+)$").captures(&key) else { continue };
        let q: usize = mb[1].parse().unwrap_or(usize::MAX);
        let k = n.chars().count();
        if q.saturating_add(k) > argv.len() {
            continue;
        }
        if em.lx.lang_c {
            unsup("a by-value object built in place in a C unit");
        }
        let st = format!("il2c_bi_{}", n);
        if !em.prelude.iter().any(|x| x.contains(&format!("struct {} ", st))) {
            let mt: Vec<&str> = n.chars().map(ab).collect();
            em.prelude.push(format!("struct {} {{ {} __forceinline {}({}) {{ {} }} {}(const {}&); }};\n", st,
                mt.iter().enumerate().map(|(j, t)| format!("{} m{};", t, j)).collect::<Vec<_>>().join(" "), st,
                mt.iter().enumerate().map(|(j, t)| format!("{} p{}", t, j)).collect::<Vec<_>>().join(", "),
                (0..k).map(|j| format!("m{} = p{};", j, j)).collect::<Vec<_>>().join(" "), st, st));
        }
        let vals: Vec<String> = n.chars().zip(argv[q..q + k].iter()).map(|(c, a)| format!("({})({})", ab(c), a)).collect();
        argv.splice(q..q + k, [format!("{}({})", st, vals.join(", "))]);
        tys.splice(q..q + k, [Some(st)]);
    }
    (argv, tys)
}

fn bi_strs(em: &mut Emitter, l: &Line, argv: Vec<String>, tys: Vec<String>) -> (Vec<String>, Vec<String>) {
    let (a, t) = bi_collapse(em, l, argv, tys.into_iter().map(Some).collect());
    (a, t.into_iter().map(|x| x.unwrap_or_else(|| "None".into())).collect())
}

fn assign_or(em: &mut Emitter, d: &[String], rty: &str, e: String) -> String {
    if let Some(d0) = d.first() {
        let lv = em.lvalue(d0);
        format!("{} = ({}){};", lv, rty, e)
    } else {
        e + ";"
    }
}

/// LiftEmitter.indirect_conv
fn indirect_conv(em: &mut Emitter, l: &Line, d: &[String], srcs: &[String], tgt: &str) -> Option<String> {
    let th = l.notes.get("thiscall") == Some("1");
    let sc = l.notes.get("stdcall") == Some("1");
    if !th && !sc {
        return None;
    }
    let loc = if tgt.starts_with('[') {
        em.mem(strip_reg(&srcs[0]), false)
    } else if let Some(x) = em.loads.get(tgt).cloned() {
        em.mem(&x, false)
    } else {
        return None;
    };
    let rty = if let Some(d0) = d.first() { em.ctype_of(d0) } else { "void" };
    let e = if th {
        if srcs.len() < 2 {
            return None;
        }
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let tys: Vec<String> = srcs[2..].iter().map(|a| arg_ctype(em, a)).collect();
        let n = em.prelude.len();
        em.prelude.push(format!("struct il2c_gm{} {{ {} m({}); }};\ntypedef {} (il2c_gm{}::*il2c_gp{})({});\n", n, rty, tys.join(", "), rty, n, n, tys.join(", ")));
        format!("(((il2c_gm{}*)({}))->*(*(il2c_gp{}*)&({})))({})", n, argv[0], n, loc,
                tys.iter().zip(&argv[1..]).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "))
    } else {
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let tys: Vec<String> = srcs[1..].iter().map(|a| arg_ctype(em, a)).collect();
        let tj = tys.join(", ");
        format!("(({} (__stdcall*)({}))({}))({})", rty, if tj.is_empty() { "void" } else { &tj }, loc,
                tys.iter().zip(&argv).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "))
    };
    Some(assign_or(em, d, rty, e))
}

/// LiftEmitter.vcall_member
fn vcall_member(em: &mut Emitter, vp: &str, a0: &str) {
    let lv = em.loads.get(vp).cloned().unwrap_or_else(|| raise("KeyError", py_repr(vp)));
    let Some(mb) = re!(r"^\[(t\d+|_this):1004\+(-?\d+)\]:1004$").captures(&lv) else { return };
    if &mb[2] == "0" {
        return;
    }
    let mut x = em.argsrc.get(a0).cloned().unwrap_or_else(|| a0.to_string());
    let mut seen = HashSet::new();
    while !em.lx.addk.iter().any(|(t, _)| t == &x) && em.lx.copyof.contains_key(&x) && !seen.contains(&x) {
        seen.insert(x.clone());
        x = em.lx.copyof[&x].clone();
    }
    if em.lx.addk.iter().find(|(t, _)| t == &x).map(|y| &y.1) == Some(&(mb[1].to_string(), mb[2].to_string())) {
        em.loads.set(vp, format!("[{}:1004+0]:1004", x));
        em.argsrc.set(a0, x.clone());
        let b = if &mb[1] == "_this" { "(int)(self)".to_string() } else { mb[1].to_string() };
        em.lx.vc_this.insert(a0.to_string(), (x, format!("({} + (int)({}))", b, &mb[2])));
    }
}

/// LiftEmitter.vc_inline
fn vc_inline(em: &mut Emitter, r: String, srcs: &[String]) -> String {
    if srcs.len() > 1 {
        let a0 = base(strip_reg(&srcs[1])).to_string();
        if let Some((x, e)) = em.lx.vc_this.remove(&a0) {
            let p = rx(&format!(r"(\(il2c_vc\d+\*\)\()(\(int\)\({}\)|{})\)", x, x));
            return p.replacen(&r, 1, |c: &regex::Captures| format!("{}{})", &c[1], e)).to_string();
        }
    }
    r
}

/// The virtual-call rewrite of LiftEmitter.call for one load chain (`vp` the vtable temporary, `disp` the slot).
fn vcall(em: &mut Emitter, l: &Line, d: &[String], srcs: &[String], vp: &str, disp: &str) -> Option<String> {
    if let Some(mv) = re!(r"^\[([^+\]]+):1004\]:1004$").captures(&em.loads.get(vp).cloned().unwrap()) {
        em.loads.set(vp, format!("[{}:1004+0]:1004", &mv[1]));
    }
    if srcs.len() > 1 {
        vcall_member(em, vp, base(strip_reg(&srcs[1])));
    }
    let lv = em.loads.get(vp).cloned().unwrap();
    let Some(bm) = re!(r"^\[([^+\]]+):").captures(&lv) else { raise("AttributeError", "'NoneType' object has no attribute 'group'") };
    let b = bm[1].to_string();
    if srcs.len() > 1 {
        let a0 = base(strip_reg(&srcs[1])).to_string();
        let mut x = em.argsrc.get(&a0).cloned().unwrap_or_else(|| a0.clone());
        let mut seen = HashSet::new();
        while em.lx.copyof.contains_key(&x) && !seen.contains(&x) && x != b {
            seen.insert(x.clone());
            x = em.lx.copyof[&x].clone();
        }
        if x == b || (em.lx.od && canon(em, &x, 0) == canon(em, &b, 0)) {
            em.argsrc.set(&a0, b.clone());
        }
    }
    let mut s2 = vec![format!("[{}:1004+{}]:1004", vp, disp)];
    s2.extend(srcs[1..].iter().cloned());
    let r = em.indirect(l, d, &s2);
    if r.contains("il2c_vc") {
        return Some(vc_inline(em, r, srcs));
    }
    None
}

fn need(v: &[String], n: usize) {
    if v.len() < n {
        raise("TypeError", "not enough arguments for format string");
    }
    if v.len() > n {
        raise("TypeError", "not all arguments converted during string formatting");
    }
}

pub fn call(em: &mut Emitter, l: &Line) -> String {
    let d: Vec<String> = l.dsts.iter().filter(|t| !crate::il2c::is_pas(t)).cloned().collect();
    let srcs: Vec<String> = l.srcs.iter().filter(|t| !crate::il2c::is_pas(t)).cloned().collect();
    let tgt = base(strip_reg(&gi(&srcs, 0))).to_string();
    let th = l.notes.get("thiscall") == Some("1");
    if let Some(mm) = re!(r"^\[(t\d+|_this):1004(?:\+(\d+))?\]$").captures(&tgt) {
        if th && em.loads.has(&mm[1]) && !em.lx.lang_c {
            let disp = mm.get(2).map_or("0", |x| x.as_str()).to_string();
            if let Some(r) = vcall(em, l, &d, &srcs, &mm[1].to_string(), &disp) {
                return r;
            }
        }
    }
    if re!(r"^t\d+$").is_match(&tgt) && th && em.loads.has(&tgt) && !em.lx.lang_c {
        let lt = em.loads.get(&tgt).cloned().unwrap();
        if let Some(mm) = re!(r"^\[(t\d+|_this):1004(?:\+(\d+))?\]:1004$").captures(&lt) {
            if em.loads.has(&mm[1]) {
                let disp = mm.get(2).map_or("0", |x| x.as_str()).to_string();
                if let Some(r) = vcall(em, l, &d, &srcs, &mm[1].to_string(), &disp) {
                    return r;
                }
            }
        }
    }
    let g = gva(&tgt);
    let rty_of = |em: &Emitter, d: &[String]| -> &'static str { if let Some(d0) = d.first() { em.ctype_of(d0) } else { "void" } };
    if let (Some(g), true) = (g, th) {
        if em.lx.lang_c {
            unsup("thiscall through a global pointer in a C unit");
        }
        em.lx.gl.insert(g);
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let tys: Vec<String> = srcs.get(2..).unwrap_or(&[]).iter().map(|a| arg_ctype(em, a)).collect();
        let rty = rty_of(em, &d);
        let n = em.prelude.len();
        em.prelude.push(format!("struct il2c_gm{} {{ {} m({}); }};\ntypedef {} (il2c_gm{}::*il2c_gp{})({});\n", n, rty, tys.join(", "), rty, n, n, tys.join(", ")));
        let e = format!("(((il2c_gm{}*)({}))->*(*(il2c_gp{}*)g_{:08x}))({})", n, gi(&argv, 0), n, g,
                        tys.iter().zip(argv.iter().skip(1)).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "));
        return assign_or(em, &d, rty, e);
    }
    if let Some(mf) = re!(r"^\?__lift_(sqrt|abs|sin|cos|tan|atan2|exp|log|log10|asin|acos|atan|sinh|cosh|tanh|pow|fmod)@@YAXXZ$").captures(&tgt) {
        em.lx.needs_math = true;
        let f = if &mf[1] == "abs" { "fabs".to_string() } else { mf[1].to_string() };
        let vs = srcs[1..].iter().map(|x| format!("(double)({})", em.rvalue(x, l, None))).collect::<Vec<_>>().join(", ");
        let d0 = gi(&d, 0);
        let lv = em.lvalue(&d0);
        return format!("{} = ({}){}({});", lv, em.ctype_of(&d0), f, vs);
    }
    if let (Some(g), true) = (g, l.notes.get("stdcall") == Some("1")) {
        em.lx.gl.insert(g);
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let tys: Vec<String> = srcs[1..].iter().map(|a| arg_ctype(em, a)).collect();
        let rty = rty_of(em, &d);
        let e = format!("(({} (__stdcall*)({}))(*(int*)g_{:08x}))({})", rty, tys.join(", "), g,
                        tys.iter().zip(&argv).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "));
        return assign_or(em, &d, rty, e);
    }
    if let Some(g) = g {
        em.lx.gl.insert(g);
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let rty = rty_of(em, &d);
        let e = format!("(({} (__cdecl*)(...))(*(int*)g_{:08x}))({})", rty, g, argv.join(", "));
        return assign_or(em, &d, rty, e);
    }
    if let Some(ms) = re!(r"^\?__lift_(Sse\w+|X87RoundToInt64)@@YAXXZ$").captures(&tgt) {
        em.lx.sse_helpers = true;
        let argv = srcs[1..].iter().map(|a| format!("(float)({})", em.rvalue(a, l, None))).collect::<Vec<_>>().join(", ");
        let e = format!("{}({})", &ms[1], argv);
        if let Some(d0) = d.first() {
            let lv = em.lvalue(d0);
            return format!("{} = ({}){};", lv, em.ctype_of(d0), e);
        }
        return e + ";";
    }
    if tgt == "?__lift_strlen@@YAXXZ" {
        em.lx.needs_string = true;
        let lv = em.lvalue(&gi(&d, 0));
        let r = em.rvalue(&gi(&srcs, 1), l, None);
        return format!("{} = (int)strlen((const char*)({}));", lv, r);
    }
    if tgt == "?__lift_memcpy@@YAXXZ" {
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        em.lx.needs_string = true;
        need(&argv, 3);
        return format!("memcpy((void*)({}), (const void*)({}), (unsigned int)({}));", argv[0], argv[1], argv[2]);
    }
    if let Some(mi) = re!(r"^\?__lift_(xadd|xchg|rdtsc|inc|dec)@@YAXXZ$").captures(&tgt) {
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        let f = match &mi[1] { "xadd" => "_InterlockedExchangeAdd", "xchg" => "_InterlockedExchange", "rdtsc" => "__rdtsc",
                               "inc" => "_InterlockedIncrement", _ => "_InterlockedDecrement" };
        em.lx.intrin.insert(f.to_string());
        let inner = if argv.len() == 2 { format!("(long volatile*)({}), (long)({})", argv[0], argv[1]) }
                    else if !argv.is_empty() { format!("(long volatile*)({})", argv[0]) } else { String::new() };
        let e = format!("{}({})", f, inner);
        if let Some(d0) = d.first() {
            let lv = em.lvalue(d0);
            return format!("{} = ({}){};", lv, em.ctype_of(d0), e);
        }
        return e + ";";
    }
    if tgt == "?__lift_memset@@YAXXZ" {
        let argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
        em.lx.needs_string = true;
        need(&argv, 3);
        return format!("memset((void*)({}), (int)({}), (unsigned int)({}));", argv[0], argv[1], argv[2]);
    }
    let m = re!(r"^\?FUN_([0-9a-f]{8})@@YAXXZ$").captures(&tgt);
    if m.is_none() && !em.lx.lang_c && gva(&tgt).is_none() && (re!(r"^t\d+$").is_match(&tgt) || tgt.starts_with('[')) {
        if let Some(r) = indirect_conv(em, l, &d, &srcs, &tgt) {
            return r;
        }
    }
    let Some(m) = m else { return em.base_call(l) };
    let va = i64::from_str_radix(&m[1], 16).unwrap();
    if l.notes.get("noreturn") == Some("1") && l.notes.get("stdcall") == Some("1") && d.is_empty() && !em.lx.lang_c && srcs.len() == 3 {
        let mut all = true;
        for a in &srcs[1..] {
            let r = em.rvalue(a, l, None);
            let x = r.trim_matches(|c| c == '(' || c == ')').replace("int", "");
            if x.trim_matches(|c| c == '(' || c == ')' || c == ' ') != "0" {
                all = false;
                break;
            }
        }
        if all {
            return "throw;".into();
        }
    }
    let mut argv: Vec<String> = srcs[1..].iter().map(|a| em.rvalue(a, l, None)).collect();
    let mut tys: Vec<String> = srcs[1..].iter().map(|a| arg_ctype(em, a)).collect();
    for (key, n) in l.notes.0.clone() {
        let Some(mb) = re!(r"^bc(\d+)$").captures(&key) else { continue };
        let q: usize = mb[1].parse().unwrap_or(usize::MAX);
        if q >= argv.len() {
            continue;
        }
        let p: Vec<&str> = n.split('.').collect();
        if p.len() != 2 {
            raise("ValueError", if p.len() < 2 { format!("not enough values to unpack (expected 2, got {})", p.len()) } else { "too many values to unpack (expected 2)".to_string() });
        }
        let nb = crate::argp::py_int(p[0], false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", py_repr(p[0]))));
        let cv = i64::from_str_radix(p[1], 16).unwrap_or_else(|_| raise("ValueError", format!("invalid literal for int() with base 16: {}", py_repr(p[1]))));
        let st = format!("FUN_{:08x}", cv);
        if em.lx.lang_c {
            unsup("a by-value class argument in a C unit");
        }
        if !em.prelude.iter().any(|x| x.contains(&format!("struct {} ", st))) {
            em.prelude.push(format!("struct {} {{ int d[{}]; {}(const {}&); }};\n", st, nb.div_euclid(4), st, st));
        }
        tys[q] = st.clone();
        argv[q] = format!("*({}*)({})", st, argv[q]);
    }
    for (key, n) in l.notes.0.clone() {
        let Some(mb) = re!(r"^bv(\d+)$").captures(&key) else { continue };
        let q: usize = mb[1].parse().unwrap_or(usize::MAX);
        if q >= argv.len() {
            continue;
        }
        let n = crate::argp::py_int(&n, false).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 10: {}", py_repr(&n))));
        let st = format!("il2c_bv{}", n);
        if !em.prelude.iter().any(|x| x.contains(&format!("struct {} ", st))) {
            em.prelude.push(format!("struct {} {{ int d[{}]; }};\n", st, n.div_euclid(4)));
        }
        tys[q] = st.clone();
        argv[q] = format!("*({}*)({})", st, argv[q]);
    }
    let (argv, tys) = bi_strs(em, l, argv, tys);
    let nparams = em.params.len();
    let self_va = em.lx.self_va;
    let d0ty = d.first().map(|d0| ct(em.ty(d0).as_deref()));
    let c = em.lx.calls.entry(va).or_default();
    if l.notes.get("noreturn") == Some("1") {
        c.noreturn = true;
    }
    let mut e = if th {
        if argv.is_empty() {
            unsup("thiscall without this");
        }
        if em.lx.lang_c {
            unsup("thiscall in a C unit");
        }
        c.this_sigs.insert(tys[1..].to_vec());
        format!("((C_{:08x}*)({}))->FUN_{:08x}({})", va, argv[0], va,
                tys[1..].iter().zip(&argv[1..]).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", "))
    } else {
        if l.notes.get("stdcall") == Some("1") {
            c.std = true;
        }
        c.sigs.insert(tys.clone());
        let args = tys.iter().zip(&argv).map(|(t, a)| format!("({})({})", t, a)).collect::<Vec<_>>().join(", ");
        if Some(va) == self_va && argv.len() != nparams {
            format!("(({} (__cdecl*)({}))&FUN_{:08x})({})", d0ty.unwrap_or("void"), tys.join(", "), va, args)
        } else {
            format!("FUN_{:08x}({})", va, args)
        }
    };
    let sts: BTreeSet<&String> = tys.iter().filter(|t| t.starts_with("il2c_bv") || t.starts_with("FUN_")).collect();
    for st in sts {
        e = e.replace(&format!("({})(*({}*)(", st, st), &format!("(*({}*)(", st));
    }
    let sts: BTreeSet<&String> = tys.iter().filter(|t| t.starts_with("il2c_bi_")).collect();
    for st in sts {
        e = e.replace(&format!("({})({}(", st, st), &format!("({}(", st));
    }
    if let Some(d0) = d.first() {
        let rt = ct(em.ty(d0).as_deref());
        let c = em.lx.calls.get_mut(&va).unwrap();
        c.ret = true;
        if rt == "float" || rt == "double" {
            c.fret = Some(rt.to_string());
        }
        let lv = em.lvalue(d0);
        return format!("{} = ({}){};", lv, rt, e);
    }
    e + ";"
}
