//! ncolsim.py's IL model of NColor's inputs, part 2 (il_model_state, docs/c2/ncolor.md 12): the ties and preference
//! windows, the preference sources, the useable and anti-preference sets, the lists and the order, liveness,
//! availability, lifetime indices, NColSubsumption and the folds; the commands ilmodel* / ilfull* (cmd_ilmodel,
//! cmd_ilfull) and the simulate hooks they need (Hooks: prio_of, lists, prefs_of, foldsim).
//! A faithful port: the same outputs (tests/ncolsim_ilmodel_rs_diff.py diffs them), the same bugs.

use crate::data::{Cand, Rec, RecX, Rg, State};
use crate::il::{self, Inputs, Key, Mem, MRef, Pos, Tup, INF};
use crate::ilcmd::{il_state, ilcand, opts_of};
use crate::model::{self, alias, num, regname, Avail, FULL, XMASTER, XMM};
use crate::py::{self, P};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

fn ok<T>(r: il::R<T>) -> T {
    r.unwrap_or_else(|_| crate::die("IndexError: list index out of range"))
}

/// by[n]: the tuple numbered n (il_parse numbers every tuple: index n - 1)
fn by(tups: &[Tup], n: i64) -> &Tup {
    if n >= 1 && (n as usize) <= tups.len() { &tups[n as usize - 1] } else { crate::die(&format!("KeyError: {}", n)) }
}

/// `r in t["srcr"]` / `t["dstr"]` for a lifetime key (a name is never a root)
fn kin(v: &[Option<i64>], r: &Key) -> bool {
    match r {
        Key::Int(i) => v.contains(&Some(*i)),
        Key::Str(_) => false,
    }
}

fn sorted_set(v: impl Iterator<Item = i64>) -> Vec<i64> {
    v.collect::<BTreeSet<i64>>().into_iter().collect()
}

/// _regnames(): register name -> number
fn regnums() -> &'static HashMap<String, i64> {
    static R: OnceLock<HashMap<String, i64>> = OnceLock::new();
    R.get_or_init(|| {
        let root = c2core::repo_root().unwrap_or_else(|| crate::die("ncolsim: cannot find the repository (tools/c2builds); set C2_ROOT"));
        let p = root.join("tools").join("c2builds").join("17.00.61030-x64.json");
        let t = c2core::read_json(&p.to_string_lossy());
        let m = t.get("regnames").and_then(|v| v.as_object()).unwrap_or_else(|| crate::die("ncolsim: no regnames in the 17.00 table"));
        m.iter().filter_map(|(r, n)| Some((n.as_str()?.to_string(), r.parse::<i64>().ok()?))).collect()
    })
}

fn upper_half(n: i64) -> bool {
    (128..144).contains(&n) || (196..244).contains(&n)
}

fn phys_upper(ph: &str) -> bool {
    regnums().get(ph).map(|n| upper_half(*n)).unwrap_or(false)
}

/// the second word of a tuple's dump line (its address)
fn addr_of(t: &Tup) -> &str {
    il::words(&t.text).get(1).copied().unwrap_or_else(|| crate::die("IndexError: list index out of range"))
}

// ------------------------------------------------------------------------------------------- lifetimes as dicts

/// A lifetime of il_inputs / il_subsume as the model edits it (ranges as Python tuples once rebuilt: `tup`)
#[derive(Clone, Debug, Default)]
pub struct L {
    pub apps: Vec<i64>,
    pub ranges: Vec<Rg>,
    pub tup: bool,
    pub defs: Vec<i64>,
    pub uses: Vec<i64>,
}

pub type Lives = IndexMap<Key, L>;

fn lives_of(x: &Inputs) -> Lives {
    x.cands.iter().map(|(k, y)| (k.clone(), L { apps: y.apps.clone(), ranges: y.ranges.clone(), ..Default::default() })).collect()
}

/// il_apply_folds' x': the lifetimes and the addresses lea folds left in operands
#[derive(Clone, Debug, Default)]
pub struct XF {
    pub cands: Lives,
    pub addr: Addr,
}

pub type Addr = IndexMap<(i64, usize), Vec<(i64, Mem)>>;

/// a fold of il_proc_folds: (T, def tuple, use tuples, source roots, an lea?)
#[derive(Clone, Debug)]
pub struct Fold {
    pub t: i64,
    pub d: i64,
    pub uses: Vec<i64>,
    pub srcs: Vec<i64>,
    pub lea: bool,
}

// --------------------------------------------------------------------------------------------- small pieces

const COPY_OPS: [&str; 7] = ["mov", "movaps", "movapd", "movdqa", "movdqu", "movsdx", "movss"];
const PREF_WINDOW: i64 = 15;
const CALL_CLOBBER: [&str; 7] = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
const R12_R15: [&str; 4] = ["r12", "r13", "r14", "r15"];

fn is_copy(t: &Tup) -> bool {
    t.kind == "I" && COPY_OPS.contains(&t.op.as_str()) && t.dst.len() == 1 && t.src.len() == 1
        && t.dstk.first() == Some(&Some(1)) && t.srck.first() == Some(&Some(1))
}

/// _copy_op: NColMdIsCopyInstr by opcode only
fn copy_op(t: &Tup) -> bool {
    if t.kind != "I" || !(COPY_OPS.contains(&t.op.as_str())
        || matches!(t.op.as_str(), "vmovapd" | "vmovaps" | "vmovdqa" | "vmovdqu" | "vmovsd" | "vmovss")) {
        return false;
    }
    if matches!(t.op.as_str(), "movsdx" | "movss" | "vmovsd" | "vmovss") {
        let w = t.words();
        return w.len() > 4 && (w[4] & 0x1f000) == 0x5000;
    }
    true
}

fn master_num(reg: &str) -> i64 {
    if let Some(k) = reg.strip_prefix("xmm") {
        XMASTER + k.parse::<i64>().unwrap_or_else(|_| crate::die("ValueError: int()"))
    } else {
        num(reg).unwrap_or_else(|| crate::die(&format!("KeyError: '{}'", reg)))
    }
}

/// _leaf_reg's result: ('phys', master) / ('cand', root or name)
#[derive(Clone, Debug, PartialEq)]
pub enum LR {
    Phys(&'static str),
    Cand(Key),
}

impl LR {
    /// q[1] == r
    fn is(&self, r: &Key) -> bool {
        match self {
            LR::Cand(k) => k == r,
            LR::Phys(m) => matches!(r, Key::Str(s) if s == m),
        }
    }
}

fn leaf_reg(t: &Tup, side: char, i: usize) -> Option<LR> {
    let (ops, ks, rs) = if side == 'd' { (&t.dst, &t.dstk, &t.dstr) } else { (&t.src, &t.srck, &t.srcr) };
    if i >= ops.len() || i >= ks.len() || ks[i] != Some(1) {
        return None;
    }
    let (c, ph) = il::regleaf(&ops[i]);
    if let Some(ph) = ph {
        return match alias(&ph) {
            Some(g) if !ph.starts_with("cc") => Some(LR::Phys(g)),
            _ => None,
        };
    }
    Some(LR::Cand(match rs.get(i).cloned().flatten() {
        Some(r) if r != 0 => Key::Int(r),
        _ => Key::Str(c.unwrap_or_default()),
    }))
}

/// il_types: {root SYM: its type word}
fn il_types(tups: &[Tup]) -> HashMap<i64, i64> {
    let mut out = HashMap::new();
    for t in tups {
        for s in t.ls().iter().flatten() {
            if s.len() > 1 && (s.len() <= 4 || s[4] == 0 || s[4] == s[0]) {
                out.entry(s[0]).or_insert(s[1]);
            }
        }
    }
    out
}

fn type_is_int(ty: i64) -> bool {
    (1i64 << ((ty >> 12) & 0x1f)) & 0x1e != 0
}

fn il_const_defs(tups: &[Tup]) -> HashMap<i64, bool> {
    let mut defs: IndexMap<i64, Vec<&Tup>> = IndexMap::new();
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        for (k, r) in t.dstk.iter().zip(t.dstr.iter()) {
            if let (Some(1), Some(r)) = (k, r) {
                if *r != 0 {
                    defs.entry(*r).or_default().push(t);
                }
            }
        }
    }
    defs.into_iter().map(|(r, ts)| (r, ts.len() == 1 && !ts[0].srck.is_empty()
        && ts[0].srck.iter().all(|k| matches!(k, Some(3) | Some(4) | Some(7))))).collect()
}

/// traced_lists: the lists inferred from the traced order
fn traced_lists(cs: &[Cand], st: &State) -> HashMap<String, i64> {
    let mut out = HashMap::new();
    let (mut cur, mut prev) = (-1i64, None::<(i64, i64)>);
    let bo = |t: Option<i64>| t.and_then(|t| model::blockof(st, t));
    for (i, c) in cs.iter().enumerate() {
        let p = match c.prio {
            Some(p) if p & 0x8000_0000 != 0 => p - (1i64 << 32),
            Some(p) => p,
            None => 0,
        };
        let loc = c.ranges.is_empty() || bo(c.first) == bo(c.last);
        let xmm = model::klass(c) == "xmm";
        let allowed: Vec<i64> = (if xmm { vec![0, 1] } else { vec![2, 3, 4, 5] }).into_iter().filter(|l| (l % 2 == 0) == loc).collect();
        let idx = c.index.unwrap_or(0);
        let brk = matches!(prev, Some((pp, pi)) if p > pp || (p == pp && idx < pi));
        let nxt = cs.get(i + 1);
        let l = if !loc && !xmm && cur < 2 && nxt.map(|n| model::klass(n) == "int" && bo(n.first) == bo(n.last)).unwrap_or(false) {
            2
        } else {
            allowed.iter().cloned().find(|&a| a > cur || (a == cur && !brk)).unwrap_or(if cur >= 0 { cur } else { allowed[0] })
        };
        out.insert(c.name.clone(), l);
        cur = l;
        prev = Some((p, idx));
    }
    out
}

/// il_lists(g, tups) (x: il_inputs(g))
fn il_lists(cs: &[Cand], st: &State, tups: &[Tup], x: &Inputs) -> HashMap<String, i64> {
    let (ty, cd) = (il_types(tups), il_const_defs(tups));
    let mut out = traced_lists(cs, st);
    for c in cs {
        let Some(s) = c.sym else { continue };
        let Some(&t) = ty.get(&s) else { continue };
        let Some(y) = ilcand(x, c) else { continue };
        if y.ranges.is_empty() {
            continue;
        }
        let loc = x.blk[y.first.unwrap() as usize] == x.blk[y.last.unwrap() as usize];
        let l = if !type_is_int(t) { if loc { 0 } else { 1 } } else { (if loc { 2 } else { 3 }) + if cd.get(&s) == Some(&true) { 2 } else { 0 } };
        out.insert(c.name.clone(), l);
    }
    out
}

// ------------------------------------------------------------------------------------------------- the ties

type Ties = IndexMap<Key, (&'static str, Option<Rg>)>;

fn il_tied(tups: &[Tup], x: &Inputs) -> Ties {
    let mut out: Ties = IndexMap::new();
    for t in tups {
        if !is_copy(t) {
            continue;
        }
        let (Some(d), Some(sr)) = (leaf_reg(t, 'd', 0), leaf_reg(t, 's', 0)) else { continue };
        for (me, other, frm) in [(&d, &sr, true), (&sr, &d, false)] {
            let (LR::Cand(k), LR::Phys(m)) = (me, other) else { continue };
            if out.contains_key(k) {
                continue;
            }
            let Some(y) = x.get(k) else { continue };
            let n = t.n;
            for &(lo, hi) in &y.ranges {
                if frm && lo == n {
                    out.insert(k.clone(), (m, Some((n, hi.min(n + PREF_WINDOW)))));
                    break;
                }
                if !frm && hi == n {
                    out.insert(k.clone(), (m, Some((lo.max(n - PREF_WINDOW), n))));
                    break;
                }
            }
        }
    }
    out
}

fn il_premap(pre: &[Tup], post: &[Tup]) -> HashMap<i64, i64> {
    let mut out = HashMap::new();
    for (a, b) in pre.iter().zip(post.iter()) {
        if a.kind != "I" || b.kind != "I" || (b.op == "op577" && b.dst.is_empty() && b.src.is_empty()) {
            continue;
        }
        for (ra, rb) in a.dstr.iter().zip(b.dstr.iter()).chain(a.srcr.iter().zip(b.srcr.iter())) {
            if let (Some(ra), Some(rb)) = (ra, rb) {
                if *ra != 0 && *rb != 0 {
                    out.entry(*ra).or_insert(*rb);
                }
            }
        }
    }
    out
}

fn il_tied_pre(pre: &[Tup], xpre: &Inputs, xpost: &Inputs, premap: &HashMap<i64, i64>, read: bool, folded: &[Key]) -> Ties {
    let mut tie: IndexMap<Key, (&'static str, i64)> = IndexMap::new();
    let ends = |k: &Key, n: i64| xpre.get(k).map(|y| y.ranges.iter().any(|r| r.1 == n)).unwrap_or(false);
    for t in pre {
        if read && copy_op(t) && !t.dst.is_empty() {
            if let Some(LR::Phys(m)) = leaf_reg(t, 'd', 0) {
                for i in 0..t.src.len() {
                    if let Some(LR::Cand(k)) = leaf_reg(t, 's', i) {
                        if ends(&k, t.n) {
                            tie.entry(k).or_insert((m, t.n));
                        }
                    }
                }
            }
        }
        if !is_copy(t) {
            continue;
        }
        let (Some(d), Some(sr)) = (leaf_reg(t, 'd', 0), leaf_reg(t, 's', 0)) else { continue };
        let n = t.n;
        match (d, sr) {
            (LR::Cand(k), LR::Phys(m)) => {
                tie.entry(k).or_insert((m, n));
            }
            (LR::Phys(m), LR::Cand(k)) => {
                if ends(&k, n) {
                    tie.entry(k).or_insert((m, n));
                }
            }
            _ => {}
        }
    }
    for r in folded {
        tie.shift_remove(r);
    }
    let pm = |r: &Key| -> Option<Key> { match r { Key::Int(i) => premap.get(i).map(|v| Key::Int(*v)), _ => None } };
    let mut items: Vec<(Key, (&'static str, i64))> = tie.into_iter().collect();
    items.sort_by_key(|(r, v)| (pm(r).as_ref() != Some(r), v.1));
    let mut post: IndexMap<Key, (&'static str, i64)> = IndexMap::new();
    for (r, v) in items {
        let q = pm(&r).unwrap_or(r);
        post.entry(q).or_insert(v);
    }
    let mut out: Ties = IndexMap::new();
    for (q, (reg, n)) in post {
        let Some(y) = xpost.get(&q) else { continue };
        let mut w = None;
        for &(lo, hi) in &y.ranges {
            if lo == n {
                w = Some((n, hi.min(n + PREF_WINDOW)));
                break;
            }
            if hi == n {
                w = Some((if !(n > PREF_WINDOW && lo <= n - PREF_WINDOW) { lo } else { n - PREF_WINDOW }, n));
                break;
            }
        }
        out.insert(q, (reg, w));
    }
    out
}

// --------------------------------------------------------------------------------------- the preference lists

/// A preference source: (tuple, partner, the partner's type / number as read (None: the fitted rule's 2-tuple),
/// put at the head)
#[derive(Clone, Debug)]
pub struct PE {
    n: i64,
    q: LR,
    ty: Option<Option<i64>>,
    head: bool,
}

pub type PrefSrc = IndexMap<Key, Vec<PE>>;

fn il_pref_sources(tups: &[Tup], x: &Lives, read: bool, folded_uses: bool) -> PrefSrc {
    if read { il_pref_sources_read(tups, x, folded_uses) } else { il_pref_sources_fit(tups, x) }
}

fn il_pref_sources_read(tups: &[Tup], x: &Lives, folded_uses: bool) -> PrefSrc {
    let ty = il_types(tups);
    let regs = regnums();
    let leaf = |t: &Tup, side: char, i: usize| -> Option<(LR, Option<i64>)> {
        let q = leaf_reg(t, side, i)?;
        Some(match q {
            LR::Phys(m) => {
                let ops = if side == 'd' { &t.dst } else { &t.src };
                let ph = il::regleaf(&ops[i]).1;
                (LR::Phys(m), ph.and_then(|p| regs.get(&p).copied()))
            }
            LR::Cand(k) => {
                let tt = match &k { Key::Int(v) => ty.get(v).copied(), _ => None };
                (LR::Cand(k), tt)
            }
        })
    };
    let memsrc = |t: &Tup| t.srcw.first().map(|w| w.len() > 2 && (w[2] == 0x4fe || w[2] == 0x501)).unwrap_or(false);
    let mut out = PrefSrc::new();
    for (r, y) in x {
        let mut lst: Vec<PE> = vec![];
        let uses: Vec<i64> = y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).srcr, r) || (folded_uses && !kin(&by(tups, n).dstr, r))).collect();
        let defs = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).dstr, r)));
        if let Some(&n) = uses.iter().max() {
            let t = by(tups, n);
            if (copy_op(t) || (t.kind == "I" && t.op == "lea" && memsrc(t))) && !t.dst.is_empty() {
                if let Some((q, tt)) = leaf(t, 'd', 0) {
                    if !q.is(r) {
                        lst.push(PE { n, q, ty: Some(tt), head: false });
                    }
                }
            }
        }
        for n in defs {
            let t = by(tups, n);
            if copy_op(t) {
                if let Some((q, tt)) = if !t.src.is_empty() { leaf(t, 's', 0) } else { None } {
                    if !q.is(r) {
                        lst.push(PE { n, q, ty: Some(tt), head: true });
                    }
                }
            } else if t.kind == "I" && t.op == "lea" && memsrc(t) {
                if let Some((q, tt)) = if t.src.len() > 1 { leaf(t, 's', 1) } else { None } {
                    if !q.is(r) {
                        lst.push(PE { n, q, ty: Some(tt), head: false });
                    }
                }
            }
        }
        if !lst.is_empty() {
            out.insert(r.clone(), lst);
        }
    }
    out
}

fn il_pref_sources_fit(tups: &[Tup], x: &Lives) -> PrefSrc {
    let mut out = PrefSrc::new();
    for (r, y) in x {
        let mut lst: Vec<PE> = vec![];
        let uses = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).srcr, r)));
        let defs = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).dstr, r)));
        if let Some(&u) = uses.last() {
            let t = by(tups, u);
            let direct = matches!((t.srcr.first(), r), (Some(Some(a)), Key::Int(b)) if a == b) && t.srck.first() == Some(&Some(1));
            if t.kind == "I" && t.op == "mov" && t.dst.len() == 1 && t.dstk.first() == Some(&Some(1)) && direct {
                if let Some(q) = leaf_reg(t, 'd', 0) {
                    if !q.is(r) {
                        lst.push(PE { n: u, q, ty: None, head: false });
                    }
                }
            }
        }
        for n in defs {
            let t = by(tups, n);
            if !matches!((t.dstr.first(), r), (Some(Some(a)), Key::Int(b)) if a == b) {
                continue;
            }
            if is_copy(t) {
                if let Some(q) = leaf_reg(t, 's', 0) {
                    lst.insert(0, PE { n, q, ty: None, head: false });
                }
            }
        }
        if !lst.is_empty() {
            out.insert(r.clone(), lst);
        }
    }
    out
}

fn bank(cl: i64, sz: i64) -> Option<i64> {
    Some(match (cl, sz) {
        (5, 8) => 320,
        (5, 4) => 336,
        (0xc, 0x10) => 144,
        (0xc, 8) => 240,
        (0xc, 4) => 288,
        (0xc, 0x20) => 112,
        (0xd, 0x10) => 160,
        (0xe, 0x10) => 176,
        (0xe, 8) => 272,
        _ => return None,
    })
}

fn width_base(sz: i64) -> Option<i64> {
    match sz {
        8 => Some(1),
        4 => Some(17),
        2 => Some(33),
        1 => Some(49),
        _ => None,
    }
}

fn reg_number(master: Option<&str>, ty: Option<i64>) -> Option<i64> {
    let (m, ty) = (master.filter(|m| !m.is_empty())?, ty?);
    let (cl, sz) = ((ty >> 12) & 0x1f, ty & 0xfff);
    if let Some(k) = m.strip_prefix("xmm") {
        return bank(cl, sz).map(|b| b + k.parse::<i64>().unwrap_or_else(|_| crate::die("ValueError: int()")));
    }
    let b = width_base(sz)?;
    FULL.iter().position(|x| *x == m).map(|i| b + i as i64)
}

fn useable_nums(c: &Cand) -> Option<HashSet<i64>> {
    let u = c.useable0.as_ref()?;
    if u.len() < 3 {
        return None;
    }
    let m = ((u[2] as i128) << 32) | u[1] as i128;
    Some((0..64).filter(|i| m >> i & 1 != 0).map(|i| u[0] + i).collect())
}

/// a partner's register as given so far: one register, or [(first, last, register)] (prefs_by_region)
#[derive(Clone, Debug)]
pub enum Given {
    One(Option<&'static str>),
    Regions(Vec<(i64, i64, Option<&'static str>)>),
}

/// {sym: name} of il_prefs_of (the last candidate of a SYM wins)
pub fn names_of(cs: &[Cand]) -> HashMap<Option<i64>, String> {
    cs.iter().map(|c| (c.sym, c.name.clone())).collect()
}

/// il_prefs_of(f, src)(c, got)
pub fn prefs_of(c: &Cand, names: &HashMap<Option<i64>, String>, src: &PrefSrc, got: &dyn Fn(&str) -> Option<Given>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = vec![];
    let u = model::useable(c);
    let un = useable_nums(c);
    let Some(es) = c.sym.and_then(|s| src.get(&Key::Int(s))) else { return out };
    for e in es {
        let phys = matches!(e.q, LR::Phys(_));
        let r: Option<&'static str> = match &e.q {
            LR::Phys(m) => Some(m),
            LR::Cand(v) => {
                let nm = match v { Key::Int(i) => names.get(&Some(*i)), _ => None };
                match nm.and_then(|n| got(n)) {
                    None => None,
                    Some(Given::One(r)) => r,
                    Some(Given::Regions(rs)) => rs.iter().find(|(lo, hi, _)| *lo <= e.n && e.n <= *hi).and_then(|x| x.2),
                }
            }
        };
        if let (Some(ty), Some(un)) = (e.ty, un.as_ref()) {
            let n = if phys { ty } else { reg_number(r, ty) };
            if let Some(n) = n {
                if !un.contains(&n) {
                    continue;
                }
            }
        }
        if let Some(r) = r.filter(|r| !r.is_empty()) {
            if !out.contains(&r) && u.as_ref().map(|u| u.contains(r)).unwrap_or(true) {
                if e.head {
                    out.insert(0, r);
                } else {
                    out.push(r);
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------------------------------- useable, anti-preference

fn il_useable(ty: Option<i64>, frame_rbp: bool, drop: &[&str]) -> Option<Vec<i64>> {
    let ty = ty?;
    if (1i64 << ((ty >> 12) & 0x1f)) & 0x5e == 0 {
        return None;
    }
    let base = width_base(ty & 0xfff)?;
    let mut bits: u128 = 0;
    for (i, r) in FULL.iter().enumerate() {
        if *r == "rsp" || (frame_rbp && *r == "rbp") || drop.contains(r) {
            continue;
        }
        bits |= 1u128 << (base + i as i64);
    }
    Some(vec![0, (bits & 0xffff_ffff) as i64, ((bits >> 32) & 0xffff_ffff) as i64, 0])
}

fn lstrip_digit(s: &str) -> bool {
    let t = s.trim_start_matches('-');
    !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
}

fn il_anti(tups: &[Tup]) -> HashMap<String, i64> {
    let mem = |txt: &str| -> Option<(String, bool, String)> {
        if !txt.starts_with('[') || !txt.contains(']') {
            return None;
        }
        let parts: Vec<&str> = txt[1..txt.find(']').unwrap()].split('+').collect();
        let base = match parts[0].rfind(':') { Some(k) => &parts[0][..k], None => parts[0] }.to_string();
        let idx = parts[1..].iter().any(|q| q.contains('*'));
        let disp = if parts.len() > 1 && lstrip_digit(parts[parts.len() - 1]) { parts[parts.len() - 1] } else { "0" };
        Some((base, idx, disp.to_string()))
    };
    let mut out: IndexMap<String, i64> = IndexMap::new();
    for t in tups {
        if t.kind != "I" || !(t.op == "mov" || t.op == "lea") {
            continue;
        }
        let mut ms = vec![];
        if t.op == "mov" {
            if let Some(m) = t.dst.first().and_then(|d| mem(d)) {
                ms.push(m);
            } else if let Some(m) = t.src.first().and_then(|d| mem(d)) {
                ms.push(m);
            }
        } else if let Some(m) = t.src.first().and_then(|d| mem(d)) {
            ms.push(m);
        }
        for (base, idx, disp) in ms {
            if base.is_empty() || il::regnames().contains(&base) || lstrip_digit(&base) {
                continue;
            }
            let e = out.entry(base).or_insert(0);
            *e |= (if !idx { 1 } else { 0 }) | (if disp == "0" { 2 } else { 0 });
        }
    }
    out.into_iter().filter(|(_, m)| *m != 0).map(|(r, m)| (r, m - 1)).collect()
}

fn il_anti_read(tups: &[Tup], apps: &IndexMap<Key, HashSet<i64>>, addr: Option<&Addr>, when: Option<&HashMap<Option<i64>, i64>>)
                -> HashMap<Key, i64> {
    let mut out: IndexMap<Key, i64> = IndexMap::new();
    let mut byn: HashMap<i64, Vec<Key>> = HashMap::new();
    for (r, ns) in apps {
        for n in ns {
            let v = byn.entry(*n).or_default();
            if !v.contains(r) {
                v.push(r.clone());
            }
        }
    }
    let empty: Vec<(i64, Mem)> = vec![];
    for t in tups {
        if t.kind != "I" || !(t.op == "mov" || t.op == "lea") {
            continue;
        }
        let nd = t.dst.len();
        let ks: Vec<Option<i64>> = t.dstk.iter().chain(t.srck.iter()).cloned().collect();
        let ls = t.ls();
        let la = &t.leafaddr;
        let roots: Vec<Option<i64>> = t.dstr.iter().chain(t.srcr.iter()).cloned().collect();
        let mut first: IndexMap<i64, usize> = IndexMap::new();
        for j in nd..ks.len() {
            if matches!(ks[j], Some(1) | Some(2)) && j < roots.len() {
                if let Some(r) = roots[j].filter(|r| *r != 0) {
                    first.entry(r).or_insert(j);
                }
            }
        }
        let lea = t.op == "lea";
        let j0 = if lea { nd } else if nd > 0 && matches!(ks[0], Some(5) | Some(6)) { 0 } else { nd };
        let hist = addr.and_then(|a| a.get(&(t.n, j0))).unwrap_or(&empty);
        let eff = |r: &Key| -> Option<&Mem> {
            let lim = match (when, r) {
                (Some(w), Key::Int(v)) => *w.get(&Some(*v)).unwrap_or(&-1),
                _ => -1,
            };
            hist.iter().rev().find(|(k, _)| when.is_none() || *k < lim).map(|x| &x.1)
        };
        let is_r = |m: &Option<MRef>, r: &Key| matches!((m, r), (Some(MRef::Root(a)), Key::Int(b)) if a == b);
        if !hist.is_empty() {
            for r in byn.get(&t.n).cloned().unwrap_or_default() {
                if let Some(ov) = eff(&r) {
                    if is_r(&ov.base, &r) || (lea && ov.base.is_none() && is_r(&ov.index, &r) && ov.scale == 1) {
                        let (b0, b1) = (ov.index.is_none() && is_r(&ov.base, &r), ov.disp == 0);
                        *out.entry(r.clone()).or_insert(0) |= (b0 as i64) | ((b1 as i64) << 1);
                    }
                }
            }
        }
        for (&r, &j) in &first {
            if !apps.get(&Key::Int(r)).map(|s| s.contains(&t.n)).unwrap_or(false) {
                continue;
            }
            if let Some(Some(x)) = ls.get(j) {
                if x.len() > 4 && x[4] != 0 && x[4] != x[0] {
                    continue;
                }
            }
            let me = la.get(j).copied();
            let hit = |v: Pos| match v {
                Pos::Zero => false,
                Pos::At(k) => k == j as i64,
                Pos::Raw(a) => me == Some(a),
            };
            if !hist.is_empty() && eff(&Key::Int(r)).is_some() {
                continue;
            }
            let mut bits = None;
            if lea {
                if nd < ks.len() && ks[nd] == Some(5) {
                    let m = ok(il::mem_fields(t, nd));
                    if let Some(m) = m {
                        if hit(m.0) {
                            bits = Some((m.1 == Pos::Zero, !m.2));
                        } else if m.0 == Pos::Zero && hit(m.1) && m.3 == 1 {
                            bits = Some((false, !m.2));
                        }
                    }
                }
            } else {
                let m = if nd > 0 && matches!(ks[0], Some(5) | Some(6)) { ok(il::mem_fields(t, 0)) } else { None };
                if m.map(|m| hit(m.0)).unwrap_or(false) {
                    let m = m.unwrap();
                    bits = Some((m.1 == Pos::Zero, !m.2));
                } else if nd < ks.len() && matches!(ks[nd], Some(5) | Some(6)) {
                    if let Some(m) = ok(il::mem_fields(t, nd)) {
                        if hit(m.0) {
                            bits = Some((m.1 == Pos::Zero, !m.2));
                        }
                    }
                }
            }
            if let Some((a, b)) = bits {
                *out.entry(Key::Int(r)).or_insert(0) |= (a as i64) | ((b as i64) << 1);
            }
        }
    }
    out.into_iter().filter(|(_, v)| *v != 0).map(|(r, v)| (r, v - 1)).collect()
}

// --------------------------------------------------------------------------------------- index, live, avail

fn il_index(tups: &[Tup]) -> IndexMap<Key, i64> {
    let mut cand: IndexMap<Key, i64> = IndexMap::new();
    let mut seen: HashSet<Key> = HashSet::new();
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        for (ops, ks, rs) in [(&t.dst, &t.dstk, &t.dstr), (&t.src, &t.srck, &t.srcr)] {
            for (i, (k, x)) in ks.iter().zip(ops.iter()).enumerate() {
                if *k != Some(1) {
                    continue;
                }
                let (c, ph) = il::regleaf(x);
                let r = match rs.get(i).cloned().flatten() {
                    Some(v) if v != 0 => Key::Int(v),
                    _ => Key::Str(c.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| x.clone())),
                };
                if seen.contains(&r) {
                    continue;
                }
                if c.is_some() {
                    seen.insert(r.clone());
                    let n = cand.len() as i64 + 1;
                    cand.insert(r, n);
                } else if ph.is_some() && x.contains('=') {
                    seen.insert(r);
                }
            }
        }
    }
    cand
}

type LK = (char, Key);

fn live_leaves(t: &Tup, side: char) -> Vec<(char, Key, Option<i64>)> {
    let (ops, ks, rs) = if side == 'd' { (&t.dst, &t.dstk, &t.dstr) } else { (&t.src, &t.srck, &t.srcr) };
    let ls = t.ls();
    let nd = t.dst.len();
    let mut out = vec![];
    for (i, (k, x)) in ks.iter().zip(ops.iter()).enumerate() {
        if *k != Some(1) {
            continue;
        }
        let (c, ph) = il::regleaf(x);
        let j = if side == 'd' { i } else { nd + i };
        let sym = ls.get(j).and_then(|v| v.as_ref()).filter(|v| !v.is_empty()).map(|v| v[0]);
        let root = match rs.get(i).cloned().flatten() {
            Some(v) if v != 0 => Key::Int(v),
            _ => Key::Str(c.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| x.clone())),
        };
        if c.is_some() {
            out.push(('c', root, sym));
        } else if let Some(ph) = ph {
            if x.contains('=') && !ph.starts_with("cc") {
                out.push(('t', root, sym));
            }
        }
    }
    out
}

fn sym_is(sym: Option<i64>, r: &Key) -> bool {
    matches!((sym, r), (Some(a), Key::Int(b)) if a == *b)
}

fn il_live(tups: &[Tup], swcase: bool) -> Vec<i64> {
    let blocks = ok(il::il_blocks(tups, swcase));
    let nb = blocks.len();
    let mut blk: HashMap<i64, usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        for &k in &b.tups {
            blk.insert(tups[k].n, i);
        }
    }
    let bk = |n: i64| *blk.get(&n).unwrap_or_else(|| crate::die(&format!("KeyError: {}", n)));
    let mut first: HashMap<LK, i64> = HashMap::new();
    let mut last: HashMap<LK, i64> = HashMap::new();
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        for sd in ['d', 's'] {
            for (k, r, _s) in live_leaves(t, sd) {
                first.entry((k, r.clone())).or_insert(t.n);
                last.insert((k, r), t.n);
            }
        }
    }
    let glob: HashSet<LK> = first.iter().filter(|(k, f)| bk(**f) != bk(last[*k])).map(|(k, _)| k.clone()).collect();
    let mut gen: Vec<HashSet<LK>> = vec![HashSet::new(); nb];
    let mut dfs: Vec<HashSet<LK>> = vec![HashSet::new(); nb];
    let mut app: Vec<HashSet<LK>> = vec![HashSet::new(); nb];
    for (i, b) in blocks.iter().enumerate() {
        for &ti in b.tups.iter().rev() {
            let t = &tups[ti];
            if t.kind != "I" {
                continue;
            }
            for (k, r, _s) in live_leaves(t, 'd') {
                let key = (k, r);
                if glob.contains(&key) {
                    dfs[i].insert(key.clone());
                    app[i].insert(key.clone());
                    gen[i].remove(&key);
                }
            }
            for (k, r, _s) in live_leaves(t, 's') {
                let key = (k, r);
                if glob.contains(&key) {
                    app[i].insert(key.clone());
                    gen[i].insert(key);
                }
            }
        }
    }
    let mut lin: Vec<HashSet<LK>> = gen.clone();
    let mut lout: Vec<HashSet<LK>> = vec![HashSet::new(); nb];
    let mut ch = true;
    while ch {
        ch = false;
        for i in (0..nb).rev() {
            let mut o: HashSet<LK> = HashSet::new();
            for &x in &blocks[i].succ {
                o.extend(lin[x].iter().cloned());
            }
            if o != lout[i] {
                let mut li = gen[i].clone();
                li.extend(o.difference(&dfs[i]).cloned());
                lout[i] = o;
                lin[i] = li;
                ch = true;
            }
        }
    }
    let mut preds: Vec<Vec<usize>> = vec![vec![]; nb];
    for (i, b) in blocks.iter().enumerate() {
        for &x in &b.succ {
            preds[x].push(i);
        }
    }
    let mut r0: Vec<HashSet<LK>> = vec![HashSet::new(); nb];
    let mut r4: Vec<HashSet<LK>> = (0..nb).map(|i| app[i].intersection(&lout[i]).cloned().collect()).collect();
    ch = true;
    while ch {
        ch = false;
        for i in 0..nb {
            let mut u: HashSet<LK> = HashSet::new();
            for &p in &preds[i] {
                u.extend(r4[p].iter().cloned());
            }
            let tmp: HashSet<LK> = u.intersection(&lin[i]).cloned().collect();
            if tmp != r0[i] {
                let mut a = app[i].clone();
                a.extend(tmp.difference(&dfs[i]).cloned());
                r4[i] = lout[i].intersection(&a).cloned().collect();
                r0[i] = tmp;
                ch = true;
            }
        }
    }
    let mut live = vec![0i64; nb];
    for (i, b) in blocks.iter().enumerate() {
        let mut l: HashSet<LK> = r4[i].clone();
        let mut cnt = l.len() as i64;
        let tl: Vec<&Tup> = b.tups.iter().map(|&k| &tups[k]).filter(|t| t.kind == "I").collect();
        for j in (0..tl.len()).rev() {
            let t = tl[j];
            let srcsyms: HashSet<Option<i64>> = live_leaves(t, 's').into_iter().map(|x| x.2).collect();
            for (k, r, sym) in live_leaves(t, 'd') {
                let key = (k, r.clone());
                l.insert(key.clone());
                if srcsyms.contains(&sym) {
                    continue;
                }
                if !sym_is(sym, &r) && (r0[i].contains(&key) || tl[..j].iter().any(|u| live_leaves(u, 'd').iter().any(|x| x.1 == r))) {
                    continue;
                }
                l.remove(&key);
            }
            for (k, r, _s) in live_leaves(t, 's') {
                if l.insert((k, r)) {
                    cnt += 1;
                }
            }
        }
        live[i] = if i > 0 { cnt } else { 0 };
    }
    live
}

type RegSets = HashMap<String, HashSet<&'static str>>;

fn il_regsets(rx: &RecX) -> Option<RegSets> {
    let rs = rx.regsets.as_ref()?;
    let mut out: RegSets = HashMap::new();
    for (tup, regs) in rs {
        let e = out.entry(tup.clone()).or_default();
        for &n in regs {
            if upper_half(n) {
                continue;
            }
            if let Some(m) = regname(n) {
                if m != "rsp" && num(m).is_some() {
                    e.insert(m);
                }
            }
        }
    }
    Some(out)
}

fn il_avail(tups: &[Tup], ntup: i64, regs: &[&'static str], regsets: Option<&RegSets>) -> IndexMap<i64, Vec<Rg>> {
    let mut nodes: HashMap<&'static str, Vec<(Option<i64>, i64)>> = regs.iter().map(|r| (*r, vec![])).collect();
    let mut head: HashMap<&'static str, (Option<i64>, i64)> = regs.iter().map(|r| (*r, (None, ntup))).collect();
    let mut live_t: HashMap<Option<i64>, &'static str> = HashMap::new();
    let mut busy: HashSet<&'static str> = HashSet::new();
    let rset: HashSet<&'static str> = regs.iter().cloned().collect();
    let tl: Vec<&Tup> = tups.iter().filter(|t| t.kind == "I").collect();
    for tt in tl.iter().rev() {
        let t = tt.n;
        let mut a: HashSet<&'static str> = HashSet::new();
        let srcroots: HashSet<Option<i64>> = tt.srcr.iter().cloned().collect();
        if let Some(rs) = regsets {
            if let Some(s) = rs.get(addr_of(tt)) {
                a.extend(s.intersection(&rset).cloned());
            }
        } else if tt.op == "call" {
            a.extend(CALL_CLOBBER.iter().cloned());
        }
        for (i, (k, x)) in tt.dstk.iter().zip(tt.dst.iter()).enumerate() {
            if *k != Some(1) {
                continue;
            }
            let (_c, ph) = il::regleaf(x);
            let Some(ph) = ph else { continue };
            if ph.starts_with("cc") || phys_upper(&ph) {
                continue;
            }
            let Some(m) = alias(&ph).filter(|m| head.contains_key(m)) else { continue };
            let r = tt.dstr.get(i).cloned().flatten();
            if !x.contains('=') {
                a.insert(m);
            } else if !srcroots.contains(&r) {
                live_t.remove(&r);
                busy.remove(m);
                a.insert(m);
            }
        }
        for r in &a {
            if let Some(h) = head.get_mut(r) {
                if h.0.is_none() {
                    h.0 = Some(t + 1);
                }
            }
        }
        if !a.is_empty() {
            let rd: HashSet<Option<&'static str>> = tt.srck.iter().zip(tt.src.iter())
                .filter_map(|(k, x)| if *k == Some(1) { il::regleaf(x).1.filter(|p| !p.is_empty()) } else { None })
                .map(|p| alias(&p)).collect();
            for r in &a {
                if busy.contains(r) || rd.contains(&Some(*r)) || !head.contains_key(r) {
                    continue;
                }
                let h = head[r];
                nodes.get_mut(r).unwrap().push(h);
                head.insert(r, (None, t));
            }
        }
        for (i, (k, x)) in tt.srck.iter().zip(tt.src.iter()).enumerate() {
            if *k != Some(1) || !x.contains('=') {
                continue;
            }
            let (_c, ph) = il::regleaf(x);
            let Some(ph) = ph else { continue };
            let Some(m) = alias(&ph) else { continue };
            if ph.starts_with("cc") || phys_upper(&ph) || !head.contains_key(m) {
                continue;
            }
            let r = tt.srcr.get(i).cloned().flatten();
            if !live_t.contains_key(&r) {
                live_t.insert(r, m);
                let h = head.get_mut(m).unwrap();
                if h.0.is_none() {
                    h.0 = Some(t);
                }
                busy.insert(m);
            }
        }
    }
    let mut out = IndexMap::new();
    for r in regs {
        if *r == "rsp" {
            continue;
        }
        let mut v = vec![(0, 0)];
        let (b, e) = head[r];
        v.push((b.unwrap_or(0), e));
        for &(b, e) in nodes[r].iter().rev() {
            v.push((b.unwrap_or(0), e));
        }
        v.push((ntup, ntup));
        out.insert(num(r).unwrap(), v);
    }
    out
}

fn il_xavail(tups: &[Tup], ntup: i64, regsets: Option<&RegSets>) -> IndexMap<i64, Vec<Rg>> {
    let own;
    let rs = match regsets {
        Some(r) => r,
        None => {
            let nv = if il_uses_float(tups) { 6 } else { 16 };
            let mut m: RegSets = HashMap::new();
            for t in tups {
                if t.kind == "I" && t.op == "call" {
                    let s: HashSet<&'static str> = CALL_CLOBBER.iter().cloned().chain(XMM[..nv].iter().cloned()).collect();
                    m.insert(addr_of(t).to_string(), s);
                }
            }
            own = m;
            &own
        }
    };
    let av = il_avail(tups, ntup, &XMM, Some(rs));
    let mut out = IndexMap::new();
    for k in 0..16 {
        let v = av[&(144 + k)].clone();
        out.insert(320 + k, v.clone());
        out.insert(336 + k, v);
    }
    out
}

// ------------------------------------------------------------------------------------------- NColSubsumption

fn il_subsume(pre: &[Tup], xpre: &Inputs, dead_first: bool) -> (IndexMap<Key, Key>, Lives) {
    let index = il_index(pre);
    let mut syms: HashMap<i64, Vec<i64>> = HashMap::new();
    for t in pre {
        for x in t.ls().iter().flatten() {
            if !x.is_empty() {
                syms.entry(x[0]).or_insert_with(|| x.clone());
            }
        }
    }
    let blocks = ok(il::il_blocks(pre, false));
    let mut blk: HashMap<i64, usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        for &k in &b.tups {
            blk.insert(pre[k].n, i);
        }
    }
    let mut lv: Lives = IndexMap::new();
    for (r, y) in &xpre.cands {
        let defs = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(pre, n).dstr, r)));
        let uses = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(pre, n).srcr, r)));
        lv.insert(r.clone(), L { ranges: y.ranges.clone(), apps: y.apps.clone(), defs, uses, tup: false });
    }
    let mut al: HashMap<Key, Key> = lv.keys().map(|r| (r.clone(), r.clone())).collect();
    fn find(al: &HashMap<Key, Key>, r: &Key) -> Key {
        match al.get(r) {
            Some(a) if a != r => find(al, a),
            _ => r.clone(),
        }
    }
    let findo = |al: &HashMap<Key, Key>, r: Option<i64>| r.map(|v| find(al, &Key::Int(v)));
    let sym = |r: &Key| match r { Key::Int(i) => syms.get(i), _ => None };
    let temp = |r: &Key| sym(r).map(|s| (s[3] & 0xff) == 3 && (s.len() <= 7 || s[7] == 0)).unwrap_or(false);
    let size = |r: &Key| sym(r).filter(|s| s.len() > 10).map(|s| s[10]).unwrap_or(8);
    let reads = |al: &HashMap<Key, Key>, n: i64, r: &Key| by(pre, n).srcr.iter().flatten().any(|q| *q != 0 && find(al, &Key::Int(*q)) == *r);
    let modified = |lv: &Lives, al: &HashMap<Key, Key>, a: &Key, bk: &Key, skip: i64| -> bool {
        let rg = &lv[bk].ranges;
        for &d in &lv[a].defs {
            for (k, &(lo, hi)) in rg.iter().enumerate() {
                if lo <= d && d <= hi && d != skip {
                    if d != hi {
                        return true;
                    }
                    let t = by(pre, d);
                    if is_copy(t) && findo(al, t.dstr.first().cloned().flatten()).as_ref() == Some(a)
                        && findo(al, t.srcr.first().cloned().flatten()).as_ref() == Some(bk) {
                        continue;
                    }
                    if reads(al, d, bk) && (k + 1 >= rg.len() || rg[k + 1].0 > d + 1) {
                        continue;
                    }
                    return true;
                }
            }
        }
        false
    };
    let merge_ranges = |a: &[Rg], b: &[Rg]| -> Vec<Rg> {
        let mut items: Vec<(i64, i64, i64)> = a.iter().map(|&(l, h)| (l, h, 0)).chain(b.iter().map(|&(l, h)| (l, h, 1))).collect();
        items.sort();
        let mut out: Vec<Rg> = vec![];
        let mut src: Vec<i64> = vec![];
        for (lo, hi, w) in items {
            let mut touch = match out.last() {
                Some(&(_, e)) => lo == e + 1 && (blk.get(&lo) == blk.get(&e)
                    || blk.get(&lo).map(|bl| blocks[*blk.get(&e).unwrap_or(&0)].succ.contains(bl)).unwrap_or(false)),
                None => false,
            };
            if touch && dead_first {
                touch = *src.last().unwrap() == 1 && w == 0;
            }
            if !out.is_empty() && (lo <= out.last().unwrap().1 || touch) {
                let l = out.last_mut().unwrap();
                l.1 = l.1.max(hi);
                if hi < l.1 {
                    // src keeps its value
                } else {
                    *src.last_mut().unwrap() = w;
                }
            } else {
                out.push((lo, hi));
                src.push(w);
            }
        }
        out
    };
    let mut order: Vec<Key> = lv.keys().cloned().collect();
    order.sort_by_key(|r| *index.get(r).unwrap_or(&(1 << 30)));
    let mut i = 0;
    while i < order.len() {
        let r = order[i].clone();
        if find(&al, &r) != r {
            i += 1;
            continue;
        }
        let mut restart = false;
        for t_n in lv[&r].defs.clone() {
            let tt = by(pre, t_n);
            if !is_copy(tt) || findo(&al, tt.dstr.first().cloned().flatten()).as_ref() != Some(&r) {
                continue;
            }
            if let Some(Some(ds)) = tt.ls().first() {
                if ds.len() > 4 && ds[4] != 0 && ds[4] != ds[0] {
                    continue;
                }
            }
            let Some(LR::Cand(sk)) = leaf_reg(tt, 's', 0) else { continue };
            let s = find(&al, &sk);
            let ssym = if tt.ls().len() > tt.dst.len() { tt.ls()[tt.dst.len()].as_ref() } else { None };
            if s == r || !lv.contains_key(&s) || ssym.map(|x| x.len() > 11 && x[11] != 0).unwrap_or(false) {
                continue;
            }
            if modified(&lv, &al, &r, &s, t_n) {
                continue;
            }
            if modified(&lv, &al, &s, &r, 0) {
                let (a, b) = (&lv[&s], &lv[&r]);
                let inside = |u: i64| {
                    if a.ranges.is_empty() {
                        crate::die("IndexError: list index out of range");
                    }
                    a.ranges[0].0 < u && u <= a.ranges[a.ranges.len() - 1].1
                };
                if !(a.uses.len() == 1 && a.defs.len() == 1 && blk.get(&a.defs[0]) == blk.get(&t_n)
                    && !b.uses.iter().any(|&u| inside(u))) {
                    continue;
                }
            }
            let dsz = tt.dstv.first().and_then(|v| v.1).filter(|v| *v != 0).unwrap_or_else(|| size(&r));
            let ssz = size(&s);
            let sview = ssym.map(|x| x.len() > 4 && x[4] != 0 && x[4] != x[0]).unwrap_or(false);
            let (surv, dead) = if dsz > ssz {
                (r.clone(), s.clone())
            } else if dsz < ssz || sview || (temp(&r) && !temp(&s)) {
                (s.clone(), r.clone())
            } else {
                (r.clone(), s.clone())
            };
            for (who, key) in [(&r, 'd'), (&r, 'a'), (&s, 'u'), (&s, 'a')] {
                let l = lv.get_mut(who).unwrap();
                let v = match key { 'd' => &mut l.defs, 'u' => &mut l.uses, _ => &mut l.apps };
                if let Some(p) = v.iter().position(|x| *x == t_n) {
                    v.remove(p);
                }
            }
            let b = lv[&dead].clone();
            let a = lv.get_mut(&surv).unwrap();
            a.apps.extend(b.apps.iter().cloned());
            a.apps.sort();
            a.defs.extend(b.defs.iter().cloned());
            a.defs.sort();
            a.uses.extend(b.uses.iter().cloned());
            a.uses.sort();
            a.ranges = merge_ranges(&a.ranges, &b.ranges);
            lv.insert(dead.clone(), L::default());
            al.insert(dead, surv.clone());
            restart = surv == r;
            break;
        }
        if !restart {
            i += 1;
        }
    }
    let smap = lv.keys().map(|q| (q.clone(), find(&al, q))).collect();
    let keep = lv.iter().filter(|(q, _)| find(&al, q) == **q).map(|(q, v)| (q.clone(), v.clone())).collect();
    (smap, keep)
}

// ------------------------------------------------------------------------------------------------ the folds

/// il_fold_too_cheap -> [(T, defs, source roots)]
fn il_fold_too_cheap(pre: &[Tup], xpre: &Inputs, k: i64) -> Vec<(Key, Vec<i64>, Vec<i64>)> {
    let mut out = vec![];
    for (tk, y) in &xpre.cands {
        let defs = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(pre, n).dstr, tk)));
        let uses: Vec<i64> = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(pre, n).srcr, tk))).into_iter().filter(|n| !defs.contains(n)).collect();
        let same = |t: &Tup| (t.op.clone(), t.text.rsplit(" | ").next().unwrap_or("").to_string());
        if defs.is_empty() || uses.is_empty() || defs[1..].iter().any(|&n| same(by(pre, n)) != same(by(pre, defs[0]))) {
            continue;
        }
        let d = by(pre, defs[0]);
        if !il::foldable_def(d) || !d.srck.iter().any(|k| *k == Some(1)) || d.srck.contains(&Some(6)) {
            continue;
        }
        if !ok(il::can_recalc(d, tk, xpre, pre, &defs)) {
            continue;
        }
        if uses.iter().all(|&n| ok(il::nofold_benefit(by(pre, n), d, tk, k)).unwrap_or(0) != INF) {
            let srcs = d.srck.iter().zip(d.srcr.iter()).filter(|(kk, r)| **kk == Some(1) && r.map(|v| v != 0).unwrap_or(false))
                .map(|(_, r)| r.unwrap()).collect();
            out.push((tk.clone(), defs, srcs));
        }
    }
    out
}

fn merge_ranges(rg: &[Rg], adjacent: bool) -> Vec<Rg> {
    let mut v = rg.to_vec();
    v.sort();
    let mut out: Vec<Rg> = vec![];
    for (lo, hi) in v {
        match out.last_mut() {
            Some(l) if lo <= l.1 + adjacent as i64 => l.1 = l.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

fn il_apply_fold_too_cheap(lives: &Lives, smap: &IndexMap<Key, Key>, folds: &[(Key, Vec<i64>, Vec<i64>)]) -> Lives {
    let mut out = lives.clone();
    for (t0, defs, srcs) in folds {
        let t = smap.get(t0).cloned().unwrap_or_else(|| t0.clone());
        let Some(b) = out.get(&t).cloned() else { continue };
        if b.apps.is_empty() {
            continue;
        }
        let tu: Vec<i64> = b.apps.iter().cloned().filter(|n| !defs.contains(n)).collect();
        let mut qs: Vec<Key> = vec![];
        for r in srcs {
            let q = smap.get(&Key::Int(*r)).cloned().unwrap_or(Key::Int(*r));
            if !qs.contains(&q) {
                qs.push(q);
            }
        }
        for q in qs {
            if q == t {
                continue;
            }
            let Some(a) = out.get_mut(&q) else { continue };
            let mut apps: Vec<i64> = a.apps.iter().cloned().filter(|n| !defs.contains(n)).chain(tu.iter().cloned()).collect();
            apps.sort();
            a.apps = apps;
            let mut uses: Vec<i64> = a.uses.iter().cloned().filter(|n| !defs.contains(n)).chain(tu.iter().cloned()).collect();
            uses.sort();
            a.uses = uses;
            let mut rg = a.ranges.clone();
            rg.extend(b.ranges.iter().cloned());
            a.ranges = merge_ranges(&rg, false);
            a.tup = false;
        }
        out.insert(t, L::default());
    }
    out
}

fn il_rbp_reserved(tups: &[Tup], speed: bool) -> bool {
    let mut sc = 0;
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        let ls = t.ls();
        for (i, k) in t.dstk.iter().chain(t.srck.iter()).enumerate() {
            let x = ls.get(i).and_then(|v| v.as_ref()).filter(|v| !v.is_empty());
            if *k == Some(2) && x.map(|x| x.len() > 3 && matches!(x[3] & 0xff, 4 | 5)).unwrap_or(false) {
                sc += 6;
            } else if *k == Some(5) {
                sc += 1;
            }
        }
    }
    sc >= 6 * if speed { 24 } else { 12 }
}

fn il_rbp_score(tups: &[Tup], local: bool) -> i64 {
    let mut syms: HashMap<i64, &Vec<i64>> = HashMap::new();
    for t in tups {
        for x in t.ls().iter().flatten() {
            if x.len() > 4 {
                syms.entry(x[0]).or_insert(x);
            }
        }
    }
    let mut sc = 0;
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        let ls = t.ls();
        for (i, w) in t.leafwords.iter().enumerate() {
            if w.len() < 12 {
                continue;
            }
            if matches!(w[3] & 0xff, 5 | 6) && w[11] != 0 {
                let x = syms.get(&w[11]);
                if (x.is_none() && (!local || w[2] == 0x500)) || x.map(|x| matches!(x[3] & 0xff, 3..=6)).unwrap_or(false) {
                    sc += 6;
                    continue;
                }
            }
            if w[2] == 0x4fc || w[2] == 0x500 {
                let x = ls.get(i).and_then(|v| v.as_ref()).filter(|v| !v.is_empty());
                let r = x.filter(|x| x.len() > 4).map(|x| syms.get(&(if x[4] != 0 { x[4] } else { x[0] })).copied().unwrap_or(x));
                sc += if r.map(|r| (r[3] >> 8) & 2 != 0).unwrap_or(false) { 6 } else { 1 };
            }
        }
    }
    sc
}

fn il_rbp_reserved_read(tups: &[Tup], speed: bool, score: Option<i64>, local: bool) -> bool {
    let s = score.unwrap_or_else(|| il_rbp_score(tups, local));
    s >= 6 * if speed { 24 } else { 12 }
}

fn il_has_try(tups: &[Tup]) -> bool {
    tups.iter().any(|t| (t.kind.is_empty() || t.kind == "I" || t.kind == "K") && t.op == "OPEHTRY")
}

fn il_uses_float(tups: &[Tup]) -> bool {
    for t in tups {
        if t.kind != "I" {
            continue;
        }
        for x in t.dst.iter().chain(t.src.iter()) {
            let ty = match x.rfind(':') { Some(k) => &x[k + 1..], None => "" };
            if ty.chars().count() == 4 && ty.starts_with('5') {
                return true;
            }
        }
    }
    false
}

const LOADFOLD_ALU: [&str; 7] = ["add", "sub", "xor", "and", "or", "adc", "sbb"];
const LOADFOLD_EXT: [&str; 6] = ["movsxd", "movzx", "_movzxw", "movsx", "_movsxw", "test"];

fn il_load_folds(tups: &[Tup], x: &Inputs) -> Vec<(i64, i64, Vec<i64>)> {
    let mut out = vec![];
    for (r, y) in &x.cands {
        let defs = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).dstr, r)));
        let uses: Vec<i64> = sorted_set(y.apps.iter().cloned().filter(|&n| kin(&by(tups, n).srcr, r))).into_iter().filter(|n| !defs.contains(n)).collect();
        if defs.len() != 1 || uses.len() != 1 || uses[0] < defs[0] {
            continue;
        }
        let (d, u) = (by(tups, defs[0]), by(tups, uses[0]));
        if d.op != "mov" || d.dst.len() != 1 || d.src.is_empty() || !matches!(d.srck.first().cloned().unwrap_or(Some(0)), Some(5) | Some(6)) {
            continue;
        }
        let sr = &u.srcr;
        if sr.iter().filter(|q| kin(&[**q], r)).count() != 1 {
            continue;
        }
        let pos = sr.iter().position(|q| kin(&[*q], r)).unwrap();
        let mem_dst = u.dst.iter().any(|o| o.starts_with('['));
        let okk = if LOADFOLD_ALU.contains(&u.op.as_str()) {
            pos == 1 && !mem_dst && u.dstr.first().cloned().flatten() == sr[0] && !u.src[0].starts_with('[')
        } else if LOADFOLD_EXT.contains(&u.op.as_str()) {
            pos == 0 && !mem_dst && !u.src.iter().skip(1).any(|o| o.starts_with('['))
        } else {
            false
        };
        if okk && x.blk[d.n as usize] == x.blk[u.n as usize] {
            let regs: Vec<i64> = d.srcr.iter().skip(1).flatten().cloned().filter(|q| *q != 0 && x.get(&Key::Int(*q)).is_some()).collect();
            out.push((d.n, u.n, regs));
        }
    }
    out
}

fn il_apply_load_folds(x: &Lives, folds: &[(i64, i64, Vec<i64>)]) -> Lives {
    let mut cands = x.clone();
    for (d, u, regs) in folds {
        for q in regs {
            let Some(a) = cands.get_mut(&Key::Int(*q)) else { continue };
            let mut apps = a.apps.clone();
            if let Some(p) = apps.iter().position(|v| v == d) {
                apps[p] = *u;
            }
            apps.sort();
            a.apps = apps;
            let mut rg = a.ranges.clone();
            for v in rg.iter_mut() {
                if v.0 <= *d && *d <= v.1 && v.1 < *u {
                    v.1 = *u;
                }
            }
            rg.sort();
            let mut merged: Vec<Rg> = vec![];
            for (lo, hi) in rg {
                match merged.last_mut() {
                    Some(l) if lo <= l.1 => l.1 = l.1.max(hi),
                    _ => merged.push((lo, hi)),
                }
            }
            a.ranges = merged;
            a.tup = true;
        }
    }
    cands
}

/// il_proc_folds with the fold kind
fn il_proc_folds(tups: &[Tup], x: &Inputs) -> Vec<Fold> {
    ok(il::proc_folds(tups, x)).into_iter().map(|(t, d, uses, srcs)| Fold {
        t: match t { Key::Int(v) => v, _ => crate::die("TypeError: a fold of a named lifetime") },
        d,
        uses,
        srcs,
        lea: by(tups, d).op == "lea",
    }).collect()
}

fn mref_t(m: &Option<MRef>, t: i64) -> bool {
    m == &Some(MRef::Root(t))
}

/// _fold_address
fn fold_address(m: &Mem, a: &Mem, t: i64) -> Option<Mem> {
    let mut out = m.clone();
    out.disp = m.disp + a.disp;
    let (ab, ai) = (a.base.clone(), a.index.clone());
    if mref_t(&m.base, t) && !mref_t(&m.index, t) {
        if ai.is_none() {
            out.base = ab;
        } else if ab.is_none() && m.index.is_none() {
            out.base = None;
            out.index = ai;
            out.scale = a.scale;
        } else if ab.is_none() && m.scale == 0 {
            out.base = m.index.clone();
            out.index = ai;
            out.scale = a.scale;
        } else if m.index.is_none() {
            out.base = ab;
            out.index = ai;
            out.scale = a.scale;
        } else {
            return None;
        }
    } else if mref_t(&m.index, t) && !mref_t(&m.base, t) {
        if ab.is_some() && ai.is_none() && m.base.is_none() {
            let s0 = m.scale == 0;
            out.base = if s0 { ab.clone() } else { None };
            out.index = if s0 { None } else { ab };
        } else if ab.is_some() && ai.is_none() {
            out.index = ab;
        } else if ab.is_none() && m.scale == 0 {
            out.index = ai;
            out.scale = a.scale;
        } else {
            return None;
        }
    } else {
        return None;
    }
    Some(out)
}

/// il_apply_folds -> x' (the extended sources and the folds made are not used by the commands)
fn il_apply_folds(x: &Lives, folds: &[Fold], order: Option<&[Option<i64>]>, mut ext: Option<&mut FoldExt>, tups: Option<&[Tup]>) -> XF {
    let mut cands = x.clone();
    let pos: Option<HashMap<Option<i64>, i64>> = order.map(|o| o.iter().enumerate().map(|(i, r)| (*r, i as i64)).collect());
    let later = |q: i64, t: i64| match &pos {
        None => true,
        Some(p) => *p.get(&Some(q)).unwrap_or(&-1) > *p.get(&Some(t)).unwrap_or(&-1),
    };
    let by_t: HashMap<i64, &Fold> = folds.iter().map(|f| (f.t, f)).collect();
    let mut seq: Vec<i64> = match order {
        Some(o) => o.iter().flatten().cloned().filter(|r| by_t.contains_key(r)).collect(),
        None => {
            let mut v: Vec<&Fold> = folds.iter().collect();
            v.sort_by_key(|f| f.d);
            v.iter().map(|f| f.t).collect()
        }
    };
    let extra: Vec<i64> = folds.iter().map(|f| f.t).filter(|t| !seq.contains(t)).collect();
    seq.extend(extra);
    let mut to: HashMap<i64, Vec<i64>> = HashMap::new();
    let mut made = 0i64;
    let mut addr: Addr = IndexMap::new();
    for tk in seq {
        let f = by_t[&tk];
        let Some(b) = cands.get(&Key::Int(tk)).cloned() else { continue };
        let qs = fold_sources(&f.srcs, &to, Some(tk));
        let tu: Vec<i64> = b.apps.iter().cloned().filter(|n| *n != f.d).collect();
        let before: Vec<i64> = qs.iter().cloned().filter(|q| cands.contains_key(&Key::Int(*q)) && !later(*q, tk)).collect();
        if let Some(e) = ext.as_deref_mut() {
            if !before.iter().all(|q| e.ok(tk, *q, &tu, &cands)) {
                continue;
            }
        }
        for &q in &qs {
            if !later(q, tk) {
                continue;
            }
            let Some(a) = cands.get_mut(&Key::Int(q)) else { continue };
            let mut apps = a.apps.clone();
            if let Some(p) = apps.iter().position(|v| *v == f.d) {
                apps.remove(p);
            }
            apps.extend(tu.iter().cloned());
            apps.sort();
            a.apps = apps;
            let mut rg = a.ranges.clone();
            rg.extend(b.ranges.iter().cloned());
            a.ranges = merge_ranges(&rg, false);
            a.tup = true;
        }
        to.insert(tk, qs);
        made += 1;
        if let (true, Some(tups)) = (f.lea, tups) {
            let dt = by(tups, f.d);
            let a = match addr.get(&(f.d, dt.dst.len())).and_then(|v| v.last()) {
                Some((_, m)) => Some(m.clone()),
                None => ok(il::mem(dt, dt.dst.len())),
            };
            for &n in &tu {
                if n < 1 || n as usize > tups.len() {
                    continue;
                }
                let Some(a) = a.as_ref() else { continue };
                let u = &tups[n as usize - 1];
                let jm = addr.iter().find(|((k, _), v)| *k == n && {
                    let l = &v.last().unwrap().1;
                    mref_t(&l.base, tk) || mref_t(&l.index, tk)
                }).map(|((_, j), v)| (*j, Some(v.last().unwrap().1.clone())));
                let jm = jm.unwrap_or_else(|| ok(il::use_mem_side(u, &Key::Int(tk))));
                if let (j, Some(m)) = jm {
                    if let Some(na) = fold_address(&m, a, tk) {
                        let p = match &pos {
                            Some(p) if !p.is_empty() => *p.get(&Some(tk)).unwrap_or(&-1),
                            _ => made,
                        };
                        addr.entry((n, j)).or_default().push((p, na));
                    }
                }
            }
        }
    }
    XF { cands, addr }
}

/// _fold_sources: a source that is itself a folded temporary stands for its own sources
pub fn fold_sources(srcs: &[i64], to: &HashMap<i64, Vec<i64>>, t: Option<i64>) -> Vec<i64> {
    let mut qs: Vec<i64> = vec![];
    for &q in srcs {
        let mut stack = vec![q];
        let mut seen: HashSet<i64> = HashSet::new();
        while let Some(v) = stack.pop() {
            if to.contains_key(&v) && !seen.contains(&v) {
                seen.insert(v);
                stack.extend(to[&v].iter().cloned());
            } else if Some(v) != t && !qs.contains(&v) {
                qs.push(v);
            }
        }
    }
    qs
}

/// _fold_ext's test (foldext)
pub struct FoldExt<'a> {
    by: HashMap<Option<i64>, &'a Cand>,
    pos: HashMap<Option<i64>, usize>,
    order: Vec<Option<i64>>,
    st: &'a State,
    x: &'a Inputs,
    cache: HashMap<Option<usize>, Avail>,
}

impl<'a> FoldExt<'a> {
    fn new(cands: &'a [Cand], st: &'a State, x: &'a Inputs, order: Option<&[Option<i64>]>) -> FoldExt<'a> {
        let order: Vec<Option<i64>> = order.map(|o| o.to_vec()).unwrap_or_default();
        FoldExt {
            by: cands.iter().map(|c| (c.sym, c)).collect(),
            pos: order.iter().enumerate().map(|(i, r)| (*r, i)).collect(),
            order,
            st,
            x,
            cache: HashMap::new(),
        }
    }

    fn avail_before(&mut self, t: i64) -> &mut Avail {
        let k = self.pos.get(&Some(t)).copied();
        if !self.cache.contains_key(&k) {
            let mut av = model::avail_of(self.st);
            let n = k.unwrap_or(self.order.len()).min(self.order.len());
            for r in &self.order[..n] {
                let Some(c) = self.by.get(r) else { continue };
                if c.ranges.is_empty() {
                    continue;
                }
                av.bank = model::xbank(c);
                for rg in &c.regions {
                    if let Some(q) = alias(&rg.reg).and_then(num) {
                        if av.has(q) {
                            let mut rr: Vec<Rg> = c.ranges.iter().cloned().filter(|&(lo, hi)| lo <= rg.last && rg.first <= hi).collect();
                            if rr.is_empty() {
                                rr = vec![(rg.first, rg.last)];
                            }
                            let nl = model::cut(av.get(q), &rr);
                            av.set(q, nl);
                        }
                    }
                }
            }
            self.cache.insert(k, av);
        }
        self.cache.get_mut(&k).unwrap()
    }

    fn ok(&mut self, t: i64, q: i64, uses: &[i64], cands: &Lives) -> bool {
        let Some(c) = self.by.get(&Some(q)).copied() else { return true };
        let Some(ql) = cands.get(&Key::Int(q)) else { return true };
        if c.regions.is_empty() {
            return true;
        }
        let qr = &ql.ranges;
        for &u in uses {
            if qr.iter().any(|&(lo, hi)| lo <= u && u <= hi) {
                continue;
            }
            let prior = qr.iter().filter(|r| r.1 < u).map(|r| r.1).max().unwrap_or(0);
            if prior == 0 {
                return false;
            }
            let r = c.regions.iter().find(|rg| rg.first <= prior && prior <= rg.last).and_then(|rg| alias(&rg.reg));
            let Some(rn) = r.and_then(num) else { return false };
            let x = self.x;
            if x.loopdepth[x.blk[prior as usize] as usize] != x.loopdepth[x.blk[u as usize] as usize] {
                return false;
            }
            let bk = model::xbank(c);
            let av = self.avail_before(t);
            av.bank = bk;
            if !av.has(rn) || !av.get(rn).iter().any(|&(b, e)| b <= prior && u <= e) {
                return false;
            }
        }
        true
    }
}

// ------------------------------------------------------------------------------------------- il_model_state

/// What il_model_state leaves on the record for replay / simulate (Python keeps them on the dict): the priorities
/// before the folds, the lists, the preference sources (il_prefs_of), prefs_by_region and foldsim's state.
#[derive(Default)]
pub struct Hooks {
    pub prio_of: Option<HashMap<String, i64>>,
    pub lists: Option<HashMap<String, i64>>,
    pub prefs_src: Option<PrefSrc>,
    pub prefs_by_region: bool,
    pub foldsim: Option<FoldSim>,
}

/// g["_foldsim"]: the folds decided in simulate's own order (_foldsim_relist rebuilds the lists from `pre`, the
/// candidates' (ranges, ranges as tuples, apps) before any fold, by candidate index)
pub struct FoldSim {
    pub folds: Vec<Fold>,
    base: Lives,
    base_is_x: bool,
    x: Lives,
    tups: Vec<Tup>,
    use_: Vec<String>,
    pub order: Vec<Option<i64>>,
    pre: Vec<(Vec<Rg>, bool, Vec<i64>)>,
}

/// _il_relist
#[allow(clippy::too_many_arguments)]
fn il_relist(st: &State, cands: &mut [Cand], prefs_src: &mut Option<PrefSrc>, by_region: &mut bool, tups: &[Tup], x: &Lives,
             base_is_x: bool, xf: &XF, use_: &[&str], folding: bool, pre: Option<&[(Vec<Rg>, bool, Vec<i64>)]>,
             od: Option<&[Option<i64>]>) {
    let has = |k: &str| use_.contains(&k);
    if has("prefs") {
        *prefs_src = Some(il_pref_sources(tups, &xf.cands, has("prefread"), has("foldcost")));
        if has("prefregion") {
            *by_region = true;
        }
    }
    let anti_of = |k: Option<i64>| -> i64 {
        match k {
            Some(k) if !st.anti.is_empty() => *st.anti.get(k as usize).unwrap_or_else(|| crate::die("IndexError: list index out of range")),
            _ => 0,
        }
    };
    if has("anti") && has("antiread") {
        let when: Option<HashMap<Option<i64>, i64>> = od.filter(|o| !o.is_empty() && has("foldorder"))
            .map(|o| o.iter().enumerate().map(|(i, r)| (*r, i as i64)).collect());
        let apps: IndexMap<Key, HashSet<i64>> = xf.cands.iter().map(|(r, y)| (r.clone(), y.apps.iter().cloned().collect())).collect();
        let an = il_anti_read(tups, &apps, Some(&xf.addr), when.as_ref());
        for c in cands.iter_mut() {
            c.anti_r0 = anti_of(c.sym.and_then(|s| an.get(&Key::Int(s)).copied()));
        }
    } else if has("anti") {
        let an = il_anti(tups);
        for c in cands.iter_mut() {
            c.anti_r0 = anti_of(an.get(&c.name).copied());
        }
    }
    if folding {
        for (i, c) in cands.iter_mut().enumerate() {
            if let Some(p) = pre.and_then(|p| p.get(i)) {
                c.ranges = p.0.clone();
                c.ranges_tup = p.1;
                c.apps = p.2.clone();
            }
            let Some(s) = c.sym else { continue };
            let Some(y) = xf.cands.get(&Key::Int(s)) else { continue };
            if !y.ranges.is_empty() && !c.ranges.is_empty() && (!base_is_x || y.tup
                || y.ranges != x.get(&Key::Int(s)).unwrap_or_else(|| crate::die(&format!("KeyError: {}", s))).ranges) {
                c.ranges = y.ranges.clone();
                c.ranges_tup = true;
                c.apps = y.apps.clone();
            }
        }
    }
}

/// _foldsim_relist: every candidate's lists with only the folds `made`
pub fn foldsim_relist(st: &State, cands: &mut [Cand], h: &mut Hooks, made: &HashSet<i64>) {
    let fs = h.foldsim.take().unwrap();
    let folds: Vec<Fold> = fs.folds.iter().filter(|f| made.contains(&f.t)).cloned().collect();
    let u: Vec<&str> = fs.use_.iter().map(|s| s.as_str()).collect();
    let xf = il_apply_folds(&fs.base, &folds, Some(&fs.order), None, if u.contains(&"foldaddr") { Some(&fs.tups) } else { None });
    il_relist(st, cands, &mut h.prefs_src, &mut h.prefs_by_region, &fs.tups, &fs.x, fs.base_is_x, &xf, &u, true, Some(&fs.pre),
              Some(&fs.order));
    h.foldsim = Some(fs);
}

fn sp(p: i64) -> i64 {
    if p & 0x8000_0000 != 0 { p - (1i64 << 32) } else { p }
}

/// il_model_state(f, use) -> (g, its hooks)
pub fn il_model_state(f: &Rec, rx: &RecX, use_: &[&str]) -> (Rec, Hooks) {
    let has = |k: &str| use_.contains(&k);
    let su: Vec<&str> = use_.iter().cloned()
        .filter(|u| ["apps", "ranges", "live", "depth", "blk", "partlive", "defsplit", "zoneswitch", "swlive"].contains(u)).collect();
    let (mut cands, mut st) = il_state(f, &su);
    let opts = opts_of(&su);
    if model::walk_has("uniq") {
        model::uniq_names(&mut cands);
    }
    let il_lines = f.il.as_ref().unwrap();
    let tups = ok(il::il_parse(il_lines));
    let x = ok(il::il_inputs_opt(il_lines, &opts));
    let ty = il_types(&tups);
    let pre: Option<Vec<Tup>> = f.il_pre.as_ref().map(|l| ok(il::il_parse(l)));
    let xpre: Option<Inputs> = f.il_pre.as_ref().map(|l| ok(il::il_inputs_opt(l, &opts)));
    let e4 = rx.fflags.or(rx.e4);
    let uses_fp = match e4 {
        Some(e) if has("fpread") => e & 0x80 != 0,
        _ => il_uses_float(pre.as_deref().unwrap_or(&tups)) || il_uses_float(&tups),
    };
    let speed = st.speed;
    let k_ftc = if uses_fp || !speed { 0 } else { 1 };
    if has("tied") {
        let ftc: Vec<Key> = match (&pre, &xpre) {
            (Some(p), Some(xp)) if has("tieread") => il_fold_too_cheap(p, xp, k_ftc).into_iter().map(|v| v.0).collect(),
            _ => vec![],
        };
        let td = match (&pre, &xpre) {
            (Some(p), Some(xp)) => il_tied_pre(p, xp, &x, &il_premap(p, &tups), has("tieread"), &ftc),
            _ => il_tied(&tups, &x),
        };
        let trace_keys: Vec<i64> = st.prefwin.as_ref().map(|v| v.iter().map(|e| e.0).collect()).unwrap_or_default();
        let mut pw: IndexMap<i64, Vec<Rg>> = IndexMap::new();
        for c in cands.iter_mut() {
            let v = c.sym.and_then(|s| td.get(&Key::Int(s)));
            c.tied = v.map(|v| master_num(v.0));
            c.prefwin = v.and_then(|v| v.1);
            c.prefwin_tup = true;
            if let Some((m, Some(w))) = v {
                if !c.apps.is_empty() {
                    pw.entry(master_num(m)).or_default().push(*w);
                }
            }
        }
        let mut all: Vec<(i64, Vec<Rg>)> = vec![];
        for k in &trace_keys {
            let mut w = pw.get(k).cloned().unwrap_or_default();
            w.sort();
            all.push((*k, w));
        }
        for (k, w) in &pw {
            if !trace_keys.contains(k) {
                let mut w = w.clone();
                w.sort();
                all.push((*k, w));
            }
        }
        st.prefwin = if all.is_empty() { None } else { Some(all) };
        if has("pwlist") {
            let ix = pre.as_ref().map(|p| il_index(p)).unwrap_or_default();
            let mut ents: Vec<(i64, i64, Rg)> = cands.iter().filter(|c| c.tied.is_some() && c.prefwin.is_some() && !c.apps.is_empty())
                .map(|c| (c.sym.and_then(|s| ix.get(&Key::Int(s)).copied()).unwrap_or(c.index.unwrap_or(0)), c.tied.unwrap(), c.prefwin.unwrap()))
                .collect();
            let (vis, hid) = model::il_prefwin_lists(&mut ents);
            let keys: BTreeSet<i64> = trace_keys.iter().cloned().chain(pw.keys().cloned()).chain(vis.keys().cloned()).collect();
            let v: Vec<(i64, Vec<Rg>)> = keys.into_iter().map(|r| (r, vis.get(&r).cloned().unwrap_or_default())).collect();
            st.prefwin = if v.is_empty() { None } else { Some(v) };
            st.prefwin_hidden = Some(hid.into_iter().collect());
        }
    }
    if has("useable") {
        let src: &[Tup] = pre.as_deref().unwrap_or(&tups);
        let rbp = (if has("rbpscore") {
            il_rbp_reserved_read(src, speed, rx.rbpscore, true)
        } else if has("rbpread") {
            il_rbp_reserved_read(src, speed, None, false)
        } else {
            il_rbp_reserved(src, speed)
        }) || il_has_try(&tups);
        let drop: &[&str] = if has("e8regs") && rx.e8.map(|e| e & 0x1000 != 0).unwrap_or(false) { &R12_R15 } else { &[] };
        for c in cands.iter_mut() {
            let t = c.sym.and_then(|s| ty.get(&s).copied());
            let u = il_useable(t, rbp, drop);
            if u.is_some() && c.useable0.is_some() {
                c.useable0 = u;
            }
        }
    }
    if let (Some(p), true) = (&pre, has("live")) {
        let lv = il_live(p, has("swlive"));
        let n = st.live.len().saturating_sub(lv.len());
        st.maxlive = lv.iter().cloned().max().unwrap_or(0);
        st.live = lv.into_iter().chain(std::iter::repeat(0).take(n)).collect();
    }
    let rsets = if has("regsets") { il_regsets(rx) } else { None };
    let upd = |st: &mut State, av: IndexMap<i64, Vec<Rg>>| {
        let cur = st.avail.as_mut().unwrap_or_else(|| crate::die("KeyError: 'avail'"));
        for (k, v) in av {
            match cur.iter_mut().find(|e| e.0 == k) {
                Some(e) => e.1 = v,
                None => cur.push((k, v)),
            }
        }
    };
    if let (Some(p), true) = (&pre, has("avail")) {
        let av = il_avail(p, st.ntup, &FULL, rsets.as_ref());
        upd(&mut st, av);
    }
    if let (Some(p), true) = (&pre, has("xavail")) {
        let av = il_xavail(p, st.ntup, rsets.as_ref());
        upd(&mut st, av);
    }
    if let (Some(p), true) = (&pre, has("index")) {
        let ix = il_index(p);
        for c in cands.iter_mut() {
            if let Some(v) = c.sym.and_then(|s| ix.get(&Key::Int(s))) {
                c.index = Some(*v);
            }
        }
    }
    let xl = lives_of(&x);
    let mut base = xl.clone();
    let mut base_is_x = true;
    if let (Some(p), Some(xp), true) = (&pre, &xpre, has("subsume")) {
        let (smap, mut lives) = il_subsume(p, xp, has("deadfirst"));
        if has("ftc") {
            lives = il_apply_fold_too_cheap(&lives, &smap, &il_fold_too_cheap(p, xp, k_ftc));
            base = lives.iter().filter(|(_, v)| !v.ranges.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect();
            base_is_x = false;
        }
        for c in cands.iter_mut() {
            let Some(v) = c.sym.and_then(|s| lives.get(&Key::Int(s))) else { continue };
            if !v.apps.is_empty() && !v.ranges.is_empty() {
                c.apps = v.apps.clone();
                c.ranges = v.ranges.clone();
                c.ranges_tup = true;
                c.first = Some(v.ranges[0].0);
                c.last = Some(v.ranges[v.ranges.len() - 1].1);
            }
        }
    }
    let no_adjust = if has("fpflag") || has("fpread") { uses_fp } else { il_has_try(&tups) };
    let folding = has("foldcost") || has("addrfold") || has("loadfold");
    let mut hooks = Hooks::default();
    let mut xf = XF { cands: base.clone(), addr: IndexMap::new() };
    let mut od: Option<Vec<Option<i64>>> = None;
    if folding {
        let mut po: HashMap<String, i64> = HashMap::new();
        for c in &cands {
            match model::prio(c, Some(&st)) {
                Some(p) => {
                    po.insert(c.name.clone(), p);
                }
                None => {
                    po.remove(&c.name);
                }
            }
        }
        hooks.prio_of = Some(po);
    }
    if has("foldcost") {
        let mut order: Option<Vec<Option<i64>>> = None;
        if has("foldorder") || has("foldext") {
            let pr: Vec<i64> = cands.iter().map(|c| {
                let p = match ilcand(&x, c) {
                    Some(y) if !y.ranges.is_empty() && !has("subsume") => {
                        let mut cc = c.clone();
                        cc.apps = y.apps.clone();
                        cc.ranges = y.ranges.clone();
                        cc.first = y.first;
                        cc.last = y.last;
                        model::prio(&cc, Some(&st))
                    }
                    _ => if c.ranges.is_empty() { None } else { model::prio(c, Some(&st)) },
                };
                p.unwrap_or_else(|| sp(c.prio.unwrap_or(0)))
            }).collect();
            let lists = il_lists(&cands, &st, &tups, &x);
            let o = model::order_of_st(&st, no_adjust, &cands, &pr, &lists);
            order = Some(o.iter().map(|&i| cands[i].sym).collect());
        }
        od = order.clone();
        let folds = il_proc_folds(&tups, &x);
        {
            let mut fe = if has("foldext") { Some(FoldExt::new(&cands, &st, &x, order.as_deref())) } else { None };
            xf = il_apply_folds(&base, &folds, if has("foldorder") { order.as_deref() } else { None }, fe.as_mut(),
                                if has("foldaddr") { Some(&tups) } else { None });
        }
        if has("foldsim") && has("foldorder") {
            if let Some(order) = order {
                hooks.foldsim = Some(FoldSim {
                    folds,
                    base: base.clone(),
                    base_is_x,
                    x: xl.clone(),
                    tups: tups.clone(),
                    use_: use_.iter().map(|s| s.to_string()).collect(),
                    order,
                    pre: cands.iter().map(|c| (c.ranges.clone(), c.ranges_tup, c.apps.clone())).collect(),
                });
            }
        }
    } else if has("loadfold") {
        xf = XF { cands: il_apply_load_folds(&xf.cands, &il_load_folds(&tups, &x)), addr: IndexMap::new() };
    }
    il_relist(&st, &mut cands, &mut hooks.prefs_src, &mut hooks.prefs_by_region, &tups, &xl, base_is_x, &xf, use_, folding, None,
              od.as_deref());
    if has("order") {
        hooks.lists = Some(il_lists(&cands, &st, &tups, &x));
    }
    let mut g = f.clone_for_sim(Some(cands), Some(st));
    if has("order") {
        g.no_adjust = no_adjust;
    }
    // fold_info(g): the record's IL with its il_inputs options
    let mut fi = HashMap::new();
    if let Ok(v) = il::proc_folds(&tups, &x) {
        for (t, _d, uses, srcs) in v {
            fi.insert(t, (uses, srcs));
        }
    }
    let _ = g.folds.set(fi);
    (g, hooks)
}

// ------------------------------------------------------------------------------------------------ commands

pub const IL_MODEL: [&str; 8] = ["tied", "prefs", "useable", "anti", "order", "live", "avail", "index"];
pub const IL_READ: [&str; 7] = ["xavail", "regsets", "prefread", "fpflag", "antiread", "rbpread", "loadfold"];
pub const IL_FOLD: [&str; 11] = ["partlive", "defsplit", "tieread", "fpread", "rbpscore", "foldcost", "foldorder", "foldext", "foldaddr",
    "pwlist", "prefregion"];
pub const IL_SUB: [&str; 3] = ["subsume", "deadfirst", "ftc"];
pub const IL_SIM: [&str; 4] = ["foldsim", "e8regs", "zoneswitch", "swlive"];

/// cmd_ilmodel; 1 (with `Counter()` on stderr) when no record had an IL and a state
pub fn cmd_ilmodel(fns: &[Rec], xs: &[RecX], show: usize, extra: &[&str], out: &mut String) -> i32 {
    let keys = ["functions", "order same", "cands", "tied same", "window same", "prefs same", "useable n", "useable same", "anti same"];
    let mut cnt: HashMap<&str, i64> = HashMap::new();
    let mut bad: IndexMap<&str, Vec<String>> = IndexMap::new();
    let mut use_: Vec<&str> = vec!["tied", "prefs", "useable", "anti", "order"];
    use_.extend_from_slice(extra);
    let s = |v: Option<&str>| py::os(v);
    let w = |v: Option<Rg>| v.map(|(a, b)| P::Tuple(vec![P::Int(a), P::Int(b)])).unwrap_or(P::None);
    for (f, rx) in fns.iter().zip(xs.iter()) {
        if f.il.is_none() || f.state.is_none() {
            continue;
        }
        let (g, h) = il_model_state(f, rx, &use_);
        let gc = g.cands.as_ref().unwrap();
        let names = names_of(gc);
        let src = h.prefs_src.as_ref().unwrap_or_else(|| crate::die("KeyError: 'prefs_src'"));
        let mut given: HashMap<String, Given> = HashMap::new();
        *cnt.entry("functions").or_insert(0) += 1;
        let fc = f.cands.as_ref().unwrap_or_else(|| crate::die("KeyError: 'cands'"));
        let pr: Vec<i64> = fc.iter().map(model::traced_prio).collect();
        let o = model::order_of_st(f.st(), g.no_adjust, fc, &pr, h.lists.as_ref().unwrap());
        let same = o == (0..fc.len()).collect::<Vec<_>>();
        *cnt.entry("order same").or_insert(0) += same as i64;
        if !same {
            bad.entry("order").or_default().push(f.func.clone());
        }
        for (c0, c1) in fc.iter().zip(gc.iter()) {
            if c0.ranges.is_empty() {
                continue;
            }
            *cnt.entry("cands").or_insert(0) += 1;
            let (t0, t1) = (c0.tied.and_then(regname), c1.tied.and_then(regname));
            *cnt.entry("tied same").or_insert(0) += (t0 == t1) as i64;
            let (w0, w1) = (c0.prefwin, c1.prefwin);
            *cnt.entry("window same").or_insert(0) += ((t0, w0) == (t1, w1)) as i64;
            if (t0, w0) != (t1, w1) {
                bad.entry("tied").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(c0.name.clone()), s(t0), w(w0), s(t1), w(w1)]).repr());
            }
            let p0: Vec<Option<&'static str>> = c0.prefs0.iter().map(|n| regname(*n)).collect();
            let p1 = prefs_of(c1, &names, src, &|n| given.get(n).cloned());
            let p1o: Vec<Option<&'static str>> = p1.iter().map(|r| Some(*r)).collect();
            *cnt.entry("prefs same").or_insert(0) += (p0 == p1o) as i64;
            if p0 != p1o {
                bad.entry("prefs").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(c0.name.clone()),
                    P::List(p0.iter().map(|x| s(*x)).collect()), P::List(p1o.iter().map(|x| s(*x)).collect())]).repr());
            }
            if !c0.regions.is_empty() {
                given.insert(c1.name.clone(), if h.prefs_by_region {
                    Given::Regions(c0.regions.iter().map(|r| (r.first, r.last, alias(&r.reg))).collect())
                } else {
                    Given::One(alias(&c0.regions[0].reg))
                });
            }
            if c0.useable0.is_some() {
                *cnt.entry("useable n").or_insert(0) += 1;
                let (u0, u1) = (model::useable(c0), model::useable(c1));
                *cnt.entry("useable same").or_insert(0) += (u0 == u1) as i64;
                if u0 != u1 {
                    let (a, b) = (u0.unwrap_or_default(), u1.unwrap_or_default());
                    let d: BTreeSet<&str> = a.symmetric_difference(&b).cloned().collect();
                    bad.entry("useable").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(c0.name.clone()),
                        P::List(d.into_iter().map(|x| P::Str(x.to_string())).collect())]).repr());
                }
            }
            let (a0, a1) = (model::avoid(c0, f.st()), model::avoid(c1, g.st()));
            *cnt.entry("anti same").or_insert(0) += (a0 == a1) as i64;
            if a0 != a1 {
                let t = |v: &[&str]| P::Tuple(v.iter().map(|x| P::Str(x.to_string())).collect());
                bad.entry("anti").or_default().push(P::Tuple(vec![P::Str(f.func.clone()), P::Str(c0.name.clone()), t(a0), t(a1)]).repr());
            }
        }
    }
    for k in keys {
        out.push_str(&format!("ilmodel: {:<13} {}\n", k, cnt.get(k).copied().unwrap_or(0)));
    }
    for (k, v) in &bad {
        out.push_str(&format!("  {}: {}\n", k, v.len()));
        for b in v.iter().take(show) {
            out.push_str(&format!("     {}\n", b));
        }
    }
    if cnt.is_empty() { 1 } else { 0 }
}

/// cmd_ilfull: replay and sim with every input from the IL
pub fn cmd_ilfull(fns: &[Rec], xs: &[RecX], show: usize, use_: &[&str], out: &mut String) -> i32 {
    let mut gs = vec![];
    let mut hs = vec![];
    for (f, rx) in fns.iter().zip(xs.iter()) {
        if f.il.is_some() && f.state.is_some() {
            let (g, h) = il_model_state(f, rx, use_);
            gs.push(g);
            hs.push(h);
        } else {
            gs.push(f.clone_for_sim(None, None));
            hs.push(Hooks::default());
        }
    }
    out.push_str(&format!("on the IL's inputs ({}):\n", use_.join("+")));
    model::cmd_replay_h(&mut gs, &mut hs, show, out);
    model::cmd_sim_h(&mut gs, &mut hs, show, out);
    0
}

/// `c2scope ncolsim score EXPORT..`: the register model's score card. Per function and in total, the candidates whose
/// model register equals the traced one: replay (traced order and state), sim (the model's order, traced inputs) and,
/// when the export has the IL (`c2ncol --export --il`), il-replay / il-sim (every input from the IL, as ilfull).
/// W = one region, S = split (the same registers in the same order), N = no register (sim only decides those with the
/// IL's fold simulation). Buckets: function size by candidates (S < 30, M < 200, L), register width.
pub fn cmd_score(paths: &[String], show: usize, out: &mut String) -> i32 {
    use model::{ScoreRow, SCORE};
    let use_ = use_of("ilfull").unwrap().1;
    let mut all: Vec<(String, usize, Vec<ScoreRow>)> = vec![];
    for p in paths {
        let (fns, xs) = crate::data::load_x(std::slice::from_ref(p));
        for (f, rx) in fns.iter().zip(xs.iter()) {
            if !f.state.as_ref().map(|s| s.avail.is_some()).unwrap_or(false) {
                continue;
            }
            let n = f.cands.as_ref().map(|c| c.len()).unwrap_or(0);
            let mut rows = vec![];
            let mut junk = String::new();
            let mut run = |mode: &'static str, k: &dyn Fn(&mut String)| {
                SCORE.with(|s| *s.borrow_mut() = Some((mode, vec![])));
                k(&mut junk);
                rows.extend(SCORE.with(|s| s.borrow_mut().take()).unwrap().1);
            };
            run("replay", &|o| { model::cmd_replay(&mut [f.clone_for_sim(None, None)], 0, o); });
            run("sim", &|o| { model::cmd_sim(&mut [f.clone_for_sim(None, None)], 0, o); });
            if f.il.is_some() {
                let (g, h) = il_model_state(f, rx, &use_);
                let (mut gs, mut hs) = (vec![g], vec![h]);
                SCORE.with(|s| *s.borrow_mut() = Some(("il-replay", vec![])));
                model::cmd_replay_h(&mut gs, &mut hs, 0, &mut junk);
                rows.extend(SCORE.with(|s| s.borrow_mut().take()).unwrap().1);
                SCORE.with(|s| *s.borrow_mut() = Some(("il-sim", vec![])));
                model::cmd_sim_h(&mut gs, &mut hs, 0, &mut junk);
                rows.extend(SCORE.with(|s| s.borrow_mut().take()).unwrap().1);
            }
            if let Ok(t) = std::fs::read_to_string(std::path::Path::new(p).with_extension("slots.log")) {
                rows.extend(model::home_rows(f, &t));
            }
            all.push((format!("{}:{}", std::path::Path::new(p).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), f.func), n, rows));
        }
    }
    let cell = |rows: &[&ScoreRow], mode: &str, kind: char, class: Option<&str>| -> String {
        let v: Vec<&&ScoreRow> = rows.iter().filter(|r| r.mode == mode && r.kind == kind && class.map(|c| r.class == c).unwrap_or(true)).collect();
        if v.is_empty() { "-".into() } else { format!("{}/{}", v.iter().filter(|r| r.ok).count(), v.len()) }
    };
    const COLS: [(&str, char, Option<&str>); 10] = [("replay", 'W', Some("int")), ("replay", 'W', Some("xmm")), ("sim", 'W', Some("int")),
        ("sim", 'W', Some("xmm")), ("sim", 'S', None), ("il-sim", 'W', Some("int")), ("il-sim", 'W', Some("xmm")), ("il-sim", 'S', None),
        ("il-sim", 'N', None), ("home", 'H', None)];
    let head = format!("{:<44} {:>5} {:>2} {:>9} {:>9} {:>9} {:>9} {:>7} {:>9} {:>9} {:>7} {:>7} {:>6}\n", "function (export:name)", "cands", "sz",
        "rep int", "rep xmm", "sim int", "sim xmm", "sim S", "il int", "il xmm", "il S", "il N", "home");
    let line = |label: &str, n: String, sz: &str, rows: &[&ScoreRow]| -> String {
        let c: Vec<String> = COLS.iter().map(|&(m, k, cl)| cell(rows, m, k, cl)).collect();
        format!("{:<44} {:>5} {:>2} {:>9} {:>9} {:>9} {:>9} {:>7} {:>9} {:>9} {:>7} {:>7} {:>6}\n", label, n, sz, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9])
    };
    let bucket = |n: usize| if n < 30 { "S" } else if n < 200 { "M" } else { "L" };
    out.push_str("score card: right / decided, per function (rep = replay: traced order; sim: model order, traced inputs; il = every input from the IL)\n");
    out.push_str("W = whole lifetime in one register, S = split (same registers in order), N = no register\n");
    out.push_str("home = a value our listing gives a frame slot: own home (a parameter's) or a spill temporary; the model's kind (needs <export>.slots.log)\n");
    out.push_str(&head);
    for (label, n, rows) in &all {
        let r: Vec<&ScoreRow> = rows.iter().collect();
        let short: String = label.chars().take(44).collect();
        out.push_str(&line(&short, n.to_string(), bucket(*n), &r));
    }
    out.push('\n');
    out.push_str(&head);
    for b in ["S", "M", "L"] {
        let r: Vec<&ScoreRow> = all.iter().filter(|x| bucket(x.1) == b).flat_map(|x| x.2.iter()).collect();
        let k = all.iter().filter(|x| bucket(x.1) == b).count();
        out.push_str(&line(&format!("size {} ({} functions)", b, k), "".into(), b, &r));
    }
    for w in ["64", "32", "16", "8", "xmm", "-"] {
        let r: Vec<&ScoreRow> = all.iter().flat_map(|x| x.2.iter()).filter(|x| x.width == w).collect();
        if !r.is_empty() {
            out.push_str(&line(&format!("width {}", w), "".into(), "", &r));
        }
    }
    let r: Vec<&ScoreRow> = all.iter().flat_map(|x| x.2.iter()).collect();
    out.push_str(&line("total", all.iter().map(|x| x.1).sum::<usize>().to_string(), "", &r));
    if show > 0 {
        out.push_str("
wrong splits (il-sim, processing order):
");
        for (label, _, rows) in &all {
            for x in rows.iter().filter(|x| x.mode == "il-sim" && !x.detail.is_empty()).take(show) {
                out.push_str(&format!("  {}: {}
", label.chars().take(24).collect::<String>(), x.detail));
            }
        }
        out.push_str("\nhomes (listing: kind, zone@final offset; model: kind):\n");
        for (label, _, rows) in &all {
            for x in rows.iter().filter(|x| x.mode == "home").take(show) {
                out.push_str(&format!("  {}: {}\n", label.chars().take(24).collect::<String>(), x.detail));
            }
        }
    }
    0
}

/// the use sets of ncolsim.main's il commands
pub fn use_of(cmd: &str) -> Option<(bool, Vec<&'static str>)> {
    let cat = |parts: &[&[&'static str]]| -> Vec<&'static str> { parts.iter().flat_map(|p| p.iter().cloned()).collect() };
    let iu = crate::ilcmd::IL_USE;
    Some(match cmd {
        "ilmodel" => (true, cat(&[&IL_READ, &IL_FOLD, &IL_SIM])),
        "ilmodel-fold" => (true, cat(&[&IL_READ, &IL_FOLD])),
        "ilmodel-read" => (true, cat(&[&IL_READ])),
        "ilmodel-fit" => (true, vec![]),
        "ilfull" => (false, cat(&[&iu, &IL_MODEL, &IL_READ, &IL_FOLD, &IL_SIM])),
        "ilfull-fold" => (false, cat(&[&iu, &IL_MODEL, &IL_READ, &IL_FOLD])),
        "ilfull-read" => (false, cat(&[&iu, &IL_MODEL, &IL_READ])),
        "ilfull-sub" => (false, cat(&[&iu, &IL_MODEL, &IL_READ, &IL_FOLD, &IL_SUB])),
        "ilfull-fit" => (false, cat(&[&iu, &IL_MODEL])),
        _ => return None,
    })
}
