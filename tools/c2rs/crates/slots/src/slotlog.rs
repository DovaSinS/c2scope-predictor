//! `c2trace.py slots` (c2slots.main / run_one) in Rust: the traced log -> per function the snapshot (parse, infer,
//! snapshot), our listing's names (listing_slots, attach_listing), the model's check and the report.
//!
//!   c2scope slots trace SRC --func F [--keep DIR] [--export SNAP] [--all] [--tried N] [--quiet] [--what EDIT ..]
//!                       [--orig ORIG.s [--search] [--top K] [--limit N]] [--c2 BUILD] [-- <cl args>]
//!   c2scope slots trace --log LOG [--asm OUR.asm] --func F ..            the same from a kept log (--keep DIR's
//!                                                                         c2trace.log and <stem>.asm)
//! SRC compiles through trace::runner (17.00 x64). Not ported: the x86 --orig / --image path (orig_slots, orig_map
//! of 32-bit code; no x86 compiler is staged to check it) -> exit 2 with a note.

use crate::model::{base_run, Err, Res, Snap, Why};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use trace::pyjson::{self, J};

type R<T> = Result<T, Err>;

fn crash<T>(m: &str) -> R<T> {
    Err(Err::Crash(m.to_string()))
}

const ROLES: [&str; 18] = ["start", "pnew", "pnew_lod", "ptry", "pjoin", "pjoin_lod", "elem", "ctry", "cjoin", "cjoin_lod",
    "cnew_lod", "gs_join", "gs_new", "done", "redo", "sorted", "col", "mem"];
const ROLES_EXTRA: [&str; 2] = ["frame", "fend"];
const SYM9: &str = "{x},{x}>0x3c,{x}>0x20,{x}>0x38,{x}>4,{x}>0x1c,{x}>0>4$,{x}>0x2c,{x}>0x10,{x}>0>0x28";
const HOOKS14: [&str; 18] = [
    "@ColorStackElements@12=g10d123ac>0>0>4$,s1,g10d0faac>0,g10d0faa8>0,s2",
    "10beaf5a={SYM:eax},eax>0>0x1c,eax>0>0x18",
    "10beb009={LOD:eax}",
    "10beb143=ebx,edi,esi>4",
    "10beb1d8=ebx,{SYM:ebp}",
    "10beb222={LOD:eax}",
    "@colorElemental@12={SYM:s1},g10d0fa98>0,g10d0faa8>0",
    "10beb791=ebp,edi>4",
    "10beb81b=ebp",
    "10beb865={LOD:eax}",
    "10beb992={LOD:eax}",
    "@StkGSBufferLevel@4/xa0",
    "10bebb02=eax",
    "10beb25e=s5,s6,s7,s9",
    "10beb2d7=s5",
    "10beb36e=g10d0fa98>0,s5,s7,g10d0faa8>0,s16>0x5c,s16>0xac,g10d0fa94>0,g10d195cc>0>0x44c,g10d0d728>0,s16>0x48",
    "10beb584=s5,s8,eax",
    "10beb618=esi,esi>0x3c,ecx",
];
/// RULES (the x86 packer's defaults), in their order
fn rules_default() -> Vec<(String, J)> {
    vec![("tround".into(), J::Int(4)), ("undo".into(), J::Bool(true)), ("up".into(), J::Bool(false)), ("palign".into(), J::Bool(false)),
         ("capdef".into(), J::Int(4)), ("argarea".into(), J::Bool(false))]
}

pub struct Info {
    pub name: String,
    pub hooks: Vec<String>,
    pub roles: Vec<String>,
    pub bits: i64,
    pub next: i64,
    pub words: i64,
    pub v13: bool,
    pub sym: String,
    pub sorted: Option<Vec<String>>,
    pub gsbit: i64,
    pub gs_join_probe: bool,
    pub rules: Vec<(String, J)>,
    pub x64: bool,
}

fn to_j(v: &serde_json::Value) -> J {
    pyjson::parse(&v.to_string()).unwrap_or(J::Null)
}

/// c2slots.build_info
pub fn build_info(sel: Option<&str>) -> R<Info> {
    let b = c2core::Build::try_select(sel).map_err(Err::Exit)?;
    let Some(t) = &b.table else {
        return Ok(Info { name: "14.00".into(), hooks: HOOKS14.iter().map(|s| s.to_string()).collect(), roles: ROLES.iter().map(|s| s.to_string()).collect(),
                         bits: 64, next: 0xc, words: 4, v13: false, sym: SYM9.into(), sorted: None, gsbit: 0, gs_join_probe: false,
                         rules: rules_default(), x64: false });
    };
    let s = t.get("slots").filter(|v| !v.is_null());
    let allh = t.get("hooks").and_then(|h| h.get("slots"));
    let (Some(s), Some(allh)) = (s, allh) else {
        return Err(Err::Exit(format!("c2 {}: the slots probes are not ported (no hooks.slots / slots in its build table)", b.name)));
    };
    let names: Vec<&str> = ROLES.iter().chain(ROLES_EXTRA.iter()).cloned().collect();
    let allh: Vec<&serde_json::Value> = allh.as_array().map(|a| a.iter().collect()).unwrap_or_default();
    let tr = |v: &serde_json::Value| match v { serde_json::Value::Null => false, serde_json::Value::String(x) => !x.is_empty(), _ => true };
    let hooks = allh.iter().filter(|h| tr(h)).map(|h| h.as_str().unwrap_or("").to_string()).collect();
    let roles = allh.iter().enumerate().filter(|(_, h)| tr(h)).map(|(k, _)| names.get(k).copied().unwrap_or("?").to_string()).collect();
    let sbv = s.get("sbv");
    let gi = |o: Option<&serde_json::Value>, k: &str| o.and_then(|x| x.get(k)).and_then(|x| x.as_i64()).unwrap_or(0);
    let rules = rules_default().into_iter().map(|(k, d)| {
        let v = s.get(&k).map(to_j).unwrap_or(d);
        (k, v)
    }).collect();
    Ok(Info {
        name: b.name.clone(),
        hooks,
        roles,
        bits: gi(sbv, "bits"),
        next: gi(sbv, "next"),
        words: gi(sbv, "words"),
        v13: s.get("v13").and_then(|x| x.as_bool()).unwrap_or(false),
        sym: s.get("sym").and_then(|x| x.as_str()).unwrap_or(SYM9).to_string(),
        sorted: s.get("sorted").and_then(|x| x.as_array()).map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()),
        gsbit: s.get("gsbit").and_then(|x| x.as_i64()).unwrap_or(0),
        gs_join_probe: s.get("gs_join_probe").map(|x| x.as_bool().unwrap_or(false)).unwrap_or(false),
        rules,
        x64: t.get("arch").and_then(|x| x.as_str()) == Some("x64"),
    })
}

/// c2slots.expand
pub fn expand(h: &str, info: &Info) -> String {
    let rl = Regex::new(r"\{LOD:([^}]+)\}").unwrap();
    let rs = Regex::new(r"\{SYM:([^}]+)\}").unwrap();
    let nx = format!(">0x{:x}", info.next);
    let h = rl.replace_all(h, |c: &regex::Captures| {
        (0..12).map(|k| format!("{}>0{}#{}", &c[1], nx.repeat(k), info.words)).collect::<Vec<_>>().join(",")
    }).into_owned();
    rs.replace_all(&h, |c: &regex::Captures| info.sym.replace("{x}", &c[1])).into_owned()
}

// ------------------------------------------------------------------------------------------------ trace parsing

fn val(v: &str) -> R<J> {
    if v == "?" {
        return Ok(J::Null);
    }
    if v.starts_with('"') {
        return Ok(J::Str(v.trim_matches('"').to_string()));
    }
    if v.starts_with('[') {
        let inner = &v[1..v.len().saturating_sub(1).max(1)];
        let mut out = vec![];
        for x in inner.split_whitespace() {
            out.push(if x == "?" { J::Null } else { J::Int(hex(x)?) });
        }
        return Ok(J::List(out));
    }
    Ok(J::Int(hex(v)?))
}

fn hex(s: &str) -> R<i64> {
    let t = s.trim();
    let t2 = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    i64::from_str_radix(&t2.replace('_', ""), 16).or_else(|_| crash(&format!("ValueError: invalid literal for int() with base 16: '{}'", s)))
}

fn s32(x: &J) -> J {
    match x {
        J::Int(v) if *v >= 1 << 31 => J::Int(v - (1 << 32)),
        o => o.clone(),
    }
}

fn at(v: &[J], i: usize) -> R<&J> {
    v.get(i).ok_or_else(|| Err::Crash("IndexError: list index out of range".into()))
}

fn ji(v: &J) -> Option<i64> {
    match v {
        J::Int(i) => Some(*i),
        J::Bool(b) => Some(*b as i64),
        _ => None,
    }
}

fn or0(v: &J) -> R<i64> {
    match v {
        J::Null => Ok(0),
        _ if !v.truthy() => Ok(0),
        J::Int(i) => Ok(*i),
        J::Bool(b) => Ok(*b as i64),
        _ => crash("TypeError: unsupported operand type(s) for &"),
    }
}

fn ii(v: &J) -> R<i64> {
    ji(v).ok_or_else(|| Err::Crash(format!("TypeError: an int is required, not {}", v.py_str())))
}

/// c2slots.lod_bits: (the element indices, False or the last index covered when the set has more than 12 nodes)
fn lod_bits(nodes: &[J], info: &Info) -> R<(Vec<i64>, Option<i64>)> {
    let (mut out, mut trunc, mut last): (HashSet<i64>, bool, i64) = (HashSet::new(), false, -1);
    for (k, n) in nodes.iter().enumerate() {
        let J::List(n) = n else { break };
        if n.first().map(|x| matches!(x, J::Null)).unwrap_or(true) {
            if n.is_empty() {
                return crash("IndexError: list index out of range");
            }
            break;
        }
        let (base, nxt, mut bits);
        if info.bits == 64 {
            if n.len() != 4 {
                return crash("ValueError: not enough values to unpack");
            }
            base = ii(&n[0])?;
            bits = (or0(&n[1])? as u64 | ((or0(&n[2])? as u64) << 32)) as u128;
            nxt = n[3].clone();
        } else {
            if n.len() != 3 {
                return crash("ValueError: not enough values to unpack");
            }
            base = ii(&n[0])?;
            nxt = n[1].clone();
            bits = or0(&n[2])? as u64 as u128;
        }
        let mut i = 0;
        while bits != 0 {
            if bits & 1 != 0 {
                out.insert(base + i);
            }
            bits >>= 1;
            i += 1;
        }
        last = base + info.bits - 1;
        if k == 11 && nxt.truthy() {
            trunc = true;
        }
        if !nxt.truthy() {
            break;
        }
    }
    let mut v: Vec<i64> = out.into_iter().collect();
    v.sort();
    Ok((v, if trunc { Some(last) } else { None }))
}

/// c2slots._sym: the SYM fields as an ordered dict
fn sym(v: &[J], k: usize) -> R<IndexMap<String, J>> {
    let kf = or0(at(v, k + 4)?)?;
    let mut name = at(v, k + 6)?.clone();
    let tnum = at(v, k + 9)?.clone();
    if !name.truthy() && (kf & 0xff) == 4 && matches!(tnum, J::Int(_) | J::Bool(_)) && !matches!(at(v, k)?, J::Null) {
        name = J::Str(format!("$T{}", ji(&tnum).unwrap()));
    }
    let mut m = IndexMap::new();
    m.insert("sym".into(), v[k].clone());
    m.insert("idx".into(), at(v, k + 1)?.clone());
    m.insert("size".into(), s32(at(v, k + 2)?));
    m.insert("uses".into(), at(v, k + 3)?.clone());
    m.insert("kind".into(), J::Int(kf & 0xff));
    m.insert("fl5".into(), J::Int(kf >> 8 & 0xff));
    m.insert("fl6".into(), J::Int(kf >> 16 & 0xff));
    m.insert("fl7".into(), J::Int(kf >> 24 & 0xff));
    m.insert("key".into(), at(v, k + 5)?.clone());
    m.insert("name".into(), if matches!(name, J::Str(_)) { name } else { J::Null });
    m.insert("align".into(), J::Int(or0(at(v, k + 7)?)? & 0xff));
    m.insert("ty".into(), J::Int(or0(at(v, k + 8)?)? & 0xffff));
    m.insert("tnum".into(), tnum);
    Ok(m)
}

#[derive(Clone)]
struct Run {
    idx: i64,
    tries: Vec<(String, J, J)>,
    res: Option<(String, J)>,
    ncol: Option<J>,
    gs: i64,
}

#[derive(Clone, Copy)]
enum Cur {
    Run(usize),
    P(i64),
}

pub struct Func {
    pub name: J,
    nstack: J,
    elems: IndexMap<i64, IndexMap<String, J>>,
    params: Vec<i64>,
    runs: Vec<Vec<Run>>,
    cols: Vec<(J, J, Vec<(J, J)>)>,
    pend: Vec<(J, Vec<(String, J, J)>)>,
    done: Option<IndexMap<String, J>>,
    redo: bool,
    sorted: Option<IndexMap<String, J>>,
    frame: Option<IndexMap<String, J>>,
}

fn obj(m: &IndexMap<String, J>) -> J {
    J::Obj(m.clone())
}

fn g<'a>(m: &'a IndexMap<String, J>, k: &str) -> &'a J {
    m.get(k).unwrap_or(&J::Null)
}

fn eidx(e: &IndexMap<String, J>) -> R<i64> {
    ii(g(e, "idx"))
}

fn pend_pop(p: &mut Vec<(J, Vec<(String, J, J)>)>, k: i64) -> Vec<(String, J, J)> {
    match p.iter().position(|(a, _)| ji(a) == Some(k)) {
        Some(i) => p.remove(i).1,
        None => vec![],
    }
}

fn merge(old: Option<&IndexMap<String, J>>, e: IndexMap<String, J>) -> IndexMap<String, J> {
    let mut o = old.cloned().unwrap_or_default();
    for (k, v) in e {
        o.insert(k, v);
    }
    o
}

/// c2slots.parse
pub fn parse(log: &str, info: &Info) -> R<Vec<Func>> {
    let mut funcs: Vec<Func> = vec![];
    let (mut f, mut cur, mut col): (Option<usize>, Option<Cur>, Option<usize>) = (None, None, None);
    let mut ctx: HashMap<String, (Option<usize>, Option<Cur>, Option<usize>)> = HashMap::new();
    let mut thr = "0".to_string();
    for ln in crate::pylines(log) {
        if ln.starts_with("# thread ") {
            ctx.insert(thr.clone(), (f, cur, col));
            thr = ln.split_whitespace().nth(2).unwrap_or("").to_string();
            (f, cur, col) = ctx.get(&thr).cloned().unwrap_or((None, None, None));
            continue;
        }
        let h2: String = ln.chars().take(2).collect();
        if !ln.contains('|') || (h2 != "E " && h2 != "X ") {
            continue;
        }
        let (head, rest) = ln.split_once('|').unwrap();
        let fh: Vec<&str> = head.split_whitespace().collect();
        let ri: usize = fh.get(3).and_then(|x| x.parse().ok()).ok_or_else(|| Err::Crash("IndexError".into()))?;
        let role = info.roles.get(ri).ok_or_else(|| Err::Crash("IndexError: list index out of range".into()))?.as_str();
        let mut v: Vec<J> = vec![];
        for x in trace::split(rest) {
            v.push(val(&x)?);
        }
        let mut regs = vec![];
        for x in fh.iter().skip(4) {
            regs.push(hex(x)?);
        }
        if role == "start" {
            funcs.push(Func { name: at(&v, 0)?.clone(), nstack: at(&v, 2)?.clone(), elems: IndexMap::new(), params: vec![], runs: vec![vec![]],
                              cols: vec![], pend: vec![], done: None, redo: false, sorted: None, frame: None });
            let _ = at(&v, 3)?;
            f = Some(funcs.len() - 1);
            cur = None;
            col = None;
            continue;
        }
        let Some(fi) = f else { continue };
        let F = &mut funcs[fi];
        if role == "frame" {
            if *at(&v, 0)? == F.name && F.frame.is_none() {
                let mut m = IndexMap::new();
                m.insert("A".to_string(), s32(at(&v, 1)?));
                m.insert("F".into(), s32(at(&v, 2)?));
                m.insert("pushed".into(), s32(at(&v, 3)?));
                m.insert("B".into(), s32(at(&v, 4)?));
                if v.len() >= 12 {
                    let rsp = J::Int((ii(&v[7])? + 5 * 0x64) & 0xffffffff);
                    m.insert("lrsp".into(), J::Bool(v[5] == rsp));
                    m.insert("prsp".into(), J::Bool(v[6] == rsp));
                    m.insert("dyn".into(), J::Int(ii(&v[8])? & 1));
                    m.insert("cap".into(), v[9].clone());
                    m.insert("alloca".into(), J::Bool(ii(&v[10])? & 0x1000 != 0 || ii(&v[11])? & 0x100 != 0));
                }
                F.frame = Some(m);
            }
            continue;
        }
        if role == "fend" {
            if *at(&v, 0)? == F.name && F.frame.is_some() && !F.frame.as_ref().unwrap().contains_key("Fend") {
                let x = s32(at(&v, 1)?);
                F.frame.as_mut().unwrap().insert("Fend".into(), x);
            }
            continue;
        }
        match role {
            "pnew" => {
                let mut e = sym(&v, 0)?;
                e.insert("ssize".into(), s32(at(&v, 10)?));
                e.insert("poff".into(), s32(at(&v, 11)?));
                e.insert("param".into(), J::Bool(true));
                let i = eidx(&e)?;
                F.elems.insert(i, e);
                F.params.push(i);
                cur = Some(Cur::P(i));
            }
            "pnew_lod" | "pjoin_lod" | "cjoin_lod" | "cnew_lod" => {
                if let Some(c) = cur {
                    let (bits, tr) = lod_bits(&v, info)?;
                    let idx = match c { Cur::P(i) => i, Cur::Run(k) => F.runs.last().unwrap()[k].idx };
                    let ce = F.elems.get_mut(&idx).ok_or_else(|| Err::Crash(format!("KeyError: {}", idx)))?;
                    ce.insert("lod".into(), J::List(bits.into_iter().map(J::Int).collect()));
                    ce.insert("lodtrunc".into(), tr.map(J::Int).unwrap_or(J::Bool(false)));
                    if role == "cnew_lod" {
                        match c {
                            Cur::P(_) => return crash("KeyError: 'ncol'"),
                            Cur::Run(k) => {
                                let r = &mut F.runs.last_mut().unwrap()[k];
                                let n = r.ncol.clone().ok_or_else(|| Err::Crash("KeyError: 'ncol'".into()))?;
                                r.res = Some(("c".into(), n));
                            }
                        }
                    }
                }
            }
            "ptry" => {
                let k = at(&v, 1)?.clone();
                let t = ("p".to_string(), at(&v, 0)?.clone(), s32(at(&v, 2)?));
                match F.pend.iter_mut().find(|(a, _)| *a == k) {
                    Some(e) => e.1.push(t),
                    None => F.pend.push((k, vec![t])),
                }
            }
            "pjoin" | "elem" => {
                let mut e = sym(&v, if role == "pjoin" { 1 } else { 0 })?;
                e.insert("param".into(), J::Bool(false));
                let i = eidx(&e)?;
                let m = merge(F.elems.get(&i), e);
                F.elems.insert(i, m);
                let tries = pend_pop(&mut F.pend, i);
                let r = if role == "pjoin" {
                    Run { idx: i, tries, res: Some(("p".into(), at(&v, 0)?.clone())), ncol: None, gs: 0 }
                } else {
                    Run { idx: i, tries, res: None, ncol: Some(at(&v, 10)?.clone()), gs: 0 }
                };
                F.runs.last_mut().unwrap().push(r);
                cur = Some(Cur::Run(F.runs.last().unwrap().len() - 1));
            }
            "ctry" => match cur {
                Some(Cur::P(_)) => return crash("KeyError: 'tries'"),
                Some(Cur::Run(k)) => {
                    let t = ("c".to_string(), at(&v, 0)?.clone(), s32(at(&v, 1)?));
                    F.runs.last_mut().unwrap()[k].tries.push(t);
                }
                None => {}
            },
            "cjoin" => {
                if let Some(Cur::Run(k)) = cur {
                    F.runs.last_mut().unwrap()[k].res = Some(("c".into(), at(&v, 0)?.clone()));
                }
            }
            "gs_join" | "gs_new" => {
                if let Some(Cur::Run(k)) = cur {
                    if role == "gs_new" || fh[0] == "X" || (!v.is_empty() && info.gs_join_probe) {
                        let lvl = (if fh[0] == "X" { *regs.first().ok_or_else(|| Err::Crash("IndexError".into()))? } else { ii(at(&v, 0)?)? }) & 0xff;
                        F.runs.last_mut().unwrap()[k].gs = if !info.v13 { lvl } else { 1 };
                    }
                }
            }
            "done" => {
                let mut m = IndexMap::new();
                for (j, k) in ["T", "npc", "ebp", "joins"].iter().enumerate() {
                    m.insert(k.to_string(), v.get(j).cloned().unwrap_or(J::Null));
                }
                F.done = Some(m);
                cur = None;
            }
            "redo" => {
                let _ = at(&v, 0)?;
                F.redo = true;
                F.runs.push(vec![]);
                cur = None;
            }
            "sorted" => {
                let mut m = IndexMap::new();
                let mut put = |k: &str, x: J| { m.insert(k.to_string(), x); };
                if let Some(names) = &info.sorted {
                    let d: HashMap<&str, J> = names.iter().map(|s| s.as_str()).zip(v.iter().cloned()).collect();
                    let dg = |k: &str| d.get(k).cloned().unwrap_or(J::Null);
                    let pad = dg("pad");
                    put("ncol", dg("ncol"));
                    put("T", dg("T"));
                    put("ebp", if dg("ebp").truthy() { dg("ebp") } else { J::Int(0) });
                    put("nparams", dg("nparams"));
                    put("arraypad", pad.clone());
                    put("fflags", dg("fflags"));
                    put("ebpadj", s32(&if dg("ebpadj").truthy() { dg("ebpadj") } else { J::Int(0) }));
                    put("gs", J::Bool(or0(&dg("gsopt"))? & info.gsbit != 0 && pad.truthy()));
                    put("gscopies", J::Bool(or0(&dg("fflags"))? & 1 != 0));
                    put("alloc", s32(&dg("alloc")));
                    put("cap", dg("cap"));
                    put("dalign", dg("dalign"));
                } else {
                    let n = if info.v13 { 11 } else { 10 };
                    if v.len() < n {
                        return crash("ValueError: not enough values to unpack");
                    }
                    put("ncol", v[0].clone());
                    put("T", v[1].clone());
                    put("ebp", v[2].clone());
                    put("nparams", v[3].clone());
                    put("arraypad", v[4].clone());
                    put("fflags", v[5].clone());
                    put("ebpadj", s32(&v[6]));
                    let gsb = if info.v13 { 1 } else { 0x20000 };
                    put("gs", J::Bool(or0(&v[7])? & gsb != 0 && v[4].truthy()));
                    put("gscopies", J::Bool(!info.v13 && or0(&v[5])? & 1 != 0));
                    put("alloc", s32(&v[8]));
                    put("cap", v[9].clone());
                    put("dalign", if info.v13 { v[10].clone() } else { J::Int(4) });
                }
                F.sorted = Some(m);
                cur = None;
            }
            "col" => {
                F.cols.push((at(&v, 0)?.clone(), s32(at(&v, 1)?), vec![]));
                col = Some(F.cols.len() - 1);
            }
            "mem" => {
                if let Some(c) = col {
                    let m = (at(&v, 1)?.clone(), s32(at(&v, 2)?));
                    F.cols[c].2.push(m);
                }
            }
            _ => {}
        }
    }
    Ok(funcs)
}

// ------------------------------------------------------------------------------------------------ the snapshot

fn tri(t: &(String, J, J)) -> J {
    J::List(vec![J::Str(t.0.clone()), t.1.clone(), t.2.clone()])
}

/// c2slots.infer (on the snapshot's element dicts)
fn infer(f: &Func, elems: &mut IndexMap<i64, IndexMap<String, J>>, s: &IndexMap<String, J>, info: &Info, palign: bool) -> R<()> {
    let trunc_of = |x: &IndexMap<String, J>| match x.get("lodtrunc") {
        None | Some(J::Null) | Some(J::Bool(false)) => None,
        Some(o) => Some(o.clone()),
    };
    if !elems.values().any(|x| trunc_of(x).is_some()) {
        return Ok(());
    }
    let mut l: HashMap<i64, Vec<i64>> = HashMap::new();
    for (i, x) in elems.iter() {
        let mut v = vec![];
        if let J::List(a) = g(x, "lod") {
            for b in a {
                let b = ii(b)?;
                if !v.contains(&b) {
                    v.push(b);
                }
            }
        }
        l.insert(*i, v);
    }
    let never = |x: &IndexMap<String, J>| g(x, "never").truthy();
    let gsfunc = g(s, "gs").truthy() || (g(s, "gscopies").truthy() && !info.v13);
    let mut inferred: Vec<(i64, i64)> = vec![];
    for (k, run) in f.runs.iter().enumerate() {
        if run.is_empty() {
            continue;
        }
        let mut members: Vec<(J, Vec<i64>)> = vec![];
        let mut final_: HashMap<i64, J> = HashMap::new();
        if k == 0 {
            for (c, p) in f.params.iter().enumerate() {
                members.push((J::Int(c as i64), vec![*p]));
            }
        }
        for r in run {
            if let Some(res) = &r.res {
                final_.insert(r.idx, res.1.clone());
            }
        }
        if k == 0 {
            for (c, p) in f.params.iter().enumerate() {
                final_.insert(*p, J::Int(c as i64));
            }
        }
        for r in run {
            let e = r.idx;
            let Some(x) = elems.get(&e) else { continue };
            let xsize = ii(g(x, "size"))?;
            for (kind, c, csz) in &r.tries {
                if let Some(res) = &r.res {
                    if (*kind == res.0 || kind == "c") && *c == res.1 {
                        continue;
                    }
                }
                if !matches!(csz, J::Null) {
                    let cs = ii(csz)?;
                    if xsize > if kind == "p" { cs } else { 2 * cs } {
                        continue;
                    }
                }
                if kind == "p" && gsfunc && !info.v13 {
                    continue;
                }
                if kind == "p" && palign {
                    if let Some(ci) = ji(c).filter(|ci| *ci >= 0 && (*ci as usize) < f.params.len()) {
                        let po = elems.get(&f.params[ci as usize]).map(|p| g(p, "poff").clone()).unwrap_or(J::Null);
                        let a = match x.get("align") { None => 1, Some(v) => ii(v)? };
                        let al = if a >= 1 { 1i64 << (a - 1) } else { 1 };
                        match ji(&po) {
                            None => continue,
                            Some(po) if (po - 8).abs() % al != 0 => continue,
                            _ => {}
                        }
                    }
                }
                let mm: Vec<i64> = members.iter().find(|(a, _)| a == c).map(|(_, m)| m.clone()).unwrap_or_default();
                let conf = |a: i64, b: i64| never(&elems[&a]) || never(&elems[&b]) || l[&a].contains(&b) || l[&b].contains(&a);
                if mm.iter().any(|&m| conf(e, m)) {
                    continue;
                }
                let unknown = |x: i64, b: i64| match trunc_of(&elems[&x]) {
                    Some(t) => ji(&t).map(|t| b > t).unwrap_or(true),
                    None => false,
                };
                let cands: Vec<i64> = mm.iter().cloned().filter(|&m| (unknown(e, m) || unknown(m, e)) && final_.get(&m) != final_.get(&e)).collect();
                for m in cands {
                    if !l[&e].contains(&m) {
                        l.get_mut(&e).unwrap().push(m);
                    }
                    if !l[&m].contains(&e) {
                        l.get_mut(&m).unwrap().push(e);
                    }
                    inferred.push((e, m));
                    inferred.push((m, e));
                }
            }
            if let Some(res) = &r.res {
                match members.iter_mut().find(|(a, _)| *a == res.1) {
                    Some(m) => m.1.push(e),
                    None => members.push((res.1.clone(), vec![e])),
                }
            }
        }
    }
    for (a, b) in inferred {
        let x = elems.get_mut(&a).unwrap();
        match x.get_mut("inferred") {
            Some(J::List(v)) => v.push(J::Int(b)),
            _ => {
                x.insert("inferred".into(), J::List(vec![J::Int(b)]));
            }
        }
    }
    for (i, x) in elems.iter_mut() {
        if x.get("inferred").map(|v| v.truthy()).unwrap_or(false) {
            let mut v = l[i].clone();
            v.sort();
            x.insert("lod".into(), J::List(v.into_iter().map(J::Int).collect()));
        }
    }
    Ok(())
}

/// c2slots.snapshot -> the snapshot as Python's dict
pub fn snapshot(f: &Func, info: &Info, lst: &IndexMap<i64, IndexMap<String, J>>) -> R<J> {
    let run = f.runs.last().unwrap();
    let mut elems: IndexMap<i64, IndexMap<String, J>> = IndexMap::new();
    for (i, x) in &f.elems {
        let mut y = IndexMap::new();
        for k in ["idx", "size", "uses", "param", "kind", "fl6", "fl7", "key", "name", "align", "ty", "ssize", "poff", "lod", "lodtrunc", "tnum"] {
            y.insert(k.to_string(), g(x, k).clone());
        }
        y.insert("never".into(), J::Bool(or0(g(x, "fl6"))? & 4 != 0));
        y.insert("gs".into(), J::Int(0));
        elems.insert(*i, y);
    }
    for r in run {
        if let Some(e) = elems.get_mut(&r.idx) {
            e.insert("gs".into(), J::Int(r.gs));
        }
    }
    let s = f.sorted.clone().unwrap_or_default();
    let palign = info.rules.iter().any(|(k, v)| k == "palign" && v.truthy());
    infer(f, &mut elems, &s, info, palign)?;
    let mut fnm = IndexMap::new();
    let done = f.done.clone();
    fnm.insert("npc".to_string(), done.as_ref().map(|d| g(d, "npc").clone()).unwrap_or(J::Null));
    for (k, sk) in [("ebp", "ebp"), ("nparams", "nparams"), ("gs", "gs"), ("gscopies", "gscopies"), ("alloc", "alloc"), ("cap", "cap"),
                    ("dalign", "dalign"), ("ebpadj", "ebpadj")] {
        fnm.insert(k.to_string(), g(&s, sk).clone());
    }
    fnm.insert("v13".into(), J::Bool(info.v13));
    fnm.insert("T".into(), g(&s, "T").clone());
    fnm.insert("ncol".into(), g(&s, "ncol").clone());
    if info.rules != rules_default() {
        for (k, v) in &info.rules {
            fnm.insert(k.clone(), v.clone());
        }
    }
    if let Some(fr) = &f.frame {
        if !fr.is_empty() {
            fnm.insert("frame".into(), obj(fr));
        }
    }
    let runj: Vec<J> = run.iter().map(|r| {
        let mut m = IndexMap::new();
        m.insert("idx".to_string(), J::Int(r.idx));
        m.insert("tries".into(), J::List(r.tries.iter().map(tri).collect()));
        m.insert("res".into(), r.res.as_ref().map(|(a, b)| J::List(vec![J::Str(a.clone()), b.clone()])).unwrap_or(J::Null));
        m.insert("ncol".into(), r.ncol.clone().unwrap_or(J::Null));
        J::Obj(m)
    }).collect();
    let cols: Vec<J> = f.cols.iter().map(|(c, b, ms)| {
        let mut m = IndexMap::new();
        m.insert("c".to_string(), c.clone());
        m.insert("base".into(), b.clone());
        m.insert("members".into(), J::List(ms.iter().map(|(a, b)| J::List(vec![a.clone(), b.clone()])).collect()));
        J::Obj(m)
    }).collect();
    let mut obs = IndexMap::new();
    obs.insert("run".to_string(), J::List(runj));
    obs.insert("undo".into(), J::Bool(f.redo));
    obs.insert("cols".into(), J::List(cols));
    obs.insert("done".into(), done.map(|d| J::Obj(d)).unwrap_or(J::Null));
    let mut out = IndexMap::new();
    out.insert("build".to_string(), J::Str(info.name.clone()));
    out.insert("func".into(), f.name.clone());
    out.insert("nstack".into(), f.nstack.clone());
    out.insert("params".into(), J::List(f.params.iter().map(|p| J::Int(*p)).collect()));
    out.insert("elems".into(), J::Obj(elems.into_iter().map(|(k, v)| (k.to_string(), J::Obj(v))).collect()));
    out.insert("fn".into(), J::Obj(fnm));
    out.insert("obs".into(), J::Obj(obs));
    out.insert("listing".into(), J::Obj(lst.iter().map(|(k, v)| (k.to_string(), J::Obj(v.clone()))).collect()));
    Ok(J::Obj(out))
}

// ------------------------------------------------------------------------------------------------ listing

/// c2slots.listing_slots: {listing symbol: (off, size, refs, line)} for one function of a /FAsc listing
pub fn listing_slots(asm: &str, func: &str) -> Result<IndexMap<String, (i64, Option<i64>, i64, Option<i64>)>, String> {
    let raw = std::fs::read(asm).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).replace("\r\n", "\n").replace('\r', "\n");
    let (i, j) = c2core::listing::listing_proc(&text, func)?;
    let symline = Regex::new(r"^(\S+) = (-?\d+)\s*(?:; size = (\d+))?\s*$").unwrap();
    let opsym = Regex::new(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)").unwrap();
    let lnre = Regex::new(r"^; (\d+)\s*:").unwrap();
    let head = crate::pylines(&text[..i]);
    let mut syms: IndexMap<String, (i64, Option<i64>, i64, Option<i64>)> = IndexMap::new();
    let start = head.len().saturating_sub(4000);
    for ln in head[start..].iter().rev() {
        let Some(m) = symline.captures(ln) else {
            if !syms.is_empty() || ln.trim().is_empty() || ln.starts_with(';') || ln.contains("PROC") || ln.contains("ENDP") {
                if !syms.is_empty() && !ln.starts_with('_') && !ln.starts_with('$') && !ln.starts_with("tv") {
                    break;
                }
                continue;
            }
            break;
        };
        syms.insert(m[1].to_string(), (m[2].parse().unwrap_or(0), m.get(3).map(|x| x.as_str().parse().unwrap_or(0)), 0, None));
    }
    let mut line = None;
    for ln in crate::pylines(&text[i..j]) {
        if let Some(m) = lnre.captures(ln) {
            line = m[1].parse().ok();
            continue;
        }
        let code = ln.split(';').next().unwrap_or("");
        for m in opsym.captures_iter(code) {
            if let Some(s) = syms.get_mut(&m[1]) {
                s.2 += 1;
                if s.3.is_none() {
                    s.3 = line;
                }
            }
        }
    }
    Ok(syms)
}

fn frame_deltas(fr: &IndexMap<String, J>) -> R<(i64, i64)> {
    let b = |k: &str| fr.get(k).map(|v| v.truthy()).unwrap_or(true);
    let (lrsp, prsp) = (b("lrsp"), b("prsp"));
    let i = |k: &str| fr.get(k).map(ii).unwrap_or_else(|| crash(&format!("KeyError: '{}'", k)));
    let (a, f, bb, pushed) = (i("A")?, i("F")?, i("B")?, i("pushed")?);
    let gone = if fr.get("Fend") == Some(&J::Int(0)) && f != 0 { f } else { 0 };
    Ok((if lrsp && bb == a { a } else { a - bb }, f + pushed - if prsp { 0 } else { bb } - gone))
}

/// c2slots.attach_listing
pub fn attach_listing(f: &Func, syms: &IndexMap<String, (i64, Option<i64>, i64, Option<i64>)>) -> R<IndexMap<i64, IndexMap<String, J>>> {
    let mut offs: HashMap<i64, Option<i64>> = HashMap::new();
    for (c, _b, ms) in &f.cols {
        for (i, off) in ms {
            let i = ii(i)?;
            let mut o = ji(off);
            if let (Some(fr), Some(x)) = (&f.frame, o) {
                if !fr.is_empty() {
                    let (d, dp) = frame_deltas(fr)?;
                    let isp = ji(c).map(|c| c < f.params.len() as i64).unwrap_or(false);
                    o = Some(x + if isp { dp } else { d });
                }
            }
            offs.insert(i, o);
        }
    }
    let mut used: HashSet<String> = HashSet::new();
    let mut by: IndexMap<String, Vec<String>> = IndexMap::new();
    for n in syms.keys() {
        let k = if !n.starts_with('$') { n.split('$').next().unwrap().to_string() } else { n.clone() };
        by.entry(k).or_default().push(n.clone());
    }
    let mut out = IndexMap::new();
    for (i, e) in &f.elems {
        let cands: Vec<String> = match g(e, "name") {
            J::Str(nm) if !nm.is_empty() => {
                let stem = if nm.starts_with('$') { nm.clone() } else { nm.split('$').next().unwrap().to_string() };
                let mut c: Vec<String> = by.get(&stem).cloned().unwrap_or_default();
                c.extend(by.get(&format!("_{}", stem)).cloned().unwrap_or_default());
                if syms.contains_key(nm) {
                    c.push(nm.clone());
                }
                c.into_iter().filter(|n| !used.contains(n)).collect()
            }
            _ => {
                let key = g(e, "key");
                let kv = if key.truthy() { key.py_str() } else { "-1".into() };
                let t = format!("tv{}", kv);
                if syms.contains_key(&t) { vec![t] } else { vec![] }
            }
        };
        let want = offs.get(i).cloned().flatten();
        let mut pick: Vec<&String> = cands.iter().filter(|n| Some(syms[*n].0) == want && offs.contains_key(i)).collect();
        if pick.is_empty() && cands.len() == 1 {
            pick = vec![&cands[0]];
        }
        if let Some(n) = pick.first() {
            let n = (*n).clone();
            used.insert(n.clone());
            let s = syms[&n];
            let mut m = IndexMap::new();
            m.insert("lname".to_string(), J::Str(n));
            m.insert("loff".into(), J::Int(s.0));
            m.insert("lsize".into(), s.1.map(J::Int).unwrap_or(J::Null));
            m.insert("lrefs".into(), J::Int(s.2));
            m.insert("line".into(), s.3.map(J::Int).unwrap_or(J::Null));
            out.insert(*i, m);
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ check, report

fn pylist(v: &[String]) -> String {
    format!("[{}]", v.join(", "))
}

fn jl(v: &J) -> Vec<J> {
    match v {
        J::List(l) => l.clone(),
        _ => vec![],
    }
}

fn ofs(o: Option<i64>) -> String {
    o.map(|x| x.to_string()).unwrap_or_else(|| "None".into())
}

/// c2slots.check
pub fn check(sj: &J, res: &Res) -> R<Vec<String>> {
    let obs = sj.get("obs").unwrap();
    let mut bad = vec![];
    let ocols = jl(obs.get("cols").unwrap_or(&J::Null));
    if ocols.is_empty() {
        return Ok(vec!["no offset events in the trace".into()]);
    }
    let undo = obs.get("undo").map(|v| v.truthy()).unwrap_or(false);
    if undo != res.undo {
        let pb = |b: bool| if b { "True" } else { "False" };
        bad.push(format!("undo: trace {}, model {}", pb(undo), pb(res.undo)));
    }
    for r in jl(obs.get("run").unwrap_or(&J::Null)) {
        let idx = ii(r.get("idx").unwrap_or(&J::Null))?;
        let Some(m) = res.log.get(&idx) else {
            bad.push(format!("element {}: not coloured by the model", idx));
            continue;
        };
        let rres = r.get("res").cloned().unwrap_or(J::Null);
        if !matches!(rres, J::Null) {
            let want = jl(&rres).get(1).cloned().unwrap_or(J::Null);
            if want != J::Int(m.res as i64) {
                bad.push(format!("element {}: trace colour {}, model {}", idx, want.py_str(), m.res));
            }
        }
        let rv = if rres.truthy() { jl(&rres).get(1).cloned().unwrap_or(J::Null) } else { J::Int(-1) };
        let tt: Vec<J> = jl(r.get("tries").unwrap_or(&J::Null)).iter().map(|t| jl(t).get(1).cloned().unwrap_or(J::Null)).filter(|c| *c != rv).collect();
        let mt: Vec<J> = m.tries.iter().map(|(c, _)| J::Int(*c as i64)).collect();
        if tt != mt {
            bad.push(format!("element {}: tried {} in the trace, {} in the model", idx, pylist(&tt.iter().map(|x| x.py_str()).collect::<Vec<_>>()),
                             pylist(&mt.iter().map(|x| x.py_str()).collect::<Vec<_>>())));
        }
    }
    let mut sc = ocols.clone();
    sc.sort_by_key(|c| ji(c.get("c").unwrap_or(&J::Null)).unwrap_or(0));
    let tc: Vec<Vec<i64>> = sc.iter().map(|c| {
        let mut v: Vec<i64> = jl(c.get("members").unwrap_or(&J::Null)).iter().filter_map(|m| ji(&jl(m)[0])).collect();
        v.sort();
        v
    }).collect();
    let mc: Vec<Vec<i64>> = res.perm.iter().map(|&k| {
        let mut v = res.arena[k].members.clone();
        v.sort();
        v
    }).collect();
    if tc != mc {
        let n = tc.len().min(mc.len());
        let k = (0..n).find(|&k| tc[k] != mc[k]).unwrap_or(n);
        bad.push(format!("colour order differs from sorted position {} ({} colours in the trace, {} in the model)", k, tc.len(), mc.len()));
    }
    for c in &ocols {
        let cc = ii(c.get("c").unwrap_or(&J::Null))?;
        let base = c.get("base").cloned().unwrap_or(J::Null);
        if (cc as usize) < res.bases.len() && cc >= 0 && res.bases[cc as usize].map(J::Int).unwrap_or(J::Null) != base {
            bad.push(format!("colour {}: base {} in the trace, {} in the model", cc, base.py_str(), ofs(res.bases[cc as usize])));
        }
        for m in jl(c.get("members").unwrap_or(&J::Null)) {
            let m = jl(&m);
            let i = ii(&m[0])?;
            let o = res.offs.get(&i).cloned().flatten();
            if o.map(J::Int).unwrap_or(J::Null) != m[1] {
                bad.push(format!("element {}: offset {} in the trace, {} in the model", i, m[1].py_str(), ofs(o)));
            }
        }
    }
    Ok(bad)
}

/// c2slots.final_offsets
fn final_offsets(sj: &J, snap: &Snap, res: &Res) -> R<Option<IndexMap<i64, i64>>> {
    let fnm = sj.get("fn").unwrap();
    let fr = match fnm.get("frame") {
        Some(J::Obj(m)) if !m.is_empty() => m,
        _ => return Ok(None),
    };
    if !fnm.get("argarea").map(|v| v.truthy()).unwrap_or(false) {
        return Ok(None);
    }
    let (d, dp) = frame_deltas(fr)?;
    let mut out = IndexMap::new();
    for (k, &ci) in res.perm.iter().enumerate() {
        for m in &res.arena[ci].members {
            if let Some(o) = res.off(*m) {
                out.insert(*m, o + if k < res.nfixed { dp } else { d });
            }
        }
    }
    let _ = snap;
    for p in jl(sj.get("params").unwrap()) {
        let p = ii(&p)?;
        if !out.contains_key(&p) {
            if let Some(o) = res.off(p) {
                out.insert(p, o + dp);
            }
        }
    }
    Ok(Some(out))
}

/// c2slots.listing_agree
fn listing_agree(lst: &IndexMap<i64, IndexMap<String, J>>, fin: &IndexMap<i64, i64>) -> (i64, i64, Vec<String>) {
    let (mut ok, mut n, mut miss) = (0, 0, vec![]);
    for (i, l) in lst {
        let lo = g(l, "loff");
        if matches!(lo, J::Null) || !fin.contains_key(i) {
            continue;
        }
        n += 1;
        if J::Int(fin[i]) == *lo {
            ok += 1;
        } else {
            miss.push(format!("{} {}/{}", g(l, "lname").py_str(), fin[i], lo.py_str()));
        }
    }
    (ok, n, miss)
}

fn trunc_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn lodtrunc_shown(x: &J) -> Option<J> {
    match x.get("lodtrunc") {
        None | Some(J::Null) | Some(J::Bool(false)) | Some(J::Int(0)) => None,
        Some(v) => Some(v.clone()),
    }
}

/// c2slots.report
pub fn report(sj: &J, snap: &Snap, res: &Res, bad: &[String], lst: &IndexMap<i64, IndexMap<String, J>>, tried_max: usize, out: &mut String) -> R<()> {
    let fnm = sj.get("fn").unwrap();
    let ft = |k: &str| fnm.get(k).map(|v| v.truthy()).unwrap_or(false);
    let ej = sj.get("elems").unwrap();
    let elem = |i: i64| ej.get(&i.to_string()).cloned().unwrap_or(J::Null);
    let mut why = vec![];
    if res.sort {
        why.push(if res.t > 0x80 { "T > 128" } else { "GS" });
    }
    out.push_str(&format!("# {}  (c2 {})\n", sj.get("func").unwrap().py_str(), sj.get("build").unwrap().py_str()));
    let fr = match fnm.get("frame") {
        Some(J::Obj(m)) if !m.is_empty() => Some(m),
        _ => None,
    };
    let fg = |k: &str| fr.and_then(|m| m.get(k)).cloned().unwrap_or(J::Null);
    let kind = if ft("argarea") {
        let mut kind = match fr {
            Some(_) => format!("rsp frame, A={} F={} pushed={}", fg("A").py_str(), fg("F").py_str(), fg("pushed").py_str()),
            None => "rsp frame, A=? F=? pushed=?".into(),
        };
        if fr.is_some() && fr.unwrap().get("Fend") == Some(&J::Int(0)) && fg("F").truthy() {
            kind += ", argument area removed (no sub rsp; homes - F)";
        }
        if fr.is_some() && (fg("alloca").truthy() || fg("dyn").truthy()) {
            kind = format!("{}, B={}{}{}; locals from {}, homes from {}", &kind[4..], ii(&fg("B"))?, if fg("alloca").truthy() { ", alloca" } else { "" },
                           if fg("dyn").truthy() { format!(", dynamic alignment {}", ii(&fg("cap"))?) } else { String::new() },
                           if fg("lrsp").truthy() { "rsp" } else { "the frame register" }, if fg("prsp").truthy() { "rsp" } else { "the frame register" });
        }
        kind
    } else {
        format!("{} frame", if ft("ebp") { "EBP" } else { "ESP" })
    };
    let ne = match ej { J::Obj(m) => m.len(), _ => 0 };
    let np = jl(sj.get("params").unwrap()).len();
    let ebpadj = fnm.get("ebpadj").cloned().unwrap_or(J::Null);
    out.push_str(&format!("# {} elements ({} params), {} colours, T={}{}, {}{}{}\n", ne, np, res.perm.len(), res.t,
                          if res.sort { format!(" sorted ({})", why.join(", ")) } else { " (creation order: T <= 128, no GS)".into() }, kind,
                          if ebpadj.truthy() { format!(", EbpAdj {}", ii(&ebpadj)?) } else { String::new() },
                          if res.undo { ", undo: param homes dropped (T >= 112)" } else { "" }));
    out.push_str(&format!("model: {}\n", if bad.is_empty() { "reproduces the trace exactly (decisions, colour order, offsets)".to_string() } else {
        format!("{} differences: {}", bad.len(), bad.iter().take(6).cloned().collect::<Vec<_>>().join("; "))
    }));
    let fin = final_offsets(sj, snap, res)?;
    if let Some(fin) = &fin {
        let (ok, n, miss) = listing_agree(lst, fin);
        out.push_str(&format!("listing: {} of {} named elements at the model's final offset (packed + A; param homes + F + pushed){}\n", ok, n,
                              if miss.is_empty() { String::new() } else { format!("; differ: {}", miss.iter().take(6).cloned().collect::<Vec<_>>().join(", ")) }));
    }
    out.push_str(&format!("\n## colours, in final (sorted) order; offsets as the packer gave them{}\n",
                          if fin.is_some() { "; `final` = the [rsp+N] of the listing" } else { "" }));
    out.push_str(&format!("{:>4} {:>4} {:>7}{} {:>5} {:>6} {:>8}  {}\n", "pos", "made", "offset", if fin.is_some() { format!(" {:>6}", "final") } else { String::new() },
                          "size", "uses", "key", "members (name:packer uses/listing refs line)"));
    for (k, &ci) in res.perm.iter().enumerate() {
        let c = &res.arena[ci];
        let key = if c.size != 0 { (1000 * c.uses).div_euclid(c.size) } else { 0 };
        let mut mem = vec![];
        for &m in &c.members {
            let l = lst.get(&m);
            let el = snap.eline(m);
            mem.push(format!("{}:{}/{}{}", snap.ename(m), ii(elem(m).get("uses").unwrap_or(&J::Null))?,
                             l.map(|l| g(l, "lrefs").py_str()).unwrap_or_else(|| "-".into()), if el.is_empty() { String::new() } else { format!(" {}", el) }));
        }
        let fincol = match &fin {
            Some(f) => format!(" {:>6}", ofs(f.get(&c.members[0]).cloned())),
            None => String::new(),
        };
        out.push_str(&format!("{:>4} {:>4} {:>7}{} {:>5} {:>6} {:>8}  {}{}\n", k, format!("{}{}", if ci < res.nfixed { "p" } else { "" }, ci),
                              ofs(res.bases[k]), fincol, c.size, c.uses, key, mem.iter().take(12).cloned().collect::<Vec<_>>().join(", "),
                              if mem.len() > 12 { format!(" ... +{}", mem.len() - 12) } else { String::new() }));
    }
    out.push_str("\n## elements in visiting order (size asc, uses desc, first to reach the count)\n");
    out.push_str(&format!("{:>4} {:>5} {:>4} {:>5} {:>5}  {:<26} {:<14} {}\n", "vis", "idx", "size", "uses", "lst", "name", "-> colour/off",
                          "tried (newest first): reason"));
    for (v, i) in snap.base_order().into_iter().enumerate() {
        let x = elem(i);
        let l = lst.get(&i);
        let param = x.get("param").map(|p| p.truthy()).unwrap_or(false);
        let lg = if !param { res.log.get(&i) } else { None };
        let (dest, tr) = if param {
            ("param home".to_string(), String::new())
        } else if let Some(lg) = lg {
            let dest = format!("{}{}@{}", if lg.new { "new " } else { "" }, lg.res, ofs(res.off(i)));
            let mut parts = vec![];
            for (c, r) in lg.tries.iter().take(tried_max) {
                let p = if *c < res.nfixed { "p" } else { "" };
                match r {
                    Why::Size => parts.push(format!("{}{}:size", p, c)),
                    Why::Gs => parts.push(format!("{}{}:gs", p, c)),
                    Why::Conf(m) => parts.push(format!("{}{}:conf {}", p, c, snap.ename(*m))),
                    Why::Align => return crash("KeyError: 'l' (an `align` refusal: c2slots.report reads it as a conflict)"),
                }
            }
            if lg.tries.len() > tried_max {
                parts.push(format!("+{} more", lg.tries.len() - tried_max));
            }
            (dest, parts.join(" "))
        } else {
            ("?".into(), String::new())
        };
        let el = snap.eline(i);
        let nm = format!("{}{}", snap.ename(i), if el.is_empty() { String::new() } else { format!(" {}", el) });
        let suffix = match lodtrunc_shown(&x) {
            Some(t) => format!("  [LOD cut at #{}{}]", ii(&t)?, match x.get("inferred") {
                Some(J::List(v)) if !v.is_empty() => format!(", {} inferred", v.len()),
                _ => String::new(),
            }),
            None => String::new(),
        };
        out.push_str(&format!("{:>4} {:>5} {:>4} {:>5} {:>5}  {:<26} {:<14} {}{}\n", v, i, ii(x.get("size").unwrap_or(&J::Null))?,
                              ii(x.get("uses").unwrap_or(&J::Null))?, l.map(|l| g(l, "lrefs").py_str()).unwrap_or_else(|| "-".into()),
                              trunc_chars(&nm, 26), dest, tr, suffix));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------ the driver

#[derive(Default)]
struct Args {
    src: Option<String>,
    log: Option<String>,
    asm: Option<String>,
    func: Option<String>,
    keep: Option<String>,
    export: Option<String>,
    all: bool,
    tried: usize,
    what: Vec<String>,
    orig: Option<String>,
    image: Option<String>,
    search: bool,
    top: usize,
    limit: usize,
    quiet: bool,
    c2: Option<String>,
    cl: Vec<String>,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (&argv[..k], argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let mut a = Args { tried: 8, top: 15, limit: 800, cl, ..Default::default() };
    let mut k = 0;
    while k < argv.len() {
        let v = || argv.get(k + 1).cloned().ok_or_else(|| format!("argument {}: expected one argument", argv[k]));
        let num = |s: String| s.parse::<usize>().map_err(|_| format!("invalid int value: '{}'", s));
        match argv[k].as_str() {
            "--func" => { a.func = Some(v()?); k += 1; }
            "--log" => { a.log = Some(v()?); k += 1; }
            "--asm" => { a.asm = Some(v()?); k += 1; }
            "--keep" => { a.keep = Some(v()?); k += 1; }
            "--export" => { a.export = Some(v()?); k += 1; }
            "--orig" => { a.orig = Some(v()?); k += 1; }
            "--image" => { a.image = Some(v()?); k += 1; }
            "--va" => { v()?; k += 1; }
            "--c2" => { a.c2 = Some(v()?); k += 1; }
            "--tried" => { a.tried = num(v()?)?; k += 1; }
            "--top" => { a.top = num(v()?)?; k += 1; }
            "--limit" => { a.limit = num(v()?)?; k += 1; }
            "--all" => a.all = true,
            "--search" => a.search = true,
            "--quiet" => a.quiet = true,
            "--allow-local" => {}
            "--what" => {
                while k + 1 < argv.len() && !argv[k + 1].starts_with("--") {
                    a.what.push(argv[k + 1].clone());
                    k += 1;
                }
                if a.what.is_empty() {
                    return Err("argument --what: expected at least one argument".into());
                }
            }
            s if !s.starts_with('-') && a.src.is_none() => a.src = Some(s.to_string()),
            s => return Err(format!("unrecognized arguments: {}", s)),
        }
        k += 1;
    }
    if a.func.is_none() {
        return Err("the following arguments are required: --func".into());
    }
    if a.src.is_none() && a.log.is_none() {
        return Err("the following arguments are required: src".into());
    }
    Ok(a)
}

fn stem_of(p: &str) -> String {
    let b = p.rsplit(['/', '\\']).next().unwrap_or(p);
    match b.rfind('.') {
        Some(i) if i > 0 => b[..i].to_string(),
        _ => b.to_string(),
    }
}

fn export_path(export: &str, func: &str, all: bool) -> String {
    if !all {
        return export.to_string();
    }
    let f = if func.is_empty() { "f" } else { func };
    let clean = Regex::new(r"[^A-Za-z0-9_]+").unwrap().replace_all(f, "_").trim_matches('_').to_string();
    let rx = Regex::new(r"(\.json)?$").unwrap();
    rx.replacen(export, 1, format!(".{}.json", clean).as_str()).into_owned()
}

/// c2slots.run_one: the report of one function; Ok(true) when the model differs from the trace
fn run_one(f: &Func, info: &Info, asm: &str, a: &Args, out: &mut String) -> R<bool> {
    let name = f.name.py_str();
    let mut lst = IndexMap::new();
    if std::path::Path::new(asm).exists() {
        if let Ok(syms) = listing_slots(asm, if matches!(f.name, J::Null) { "" } else { &name }) {
            lst = attach_listing(f, &syms)?;
        }
    }
    let sj = snapshot(f, info, &lst)?;
    let text = pyjson::dumps(&sj, None);
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| Err::Crash(e.to_string()))?;
    let order: Vec<i64> = f.elems.keys().cloned().collect();
    let snap = Snap::from_value_ordered(&v, Some(order));
    let res = base_run(&snap)?;
    let bad = check(&sj, &res)?;
    if a.quiet {
        let fin = final_offsets(&sj, &snap, &res)?;
        let mut lst_ = String::new();
        if let Some(fin) = &fin {
            let (ok, n, miss) = listing_agree(&lst, fin);
            lst_ = format!("; listing {}/{}{}", ok, n, if miss.is_empty() { String::new() } else { format!(" ({})", miss.iter().take(4).cloned().collect::<Vec<_>>().join(", ")) });
        }
        let ne = match sj.get("elems") { Some(J::Obj(m)) => m.len(), _ => 0 };
        out.push_str(&format!("# {}: {} elements, {} colours, T={}; model: {}{}\n", name, ne, res.perm.len(), res.t,
                              if bad.is_empty() { "exact".to_string() } else { format!("{} differences: {}", bad.len(), bad.iter().take(4).cloned().collect::<Vec<_>>().join("; ")) },
                              lst_));
    } else {
        report(&sj, &snap, &res, &bad, &lst, a.tried, out)?;
    }
    if let Some(e) = &a.export {
        let p = export_path(e, if matches!(f.name, J::Null) { "" } else { &name }, a.all);
        std::fs::write(&p, crate::text_mode(&pyjson::dumps(&sj, Some(0)))).map_err(|e| Err::Crash(format!("{}: {}", p, e)))?;
    }
    if !a.what.is_empty() {
        out.push('\n');
        let mut buf: Vec<u8> = vec![];
        crate::what(&snap, &a.what, &mut buf)?;
        out.push_str(&String::from_utf8_lossy(&buf));
    }
    if a.orig.is_some() || a.image.is_some() {
        if a.orig.is_some() && a.image.is_none() && info.x64 && std::path::Path::new(asm).exists() {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let tmp = std::env::temp_dir().join(format!("c2slots_{}_{}.json", std::process::id(),
                                                        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            std::fs::write(&tmp, &text).map_err(|e| Err::Crash(e.to_string()))?;
            let mut args = vec![tmp.to_string_lossy().into_owned(), "--asm".into(), asm.to_string(), "--orig".into(), a.orig.clone().unwrap()];
            if a.search {
                args.extend(["--search".to_string(), "--top".into(), a.top.to_string(), "--limit".into(), a.limit.to_string()]);
            }
            let mut buf: Vec<u8> = vec![];
            let r = crate::framefields::run_origmap_cmd(&args, &mut buf);
            let _ = std::fs::remove_file(&tmp);
            out.push_str(&String::from_utf8_lossy(&buf));
            r?;
        } else {
            return Err(Err::Exit("c2scope slots trace: the x86 / --image original (orig_slots, orig_map) is not ported: c2trace.py slots runs it".into()));
        }
    }
    Ok(!bad.is_empty())
}

/// `c2scope slots trace ..`
pub fn run(argv: &[String], stdout: &mut dyn Write) -> i32 {
    let a = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("usage: c2trace.py slots <src> --func F [--export SNAP.json] [--keep DIR] [--all] [--tried N] [--what EDIT ...] [--orig ORIG.s] [--search] [--top K] [-- <cl args>]\nc2trace.py slots: error: {}", e);
            return 2;
        }
    };
    let info = match build_info(a.c2.as_deref()) {
        Ok(i) => i,
        Err(e) => return crate::fail(e),
    };
    let func = a.func.clone().unwrap();
    let mut tmpdir = None;
    let (log, asm) = if let Some(l) = &a.log {
        let text = match std::fs::read(l) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                eprintln!("{}: {}", l, e);
                return 1;
            }
        };
        let asm = a.asm.clone().unwrap_or_else(|| {
            let d = std::path::Path::new(l).parent().map(|p| p.to_path_buf()).unwrap_or_default();
            std::fs::read_dir(&d).ok().and_then(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path())
                .find(|p| p.extension().map(|x| x == "asm").unwrap_or(false))).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
        });
        (text, asm)
    } else {
        let src = a.src.clone().unwrap();
        let hooks: Vec<String> = info.hooks.iter().map(|h| expand(h, &info)).collect();
        let d = match &a.keep {
            Some(k) => std::path::PathBuf::from(k),
            None => {
                let t = std::env::temp_dir().join(format!("c2slots_rs_{}", std::process::id()));
                tmpdir = Some(t.clone());
                t
            }
        };
        let fpat = std::env::var("C2TRACE_FUNC").ok().unwrap_or_else(|| func.clone());
        let r = trace::runner::run_trace_inproc(&info.name, std::path::Path::new(&src), &d, Some(&fpat), &hooks, &a.cl, false, None, false);
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
        if r.rc != 0 {
            let _ = write!(stdout, "{}", r.cl_out);
        }
        (r.log_text, d.join(format!("{}.asm", stem_of(&src))).to_string_lossy().into_owned())
    };
    let funcs = match parse(&log, &info) {
        Ok(f) => f,
        Err(e) => return crate::fail(e),
    };
    let mut funcs: Vec<&Func> = funcs.iter().filter(|f| {
        let n = if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
        c2core::func_match(&func, &n)
    }).collect();
    funcs.sort_by_key(|f| {
        let n = if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
        n.trim_matches('"') != func
    });
    if funcs.is_empty() {
        eprintln!("no stack packing seen for {} (no frame elements, or the compile failed)", crate::model::py_repr(&func));
        return 1;
    }
    let mut rc = 0;
    let n = if a.all { funcs.len() } else { 1 };
    for f in funcs.into_iter().take(n) {
        let mut out = String::new();
        let r = run_one(f, &info, &asm, &a, &mut out);
        let _ = write!(stdout, "{}", out);
        match r {
            Ok(b) => rc |= b as i32,
            Err(e) => {
                let _ = stdout.flush();
                return crate::fail(e);
            }
        }
    }
    if let Some(t) = tmpdir {
        let _ = std::fs::remove_dir_all(t);
    }
    rc
}

/// slotwant.trace_one's snapshot step: our listing's names (when the listing has the function), the snapshot, the
/// model's base run and its check against the trace.
pub fn trace_snap(f: &Func, info: &Info, asm: &std::path::Path) -> R<(J, Snap, Res, Vec<String>)> {
    let name = if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
    let mut lst = IndexMap::new();
    if asm.exists() {
        if let Ok(syms) = listing_slots(&asm.to_string_lossy(), &name) {
            if let Ok(l) = attach_listing(f, &syms) {
                lst = l;
            }
        }
    }
    let sj = snapshot(f, info, &lst)?;
    let v: serde_json::Value = serde_json::from_str(&pyjson::dumps(&sj, None)).map_err(|e| Err::Crash(e.to_string()))?;
    let snap = Snap::from_value_ordered(&v, Some(f.elems.keys().cloned().collect()));
    let res = base_run(&snap)?;
    let bad = check(&sj, &res)?;
    Ok((sj, snap, res, bad))
}

/// c2slots.trace: (the functions --func selects, a function named exactly that first; our listing DIR/<stem>.asm;
/// the temporary DIR). The compile's output goes to stdout when cl fails.
fn trace_src(info: &Info, src: &str, func: &str, cl: &[String], tag: &str, stdout: &mut dyn Write) -> Result<(Vec<Func>, String, std::path::PathBuf), i32> {
    let hooks: Vec<String> = info.hooks.iter().map(|h| expand(h, info)).collect();
    let d = std::env::temp_dir().join(format!("c2slots_rs_{}_{}", std::process::id(), tag));
    let fpat = std::env::var("C2TRACE_FUNC").ok().unwrap_or_else(|| func.to_string());
    let r = match trace::runner::run_trace_inproc(&info.name, std::path::Path::new(src), &d, Some(&fpat), &hooks, cl, false, None, false) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}", e);
            return Err(1);
        }
    };
    if r.rc != 0 {
        let _ = write!(stdout, "{}", r.cl_out);
    }
    let all = parse(&r.log_text, info).map_err(crate::fail)?;
    let name = |f: &Func| if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
    let mut funcs: Vec<Func> = all.into_iter().filter(|f| c2core::func_match(func, &name(f))).collect();
    funcs.sort_by_key(|f| name(f).trim_matches('"') != func);
    Ok((funcs, d.join(format!("{}.asm", stem_of(src))).to_string_lossy().into_owned(), d))
}

/// tools/framefields.py (x64: the snapshot and listings to `slots framefields`, as its Rust engine path does):
///   c2scope framefields SRC --func F (--orig ORIG.s | --orig-src VARIANT.cpp) [--all] [--c2 17.00] [-- <cl args>]
pub fn run_framefields(argv: &[String], stdout: &mut dyn Write) -> i32 {
    let usage = "usage: framefields.py <src> --func F (--orig ORIG.s | --orig-src VARIANT.cpp) [--all] [-- <cl args>]";
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (&argv[..k], argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let (mut src, mut func, mut orig, mut orig_src, mut c2, mut all) = (None, None, None, None, None, false);
    let mut k = 0;
    while k < argv.len() {
        let v = argv.get(k + 1).cloned();
        let need = |v: Option<String>| v.ok_or_else(|| format!("argument {}: expected one argument", argv[k]));
        let r: Result<(), String> = match argv[k].as_str() {
            "--func" => need(v).map(|x| { func = Some(x); k += 1; }),
            "--orig" => need(v).map(|x| { orig = Some(x); k += 1; }),
            "--orig-src" => need(v).map(|x| { orig_src = Some(x); k += 1; }),
            "--c2" => need(v).map(|x| { c2 = Some(x); k += 1; }),
            "--all" => { all = true; Ok(()) }
            "--allow-local" => Ok(()),
            s if !s.starts_with('-') && src.is_none() => { src = Some(s.to_string()); Ok(()) }
            s => Err(format!("unrecognized arguments: {}", s)),
        };
        if let Err(e) = r {
            eprintln!("{}\nframefields.py: error: {}", usage, e);
            return 2;
        }
        k += 1;
    }
    let (Some(src), Some(func)) = (src, func) else {
        eprintln!("{}\nframefields.py: error: the following arguments are required: src, --func", usage);
        return 2;
    };
    let info = match build_info(c2.as_deref()) {
        Ok(i) => i,
        Err(e) => return crate::fail(e),
    };
    if !info.x64 {
        return crate::fail(Err::Exit("c2scope framefields: the x86 report (element_rows, regmap, tsweep) is not ported: framefields.py runs it".into()));
    }
    let (funcs, asm, d) = match trace_src(&info, &src, &func, &cl, "a", stdout) {
        Ok(x) => x,
        Err(rc) => return rc,
    };
    let rc = (|| -> R<i32> {
        if funcs.is_empty() {
            return Err(Err::Exit(format!("no frame elements for {} (or the compile failed)", crate::model::py_repr(&func))));
        }
        let f = &funcs[0];
        let lst = if std::path::Path::new(&asm).exists() {
            let fname = if matches!(f.name, J::Null) { String::new() } else { f.name.py_str() };
            attach_listing(f, &listing_slots(&asm, &fname).map_err(Err::Crash)?)?
        } else {
            IndexMap::new()
        };
        let s = snapshot(f, &info, &lst)?;
        let spath = std::env::temp_dir().join(format!("ff_snap_{}.json", std::process::id()));
        std::fs::write(&spath, pyjson::dumps(&s, None)).map_err(|e| Err::Crash(e.to_string()))?;
        let mut args = vec![spath.to_string_lossy().into_owned(), "--asm".into(), asm.clone()];
        let mut d2 = None;
        if let Some(o2) = &orig_src {
            let (f2, asm2, dd) = match trace_src(&info, o2, &func, &cl, "b", stdout) {
                Ok(x) => x,
                Err(rc) => {
                    let _ = std::fs::remove_file(&spath);
                    return Ok(rc);
                }
            };
            d2 = Some(dd);
            if f2.is_empty() {
                let _ = std::fs::remove_file(&spath);
                let _ = std::fs::remove_dir_all(d2.unwrap());
                return Err(Err::Exit(format!("--orig-src: no frame elements for {}", crate::model::py_repr(&func))));
            }
            let n2 = if matches!(f2[0].name, J::Null) { "None".to_string() } else { f2[0].name.py_str() };
            args.extend(["--orig-asm".to_string(), asm2, "--orig-func".into(), n2]);
        } else {
            match &orig {
                Some(o) => args.extend(["--orig".to_string(), o.clone()]),
                None => {
                    let _ = std::fs::remove_file(&spath);
                    // run_rust([... "--orig", None]): subprocess raises (bug kept)
                    return Err(Err::Crash("TypeError: expected str, bytes or os.PathLike object, not NoneType".into()));
                }
            }
        }
        if all {
            args.push("--all".into());
        }
        let mut buf: Vec<u8> = vec![];
        let r = crate::framefields::run_framefields_cmd(&args, &mut buf);
        let _ = std::fs::remove_file(&spath);
        if let Some(dd) = d2 {
            let _ = std::fs::remove_dir_all(dd);
        }
        let _ = stdout.write_all(&buf);
        let _ = stdout.flush();
        Ok(match r {
            Ok(()) => 0,
            Err(e) => crate::fail(e),
        })
    })();
    let _ = std::fs::remove_dir_all(&d);
    match rc {
        Ok(rc) => rc,
        Err(e) => {
            let _ = stdout.flush();
            crate::fail(e)
        }
    }
}
