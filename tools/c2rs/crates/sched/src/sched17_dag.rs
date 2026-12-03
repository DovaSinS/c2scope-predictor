//! Rust port of `tools/c2sched17.py`: `parse`, `report`, `fn_alias_info`, `ILAlias`, `il_tuple`,
//! K8 & Atom latencies/units/ports/throughputs, `predict_dag`, `predicted_sel`, `compare_dag`, `predict_report`.

use crate::sim17::{simulate, Sel};
use c2core::pe::{c2_1700_tables, C2Tables1700};
use c2core::Build;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::sync::OnceLock;

const CALL_CLOBBERS: &[i64] = &[1, 2, 3, 9, 10, 11, 12, 112, 113, 114, 115, 116, 117];
const CONTROL_KINDS: &[i64] = &[0xf, 0x11, 0x13, 0x14, 0x17, 0x18, 0x19, 0x1a];
const ARGREGS: &[&str] = &["rcx", "rdx", "r8", "r9", "ecx", "edx", "r8d", "r9d"];
const ATOM_MASKS: [u32; 5] = [2, 1, 4, 0, 0];
const AF_BD: i64 = 0x4fe;
const AF_BISD: i64 = 0x4ff;
const AF_SISD: i64 = 0x500;
const AF_ISD: i64 = 0x501;
const CC: i64 = 353;
const RSP: i64 = 5;
const RSI: i64 = 7;
const RDI: i64 = 8;

#[derive(Clone, Debug)]
pub struct IlNode17 {
    pub opc: i64,
    pub kind: i64,
    pub tflags: i64,
    pub cc: i64,
    pub typ: i64,
    pub node: u64,
    pub lex: i64,
    pub src: Vec<(i64, i64)>,
    pub dst: Vec<(i64, i64)>,
    pub il: Option<String>,
    pub src2: Vec<(i64, i64)>,
    pub dst2: Vec<(i64, i64)>,
    pub src3: Vec<(i64, i64)>,
    pub dst3: Vec<(i64, i64)>,
    pub symw: Vec<Option<Vec<Option<i64>>>>,
}

#[derive(Clone, Debug)]
pub struct Sel17 {
    pub op: String,
    pub height: i64,
    pub lex: i64,
    pub stat: i64,
    pub dyn_: i64,
    pub est: i64,
    pub cycle: i64,
    pub unit: String,
    pub lat: i64,
    pub flags: i64,
    pub line: i64,
    pub node: Option<i64>,
    pub succ: Vec<(i64, i64)>,
    pub u: Option<i64>,
    pub opc: Option<i64>,
    pub srck: Vec<i64>,
    pub dstk: Vec<i64>,
    pub ttype: Option<i64>,
    pub srcw: Vec<Vec<i64>>,
    pub dstw: Vec<Vec<i64>>,
    pub etype: Option<Vec<i64>>,
    pub dec: Option<Option<i64>>,
    pub port: Option<i64>,
    pub thr: Option<i64>,
}

impl Sel17 {
    pub fn to_sim_sel(&self) -> Sel {
        Sel {
            node: self.node,
            lex: self.lex,
            stat: self.stat,
            dyn_: Some(self.dyn_),
            succ: self.succ.clone(),
            op: self.op.clone(),
            u: self.u,
            lat: self.lat,
            opc: self.opc,
            flags: self.flags,
            dec: self.dec,
            port: self.port,
            thr: self.thr,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AliasFacts {
    pub pas: HashMap<(i64, i64), bool>,
    pub memb: HashMap<(i64, i64), bool>,
}

#[derive(Clone, Debug, Default)]
pub struct Reg17 {
    pub sel: Vec<Sel17>,
    pub ready: Vec<Vec<(i64, i64)>>,
    pub nodes: Vec<IlNode17>,
    pub alias: Option<AliasFacts>,
    pub kill: HashMap<i64, Vec<i64>>,
}

#[derive(Clone, Debug)]
pub struct Fn17 {
    pub func: String,
    pub model: String,
    pub regions: Vec<Reg17>,
}

fn c2tabs() -> Result<&'static C2Tables1700, String> {
    c2_1700_tables()
}

fn regnames17() -> &'static HashMap<String, i64> {
    static CACHE: OnceLock<HashMap<String, i64>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let b = Build::select(Some("17.00"));
        if let Some(tab) = b.get("regnames").and_then(|v| v.as_object()) {
            let mut m = HashMap::new();
            for (r_s, name_v) in tab {
                if let (Ok(r), Some(nm)) = (r_s.parse::<i64>(), name_v.as_str()) {
                    m.insert(nm.to_string(), r);
                }
            }
            if !m.is_empty() {
                return m;
            }
        }
        c2tabs().map(|t| t.reg_by_name.clone()).unwrap_or_default()
    })
}

fn split_event(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lvl = 0i32;
    let mut q = false;
    for ch in s.trim().chars().chain(std::iter::once(' ')) {
        if ch == '"' {
            q = !q;
            cur.push(ch);
        } else if ch == '[' && !q {
            lvl += 1;
            cur.push(ch);
        } else if ch == ']' && !q {
            lvl -= 1;
            cur.push(ch);
        } else if ch == ' ' && lvl == 0 && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

fn hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() || t == "?" {
        return None;
    }
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(t, 16).ok()
}

fn hex_i64(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() || t == "?" {
        return None;
    }
    let neg = t.starts_with('-');
    let t = t.trim_start_matches(['-', '+']);
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let v = i64::from_str_radix(t, 16).ok()?;
    Some(if neg { -v } else { v })
}

fn bracket_hex_words(t: &str) -> Vec<i64> {
    if !t.starts_with('[') {
        return Vec::new();
    }
    t.trim_matches(['[', ']'])
        .split_whitespace()
        .filter_map(hex_i64)
        .collect()
}

fn kinds(t: &str) -> Vec<i64> {
    if !t.starts_with('[') {
        return Vec::new();
    }
    let w = bracket_hex_words(t);
    w.into_iter().step_by(2).map(|x| x & 0xff).collect()
}

fn leafwords(t: &str) -> Vec<(i64, i64)> {
    let x = bracket_hex_words(t);
    x.chunks_exact(2).map(|c| (c[0] & 0xff, c[1])).collect()
}

fn pairs_vec(t: &str) -> Vec<(i64, i64)> {
    let x = bracket_hex_words(t);
    x.chunks_exact(2).map(|c| (c[0], c[1])).collect()
}

#[derive(Default)]
struct CurGraph {
    nodes: Vec<IlNode17>,
    pas: Vec<(i64, i64, bool)>,
    memb: Vec<(i64, i64, bool)>,
    kill: Vec<(i64, Vec<i64>)>,
}

/// Port of `c2sched17.parse(text)`.
pub fn parse(text: &str) -> Vec<Fn17> {
    const FN: i64 = 0;
    const REGION: i64 = 1;
    const SEL: i64 = 2;
    const READY: i64 = 3;
    const GRAPH: i64 = 4;
    const NODE: i64 = 5;
    const PASI: i64 = 6;
    const MEMB: i64 = 7;
    const KILL: i64 = 8;

    let mut fns: Vec<Fn17> = Vec::new();
    let mut cur_fn: HashMap<i64, usize> = HashMap::new();
    let mut cur_reg: HashMap<i64, (usize, usize)> = HashMap::new();
    let mut th: i64 = 0;
    let mut graphs: HashMap<i64, CurGraph> = HashMap::new();
    let mut lastnode: HashMap<i64, (bool, i64)> = HashMap::new(); // active in graphs[th]
    let mut stack: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();

    for raw_ln in text.lines() {
        let ln = raw_ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("# thread ") {
            if let Ok(v) = rest.trim().parse::<i64>() {
                th = v;
            }
            continue;
        }
        if ln.starts_with("T ") && lastnode.contains_key(&th) {
            let mut sp = ln.splitn(3, char::is_whitespace);
            let _t = sp.next();
            let f1 = sp.next().unwrap_or("");
            if let Some(g) = graphs.get_mut(&th) {
                if let Some(n) = g.nodes.last_mut() {
                    if f1 == "I" {
                        n.il = Some(ln[2..].to_string());
                    } else if f1 == "L" {
                        n.il = Some("L".to_string());
                    }
                }
            }
            continue;
        }
        if ln.starts_with("X ") {
            if let Some((head, rest)) = ln.split_once('|') {
                let kind = head.split_whitespace().nth(3).and_then(|s| s.parse::<i64>().ok()).unwrap_or(-1);
                if matches!(kind, PASI | MEMB) {
                    if let Some((k2, a, b)) = stack.get_mut(&th).and_then(|s| s.pop()) {
                        if k2 == kind {
                            if let Some(g) = graphs.get_mut(&th) {
                                let v0 = split_event(rest).first().and_then(|s| hex_i64(s)).unwrap_or(0) != 0;
                                if kind == PASI {
                                    g.pas.push((a, b, v0));
                                } else {
                                    g.memb.push((a, b, v0));
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else { continue };
        lastnode.remove(&th);
        let kind = head.split_whitespace().nth(3).and_then(|s| s.parse::<i64>().ok()).unwrap_or(-1);
        let v = split_event(rest);
        if matches!(kind, PASI | MEMB) && v.len() >= 2 {
            stack.entry(th).or_default().push((
                kind,
                hex_i64(&v[0]).unwrap_or(0),
                hex_i64(&v[1]).unwrap_or(0),
            ));
            continue;
        }
        if kind == KILL && v.len() >= 3 {
            if let Some(g) = graphs.get_mut(&th) {
                let lo = pairs_vec(&v[1]);
                let hi = pairs_vec(&v[2]);
                let mut regs = Vec::new();
                for ((b, w), (_, w2)) in lo.into_iter().zip(hi.into_iter()) {
                    let mask = ((w as u64) & 0xffff_ffff) | (((w2 as u64) & 0xffff_ffff) << 32);
                    for i in 0..64 {
                        if (mask >> i) & 1 != 0 {
                            regs.push(b + i);
                        }
                    }
                }
                let lx = hex_i64(&v[0]).unwrap_or(0) & 0xffff;
                g.kill.push((lx, regs));
            }
            continue;
        }
        if kind == GRAPH {
            graphs.insert(th, CurGraph::default());
            continue;
        }
        if kind == NODE && v.len() >= 7 {
            if let Some(g) = graphs.get_mut(&th) {
                let kd = hex_u64(&v[1]).unwrap_or(0) as i64;
                let symw = if v.len() > 14 {
                    (10..15)
                        .map(|idx| {
                            let s = &v[idx];
                            if s.starts_with('[') {
                                Some(s.trim_matches(['[', ']']).split_whitespace().map(hex_i64).collect())
                            } else {
                                None
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let (src3, dst3) = if v.len() > 16 && v[15].starts_with('[') {
                    (pairs_vec(&v[15]), pairs_vec(&v[16]))
                } else {
                    (Vec::new(), Vec::new())
                };
                g.nodes.push(IlNode17 {
                    opc: hex_i64(&v[0]).unwrap_or(0),
                    kind: kd & 0xff,
                    tflags: (kd >> 8) & 0xff,
                    cc: (kd >> 24) & 0x1f,
                    typ: hex_i64(&v[2]).unwrap_or(0) & 0xffff,
                    node: hex_u64(&v[3]).unwrap_or(0),
                    lex: hex_i64(&v[4]).unwrap_or(0) & 0xffff,
                    src: leafwords(&v[5]),
                    dst: leafwords(&v[6]),
                    il: None,
                    src2: if v.len() > 9 { pairs_vec(&v[8]) } else { Vec::new() },
                    dst2: if v.len() > 9 { pairs_vec(&v[9]) } else { Vec::new() },
                    src3,
                    dst3,
                    symw,
                });
                lastnode.insert(th, (true, 0));
            }
            continue;
        }
        if kind == FN && !v.is_empty() {
            let func = v[0].trim_matches('"').to_string();
            let model = if v.len() > 1 && v[1] != "?" && !v[1].is_empty() {
                if (hex_i64(&v[1]).unwrap_or(0) & 0x40) != 0 {
                    "atom".to_string()
                } else {
                    "k8".to_string()
                }
            } else {
                "k8".to_string()
            };
            let idx = fns.len();
            fns.push(Fn17 {
                func,
                model,
                regions: Vec::new(),
            });
            cur_fn.insert(th, idx);
            continue;
        }
        if kind == REGION {
            if let Some(&fi) = cur_fn.get(&th) {
                let mut reg = Reg17::default();
                if let Some(g) = graphs.remove(&th) {
                    reg.nodes = g.nodes;
                    let mut af = AliasFacts::default();
                    for (a, b, r) in g.pas {
                        af.pas.insert((a, b), r);
                    }
                    for (a, b, r) in g.memb {
                        af.memb.insert((a, b), r);
                    }
                    reg.alias = Some(af);
                    for (lx, rs) in g.kill {
                        reg.kill.insert(lx, rs);
                    }
                }
                let ri = fns[fi].regions.len();
                fns[fi].regions.push(reg);
                cur_reg.insert(th, (fi, ri));
            }
            continue;
        }
        if kind == SEL && v.len() >= 11 {
            if let Some(&(fi, ri)) = cur_reg.get(&th) {
                let hi = hex_u64(&v[1]).unwrap_or(0) as i64;
                let succ = if v.len() > 12 && v[12].starts_with('[') {
                    pairs_vec(&v[12])
                } else {
                    Vec::new()
                };
                let (ttype, srcw, dstw) = if v.len() > 20 && v[18].starts_with('[') {
                    let a = pairs_vec(&v[18]);
                    let b = pairs_vec(&v[19]);
                    let sw = a
                        .into_iter()
                        .zip(b.into_iter())
                        .map(|((a0, a1), (b0, b1))| vec![a0, a1, b0, b1])
                        .collect();
                    let dw = pairs_vec(&v[20]).into_iter().map(|(x, y)| vec![x, y]).collect();
                    (hex_i64(&v[17]), sw, dw)
                } else {
                    (None, Vec::new(), Vec::new())
                };
                let et = if v.len() > 21 { 21 } else { 17 };
                let etype = if v.len() > et && v[et].starts_with('[') && et == v.len() - 1 {
                    Some(pairs_vec(&v[et]).into_iter().map(|(_, b)| b).collect())
                } else {
                    None
                };
                let s = Sel17 {
                    op: v[0].trim_matches('"').to_string(),
                    height: hi & 0xffff,
                    lex: (hi >> 16) & 0xffff_ffff,
                    stat: hex_i64(&v[2]).unwrap_or(0),
                    dyn_: hex_i64(&v[3]).unwrap_or(0),
                    est: hex_i64(&v[4]).unwrap_or(0),
                    cycle: hex_i64(&v[5]).unwrap_or(0),
                    unit: v[6].clone(),
                    lat: hex_i64(&v[7]).unwrap_or(0) & 0xff,
                    flags: hex_i64(&v[8]).unwrap_or(0) & 0xff,
                    line: hex_i64(&v[10]).unwrap_or(0) & 0xffff,
                    node: v.get(11).and_then(|s| hex_i64(s)),
                    succ,
                    u: v.get(13).and_then(|s| hex_i64(s)).map(|x| x & 0xffff),
                    opc: v.get(14).and_then(|s| hex_i64(s)),
                    srck: v.get(15).map(|s| kinds(s)).unwrap_or_default(),
                    dstk: v.get(16).map(|s| kinds(s)).unwrap_or_default(),
                    ttype,
                    srcw,
                    dstw,
                    etype,
                    dec: None,
                    port: None,
                    thr: None,
                };
                fns[fi].regions[ri].sel.push(s);
            }
            continue;
        }
        if kind == READY {
            if let Some(&(fi, ri)) = cur_reg.get(&th) {
                let xs = if !v.is_empty() && v[0].starts_with('[') {
                    bracket_hex_words(&v[0])
                } else {
                    Vec::new()
                };
                let pairs: Vec<(i64, i64)> = xs.chunks_exact(2).map(|c| (c[0] & 0xffff, c[1])).collect();
                fns[fi].regions[ri].ready.push(pairs);
            }
        }
    }
    fns
}

fn j_i64(v: Option<&Value>) -> Option<i64> {
    v.and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)).or_else(|| x.as_bool().map(|b| b as i64)))
}

fn j_pairs(v: Option<&Value>) -> Vec<(i64, i64)> {
    v.and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| Some((j_i64(p.get(0))?, j_i64(p.get(1))?)))
                .collect()
        })
        .unwrap_or_default()
}

pub fn from_export_json(v: &Value) -> Vec<Fn17> {
    let mut fns = Vec::new();
    for fv in v["functions"].as_array().cloned().unwrap_or_default() {
        let func = fv["func"].as_str().unwrap_or("").to_string();
        let model = fv.get("model").and_then(|x| x.as_str()).unwrap_or("k8").to_string();
        let mut regions = Vec::new();
        for rv in fv["regions"].as_array().cloned().unwrap_or_default() {
            let mut reg = Reg17::default();
            for sv in rv["sel"].as_array().cloned().unwrap_or_default() {
                let dec = sv.get("dec").map(|x| j_i64(Some(x)));
                let srcw = sv
                    .get("srcw")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .map(|row| row.as_array().map(|r| r.iter().filter_map(|w| j_i64(Some(w))).collect()).unwrap_or_default())
                            .collect()
                    })
                    .unwrap_or_default();
                let dstw = sv
                    .get("dstw")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .map(|row| row.as_array().map(|r| r.iter().filter_map(|w| j_i64(Some(w))).collect()).unwrap_or_default())
                            .collect()
                    })
                    .unwrap_or_default();
                reg.sel.push(Sel17 {
                    op: sv["op"].as_str().unwrap_or("").to_string(),
                    height: j_i64(sv.get("height")).unwrap_or(0),
                    lex: j_i64(sv.get("lex")).unwrap_or(0),
                    stat: j_i64(sv.get("static")).unwrap_or(0),
                    dyn_: j_i64(sv.get("dyn")).unwrap_or(0),
                    est: j_i64(sv.get("est")).unwrap_or(0),
                    cycle: j_i64(sv.get("cycle")).unwrap_or(0),
                    unit: sv["unit"].as_str().unwrap_or("").to_string(),
                    lat: j_i64(sv.get("lat")).unwrap_or(0),
                    flags: j_i64(sv.get("flags")).unwrap_or(0),
                    line: j_i64(sv.get("line")).unwrap_or(0),
                    node: j_i64(sv.get("node")),
                    succ: j_pairs(sv.get("succ")),
                    u: j_i64(sv.get("u")),
                    opc: j_i64(sv.get("opc")),
                    srck: sv.get("srck").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|z| j_i64(Some(z))).collect()).unwrap_or_default(),
                    dstk: sv.get("dstk").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|z| j_i64(Some(z))).collect()).unwrap_or_default(),
                    ttype: j_i64(sv.get("ttype")),
                    srcw,
                    dstw,
                    etype: sv.get("etype").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|z| j_i64(Some(z))).collect()),
                    dec,
                    port: j_i64(sv.get("port")),
                    thr: j_i64(sv.get("thr")),
                });
            }
            for nv in rv.get("nodes").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
                let symw = nv
                    .get("symw")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .map(|row| row.as_array().map(|r| r.iter().map(|w| j_i64(Some(w))).collect()))
                            .collect()
                    })
                    .unwrap_or_default();
                reg.nodes.push(IlNode17 {
                    opc: j_i64(nv.get("opc")).unwrap_or(0),
                    kind: j_i64(nv.get("kind")).unwrap_or(0),
                    tflags: j_i64(nv.get("tflags")).unwrap_or(0),
                    cc: j_i64(nv.get("cc")).unwrap_or(0),
                    typ: j_i64(nv.get("type")).unwrap_or(0),
                    node: nv.get("node").and_then(|x| x.as_u64()).unwrap_or(0),
                    lex: j_i64(nv.get("lex")).unwrap_or(0),
                    src: j_pairs(nv.get("src")),
                    dst: j_pairs(nv.get("dst")),
                    il: nv.get("il").and_then(|x| x.as_str()).map(|s| s.to_string()),
                    src2: j_pairs(nv.get("src2")),
                    dst2: j_pairs(nv.get("dst2")),
                    src3: j_pairs(nv.get("src3")),
                    dst3: j_pairs(nv.get("dst3")),
                    symw,
                });
            }
            if let Some(av) = rv.get("alias").filter(|x| x.is_object()) {
                let mut af = AliasFacts::default();
                for row in av["pas"].as_array().cloned().unwrap_or_default() {
                    if let (Some(a), Some(b), Some(r)) = (j_i64(row.get(0)), j_i64(row.get(1)), j_i64(row.get(2))) {
                        af.pas.insert((a, b), r != 0);
                    }
                }
                for row in av["memb"].as_array().cloned().unwrap_or_default() {
                    if let (Some(a), Some(b), Some(r)) = (j_i64(row.get(0)), j_i64(row.get(1)), j_i64(row.get(2))) {
                        af.memb.insert((a, b), r != 0);
                    }
                }
                reg.alias = Some(af);
            }
            if let Some(kv) = rv.get("kill").and_then(|x| x.as_object()) {
                for (ks, rv2) in kv {
                    if let (Ok(lx), Some(arr)) = (ks.parse::<i64>(), rv2.as_array()) {
                        reg.kill.insert(lx, arr.iter().filter_map(|x| j_i64(Some(x))).collect());
                    }
                }
            }
            regions.push(reg);
        }
        fns.push(Fn17 { func, model, regions });
    }
    fns
}

/// Port of `c2sched17.report(fns, show_ready)`.
pub fn report(fns: &[Fn17], show_ready: bool) -> String {
    let mut out = Vec::new();
    for f in fns {
        let regs: Vec<&Reg17> = f.regions.iter().filter(|r| !r.sel.is_empty()).collect();
        if regs.is_empty() {
            continue;
        }
        out.push(format!("## {}: {} regions scheduled", f.func, regs.len()));
        for (k, r) in regs.iter().enumerate() {
            out.push(format!("region {} ({} instructions)", k, r.sel.len()));
            out.push("  cyc  #lex  instruction   line  B L ns ht C S        dyn  est lat unit".to_string());
            let mut cyc: Option<i64> = None;
            let mut slot = 0usize;
            let mut ready_idx = 0usize;
            for s in &r.sel {
                if Some(s.cycle) != cyc {
                    cyc = Some(s.cycle);
                    slot = 0;
                    if show_ready && ready_idx < r.ready.len() {
                        let rl = &r.ready[ready_idx];
                        ready_idx += 1;
                        if !rl.is_empty() {
                            let items: Vec<String> = rl.iter().map(|&(i, d)| format!("#{}:{:x}", i, d)).collect();
                            out.push(format!("       ready: {}", items.join(" ")));
                        }
                    }
                }
                let p = s.stat;
                let fields = format!(
                    "{} {} {} {} {} {}",
                    (p >> 23) & 1,
                    (p >> 15) & 1,
                    (p >> 10) & 0x1f,
                    (p >> 5) & 0x1f,
                    (p >> 1) & 1,
                    p & 1
                );
                let bonus = s.dyn_ - s.stat;
                let bonus_s = if bonus != 0 {
                    format!(" +{}", bonus)
                } else {
                    "   ".to_string()
                };
                let cyc_s = if slot == 0 {
                    s.cycle.to_string()
                } else {
                    String::new()
                };
                out.push(format!(
                    "  {:>3}  #{:<3} {:<13} {:4}  {:<12} {:8x}{} {:>4} {:3} {:>4}",
                    cyc_s, s.lex, s.op, s.line, fields, s.dyn_, bonus_s, s.est, s.lat, s.unit
                ));
                slot += 1;
            }
        }
    }
    if out.is_empty() {
        "\n".to_string()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

// ---------------------------------------------------------------- Atom / K8 tables & callbacks

#[derive(Clone, Debug, Default)]
pub struct TupViewLf {
    pub kind: Option<i64>,
    pub size: Option<i64>,
    pub cls: Option<i64>,
    pub lo: Option<i64>,
    pub hi: Option<i64>,
    pub w8: Option<i64>,
    pub reg: Option<i64>,
    pub base: Option<i64>,
    pub index: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct TupView {
    pub opc: i64,
    pub size: Option<i64>,
    pub kind: Option<i64>,
    pub src: Vec<TupViewLf>,
    pub dst: Vec<TupViewLf>,
}

fn lf_at(side: &[TupViewLf], i: usize) -> TupViewLf {
    side.get(i).cloned().unwrap_or_default()
}

fn amem(t: &TupView, dst: bool, src: bool) -> bool {
    let chk = |l: &TupViewLf| matches!(l.kind, Some(2 | 3 | 4 | 6));
    (dst && t.dst.iter().any(chk)) || (src && t.src.iter().any(chk))
}

fn s8(x: u32) -> i64 {
    let b = (x & 0xff) as u8;
    (b as i8) as i64
}

pub fn k8_decoder(opc: Option<i64>, srck: &[i64], dstk: &[i64]) -> Result<Option<i64>, String> {
    let tabs = c2tabs()?;
    let Some(op) = opc else { return Ok(Some(1)) };
    if !(op > 0 && (op as usize) < tabs.k8.len()) {
        return Ok(Some(1));
    }
    let d = tabs.k8[op as usize][1];
    if (d & 0x40) != 0 {
        return Ok(None);
    }
    let sh = if srck.iter().any(|&k| k == 5 || k == 6) {
        2
    } else if dstk.iter().any(|&k| k == 5 || k == 6) {
        4
    } else {
        0
    };
    Ok(Some(((d >> sh) & 3) as i64))
}

pub fn sel_tuple(s: &Sel17) -> TupView {
    let make_leaves = |ks: &[i64], ws: &[Vec<i64>]| -> Vec<TupViewLf> {
        ks.iter()
            .enumerate()
            .map(|(i, &k)| {
                let w = ws.get(i).map(|x| x.as_slice()).unwrap_or(&[]);
                let ty = w.first().copied();
                TupViewLf {
                    kind: Some(k),
                    size: ty.map(|v| v & 0xfff),
                    cls: ty.map(|v| (v >> 12) & 0x1f),
                    lo: w.get(1).copied(),
                    hi: w.get(2).copied(),
                    w8: w.get(3).copied(),
                    reg: None,
                    base: None,
                    index: None,
                }
            })
            .collect()
    };
    TupView {
        opc: s.opc.unwrap_or(0),
        size: s.ttype.map(|tt| tt & 0xfff),
        kind: None,
        src: make_leaves(&s.srck, &s.srcw),
        dst: make_leaves(&s.dstk, &s.dstw),
    }
}

fn imm_kind(l: &TupViewLf) -> bool {
    let k = l.kind.unwrap_or(-1);
    matches!(k, 7 | 4) || (k == 3 && l.w8 != Some(0x4fc)) || (k == 5 && matches!(l.w8, Some(0x502 | 0x503)))
}

fn imm1(l: &TupViewLf) -> bool {
    l.kind == Some(7) && l.lo == Some(1) && l.hi.unwrap_or(0) == 0
}

fn atom_row(opc: Option<i64>) -> Result<[u32; 3], String> {
    let tabs = c2tabs()?;
    let Some(op) = opc else { return Ok([0, 0, 0]) };
    if op > 0 && (op as usize) < 0x4f5 {
        Ok(tabs.atom[op as usize])
    } else {
        Ok([0, 0, 0])
    }
}

pub fn atom_port(t: &TupView) -> Result<i64, String> {
    let w = atom_row(Some(t.opc))?[2];
    if w == 0 {
        return Ok(0x30);
    }
    if (w & 0x20000) != 0 {
        let s1 = lf_at(&t.src, 1);
        let r = if t.opc == 0x12 {
            if !amem(t, false, true) {
                0x20
            } else if s1.kind == Some(1) {
                0x30
            } else {
                0x40
            }
        } else if t.opc <= 0xf6 {
            if t.size == Some(4) { 0x10 } else { 0x30 }
        } else if t.opc == 0x103 {
            if matches!(lf_at(&t.src, 0).kind, Some(4 | 1)) { 0x20 } else { 0x30 }
        } else if t.opc == 0x1e2 || t.opc <= 0x1eb {
            if imm_kind(&s1) { 0x10 } else { 0x30 }
        } else if imm1(&s1) {
            0x10
        } else {
            0x30
        };
        return Ok(r);
    }
    if amem(t, true, true) && (w & 0xf000) != 0 {
        Ok(((w >> 8) & 0xf0) as i64)
    } else {
        Ok((w & 0xf0) as i64)
    }
}

pub fn atom_throughput(t: &TupView) -> Result<i64, String> {
    let w = atom_row(Some(t.opc))?[1];
    if (w & 0x10000) == 0 {
        return Ok(s8(w) + 1 + if amem(t, true, true) { s8(w >> 8) } else { 0 });
    }
    let opc = t.opc;
    let sz = t.size.unwrap_or(0);
    let s0 = lf_at(&t.src, 0);
    let s1 = lf_at(&t.src, 1);
    let d0 = lf_at(&t.dst, 0);
    let ms = amem(t, false, true) as i64;
    let md = amem(t, true, false) as i64;
    let cb = if opc == 0xf5 || opc == 0xf6 {
        if sz == 2 {
            ms + 4
        } else if sz == 4 {
            0
        } else if imm_kind(&s1) {
            0xc
        } else {
            9
        }
    } else if opc == 0x12 {
        if ms != 0 && s1.kind == Some(1) { 7 } else { 0 }
    } else if opc <= 0x15 {
        if md == 0 {
            0
        } else if s1.kind == Some(1) {
            9 + (sz == 2) as i64
        } else {
            1
        }
    } else if opc == 0x18 {
        if matches!(s0.kind, Some(4 | 1)) { 0 } else { 1 }
    } else if opc == 0x69 || opc == 0x6f {
        (d0.size != Some(4)) as i64 + 6 + ms
    } else if opc <= 0xf6 {
        match s0.size {
            Some(1) => 0x1f,
            Some(2) => 0x28,
            Some(4) => 0x37,
            _ => 0xc3,
        }
    } else if opc == 0x163 {
        if s0.size == Some(8) { 10 } else { ms + 4 }
    } else if opc <= 0x1e7 {
        if imm_kind(&s1) { 0 } else { ms }
    } else if opc == 0x200 {
        if imm1(&s1) { 0 } else { 0xc }
    } else if opc == 0x203 {
        if imm1(&s1) { if md != 0 { 5 } else { 3 } } else { 10 }
    } else if opc == 0x289 {
        if sz == 4 { if md != 0 { 2 } else { 0 } } else { 9 }
    } else {
        if sz == 4 { if md != 0 { 2 } else { 0 } } else { 7 }
    };
    Ok(cb + 1)
}

fn atom_latency(t: &TupView) -> Result<i64, String> {
    let w = atom_row(Some(t.opc))?[0];
    if (w & 0x10000) == 0 {
        return Ok(s8(w) + 1 + if amem(t, true, true) { s8(w >> 8) } else { 0 });
    }
    let opc = t.opc;
    let sz = t.size.unwrap_or(0);
    let s0 = lf_at(&t.src, 0);
    let s1 = lf_at(&t.src, 1);
    let d0 = lf_at(&t.dst, 0);
    let ms = amem(t, false, true) as i64;
    let md = amem(t, true, false) as i64;
    let cb = if opc == 0x143 || opc == 0x15e {
        if ms != 0 { 2 } else { (md != 0) as i64 }
    } else if opc == 0x15f {
        if md != 0 { 1 } else if ms != 0 { 2 } else { 0 }
    } else if opc == 0x18 || opc == 0x103 {
        if matches!(s0.kind, Some(4 | 1)) { 0 } else { 1 }
    } else if opc == 0x12 {
        if ms == 0 {
            0
        } else {
            (s0.size == Some(2)) as i64 + if s1.kind == Some(1) { 8 } else { 0 }
        }
    } else if opc <= 0x15 {
        if ms == 0 {
            0
        } else {
            (sz == 2) as i64 + if s1.kind == Some(1) { 0xa } else { 1 }
        }
    } else if opc == 0x66 {
        if ms != 0 { 4 } else { (s0.size == Some(4)) as i64 + 5 }
    } else if opc == 0x67 {
        if ms != 0 { 6 } else { (s0.size != Some(4)) as i64 + 5 }
    } else if opc == 0x76 || opc == 0xf3 {
        match s0.size {
            Some(1) => 0x20,
            Some(2) => 0x29,
            Some(4) => 0x38,
            _ => 0xc4,
        }
    } else if opc == 0xf5 || opc == 0xf6 {
        if sz == 2 {
            ms + 5
        } else if sz == 4 {
            4
        } else if imm_kind(&s1) {
            0xd
        } else {
            0xa
        }
    } else if opc <= 0x142 && opc > 0x6f {
        if matches!(d0.cls.unwrap_or(0), 1..=4) && d0.kind == Some(1) { 2 } else { 0 }
    } else if opc <= 0x6f {
        (d0.size != Some(4)) as i64 + 7 + ms
    } else if opc == 0x15b || opc == 0x160 {
        if sz == 2 { ms + 1 } else { 0 }
    } else if opc == 0x163 {
        if s0.size == Some(8) { 0xb } else { ms + 5 }
    } else if opc == 0x200 {
        if imm1(&s1) { 0 } else { 0xd }
    } else if opc == 0x203 {
        if imm1(&s1) { if md != 0 { 6 } else { 4 } } else { 0xb }
    } else if opc == 0x289 || opc == 0x28b {
        if sz == 4 {
            if md != 0 { 2 + 1 } else { 1 }
        } else if opc == 0x289 {
            0xa
        } else {
            8
        }
    } else {
        if imm_kind(&s1) { 0 } else { ms + 1 }
    };
    Ok(cb + 1)
}

fn atom_unit(opc: i64, instr: bool) -> Result<i64, String> {
    if !instr || !(opc > 0 && opc < 0x4f5) {
        return Ok(0);
    }
    let m = atom_row(Some(opc))?[2];
    Ok(ATOM_MASKS.iter().position(|&b| (m & b) != 0).unwrap_or(0) as i64)
}

fn atom_implicit_sp(opc: i64) -> bool {
    matches!(opc, 0x18 | 0x80 | 0x81 | 0x82 | 0x115 | 0x1d4 | 0x1fd | 0x1fe | 0x212 | 0x213 | 0x214)
}

pub fn reginfo(r: i64) -> (i64, i64, i64) {
    if (1..=16).contains(&r) {
        return (r, 64, 0);
    }
    if (17..=64).contains(&r) {
        return ((r - 1) % 16 + 1, [32, 16, 8][((r - 17) / 16) as usize], 0);
    }
    if (65..=68).contains(&r) {
        return (r - 64, 8, 8);
    }
    if (112..=127).contains(&r) {
        return (r, 256, 0);
    }
    if (128..=143).contains(&r) {
        return (r - 16, 128, 128);
    }
    if (144..=351).contains(&r) {
        let n = 112 + (r - 144) % 16;
        let g = ((r - 144) / 16) as usize;
        const SZ: [i64; 13] = [128, 128, 128, 64, 64, 64, 64, 64, 64, 32, 32, 64, 32];
        let off = if g < 6 { [0, 0, 0, 64, 64, 64][g] } else { 0 };
        return (n, SZ[g], off);
    }
    if (353..=362).contains(&r) {
        let i = (r - 353) as usize;
        const SZ: [i64; 10] = [5, 4, 3, 2, 1, 1, 1, 2, 1, 1];
        const OF: [i64; 10] = [0, 0, 0, 0, 0, 1, 2, 3, 3, 4];
        return (353, SZ[i], OF[i]);
    }
    (r, 0, 0)
}

fn overlap(a: i64, b: i64) -> bool {
    let (fa, sa, oa) = reginfo(a);
    let (fb, sb, ob) = reginfo(b);
    fa == fb && (a == b || (ob < oa + sa && oa < ob + sb))
}

fn covers(a: i64, b: i64) -> bool {
    let (fa, sa, oa) = reginfo(a);
    let (fb, sb, ob) = reginfo(b);
    fa == fb && oa <= ob && oa + sa >= ob + sb
}

fn atom_agi(pt: &TupView, ct: &TupView, reg: i64) -> i64 {
    let fam = reginfo(reg).0;
    let lea = pt.opc == 0x114;
    let sp_p = atom_implicit_sp(pt.opc);
    let found = || {
        if lea {
            0
        } else if fam == RSP {
            if sp_p { 0 } else { 3 }
        } else {
            3
        }
    };
    let o = ct.opc;
    if matches!(o, 0x66 | 0x67 | 0x13e | 0x151 | 0x1c8) {
        if (1..=68).contains(&reg) {
            return found();
        }
    } else if matches!(o, 0x12f | 0x130 | 0x29c) {
        if fam == RDI && !lea {
            return 3;
        }
    } else if o == 0x153 {
        if (fam == RSI || fam == RDI) && !lea {
            return 3;
        }
    }
    for l in ct.src.iter().chain(ct.dst.iter()) {
        if matches!(l.kind, Some(5 | 6)) && (l.base == Some(reg) || l.index == Some(reg)) {
            return found();
        }
    }
    if fam != RSP || !atom_implicit_sp(o) || sp_p {
        0
    } else if lea {
        0
    } else {
        3
    }
}

fn atom_true_lat(pt: &TupView, ct: &TupView, plat: i64, reg: i64) -> i64 {
    let agi = atom_agi(pt, ct, reg);
    let ltu = if pt.opc == 0x13b
        && pt.size == Some(4)
        && pt.src.first().and_then(|s| s.kind).map_or(false, |k| matches!(k, 5 | 6 | 2))
        && agi == 0
    {
        -1
    } else {
        0
    };
    let ccf = if reginfo(reg).0 == CC && ct.kind != Some(0x11) { 1 } else { 0 };
    plat + ltu + ccf + agi
}

/// Fills missing `dec` / `port` / `thr` fields directly from `c2.dll` (so exports lacking them still run in Rust).
pub fn fill_tables(fns: &mut [Fn17]) -> Result<(), String> {
    for f in fns {
        let atom = f.model == "atom";
        for r in &mut f.regions {
            for s in &mut r.sel {
                if atom {
                    if s.port.is_none() || s.thr.is_none() {
                        let tv = sel_tuple(s);
                        if s.port.is_none() {
                            s.port = Some(atom_port(&tv)?);
                        }
                        if s.thr.is_none() {
                            s.thr = Some(atom_throughput(&tv)?);
                        }
                    }
                } else if s.dec.is_none() {
                    s.dec = Some(k8_decoder(s.opc, &s.srck, &s.dstk)?);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- IL decoding for DAG prediction

#[derive(Clone, Debug)]
pub struct Leaf17 {
    pub kind: i64,
    pub flags: i64,
    pub text: String,
    pub typ: i64,
    pub reg: Option<i64>,
    pub sym: Option<String>,
    pub pas: Option<i64>,
    pub disp: String,
    pub base: Option<i64>,
    pub index: Option<i64>,
    pub scale: i64,
    pub w24: Option<i64>,
    pub w28: Option<i64>,
    pub w2c: Option<i64>,
    pub w8: Option<i64>,
    pub symid: Option<i64>,
    pub symkind: Option<i64>,
    pub addrtaken: bool,
    pub root: Option<i64>,
    pub size: Option<i64>,
    pub off: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Tup17 {
    pub opc: i64,
    pub kind: i64,
    pub instr: bool,
    pub op: String,
    pub dst: Vec<Leaf17>,
    pub src: Vec<Leaf17>,
    pub cc: i64,
    pub typ: i64,
}

fn split_il_ops(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut lvl = 0i32;
    for ch in t.trim().chars().chain(std::iter::once(' ')) {
        if ch == '[' && (lvl > 0 || cur.is_empty() || cur.ends_with('+')) {
            lvl += 1;
            cur.push(ch);
        } else if ch == ']' && lvl > 0 {
            lvl -= 1;
            cur.push(ch);
        } else if ch == ' ' && lvl == 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

fn parse_leaf(text: &str, kind_opt: Option<i64>, flags: i64) -> Leaf17 {
    let regs = regnames17();
    let (body, ty_s) = text.rsplit_once(':').unwrap_or((text, ""));
    let typ = if !ty_s.is_empty() && ty_s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        i64::from_str_radix(ty_s, 16).unwrap_or(0)
    } else {
        0
    };
    let kind = kind_opt.unwrap_or_else(|| {
        if body.starts_with('[') {
            6
        } else if regs.contains_key(body.split('=').next().unwrap_or("")) {
            1
        } else {
            0
        }
    });
    let mut lf = Leaf17 {
        kind,
        flags,
        text: text.to_string(),
        typ,
        reg: None,
        sym: None,
        pas: None,
        disp: String::new(),
        base: None,
        index: None,
        scale: 0,
        w24: None,
        w28: None,
        w2c: None,
        w8: None,
        symid: None,
        symkind: None,
        addrtaken: false,
        root: None,
        size: None,
        off: None,
    };
    if kind == 1 {
        if let Some((a, b)) = body.split_once('=') {
            if let Some(&r) = regs.get(a) {
                lf.reg = Some(r);
                lf.sym = Some(b.to_string());
                return lf;
            }
        }
        lf.reg = regs.get(body).copied();
        lf.sym = Some(body.to_string());
    } else if matches!(kind, 5 | 6) && body.starts_with('[') {
        let (inner, pas_s) = body[1..].split_once(']').unwrap_or((&body[1..], ""));
        if let Some(h) = pas_s.strip_prefix('@') {
            lf.pas = i64::from_str_radix(h, 16).ok();
        }
        let parts: Vec<&str> = inner.split('+').collect();
        lf.disp = parts.last().copied().unwrap_or("").to_string();
        for &x in &parts[..parts.len().saturating_sub(1)] {
            if let Some((l, sc)) = x.rsplit_once('*') {
                lf.index = parse_leaf(l, Some(1), 0).reg;
                lf.scale = match sc {
                    "1" => 0,
                    "2" => 1,
                    "4" => 2,
                    "8" => 3,
                    _ => 0,
                };
            } else if x.contains(':') {
                lf.base = parse_leaf(x, Some(1), 0).reg;
            }
        }
    } else {
        lf.sym = Some(body.to_string());
    }
    lf
}

pub fn il_tuple(n: &IlNode17) -> Tup17 {
    let mut t = Tup17 {
        opc: n.opc,
        kind: n.kind,
        instr: (n.tflags & 1) != 0,
        op: String::new(),
        dst: Vec::new(),
        src: Vec::new(),
        cc: n.cc,
        typ: n.typ,
    };
    let Some(ref il) = n.il else { return t };
    if il == "L" {
        return t;
    }
    let (head, ops) = il.split_once(" | ").unwrap_or((il, ""));
    t.op = head.split_whitespace().nth(2).unwrap_or("").to_string();
    let (d, mut sr) = ops.split_once("<-").unwrap_or((ops, ""));
    if let Some(stripped) = sr.strip_suffix(" ->") {
        sr = stripped;
    }
    for (is_dst, txt, ks, w, w3, sw_slice) in [
        (true, d, &n.dst, &n.dst2, &n.dst3, n.symw.get(3..).unwrap_or(&[])),
        (false, sr, &n.src, &n.src2, &n.src3, n.symw.get(..3.min(n.symw.len())).unwrap_or(&[])),
    ] {
        let toks = split_il_ops(txt);
        let mut lfs: Vec<Leaf17> = toks
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let ko = ks.get(i).map(|p| p.0);
                let fl = ks.get(i).map(|p| p.1).unwrap_or(0);
                parse_leaf(x, ko, fl)
            })
            .collect();
        for (i, l) in lfs.iter_mut().enumerate() {
            if let Some(&(w24, w28)) = w.get(i) {
                l.w24 = Some(w24);
                l.w28 = Some(w28);
                if l.kind == 11 {
                    l.pas = Some(w24);
                }
                if l.kind == 2 {
                    l.symid = Some(w24);
                }
            }
            if matches!(l.kind, 5 | 6) {
                if let Some(&(w2c, w8)) = w3.get(i) {
                    l.w2c = Some(w2c);
                    l.w8 = Some(w8);
                }
            }
            if l.kind == 2 {
                if let Some(Some(sw)) = sw_slice.get(i) {
                    if sw.len() >= 11 {
                        if let (Some(sw2), Some(sw3), Some(sw9), Some(sw10)) = (sw[2], sw[3], sw[9], sw[10]) {
                            l.symkind = Some(sw2 & 0xff);
                            l.addrtaken = (sw2 & 0x200) != 0;
                            l.root = Some(sw3);
                            l.size = Some(sw9);
                            l.off = Some(sw10);
                        }
                    }
                }
            }
        }
        if is_dst {
            t.dst = lfs;
        } else {
            t.src = lfs;
        }
    }
    t
}

fn hasmem(t: &Tup17, dst: bool, src: bool) -> bool {
    let chk = |l: &Leaf17| matches!(l.kind, 2 | 3 | 4 | 6);
    (dst && t.dst.iter().any(chk)) || (src && t.src.iter().any(chk))
}

fn imm_leaf(l: Option<&Leaf17>) -> Option<i64> {
    let l = l?;
    if l.kind != 7 {
        return None;
    }
    if let Some(w) = l.w28 {
        let v = w & 0xffff_ffff;
        return Some(if (v & 0x8000_0000) != 0 { v - (1i64 << 32) } else { v });
    }
    l.sym.as_deref().and_then(|s| s.parse::<i64>().ok())
}

fn il_view(t: &Tup17) -> TupView {
    let lv = |l: &Leaf17| -> TupViewLf {
        let lo = if l.kind == 7 {
            imm_leaf(Some(l)).map(|v| v & 0xffff_ffff).or(l.w28)
        } else {
            l.w28
        };
        TupViewLf {
            kind: Some(l.kind),
            size: Some(l.typ & 0xfff),
            cls: Some((l.typ >> 12) & 0x1f),
            lo,
            hi: Some(0),
            w8: None,
            reg: l.reg,
            base: l.base,
            index: l.index,
        }
    };
    TupView {
        opc: t.opc,
        size: Some(t.typ & 0xfff),
        kind: Some(t.kind),
        src: t.src.iter().map(lv).collect(),
        dst: t.dst.iter().map(lv).collect(),
    }
}

fn k8_lat_callback(t: &Tup17) -> i64 {
    let opc = t.opc;
    let size = t.dst.first().map(|d| d.typ & 0xfff).unwrap_or(t.typ & 0xfff);
    let ms = hasmem(t, false, true) as i64;
    let md = hasmem(t, true, false) as i64;
    let sz = t.typ & 0xfff;
    if opc == 0x114 {
        return 3 + (size == 2) as i64;
    }
    if (0xf4..=0xf6).contains(&opc) || opc == 0x163 {
        return match sz {
            1 | 4 => 3 * (ms + 1),
            2 => 3 * ms + 4,
            _ => 3 * ms + 5,
        };
    }
    if opc == 0xf3 {
        return ms + 8 * sz + 10;
    }
    if opc == 0x76 {
        return 8 * sz + 8;
    }
    if opc <= 0x15 && opc != 0x10 {
        return 1 + (opc != 0x12) as i64;
    }
    if opc == 0x13c {
        return md + 2;
    }
    if (0x13d..=0x157).contains(&opc) {
        const TBL: [u8; 27] = [0, 1, 6, 6, 0, 2, 3, 6, 4, 6, 6, 4, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 5, 5, 6, 6];
        match TBL[(opc - 0x13d) as usize] {
            0 => return 2 * ms + md + 2,
            1 => {
                if md != 0 {
                    return 2;
                }
                let s0 = t.src.first();
                return if s0.map_or(false, |s| s.kind == 1 && matches!((s.typ >> 12) & 0x1f, 1 | 2)) {
                    9
                } else {
                    4
                };
            }
            2 => return md + 2,
            3 => return 5 * ms + 2 * md + 2,
            4 => return 2 * ms + 2,
            5 => return ms + 2,
            _ => {}
        }
    }
    if opc > 0x158 && opc <= 0x15a {
        return ms + 2;
    }
    if (0x15b..=0x15f).contains(&opc) || opc == 0x32b {
        return 5 * ms + 2 * md + 2;
    }
    if ms != 0 { 4 } else if md != 0 { 3 } else { 1 }
}

fn k8_latency(t: &Tup17) -> Result<i64, String> {
    let tabs = c2tabs()?;
    let opc = t.opc;
    if opc >= 0x4f5 || opc < 0 {
        return Ok(1);
    }
    let row = tabs.k8[opc as usize][0];
    if (row & 0x10000) != 0 {
        return Ok(k8_lat_callback(t) + 1);
    }
    let mem = hasmem(t, true, true);
    Ok(s8(row) + 1 + if mem { s8(row >> 8) } else { 0 })
}

fn k8_unit(t: &Tup17) -> Result<i64, String> {
    let tabs = c2tabs()?;
    if t.opc >= 0x4f5 || t.opc < 0 || !t.instr {
        return Ok(0);
    }
    let m = tabs.k8[t.opc as usize][2];
    Ok([2u32, 1, 4, 8, 0x10].iter().position(|&b| (m & b) != 0).unwrap_or(0) as i64)
}

// ---------------------------------------------------------------- Alias analysis (fn_alias_info + ILAlias)

#[derive(Clone, Debug, Default)]
pub struct FnAliasInfo {
    pub esc: HashSet<i64>,
    pub params: HashSet<String>,
    pub pnames: HashSet<String>,
    pub stored: HashSet<i64>,
}

fn rvar(l: &Leaf17) -> (String, Option<String>) {
    rvar_text(&l.text)
}

fn rvar_text(text: &str) -> (String, Option<String>) {
    let head = text.split(':').next().unwrap_or("");
    if let Some((reg, var)) = head.split_once('=') {
        (reg.to_string(), Some(var.to_string()))
    } else {
        (head.to_string(), None)
    }
}

pub fn fn_alias_info(fn17: &Fn17) -> FnAliasInfo {
    let mut info = FnAliasInfo::default();
    for (k, r) in fn17.regions.iter().enumerate() {
        let mut defined: HashSet<String> = HashSet::new();
        let mut nodes: Vec<&IlNode17> = r.nodes.iter().collect();
        nodes.sort_by_key(|n| n.lex);
        for n in nodes {
            let t = il_tuple(n);
            for l in &t.dst {
                if l.kind == 6 {
                    if let Some(w) = l.w2c.filter(|&w| w != 0) {
                        info.stored.insert(w);
                    }
                }
            }
            for l in t.src.iter().chain(t.dst.iter()) {
                if l.kind == 3 {
                    if let Some(w) = l.w24.filter(|&w| w != 0) {
                        info.esc.insert(w);
                    }
                }
                if l.kind == 2 && l.symkind == Some(5) {
                    info.pnames.insert(l.text.split(':').next().unwrap_or("").to_string());
                }
            }
            if k != 0 {
                continue;
            }
            for l in &t.src {
                if l.kind == 1 {
                    let (reg, var) = rvar(l);
                    if let Some(v) = var {
                        if ARGREGS.contains(&reg.as_str()) && !defined.contains(&v) {
                            info.params.insert(v);
                        }
                    }
                }
            }
            if t.op == "mov"
                && t.dst.first().map_or(false, |d| d.kind == 1)
                && t.src.first().map_or(false, |s| s.kind == 1)
            {
                if let (Some(sv), Some(dv)) = (rvar(&t.src[0]).1, rvar(&t.dst[0]).1) {
                    if info.params.contains(&sv) {
                        info.params.insert(dv);
                    }
                }
            }
            for l in &t.dst {
                if l.kind == 1 {
                    if let Some(v) = rvar(l).1 {
                        defined.insert(v);
                    }
                }
            }
        }
    }
    info
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum AliasKey {
    Var(String),
    Sym(i64),
    Frame(String),
}

#[derive(Clone, Debug)]
struct PasInfo {
    keys: HashSet<AliasKey>,
    spans: Vec<(i64, i64)>,
    indexed: bool,
    kind: String,
}

struct IlAlias<'a> {
    info: &'a FnAliasInfo,
    par: HashMap<String, (String, i64)>,
    variant: HashSet<String>,
    per: HashMap<i64, Vec<&'a Leaf17>>,
    root: HashMap<i64, Option<i64>>,
    skind: HashMap<i64, Option<i64>>,
    keys: HashMap<i64, Option<PasInfo>>,
}

impl<'a> IlAlias<'a> {
    fn new(tups: &'a [Tup17], info: &'a FnAliasInfo) -> Self {
        let mut par: HashMap<String, (String, i64)> = HashMap::new();
        let find = |par: &HashMap<String, (String, i64)>, mut x: String| -> (String, i64) {
            let mut o = 0i64;
            while let Some((p, d)) = par.get(&x) {
                if p == &x {
                    break;
                }
                o += *d;
                x = p.clone();
            }
            (x, o)
        };
        let union = |par: &mut HashMap<String, (String, i64)>, x: String, y: String, d: i64| {
            let (rx, ox) = find(par, x);
            let (ry, oy) = find(par, y);
            if rx != ry {
                par.insert(rx, (ry, oy + d - ox));
            }
        };

        let mut variant = HashSet::new();
        let mut per: HashMap<i64, Vec<&'a Leaf17>> = HashMap::new();
        let mut root = HashMap::new();
        let mut skind = HashMap::new();
        for t in tups {
            for l in t.src.iter().chain(t.dst.iter()) {
                if l.kind == 2 {
                    if let Some(sid) = l.symid {
                        root.insert(sid, l.root);
                        skind.insert(sid, l.symkind);
                    }
                }
            }
            let d0 = t.dst.first().filter(|d| d.kind == 1);
            let s0 = t.src.first();
            let dv = d0.and_then(|d| rvar(d).1);
            if let (Some(ref dv_s), Some(s0_l)) = (&dv, s0) {
                if t.op == "mov" && s0_l.kind == 1 && (s0_l.typ & 0xff) == 8 {
                    if let Some(sv_s) = rvar(s0_l).1 {
                        union(&mut par, dv_s.clone(), sv_s, 0);
                        for l in t.src.iter().chain(t.dst.iter()) {
                            if l.kind == 6 {
                                if let Some(p) = l.pas {
                                    per.entry(p).or_default().push(l);
                                }
                            }
                        }
                        continue;
                    }
                }
                if t.op == "lea" && matches!(s0_l.kind, 5 | 6) {
                    let (p_var, _, p_ix, p_disp, _) = Self::parts(s0_l);
                    if let (Some(pv), false, Some(pd)) = (p_var, p_ix, p_disp) {
                        if pv != *dv_s {
                            union(&mut par, dv_s.clone(), pv, pd);
                            for l in t.src.iter().chain(t.dst.iter()) {
                                if l.kind == 6 {
                                    if let Some(p) = l.pas {
                                        per.entry(p).or_default().push(l);
                                    }
                                }
                            }
                            continue;
                        }
                    }
                }
            }
            for l in &t.dst {
                if l.kind == 1 {
                    if let Some(v) = rvar(l).1 {
                        if t.src.iter().any(|s| s.kind == 1 && rvar(s).1.as_deref() == Some(v.as_str())) {
                            variant.insert(v);
                        }
                    }
                }
            }
            for l in t.src.iter().chain(t.dst.iter()) {
                if l.kind == 6 {
                    if let Some(p) = l.pas {
                        per.entry(p).or_default().push(l);
                    }
                }
            }
        }
        for ls in per.values() {
            let mut vs: Vec<(String, i64)> = Vec::new();
            for &l in ls {
                let (v, _, ix, d, _) = Self::parts(l);
                if let (Some(v), false, Some(d)) = (v, ix, d) {
                    vs.push((v, d));
                }
            }
            if vs.len() > 1 {
                let d0 = vs[0].1;
                let v0 = vs[0].0.clone();
                for (v, d) in vs.into_iter().skip(1) {
                    if d == d0 {
                        union(&mut par, v, v0.clone(), 0);
                    }
                }
            }
        }
        Self {
            info,
            par,
            variant,
            per,
            root,
            skind,
            keys: HashMap::new(),
        }
    }

    fn find(&self, mut x: String) -> (String, i64) {
        let mut o = 0i64;
        while let Some((p, d)) = self.par.get(&x) {
            if p == &x {
                break;
            }
            o += *d;
            x = p.clone();
        }
        (x, o)
    }

    fn parts(l: &Leaf17) -> (Option<String>, Option<String>, bool, Option<i64>, Option<i64>) {
        let body_s = l.text.get(1..).unwrap_or("").split(']').next().unwrap_or("");
        let body: Vec<&str> = body_s.split('+').collect();
        let mut base_s: Option<&str> = None;
        let mut ix = false;
        for &x in &body[..body.len().saturating_sub(1)] {
            if x.contains('*') {
                ix = true;
            } else if x.contains(':') && base_s.is_none() {
                base_s = Some(x);
            }
        }
        let disp = body.last().and_then(|s| s.parse::<i64>().ok());
        let (reg, var) = match base_s {
            Some(bs) => {
                let (r, v) = rvar_text(bs);
                (Some(r), v)
            }
            None => (None, None),
        };
        let sym = l.w2c.filter(|&w| w != 0);
        (var, reg, ix, disp, sym)
    }

    fn key(&mut self, p: i64) -> Option<PasInfo> {
        if let Some(cached) = self.keys.get(&p) {
            return cached.clone();
        }
        let ls = self.per.get(&p).cloned().unwrap_or_default();
        let mut ks = HashSet::new();
        let mut spans = Vec::new();
        let mut idx = false;
        let mut kinds: HashSet<&'static str> = HashSet::new();
        for l in ls {
            let (var, reg, ix, disp, sym) = Self::parts(l);
            let sz = l.typ & 0xff;
            idx |= ix;
            let (k, o) = if let Some(s) = sym {
                let knd = if !self.info.stored.contains(&s) {
                    "glob"
                } else if !self.info.esc.contains(&s) {
                    "local"
                } else {
                    "esc"
                };
                kinds.insert(knd);
                (AliasKey::Sym(s), 0)
            } else if let Some(v) = var {
                if self.variant.contains(&v) {
                    self.keys.insert(p, None);
                    return None;
                }
                let (rk, ro) = self.find(v.clone());
                let is_param = self.info.params.contains(&v)
                    || self.info.params.contains(&rk)
                    || (v.contains('$') && self.info.pnames.contains(v.split('$').next().unwrap_or("")));
                kinds.insert(if is_param { "param" } else { "ptr" });
                (AliasKey::Var(rk), ro)
            } else if let Some(r) = reg {
                kinds.insert("frame");
                (AliasKey::Frame(r), 0)
            } else {
                self.keys.insert(p, None);
                return None;
            };
            ks.insert(k);
            if let Some(d) = disp {
                if !ix {
                    spans.push((o + d, o + d + sz));
                }
            }
        }
        let res = if ks.is_empty() {
            None
        } else {
            let kind = if kinds.len() == 1 {
                kinds.into_iter().next().unwrap().to_string()
            } else {
                "mixed".to_string()
            };
            Some(PasInfo {
                keys: ks,
                spans,
                indexed: idx,
                kind,
            })
        };
        self.keys.insert(p, res.clone());
        res
    }

    fn pas_answer(&mut self, a: i64, b: i64) -> Option<bool> {
        if a < 16 && b < 16 {
            return None;
        }
        if a < 16 || b < 16 {
            let (small, d) = if a < 16 { (a, b) } else { (b, a) };
            let k = self.key(d);
            if matches!(small, 7 | 10 | 13 | 15) && k.as_ref().map_or(false, |pi| pi.kind == "local") {
                return Some(false);
            }
            return None;
        }
        let ka = self.key(a);
        let kb = self.key(b);
        let (Some(ka), Some(kb)) = (ka, kb) else { return Some(true) };
        if !ka.keys.is_disjoint(&kb.keys) {
            if ka.indexed || kb.indexed || ka.spans.is_empty() || kb.spans.is_empty() {
                return Some(true);
            }
            let ov = ka
                .spans
                .iter()
                .any(|&(x1, y1)| kb.spans.iter().any(|&(x2, y2)| x1 < y2 && x2 < y1));
            return Some(ov);
        }
        let is_loc = |s: &str| matches!(s, "local" | "frame" | "esc");
        if (is_loc(&ka.kind) || ka.kind == "glob") && (is_loc(&kb.kind) || kb.kind == "glob") {
            return Some(false);
        }
        if (is_loc(&ka.kind) && kb.kind == "param") || (is_loc(&kb.kind) && ka.kind == "param") {
            return Some(false);
        }
        if ka.kind == "local" || kb.kind == "local" {
            return Some(false);
        }
        Some(true)
    }

    fn memb_answer(&mut self, sym: i64, pas: i64) -> bool {
        if pas == 6 {
            return false;
        }
        let sk = self.skind.get(&sym).copied().flatten();
        if !matches!(sk, Some(3 | 4 | 5) | None) {
            return true;
        }
        let mut e = self.info.esc.contains(&sym);
        if !e {
            if let Some(Some(r)) = self.root.get(&sym) {
                e = self.info.esc.contains(r);
            }
        }
        if e && pas >= 16 {
            if let Some(k) = self.key(pas) {
                if k.kind == "param" {
                    return false;
                }
            }
        }
        e
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AliasMode {
    Traced,
    Il,
    Guess,
}

enum FactProvider<'a> {
    None,
    Traced(&'a AliasFacts),
    Il(IlAlias<'a>),
}

impl<'a> FactProvider<'a> {
    fn get_pas(&mut self, a: i64, b: i64) -> Option<bool> {
        match self {
            Self::None => None,
            Self::Traced(af) => af.pas.get(&(a, b)).or_else(|| af.pas.get(&(b, a))).copied(),
            Self::Il(il) => il.pas_answer(a, b),
        }
    }
    fn get_memb(&mut self, sym: i64, pas: i64) -> Option<bool> {
        match self {
            Self::None => None,
            Self::Traced(af) => af.memb.get(&(sym, pas)).copied(),
            Self::Il(il) => Some(il.memb_answer(sym, pas)),
        }
    }
}

fn basesym(l: &Leaf17) -> Option<String> {
    let inner = l.text.get(1..).unwrap_or("").split(']').next().unwrap_or("");
    let parts: Vec<&str> = inner.split('+').collect();
    for &x in &parts[..parts.len().saturating_sub(1)] {
        if !x.contains('*') && x.contains(':') {
            let head = x.rsplit_once(':').map(|(a, _)| a).unwrap_or(x);
            return Some(head.rsplit_once('=').map(|(_, b)| b).unwrap_or(head).to_string());
        }
    }
    None
}

fn pas_guess(a: i64, b: i64, la: Option<&Leaf17>, lb: Option<&Leaf17>) -> bool {
    let lo = a.min(b);
    let hi = a.max(b);
    if lo == 6 || hi == 6 {
        return lo == hi;
    }
    if lo < 16 {
        return true;
    }
    let (Some(la), Some(lb)) = (la, lb) else { return true };
    let ba = basesym(la);
    let bb = basesym(lb);
    !(ba.is_some() && ba == bb && la.index.is_none() && lb.index.is_none())
}

fn pas_interf(a: Option<i64>, b: Option<i64>, fp: &mut FactProvider<'_>, la: Option<&Leaf17>, lb: Option<&Leaf17>) -> bool {
    let (Some(a), Some(b)) = (a, b) else { return true };
    if a == 2 || b == 2 {
        return false;
    }
    if a == 3 || b == 3 {
        return a == b;
    }
    if a == b || a == 1 || b == 1 {
        return true;
    }
    if let Some(r) = fp.get_pas(a, b) {
        return r;
    }
    pas_guess(a, b, la, lb)
}

fn memb_interf(sym: Option<i64>, pas: Option<i64>, fp: &mut FactProvider<'_>) -> bool {
    let Some(p) = pas else { return false };
    if p == 1 {
        return true;
    }
    if p == 2 || p == 3 {
        return false;
    }
    if let Some(s) = sym {
        if let Some(r) = fp.get_memb(s, p) {
            return r;
        }
    }
    matches!(p, 7 | 10 | 13 | 15)
}

fn mem_interf(e: &Leaf17, c: &Leaf17, fp: &mut FactProvider<'_>) -> bool {
    let (ke, kc) = (e.kind, c.kind);
    if ke == 11 || kc == 11 {
        let fe = ke == 11 && (e.flags & 0x100) != 0;
        let fc = kc == 11 && (c.flags & 0x100) != 0;
        if fe || fc {
            if !(fe && fc) {
                return false;
            }
            if ke == 11 && kc == 11 {
                return true;
            }
        }
        return pas_interf(e.pas, c.pas, fp, None, None);
    }
    if ke == 2 && kc == 2 {
        if let (Some(er), Some(cr)) = (e.root, c.root) {
            return er == cr
                && (e.symid == c.symid
                    || (c.off.unwrap_or(0) < e.off.unwrap_or(0) + e.size.unwrap_or(0)
                        && e.off.unwrap_or(0) < c.off.unwrap_or(0) + c.size.unwrap_or(0)));
        }
        return e.symid == c.symid;
    }
    if ke == 2 || kc == 2 {
        let (v, m) = if ke == 2 { (e, c) } else { (c, e) };
        return memb_interf(v.symid, m.pas, fp);
    }
    pas_interf(e.pas, c.pas, fp, Some(e), Some(c))
}

// ---------------------------------------------------------------- predict_dag & dep_is_breakable

#[derive(Clone, Debug)]
pub struct DagEdge {
    pub frm: i64,
    pub to: i64,
    pub ty: i64,
    pub lat: i64,
    pub brk: i64,
    pub fwd: bool,
    pub late: bool,
}

#[derive(Clone, Debug)]
pub struct DagNode {
    pub lex: i64,
    pub t: Option<Tup17>,
    pub v: Option<TupView>,
    pub succ: Vec<DagEdge>,
    pub pred: Vec<DagEdge>,
    pub flags: i64,
    pub lat: i64,
    pub u: i64,
    pub dec: Option<i64>,
    pub port: i64,
    pub thr: i64,
    pub height: i64,
    pub stat: i64,
    pub nbreak: i64,
}

fn find_agi(a: &Tup17, b: &Tup17) -> Option<(usize, i64, bool)> {
    // returns (index into b.src or b.dst, reg, in_dst)
    let mut sym = None;
    for l in &a.dst {
        if l.kind == 6 {
            return None;
        }
        if l.kind == 1 {
            if let Some(r) = l.reg {
                if reginfo(r).0 != CC {
                    sym = Some(r);
                    break;
                }
            }
        }
    }
    let sym = sym?;
    let (idx, in_dst) = if let Some(i) = b.src.iter().position(|l| l.kind == 6) {
        (i, false)
    } else if let Some(i) = b.dst.iter().position(|l| l.kind == 6) {
        (i, true)
    } else {
        return None;
    };
    let m = if in_dst { &b.dst[idx] } else { &b.src[idx] };
    if m.index != Some(sym) && m.base != Some(sym) {
        return None;
    }
    if b.src.iter().any(|l| l.kind == 1 && l.reg.map_or(false, |r| reginfo(r).0 == CC)) {
        return None;
    }
    if let Some(s0) = b.src.first() {
        if s0.kind == 1 {
            if let Some(r0) = s0.reg {
                if reginfo(r0).0 == reginfo(sym).0 {
                    return None;
                }
            }
        }
    }
    Some((idx, sym, in_dst))
}

fn aform(l: &Leaf17) -> Option<i64> {
    if let Some(w8) = l.w8 {
        if matches!(w8, AF_BD | AF_BISD | AF_SISD | AF_ISD) {
            return Some(w8);
        }
    }
    if l.base.is_some() {
        Some(if l.index.is_some() { AF_BISD } else { AF_BD })
    } else if l.index.is_some() {
        Some(AF_ISD)
    } else {
        None
    }
}

fn leaf_disp(l: &Leaf17) -> i64 {
    l.disp.parse::<i64>().unwrap_or(0)
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum RegOrSym {
    Reg(i64),
    Var(String, i64, i64),
    SymName(String),
}

pub fn predict_dag(
    region: &Reg17,
    alias_mode: AliasMode,
    model: &str,
    info: Option<&FnAliasInfo>,
) -> Result<Vec<DagNode>, String> {
    let atom = model == "atom";
    let mut reg_nodes: Vec<&IlNode17> = region.nodes.iter().collect();
    reg_nodes.sort_by_key(|n| n.lex);
    let mut tups: Vec<Tup17> = reg_nodes.into_iter().map(il_tuple).collect();

    let srcw_map: HashMap<i64, &[Vec<i64>]> = region.sel.iter().map(|s| (s.lex, s.srcw.as_slice())).collect();
    for (k, t) in tups.iter_mut().enumerate() {
        let sws = srcw_map.get(&(k as i64 + 1)).copied().unwrap_or(&[]);
        for (i, l) in t.src.iter_mut().take(4).enumerate() {
            if matches!(l.kind, 5 | 6) && l.w8.is_none() {
                if let Some(sw) = sws.get(i) {
                    if sw.len() >= 4 {
                        l.w2c = Some(sw[2]);
                        l.w8 = Some(sw[3]);
                    }
                }
            }
        }
    }

    let n_tups = tups.len();
    let default_info = FnAliasInfo::default();
    let alias_il_flag = std::env::var("C2SCHED17_ALIAS_IL").map(|v| v != "0").unwrap_or(true);
    let mut fp = match alias_mode {
        AliasMode::Il => FactProvider::Il(IlAlias::new(&tups, info.unwrap_or(&default_info))),
        AliasMode::Traced => {
            if let Some(ref af) = region.alias {
                FactProvider::Traced(af)
            } else if alias_il_flag {
                FactProvider::Il(IlAlias::new(&tups, info.unwrap_or(&default_info)))
            } else {
                FactProvider::None
            }
        }
        AliasMode::Guess => FactProvider::None,
    };

    let mut nodes: Vec<DagNode> = Vec::with_capacity(n_tups + 2);
    nodes.push(DagNode {
        lex: 0,
        t: None,
        v: None,
        succ: Vec::new(),
        pred: Vec::new(),
        flags: 0x20,
        lat: 0,
        u: 0,
        dec: None,
        port: 0,
        thr: 0,
        height: 0,
        stat: 0,
        nbreak: 0,
    });

    for (k, t) in tups.iter().enumerate() {
        let f = (if t.src.iter().any(|l| l.kind == 6 || l.kind == 2) { 4 } else { 0 })
            | (if t.dst.iter().any(|l| l.kind == 6 || l.kind == 2) { 8 } else { 0 });
        if atom {
            let v = il_view(t);
            let lat = if t.instr { atom_latency(&v)? } else { 0 };
            let u = atom_unit(t.opc, t.instr)?;
            let port = atom_port(&v)?;
            let thr = atom_throughput(&v)?;
            nodes.push(DagNode {
                lex: k as i64 + 1,
                t: Some(t.clone()),
                v: Some(v),
                succ: Vec::new(),
                pred: Vec::new(),
                flags: f,
                lat,
                u,
                dec: None,
                port,
                thr,
                height: 0,
                stat: 0,
                nbreak: 0,
            });
        } else {
            let srck: Vec<i64> = t.src.iter().map(|l| l.kind).collect();
            let dstk: Vec<i64> = t.dst.iter().map(|l| l.kind).collect();
            let lat = if t.instr { k8_latency(t)? } else { 0 };
            let u = k8_unit(t)?;
            let dec = if t.opc >= 0x4f5 || t.opc <= 0 { Some(1) } else { k8_decoder(Some(t.opc), &srck, &dstk)? };
            nodes.push(DagNode {
                lex: k as i64 + 1,
                t: Some(t.clone()),
                v: None,
                succ: Vec::new(),
                pred: Vec::new(),
                flags: f,
                lat,
                u,
                dec,
                port: 0,
                thr: 0,
                height: 0,
                stat: 0,
                nbreak: 0,
            });
        }
    }

    let mut edge_idx: HashMap<(i64, i64), usize> = HashMap::new(); // (a, b) -> index in nodes[a].succ
    let mut fwd_cur: Option<i64>;

    let mk = |nodes: &mut Vec<DagNode>,
              edge_idx: &mut HashMap<(i64, i64), usize>,
              fwd_cur: Option<i64>,
              a: i64,
              b: i64,
              ty: i64,
              lat: i64,
              update: bool|
     -> (usize, usize) {
        if update {
            if let Some(&si) = edge_idx.get(&(a, b)) {
                nodes[a as usize].succ[si].ty |= ty;
                if let Some(pe) = nodes[b as usize].pred.iter_mut().find(|p| p.frm == a && p.to == b) {
                    pe.ty |= ty;
                }
                return (a as usize, si);
            }
        }
        let fwd = fwd_cur.is_some();
        let late = fwd_cur.map_or(false, |f| a < f);
        let e = DagEdge {
            frm: a,
            to: b,
            ty,
            lat,
            brk: 0,
            fwd,
            late,
        };
        let si = nodes[a as usize].succ.len();
        nodes[a as usize].succ.push(e.clone());
        nodes[b as usize].pred.push(e);
        if !edge_idx.contains_key(&(a, b)) {
            edge_idx.insert((a, b), si);
        }
        (a as usize, si)
    };

    let mut cp: i64 = 0;
    let mut defs: Vec<(RegOrSym, i64)> = Vec::new();
    let mut uses: Vec<(RegOrSym, i64)> = Vec::new();
    let mut mdefs: Vec<(&Leaf17, i64)> = Vec::new();
    let mut muses: Vec<(&Leaf17, i64)> = Vec::new();

    let control = |n: i64,
                   cp: &mut i64,
                   defs: &mut Vec<(RegOrSym, i64)>,
                   uses: &mut Vec<(RegOrSym, i64)>,
                   mdefs: &mut Vec<(&Leaf17, i64)>,
                   muses: &mut Vec<(&Leaf17, i64)>,
                   nodes: &mut Vec<DagNode>,
                   edge_idx: &mut HashMap<(i64, i64), usize>| {
        for m in *cp..n {
            if nodes[m as usize].succ.is_empty() {
                mk(nodes, edge_idx, None, m, n, 0x80000, 0, false);
            }
        }
        if nodes[n as usize].t.as_ref().map_or(false, |t| t.kind == 0x1a)
            && nodes[*cp as usize].t.as_ref().map_or(false, |t| t.kind == 0x1a)
        {
            mk(nodes, edge_idx, None, *cp, n, 0x80000, 0, true);
        }
        *cp = n;
        nodes[n as usize].flags |= 0x20;
        defs.clear();
        uses.clear();
        mdefs.clear();
        muses.clear();
    };

    let is_mem_var = |l: &Leaf17| -> bool { !matches!(l.symkind, Some(3 | 4 | 5) | None) || l.addrtaken };
    let sv = |l: &Leaf17| -> RegOrSym {
        if let Some(root) = l.root {
            RegOrSym::Var(String::new(), root, l.off.unwrap_or(0))
                .with_size_encoding(l.size.unwrap_or(0))
        } else {
            RegOrSym::SymName(l.sym.clone().unwrap_or_default())
        }
    };

    for n in 1..=(n_tups as i64) {
        let t = &tups[(n - 1) as usize];
        let k = t.kind;
        if (CONTROL_KINDS.contains(&k) && t.opc != 0x577 && !(k == 0x14 && t.opc == 0x58f))
            || k == 0x15
            || (k == 0x16 && t.opc != 0x59e)
        {
            control(n, &mut cp, &mut defs, &mut uses, &mut mdefs, &mut muses, &mut nodes, &mut edge_idx);
        }
        if t.instr {
            let zero = (matches!(t.opc, 0x2b5 | 0x2b6 | 0x2b7 | 0x3e8 | 0x3e9)
                && t.src.len() >= 2
                && t.src[0].kind == 1
                && t.src[1].kind == 1
                && t.src[0].reg.is_some()
                && t.src[0].reg == t.src[1].reg)
                || (t.opc == 0x16d && t.src.len() >= 2 && t.src[0].kind == 1 && imm_leaf(Some(&t.src[1])) == Some(-1));

            let reg_def = |n: i64,
                           r: i64,
                           cc_free: bool,
                           defs: &Vec<(RegOrSym, i64)>,
                           uses: &Vec<(RegOrSym, i64)>,
                           nodes: &mut Vec<DagNode>,
                           edge_idx: &mut HashMap<(i64, i64), usize>| {
                if !cc_free {
                    for &(ref dr, dn) in defs {
                        if let RegOrSym::Reg(dr_r) = *dr {
                            if !overlap(dr_r, r) {
                                continue;
                            }
                            let (ai, si) = mk(nodes, edge_idx, None, dn, n, 4, 0, true);
                            if atom {
                                let nl = nodes[ai].succ[si].lat.max(1);
                                nodes[ai].succ[si].lat = nl;
                                if let Some(pe) = nodes[n as usize].pred.iter_mut().find(|p| p.frm == dn && p.to == n) {
                                    pe.lat = pe.lat.max(1);
                                }
                            }
                            if reginfo(r).0 == CC {
                                continue;
                            }
                            if covers(dr_r, r) {
                                break;
                            }
                        }
                    }
                }
                for &(ref ur, un) in uses {
                    if let RegOrSym::Reg(ur_r) = *ur {
                        if overlap(ur_r, r) {
                            mk(nodes, edge_idx, None, un, n, 2, 0, true);
                        }
                    }
                }
            };

            let pseudo_cc = |l: &Leaf17| -> bool {
                if l.reg != Some(CC) || l.sym.as_deref() != Some("cc") {
                    return false;
                }
                for t2 in &tups[(n as usize)..] {
                    if !t2.instr || t2.kind == 0x11 {
                        return false;
                    }
                    if t2.src.iter().any(|x| x.kind == 1 && x.reg.map_or(false, |r| reginfo(r).0 == CC)) {
                        return false;
                    }
                    if t2.dst.iter().any(|x| x.kind == 1 && x.reg.map_or(false, |r| reginfo(r).0 == CC)) {
                        return true;
                    }
                }
                false
            };

            if zero {
                for l in &t.dst {
                    if l.kind == 1 {
                        if let Some(r) = l.reg {
                            reg_def(n, r, pseudo_cc(l), &defs, &uses, &mut nodes, &mut edge_idx);
                        }
                    }
                }
            } else {
                for l in &t.src {
                    if l.kind == 1 {
                        if let Some(r) = l.reg {
                            for &(ref dr, dn) in &defs {
                                if let RegOrSym::Reg(dr_r) = *dr {
                                    if overlap(dr_r, r) {
                                        let (ai, si) = mk(&mut nodes, &mut edge_idx, None, dn, n, 1, 0, true);
                                        let new_lat = if atom {
                                            let pt = nodes[dn as usize].t.as_ref();
                                            if pt.map_or(true, |p| p.opc == 0x517) {
                                                0
                                            } else {
                                                atom_true_lat(
                                                    nodes[dn as usize].v.as_ref().unwrap(),
                                                    nodes[n as usize].v.as_ref().unwrap(),
                                                    nodes[dn as usize].lat,
                                                    r,
                                                )
                                            }
                                        } else {
                                            let pt = nodes[dn as usize].t.as_ref();
                                            if pt.map_or(false, |p| p.opc == 0x517) {
                                                0
                                            } else {
                                                let nt = nodes[n as usize].t.as_ref().unwrap();
                                                let agi = nt
                                                    .src
                                                    .iter()
                                                    .filter(|x| matches!(x.kind, 5 | 6))
                                                    .chain(nt.dst.iter().filter(|x| x.kind == 6))
                                                    .next()
                                                    .map_or(0, |m| if m.index == Some(r) || m.base == Some(r) { 1 } else { 0 });
                                                nodes[dn as usize].lat + agi
                                            }
                                        };
                                        let cur = nodes[ai].succ[si].lat;
                                        if new_lat > cur {
                                            nodes[ai].succ[si].lat = new_lat;
                                            if let Some(pe) = nodes[n as usize].pred.iter_mut().find(|p| p.frm == dn && p.to == n) {
                                                pe.lat = new_lat;
                                            }
                                        }
                                        if covers(dr_r, r) {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    } else if l.kind == 2 && !is_mem_var(l) {
                        let s = sv_key(l);
                        for &(ref dr, dn) in &defs {
                            if let Some((dr_r, dr_s, dr_o)) = dr.as_var() {
                                if s.0 == dr_r && s.1 == dr_s && s.2 == dr_o || (s.0 == dr_r && (dr_r == dr_r && (dr.ov(&s)))) {
                                    // Handled uniformly via sym_ov below
                                }
                            }
                            if dr.sym_ov(&s) {
                                let (ai, si) = mk(&mut nodes, &mut edge_idx, None, dn, n, 0x20, 0, true);
                                nodes[ai].succ[si].lat = 1;
                                if let Some(pe) = nodes[n as usize].pred.iter_mut().find(|p| p.frm == dn && p.to == n) {
                                    pe.lat = 1;
                                }
                                if dr.sym_covers(&s) {
                                    break;
                                }
                            }
                        }
                    } else if matches!(l.kind, 6 | 11 | 2) {
                        if l.kind == 6 && l.pas == Some(2) {
                            continue;
                        }
                        for &(ml, mn) in &mdefs {
                            if l.kind == 2 && ml.kind == 2 && ml.symid == l.symid {
                                mk(&mut nodes, &mut edge_idx, None, mn, n, 0x20, 0, true);
                                break;
                            }
                            if ((ml.flags & 0x2000) != 0 && !(l.kind == 6 && l.pas == Some(3)))
                                || mem_interf(ml, l, &mut fp)
                            {
                                mk(&mut nodes, &mut edge_idx, None, mn, n, 0x20, 0, true);
                            }
                        }
                    }
                }
                for l in &t.dst {
                    if l.kind == 1 {
                        if let Some(r) = l.reg {
                            reg_def(n, r, pseudo_cc(l), &defs, &uses, &mut nodes, &mut edge_idx);
                        }
                    } else if l.kind == 2 && !is_mem_var(l) {
                        let s = sv_key(l);
                        for &(ref dr, dn) in &defs {
                            if dr.sym_ov(&s) {
                                mk(&mut nodes, &mut edge_idx, None, dn, n, 0x80, 0, true);
                                if dr.sym_covers(&s) {
                                    break;
                                }
                            }
                        }
                        for &(ref ur, un) in &uses {
                            if ur.sym_ov(&s) {
                                mk(&mut nodes, &mut edge_idx, None, un, n, 0x40, 0, true);
                            }
                        }
                    } else if matches!(l.kind, 6 | 11 | 2) {
                        if !(l.kind == 6 && l.pas == Some(2)) {
                            for &(ml, mn) in &mdefs {
                                if l.kind == 2 && ml.kind == 2 && ml.symid == l.symid {
                                    mk(&mut nodes, &mut edge_idx, None, mn, n, 0x80, 0, true);
                                    break;
                                }
                                if ((ml.flags & 0x2000) != 0 && !(l.kind == 6 && l.pas == Some(3)))
                                    || mem_interf(ml, l, &mut fp)
                                {
                                    mk(&mut nodes, &mut edge_idx, None, mn, n, 0x80, 0, true);
                                }
                            }
                        }
                        for &(ml, mn) in &muses {
                            if mem_interf(ml, l, &mut fp) {
                                mk(&mut nodes, &mut edge_idx, None, mn, n, 0x40, 0, true);
                            }
                        }
                    } else if l.kind == 10 {
                        let ks: &[i64] = region.kill.get(&n).map(|v| v.as_slice()).unwrap_or(CALL_CLOBBERS);
                        for &r in ks {
                            reg_def(n, r, false, &defs, &uses, &mut nodes, &mut edge_idx);
                        }
                    }
                }
            }
            if matches!(t.opc, 0x18 | 0x3eb | 0x4f0 | 0x4f2 | 0x4f3) {
                control(n, &mut cp, &mut defs, &mut uses, &mut mdefs, &mut muses, &mut nodes, &mut edge_idx);
            }
            for l in &t.src {
                if l.kind == 1 {
                    if let Some(r) = l.reg {
                        uses.insert(0, (RegOrSym::Reg(r), n));
                    }
                } else if l.kind == 2 {
                    uses.insert(0, (RegOrSym::Reg(RSP), n));
                    if is_mem_var(l) {
                        muses.insert(0, (l, n));
                    } else {
                        uses.insert(0, (sv(l), n));
                    }
                } else if matches!(l.kind, 6 | 11) {
                    muses.insert(0, (l, n));
                }
            }
            for l in &t.dst {
                if l.kind == 1 {
                    if let Some(r) = l.reg {
                        defs.insert(0, (RegOrSym::Reg(r), n));
                    }
                } else if l.kind == 2 {
                    uses.insert(0, (RegOrSym::Reg(RSP), n));
                    if is_mem_var(l) {
                        mdefs.insert(0, (l, n));
                    } else {
                        defs.insert(0, (sv(l), n));
                    }
                } else if matches!(l.kind, 6 | 11) {
                    mdefs.insert(0, (l, n));
                } else if l.kind == 10 {
                    let ks: &[i64] = region.kill.get(&n).map(|v| v.as_slice()).unwrap_or(CALL_CLOBBERS);
                    for &r in ks {
                        defs.insert(0, (RegOrSym::Reg(r), n));
                    }
                }
            }
        }
        if nodes[n as usize].pred.is_empty() {
            mk(&mut nodes, &mut edge_idx, None, cp, n, 0x80000, 0, false);
        }
    }

    let exit_lex = n_tups as i64 + 1;
    nodes.push(DagNode {
        lex: exit_lex,
        t: None,
        v: None,
        succ: Vec::new(),
        pred: Vec::new(),
        flags: 0,
        lat: 0,
        u: 0,
        dec: None,
        port: 0,
        thr: 0,
        height: 0,
        stat: 0,
        nbreak: 0,
    });
    control(exit_lex, &mut cp, &mut defs, &mut uses, &mut mdefs, &mut muses, &mut nodes, &mut edge_idx);

    // SchmdFindCBranchDep
    if n_tups > 0 {
        let last = &nodes[n_tups];
        if let Some(ref lt) = last.t {
            if (0xff..=0x102).contains(&lt.opc) {
                let br_reg = lt.src.get(1).filter(|b| b.kind == 1).and_then(|b| b.reg);
                let preds_copy = last.pred.clone();
                for pe in preds_copy {
                    let p = pe.frm as usize;
                    if (pe.ty & 1) != 0 {
                        nodes[p].flags |= 2;
                    } else if (pe.ty & 0x80000) != 0 {
                        if let Some(br_r) = br_reg {
                            let matched = nodes[p].t.as_ref().map_or(false, |pt| {
                                pt.instr
                                    && pt.dst.iter().any(|l| {
                                        l.kind == 1 && l.reg.map_or(false, |lr| reginfo(lr).0 == reginfo(br_r).0)
                                    })
                            });
                            if matched {
                                nodes[p].flags |= 2;
                                for s in &mut nodes[p].succ {
                                    if s.to == n_tups as i64 && (s.ty & 0x80000) != 0 {
                                        s.ty |= 1;
                                        s.lat = 1;
                                    }
                                }
                                for p2 in &mut nodes[n_tups].pred {
                                    if p2.frm == pe.frm && (p2.ty & 0x80000) != 0 {
                                        p2.ty |= 1;
                                        p2.lat = 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Heights (backward)
    nodes[n_tups + 1].height = 0;
    for i in (0..=n_tups).rev() {
        let mh = nodes[i]
            .succ
            .iter()
            .map(|e| nodes[e.to as usize].height + e.lat)
            .max()
            .unwrap_or(0);
        nodes[i].height = 1 + mh;
    }

    nodes[0].flags |= 1;
    for nd in &mut nodes {
        nd.nbreak = 0;
    }

    // Breakable edges & static priority (forward)
    for idx in 0..=n_tups {
        fwd_cur = Some(nodes[idx].lex);
        let succ_snap = nodes[idx].succ.clone();
        for (si, e) in succ_snap.iter().enumerate() {
            let mut updated_e = e.clone();
            let broke = dep_is_breakable(idx, e, model, &mut nodes, &mut edge_idx, fwd_cur, &mut updated_e);
            if broke {
                nodes[idx].succ[si] = updated_e.clone();
                if let Some(pe) = nodes[e.to as usize].pred.iter_mut().find(|p| p.frm == e.frm && p.ty == e.ty) {
                    *pe = updated_e;
                }
            }
        }
        let lx = nodes[idx].lex;
        if lx != 0 && nodes[idx].pred.len() as i64 == nodes[idx].nbreak {
            if let Some(cp_prev) = (0..lx).rev().find(|&m| (nodes[m as usize].flags & 0x20) != 0) {
                mk(&mut nodes, &mut edge_idx, fwd_cur, cp_prev, lx, 0x80000, 0, false);
            }
        }
        if (nodes[idx].flags & 1) != 0 {
            let h = nodes[idx].height;
            let tos: Vec<usize> = nodes[idx]
                .succ
                .iter()
                .filter(|e| h == nodes[e.to as usize].height + e.lat + 1)
                .map(|e| e.to as usize)
                .collect();
            for to in tos {
                nodes[to].flags |= 1;
            }
        }
        let f = nodes[idx].flags;
        let mut p = (((f >> 1) & 1) << 23)
            + (nodes[idx].height.min(0xffff) << 5)
            + ((nodes[idx].succ.len() as i64) << 10)
            + ((f & 1) << 1)
            + (((f >> 2) & 1) << 15);
        if nodes[idx].t.as_ref().map_or(false, |t| (t.typ & 0x1f000) == 0x5000) {
            p += (f >> 3) & 1;
        }
        nodes[idx].stat = p;
    }

    Ok(nodes)
}

impl RegOrSym {
    fn with_size_encoding(self, sz: i64) -> Self {
        match self {
            Self::Var(_, root, off) => Self::Var(format!("{}", sz), root, off),
            other => other,
        }
    }
    fn as_var(&self) -> Option<(i64, i64, i64)> {
        if let Self::Var(sz_s, root, off) = self {
            Some((*root, *off, sz_s.parse().unwrap_or(0)))
        } else {
            None
        }
    }
    fn ov(&self, other: &(i64, i64, i64, String)) -> bool {
        self.sym_ov(other)
    }
    fn sym_ov(&self, other: &(i64, i64, i64, String)) -> bool {
        match self {
            Self::Var(sz_s, root, off) => {
                if other.0 == 0 && other.3 != "" {
                    return false;
                }
                let sz = sz_s.parse::<i64>().unwrap_or(0);
                *root == other.0 && ((*off == other.1 && sz == other.2) || (other.1 < *off + sz && *off < other.1 + other.2))
            }
            Self::SymName(nm) => other.0 == 0 && !other.3.is_empty() && nm == &other.3,
            Self::Reg(_) => false,
        }
    }
    fn sym_covers(&self, other: &(i64, i64, i64, String)) -> bool {
        match self {
            Self::Var(sz_s, root, off) => {
                let sz = sz_s.parse::<i64>().unwrap_or(0);
                *root == other.0 && *off <= other.1 && *off + sz >= other.1 + other.2
            }
            Self::SymName(nm) => other.0 == 0 && !other.3.is_empty() && nm == &other.3,
            Self::Reg(_) => false,
        }
    }
}

fn sv_key(l: &Leaf17) -> (i64, i64, i64, String) {
    if let Some(root) = l.root {
        (root, l.off.unwrap_or(0), l.size.unwrap_or(0), String::new())
    } else {
        (0, 0, 0, l.sym.clone().unwrap_or_default())
    }
}

fn dep_is_breakable(
    p_idx: usize,
    e: &DagEdge,
    model: &str,
    nodes: &mut [DagNode],
    edge_idx: &mut HashMap<(i64, i64), usize>,
    fwd_cur: Option<i64>,
    out_e: &mut DagEdge,
) -> bool {
    let c_idx = e.to as usize;
    if (nodes[p_idx].flags & 0x20) != 0 || (nodes[c_idx].flags & 0x20) != 0 {
        return false;
    }
    let (Some(pt), Some(ct)) = (nodes[p_idx].t.clone(), nodes[c_idx].t.clone()) else {
        return false;
    };
    let isrsp = |t: &Tup17| -> bool {
        t.dst.first().map_or(false, |d0| d0.kind == 1 && d0.reg == Some(RSP))
    };
    let s1imm = |t: &Tup17| -> Option<i64> { imm_leaf(t.src.get(1)) };

    if (e.ty & 1) != 0 {
        let Some((m_idx, sym, m_dst)) = find_agi(&pt, &ct) else { return false };
        let m = if m_dst { &ct.dst[m_idx] } else { &ct.src[m_idx] };
        let op = pt.opc;
        let fm = aform(m);
        let (kind, delta) = if op == 0x29e {
            if isrsp(&pt) || s1imm(&pt).is_none() {
                return false;
            }
            (3, -s1imm(&pt).unwrap())
        } else if op == 3 {
            let Some(im) = s1imm(&pt) else { return false };
            (1, im)
        } else if op == 0xf7 {
            (0xb, 1)
        } else if op == 0x75 {
            if isrsp(&pt) {
                return false;
            }
            (0xc, -1)
        } else if op == 0x163 {
            let Some(cst) = s1imm(&pt) else { return false };
            if m.index.is_none() {
                if !matches!(cst, 1 | 2 | 4 | 8) {
                    return false;
                }
            } else if m.base.is_some() || !matches!(cst << m.scale, 1 | 2 | 4 | 8) {
                return false;
            }
            (4, 0)
        } else if op == 0x114 {
            if m.w2c.unwrap_or(0) != 0 {
                return false;
            }
            let Some(a) = pt.src.iter().find(|l| l.kind == 5) else { return false };
            if a.base == Some(RSP) && a.index.is_none() {
                return false;
            }
            let (fa, ad, md) = (aform(a), leaf_disp(a), leaf_disp(m));
            let k = if fm == Some(AF_BD) || (fm == Some(AF_ISD) && m.scale == 0) {
                if (md.abs() < 0x80 || ad.abs() < 0x80) && (md + ad).abs() > 0x80 {
                    return false;
                }
                5
            } else if m.base == Some(sym) {
                if !(fa == Some(AF_BD) || (fa == Some(AF_ISD) && a.scale == 0)) {
                    return false;
                }
                7
            } else {
                let sa = if fa == Some(AF_BD) {
                    0
                } else if fa == Some(AF_ISD) {
                    a.scale
                } else {
                    99
                };
                if sa + m.scale > 3 {
                    return false;
                }
                9
            };
            (k, ad)
        } else {
            return false;
        };

        let dp = leaf_disp(m);
        if dp.abs() < 0x80 && (dp + delta).abs() >= 0x80 {
            return false;
        }
        if (e.ty & 6) != 0 {
            let a0 = pt.src.first();
            if op != 0x114 || a0.map_or(true, |x| x.base == Some(sym) || x.index == Some(sym)) {
                return false;
            }
            let ne = DagEdge {
                frm: e.frm,
                to: e.to,
                ty: e.ty & !1,
                lat: if (e.ty & 4) != 0 { 1 } else { 0 },
                brk: 0,
                fwd: false,
                late: false,
            };
            nodes[p_idx].succ.push(ne.clone());
            nodes[c_idx].pred.push(ne);
            out_e.ty = 1;
            out_e.brk = kind + 1;
            nodes[c_idx].nbreak += 1;
            return true;
        }
        out_e.brk = kind;
        let p_preds = nodes[p_idx].pred.clone();
        for pe in p_preds {
            let have = nodes[c_idx].pred.iter().any(|x| x.frm == pe.frm);
            if (pe.ty & 1) != 0 && !have {
                let ne = DagEdge {
                    frm: pe.frm,
                    to: nodes[c_idx].lex,
                    ty: 1,
                    lat: e.lat,
                    brk: 0,
                    fwd: fwd_cur.is_some(),
                    late: fwd_cur.map_or(false, |f| pe.frm < f),
                };
                let si = nodes[pe.frm as usize].succ.len();
                nodes[pe.frm as usize].succ.push(ne.clone());
                nodes[c_idx].pred.push(ne);
                if !edge_idx.contains_key(&(pe.frm, nodes[c_idx].lex)) {
                    edge_idx.insert((pe.frm, nodes[c_idx].lex), si);
                }
                if model == "atom" {
                    for s in &mut nodes[pe.frm as usize].succ {
                        if s.to == pe.to && (s.ty & 1) != 0 {
                            s.lat = 1;
                        }
                    }
                    for pr in &mut nodes[p_idx].pred {
                        if pr.frm == pe.frm && (pr.ty & 1) != 0 {
                            pr.lat = 1;
                        }
                    }
                }
            } else if (pe.ty & 0x80000) != 0 {
                let a = pe.frm;
                let b = nodes[c_idx].lex;
                if let Some(&si) = edge_idx.get(&(a, b)) {
                    nodes[a as usize].succ[si].ty |= 0x80000;
                    if let Some(p2) = nodes[b as usize].pred.iter_mut().find(|x| x.frm == a && x.to == b) {
                        p2.ty |= 0x80000;
                    }
                } else {
                    let ne = DagEdge {
                        frm: a,
                        to: b,
                        ty: 0x80000,
                        lat: 0,
                        brk: 0,
                        fwd: fwd_cur.is_some(),
                        late: fwd_cur.map_or(false, |f| a < f),
                    };
                    let si = nodes[a as usize].succ.len();
                    nodes[a as usize].succ.push(ne.clone());
                    nodes[b as usize].pred.push(ne);
                    edge_idx.insert((a, b), si);
                }
            }
        }
        nodes[c_idx].nbreak += 1;
        return true;
    }

    if (e.ty & 2) != 0 {
        let op = ct.opc;
        if model == "atom" && op != 0x114 {
            return false;
        }
        let Some((m_idx, sym, m_dst)) = find_agi(&ct, &pt) else { return false };
        let m = if m_dst { &pt.dst[m_idx] } else { &pt.src[m_idx] };
        let (kind, delta) = if op == 3 {
            if isrsp(&ct) || s1imm(&ct).is_none() {
                return false;
            }
            (0x10, -s1imm(&ct).unwrap())
        } else if op == 0x29e {
            let Some(im) = s1imm(&ct) else { return false };
            (0x11, im)
        } else if op == 0xf7 {
            if isrsp(&ct) {
                return false;
            }
            (0x15, -1)
        } else if op == 0x75 {
            (0x16, 1)
        } else if op == 0x114 {
            let Some(a) = ct.src.iter().find(|l| l.kind == 5) else { return false };
            if a.w2c.unwrap_or(0) != 0 {
                return false;
            }
            let fa = aform(a);
            if !((fa == Some(AF_BD) && a.base == Some(sym))
                || (fa == Some(AF_ISD) && a.index == Some(sym) && a.scale == 0))
            {
                return false;
            }
            let (ad, md) = (leaf_disp(a), leaf_disp(m));
            let (k, nd) = if m.base == Some(sym) {
                (0x13, md - ad)
            } else if m.index == Some(sym) {
                (0x14, md - (ad << m.scale))
            } else {
                return false;
            };
            if !(-0x8000_0000..=0x7fff_ffff).contains(&nd) {
                return false;
            }
            (k, -ad)
        } else {
            return false;
        };
        if (sym == RSP && leaf_disp(m) + delta < 0) || (e.ty & 4) != 0 {
            return false;
        }
        out_e.brk = kind;
        nodes[c_idx].nbreak += 1;
        return true;
    }

    false
}

#[derive(Clone, Debug)]
pub struct PredSel {
    pub sel: Sel,
    pub height: i64,
    pub etype: Vec<i64>,
    pub late: Vec<bool>,
    pub fwd: Vec<bool>,
}

pub fn predicted_sel(nodes: &[DagNode], model: &str) -> Result<Vec<PredSel>, String> {
    let atom = model == "atom";
    let mut out = Vec::new();
    for nd in &nodes[1..nodes.len().saturating_sub(1)] {
        let t = nd.t.as_ref().unwrap();
        let srck: Vec<i64> = t.src.iter().map(|l| l.kind).collect();
        let dstk: Vec<i64> = t.dst.iter().map(|l| l.kind).collect();
        let dec = if atom {
            Some(None)
        } else {
            Some(if t.opc >= 0x4f5 || t.opc <= 0 {
                Some(1)
            } else {
                k8_decoder(Some(t.opc), &srck, &dstk)?
            })
        };
        out.push(PredSel {
            sel: Sel {
                node: Some(nd.lex),
                lex: nd.lex,
                stat: nd.stat,
                dyn_: Some(nd.stat),
                succ: nd.succ.iter().map(|e| (e.to, e.lat | (e.brk << 16))).collect(),
                op: t.op.clone(),
                u: Some(nd.u),
                lat: nd.lat,
                opc: Some(t.opc),
                flags: nd.flags,
                dec,
                port: if atom { Some(nd.port) } else { None },
                thr: if atom { Some(nd.thr) } else { None },
            },
            height: nd.height,
            etype: nd.succ.iter().map(|e| e.ty).collect(),
            late: nd.succ.iter().map(|e| e.late).collect(),
            fwd: nd.succ.iter().map(|e| e.fwd).collect(),
        });
    }
    Ok(out)
}

#[derive(Default)]
pub struct CompareCounts {
    pub regions: usize,
    pub edges_traced: usize,
    pub edges_predicted: usize,
    pub edges_both: usize,
    pub edges_same_ty_lat: usize,
    pub dag_exact: usize,
    pub nodes: usize,
    pub lat: usize,
    pub unit: usize,
    pub height: usize,
    pub stat: usize,
    pub order_traced_dag: usize,
    pub order_predicted_dag: usize,
}

type EdgeKeyMap = HashMap<(i64, i64), (i64, i64)>;

pub fn compare_dag(
    fns: &[Fn17],
    alias_mode: AliasMode,
) -> Result<(CompareCounts, Vec<(String, usize, EdgeKeyMap, EdgeKeyMap)>), String> {
    let mut c = CompareCounts::default();
    let mut bad = Vec::new();
    for f in fns {
        let info = if alias_mode == AliasMode::Il {
            Some(fn_alias_info(f))
        } else {
            None
        };
        for (k, r) in f.regions.iter().enumerate() {
            if r.sel.len() < 2 || r.nodes.is_empty() || r.sel.iter().any(|s| s.etype.is_none()) {
                continue;
            }
            let model = f.model.as_str();
            let nodes = predict_dag(r, alias_mode, model, info.as_ref())?;
            let pr_vec = predicted_sel(&nodes, model)?;
            let pr: HashMap<i64, &PredSel> = pr_vec.iter().map(|s| (s.sel.lex, s)).collect();
            let tr: HashMap<i64, &Sel17> = r.sel.iter().map(|s| (s.lex, s)).collect();
            let lexof: HashMap<i64, i64> = r
                .sel
                .iter()
                .filter_map(|s| s.node.map(|n| (n, s.lex)))
                .collect();
            let exit_lex = r.nodes.len() as i64 + 1;
            let mut te: EdgeKeyMap = HashMap::new();
            for s in &r.sel {
                if let Some(ref et) = s.etype {
                    for (&(to, lat), &ty) in s.succ.iter().zip(et.iter()) {
                        te.insert((s.lex, lexof.get(&to).copied().unwrap_or(exit_lex)), (ty, lat & 0xffff));
                    }
                }
            }
            let mut pe: EdgeKeyMap = HashMap::new();
            let order: HashMap<i64, usize> = r.sel.iter().enumerate().map(|(i, x)| (x.lex, i)).collect();
            for s in pr.values() {
                for (&(to, lat), &ty) in s.sel.succ.iter().zip(s.etype.iter()) {
                    if (lat >> 16) != 0 && order.get(&to).copied().unwrap_or(usize::MAX) < order.get(&s.sel.lex).copied().unwrap_or(0) {
                        continue;
                    }
                    pe.insert((s.sel.lex, to), (ty, lat & 0xffff));
                }
            }
            c.regions += 1;
            c.edges_traced += te.len();
            c.edges_predicted += pe.len();
            let both: Vec<(i64, i64)> = te.keys().filter(|k| pe.contains_key(k)).copied().collect();
            c.edges_both += both.len();
            c.edges_same_ty_lat += both.iter().filter(|k| te[k] == pe[k]).count();
            if te == pe {
                c.dag_exact += 1;
            }
            for (&lx, s) in &tr {
                c.nodes += 1;
                if let Some(p) = pr.get(&lx) {
                    if p.sel.lat == s.lat {
                        c.lat += 1;
                    }
                    if Some(p.sel.u) == Some(s.u) {
                        c.unit += 1;
                    }
                    if p.sel.stat == s.stat {
                        c.stat += 1;
                    }
                    if p.height == s.height {
                        c.height += 1;
                    }
                }
            }
            let mut tr_sels: Vec<Sel> = r.sel.iter().map(|s| s.to_sim_sel()).collect();
            for s in &mut tr_sels {
                if model == "atom" {
                    if s.port.is_none() || s.thr.is_none() {
                        // Look up matching Sel17
                    }
                } else if s.dec.is_none() {
                    let s17 = r.sel.iter().find(|x| x.lex == s.lex).unwrap();
                    s.dec = Some(k8_decoder(s.opc, &s17.srck, &s17.dstk)?);
                }
            }
            for (i, s) in tr_sels.iter_mut().enumerate() {
                if model == "atom" && (s.port.is_none() || s.thr.is_none()) {
                    let tv = sel_tuple(&r.sel[i]);
                    s.port.get_or_insert(atom_port(&tv)?);
                    s.thr.get_or_insert(atom_throughput(&tv)?);
                }
            }
            let pr_sels: Vec<Sel> = pr_vec.iter().map(|x| x.sel.clone()).collect();
            let want_lex: Vec<i64> = r.sel.iter().map(|s| s.lex).collect();
            let ok_tr = simulate(&tr_sels, 3, false, false, model).as_ref() == Some(&want_lex);
            let ok_pr = simulate(&pr_sels, 3, false, true, model).as_ref() == Some(&want_lex);
            if ok_tr {
                c.order_traced_dag += 1;
            }
            if ok_pr {
                c.order_predicted_dag += 1;
            }
            if te != pe || ok_tr != ok_pr {
                bad.push((f.func.clone(), k, te, pe));
            }
        }
    }
    Ok((c, bad))
}

/// Port of `c2sched17.predict_report(fns, show=8)`.
pub fn predict_report(fns: &[Fn17], show: usize) -> Result<String, String> {
    let mut out = String::new();
    let mut bad = Vec::new();
    for (alias, label) in [
        (AliasMode::Traced, "IL + alias facts"),
        (AliasMode::Il, "IL only, alias facts from the IL"),
        (AliasMode::Guess, "IL only, PAS guess"),
    ] {
        let (c, b) = compare_dag(fns, alias)?;
        if bad.is_empty() {
            bad = b;
        }
        if c.regions == 0 {
            let _ = writeln!(out, "predict: no regions with IL (trace with --il / --predict)");
            return Ok(out);
        }
        let _ = writeln!(
            out,
            "predict ({}): {} regions; edges {} of {} traced reproduced ({} predicted; type and latency equal {}); \
            DAG exact {}; node latency {}, unit {}, height {}, static priority {} of {}; issue order exact: \
            {} with the predicted DAG, {} with the traced one",
            label,
            c.regions,
            c.edges_both,
            c.edges_traced,
            c.edges_predicted,
            c.edges_same_ty_lat,
            c.dag_exact,
            c.lat,
            c.unit,
            c.height,
            c.stat,
            c.nodes,
            c.order_predicted_dag,
            c.order_traced_dag
        );
    }
    for (fn_name, k, te, pe) in bad.into_iter().take(show) {
        let mut keys: BTreeSet<(i64, i64)> = BTreeSet::new();
        for x in te.keys() {
            if pe.get(x) != te.get(x) {
                keys.insert(*x);
            }
        }
        for x in pe.keys() {
            if !te.contains_key(x) {
                keys.insert(*x);
            }
        }
        let fmt_tup = |v: Option<&(i64, i64)>| -> String {
            match v {
                None => "None".to_string(),
                Some((a, b)) => format!("({}, {})", a, b),
            }
        };
        let parts: Vec<String> = keys
            .into_iter()
            .take(4)
            .map(|x| format!("{}->{} {}/{}", x.0, x.1, fmt_tup(te.get(&x)), fmt_tup(pe.get(&x))))
            .collect();
        let _ = writeln!(out, "  {} region {}: edges differ {}", fn_name, k, parts.join(", "));
    }
    Ok(out)
}
