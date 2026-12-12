//! Rust port of `tools/schedwant.py` x64 (`Region17`, `replay17`, `moves`, `final_offsets17`,
//! `anchor_map`, `want_from_listing`, `want_from_orig`, `main17`).

use crate::c2sched::{flags, short};
use crate::sched17_dag::{
    atom_port, atom_throughput, fn_alias_info, k8_decoder, parse as parse17, predict_dag, predicted_sel,
    sel_tuple, AliasMode, FnAliasInfo, Reg17, Sel17,
};
use crate::sim17::{simulate, Sel};
use crate::want::analyse as want_analyse;
use crate::x86::Edge;
use c2core::listing::{listing_cs_offsets, listing_instrs, matching_blocks, orig_instrs, cs_text, Instrs};
use c2core::func_match;
use rayon::prelude::*;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::path::Path;
use std::sync::OnceLock;

const LATE: i64 = 1 << 30;
const FWD: i64 = 1 << 29;

fn eflags(fwd: bool, late: bool) -> i64 {
    (if late { LATE } else { 0 }) | (if fwd { FWD } else { 0 })
}

fn fill_sel_tables(sel: &mut [Sel], raw: &[Sel17], model: &str) -> Result<(), String> {
    let atom = model == "atom";
    for (i, s) in sel.iter_mut().enumerate() {
        if atom {
            if s.port.is_none() || s.thr.is_none() {
                let tv = sel_tuple(&raw[i]);
                if s.port.is_none() {
                    s.port = Some(atom_port(&tv)?);
                }
                if s.thr.is_none() {
                    s.thr = Some(atom_throughput(&tv)?);
                }
            }
        } else if s.dec.is_none() {
            s.dec = Some(k8_decoder(s.opc, &raw[i].srck, &raw[i].dstk)?);
        }
    }
    Ok(())
}

pub struct Region17<'a> {
    pub r: &'a Reg17,
    pub model: String,
    pub info: &'a FnAliasInfo,
    pub order: Vec<i64>,
    pub txt: HashMap<i64, String>,
    pub tid: HashMap<i64, String>,
    pub nn: i64,
    pub how: String,
    pub sel: BTreeMap<i64, (Sel, i64, Vec<i64>)>, // lex -> (Sel, orig_flags, etype_with_eflags)
    pub entry: Vec<Edge>,
    pub edges: Vec<Edge>,
    pub node_info: BTreeMap<i64, (i64, usize, i64, i64)>, // lex -> (ht, ns, prio, fl)
    pub static_same: usize,
}

impl<'a> Region17<'a> {
    pub fn new(r: &'a Reg17, model: &str, info: &'a FnAliasInfo) -> Result<Self, String> {
        let order: Vec<i64> = r.sel.iter().map(|s| s.lex).collect();
        let mut txt = HashMap::new();
        let mut tid = HashMap::new();
        for n in &r.nodes {
            let t = match n.il.as_deref() {
                Some(il) if il != "L" => {
                    let mut sp = il.splitn(3, char::is_whitespace);
                    let _i = sp.next();
                    if let Some(id_tok) = sp.next() {
                        tid.insert(n.lex, id_tok.to_string());
                    }
                    sp.next().unwrap_or("").trim_start().to_string()
                }
                _ => "label | ".to_string(),
            };
            txt.insert(n.lex, t);
        }
        let mut nn = r.nodes.len() as i64;
        let mut how = String::new();
        let mut sel_map: BTreeMap<i64, (Sel, i64, Vec<i64>)> = BTreeMap::new();
        let mut entry: Vec<Edge> = Vec::new();

        if !r.nodes.is_empty() && r.sel.iter().all(|s| s.etype.is_some()) {
            let nodes = predict_dag(r, AliasMode::Traced, model, Some(info))?;
            let ps = predicted_sel(&nodes, model)?;
            let ps_sels: Vec<Sel> = ps.iter().map(|x| x.sel.clone()).collect();
            if simulate(&ps_sels, 3, false, true, model).as_ref() == Some(&order) {
                how = "predicted from the IL".to_string();
                for e in &nodes[0].succ {
                    entry.push((0, e.to, e.lat | (e.brk << 16), e.ty | eflags(e.fwd, e.late)));
                }
                for p in ps {
                    let et: Vec<i64> = p
                        .etype
                        .iter()
                        .zip(p.late.iter().zip(p.fwd.iter()))
                        .map(|(&t, (&lt, &fw))| t | (if lt { LATE } else { 0 }) | (if fw { FWD } else { 0 }))
                        .collect();
                    sel_map.insert(p.sel.lex, (p.sel.clone(), p.sel.flags, et));
                }
            }
        }

        if how.is_empty() {
            let lexof: HashMap<i64, i64> = r.sel.iter().filter_map(|s| s.node.map(|n| (n, s.lex))).collect();
            let ex = (if nn > 0 { nn } else { r.sel.len() as i64 }) + 1;
            let mut tr_sels = Vec::with_capacity(r.sel.len());
            let mut have = HashSet::new();
            for s in &r.sel {
                let mut x = s.to_sim_sel();
                x.node = Some(s.lex);
                x.succ = s.succ.iter().map(|&(to, lat)| (lexof.get(&to).copied().unwrap_or(ex), lat)).collect();
                for &(to, _) in &x.succ {
                    have.insert(to);
                }
                let et = s.etype.clone().unwrap_or_else(|| vec![0; x.succ.len()]);
                tr_sels.push((x, s.flags, et));
            }
            let mut sims: Vec<Sel> = tr_sels.iter().map(|x| x.0.clone()).collect();
            fill_sel_tables(&mut sims, &r.sel, model)?;
            for (i, sim) in sims.into_iter().enumerate() {
                tr_sels[i].0 = sim;
            }
            for s in &tr_sels {
                if !have.contains(&s.0.lex) {
                    entry.push((0, s.0.lex, 0, 0x80000));
                }
            }
            let sims_check: Vec<Sel> = tr_sels.iter().map(|x| x.0.clone()).collect();
            let ok = simulate(&sims_check, 3, false, true, model).as_ref() == Some(&order);
            how = if ok {
                "traced".to_string()
            } else {
                "traced (replay differs)".to_string()
            };
            for (x, fl, et) in tr_sels {
                sel_map.insert(x.lex, (x, fl, et));
            }
        }

        nn = nn.max(sel_map.len() as i64);
        let mut edges = entry.clone();
        for (&lx, (s, _, et)) in &sel_map {
            for (&(to, lat), &ty) in s.succ.iter().zip(et.iter()) {
                edges.push((lx, to, lat, ty));
            }
        }
        let mut node_info = BTreeMap::new();
        for s in &r.sel {
            if let Some((sim_s, _, _)) = sel_map.get(&s.lex) {
                let ht = r
                    .sel
                    .iter()
                    .find(|x| x.lex == s.lex)
                    .map(|x| x.height)
                    .unwrap_or(0);
                // Note: when how == "predicted from the IL", N comes from predicted_sel's height / stat / flags
                let _ = ht;
                let st = sim_s.stat;
                let h_val = if how.starts_with("predicted") { (st >> 5) & 0x1f } else { s.height };
                node_info.insert(sim_s.lex, (h_val, sim_s.succ.len(), st, sim_s.flags & 0xff));
            }
        }
        // Fix height from predict_dag if > 31 or exact:
        if how.starts_with("predicted") {
            let nodes = predict_dag(r, AliasMode::Traced, model, Some(info))?;
            let ps = predicted_sel(&nodes, model)?;
            for p in ps {
                if let Some(entry_info) = node_info.get_mut(&p.sel.lex) {
                    entry_info.0 = p.height;
                }
            }
        }

        let mut reg = Self {
            r,
            model: model.to_string(),
            info,
            order,
            txt,
            tid,
            nn,
            how,
            sel: sel_map,
            entry,
            edges,
            node_info,
            static_same: 0,
        };
        let (_base, prio) = reg.replay(&reg.edges, &HashMap::new());
        reg.static_same = reg
            .node_info
            .iter()
            .filter(|(t, info_t)| prio.get(t).copied() == Some(info_t.2))
            .count();
        Ok(reg)
    }

    pub fn replay(&self, edges: &[Edge], nsd: &HashMap<i64, i64>) -> (Vec<i64>, HashMap<i64, i64>) {
        replay17(&self.model, &self.sel, edges, self.nn, nsd)
    }

    pub fn name(&self, t: i64) -> String {
        let s = short(self.txt.get(&t).map(|s| s.as_str()).unwrap_or("?"));
        let head = s.split("<-").next().unwrap_or("").trim();
        let cut: String = head.chars().take(28).collect();
        format!("{}:{}", t, cut)
    }

    pub fn moves(&self, limit_in: usize) -> Vec<(String, Vec<i64>)> {
        if !self.how.starts_with("predicted") || self.r.nodes.is_empty() {
            return Vec::new();
        }
        let mut reg_e: HashMap<i64, HashSet<i64>> = HashMap::new();
        for &(a, b, _, ty) in &self.edges {
            if (ty & 1) != 0 && self.node_info.contains_key(&a) && self.node_info.contains_key(&b) {
                reg_e.entry(a).or_default().insert(b);
                reg_e.entry(b).or_default().insert(a);
            }
        }
        let mut nodes = self.r.nodes.clone();
        nodes.sort_by_key(|n| n.lex);
        let orig_lex: Vec<i64> = nodes.iter().map(|n| n.lex).collect();
        let last = *orig_lex.last().unwrap_or(&0);
        let limit = if nodes.len() > 2 * limit_in {
            4.max(limit_in / 3)
        } else {
            limit_in
        };

        let nkeys: Vec<i64> = self.node_info.keys().copied().collect();
        let mut seen: HashSet<Vec<i64>> = HashSet::new();
        let mut work: Vec<(String, Vec<i64>, i64, HashSet<i64>)> = Vec::new();
        for &x in &nkeys {
            if x == last {
                continue;
            }
            for &y in &nkeys {
                if y == x || (y == last && y < x) {
                    continue;
                }
                for where_s in ["<", ">"] {
                    let (mut lo, mut hi) = if y < x { (y, x - 1) } else { (x + 1, y) };
                    if where_s == "<" && y > x {
                        hi = y - 1;
                    }
                    if where_s == ">" && y < x {
                        lo = y + 1;
                    }
                    if lo > hi || (hi - lo + 1) as usize > limit || (y == last && where_s == ">") {
                        continue;
                    }
                    if let Some(re_x) = reg_e.get(&x) {
                        if (lo..=hi).any(|z| re_x.contains(&z)) {
                            continue;
                        }
                    }
                    let mut seq: Vec<i64> = orig_lex.iter().copied().filter(|&l| l != x).collect();
                    if let Some(k) = seq.iter().position(|&l| l == y) {
                        let ins_pos = if where_s == "<" { k } else { k + 1 };
                        seq.insert(ins_pos, x);
                    }
                    if seq == orig_lex || !seen.insert(seq.clone()) {
                        continue;
                    }
                    let crossed: HashSet<i64> = (lo..=hi).collect();
                    work.push((format!("move:{}{}{}", x, where_s, y), seq, x, crossed));
                }
            }
        }

        work.into_par_iter()
            .filter_map(|(label, seq, x, crossed)| {
                self.moved(&seq, x, &crossed).map(|o| (label, o))
            })
            .collect()
    }

    fn moved(&self, seq: &[i64], x: i64, crossed: &HashSet<i64>) -> Option<Vec<i64>> {
        let mut new_map: HashMap<i64, i64> = HashMap::new();
        let mut back: HashMap<i64, i64> = HashMap::new();
        for (k, &old) in seq.iter().enumerate() {
            let nv = k as i64 + 1;
            new_map.insert(old, nv);
            back.insert(nv, old);
        }
        let mut r2 = self.r.clone();
        for n in &mut r2.nodes {
            n.lex = new_map[&n.lex];
        }
        for s in &mut r2.sel {
            s.lex = new_map.get(&s.lex).copied().unwrap_or(s.lex);
        }
        if !self.r.kill.is_empty() {
            r2.kill = self
                .r
                .kill
                .iter()
                .map(|(k, v)| (new_map.get(k).copied().unwrap_or(*k), v.clone()))
                .collect();
        }
        let nodes = predict_dag(&r2, AliasMode::Traced, &self.model, Some(self.info)).ok()?;
        let ps = predicted_sel(&nodes, &self.model).ok()?;
        let mut ps_map: BTreeMap<i64, (Sel, i64, Vec<i64>)> = BTreeMap::new();
        for p in ps {
            ps_map.insert(p.sel.lex, (p.sel.clone(), p.sel.flags, p.etype));
        }
        let xs = new_map[&x];
        let cs: HashSet<i64> = crossed.iter().map(|z| new_map[z]).collect();
        let mut edges = Vec::new();
        for nd in &nodes[..nodes.len().saturating_sub(1)] {
            for e in &nd.succ {
                let (a, b) = (nd.lex, e.to);
                if ((a == xs && cs.contains(&b)) || (b == xs && cs.contains(&a)))
                    && (e.ty & 7) != 0
                    && (e.ty & !7) == 0
                {
                    continue;
                }
                edges.push((a, b, e.lat | (e.brk << 16), e.ty | eflags(e.fwd, e.late)));
            }
        }
        let (o, _) = replay17(&self.model, &ps_map, &edges, (nodes.len() as i64) - 2, &HashMap::new());
        if o.is_empty() {
            None
        } else {
            Some(o.into_iter().filter_map(|t| back.get(&t).copied()).collect())
        }
    }
}

pub fn replay17(
    model: &str,
    sel: &BTreeMap<i64, (Sel, i64, Vec<i64>)>,
    edges: &[Edge],
    nn: i64,
    nsd: &HashMap<i64, i64>,
) -> (Vec<i64>, HashMap<i64, i64>) {
    let ex = nn + 1;
    let mut succ: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
    for &(a, b, lat, ty) in edges {
        succ.entry(a).or_default().push((b, lat, ty));
    }
    let mut keys: Vec<i64> = sel.keys().copied().collect();
    if !keys.contains(&0) {
        keys.push(0);
    }
    keys.sort_unstable();
    keys.dedup();
    let mut ht: HashMap<i64, i64> = HashMap::new();
    ht.insert(ex, 0);
    for &t in keys.iter().rev() {
        let m = succ
            .get(&t)
            .and_then(|v| {
                v.iter()
                    .filter(|e| (e.2 & FWD) == 0)
                    .map(|e| ht.get(&e.0).copied().unwrap_or(0) + (e.1 & 0xffff))
                    .max()
            })
            .unwrap_or(0);
        ht.insert(t, 1 + m);
    }
    let mut crit: HashSet<i64> = HashSet::new();
    crit.insert(0);
    for &t in &keys {
        if crit.contains(&t) {
            if let Some(v) = succ.get(&t) {
                for &(b, lat, ty) in v {
                    if (ty & LATE) == 0 && ht[&t] == ht.get(&b).copied().unwrap_or(0) + (lat & 0xffff) + 1 {
                        crit.insert(b);
                    }
                }
            }
        }
    }
    let mut prio = HashMap::new();
    let mut out: Vec<Sel> = Vec::with_capacity(sel.len());
    for (&t, (x0, flags, _)) in sel {
        let ss = succ.get(&t).map(|v| v.as_slice()).unwrap_or(&[]);
        let ns = (ss.iter().filter(|e| (e.2 & LATE) == 0).count() as i64 + nsd.get(&t).copied().unwrap_or(0)).max(0);
        let f = *flags;
        let c = crit.contains(&t) as i64;
        let p = (((f >> 1) & 1) << 23)
            + (((f >> 2) & 1) << 15)
            + (x0.stat & 1)
            + (ht[&t].min(0xffff) << 5)
            + (ns << 10)
            + (c << 1);
        prio.insert(t, p);
        let mut x = x0.clone();
        x.stat = p;
        x.dyn_ = Some(p);
        x.node = Some(t);
        x.flags = (f & !1) | c;
        x.succ = ss.iter().map(|e| (e.0, e.1)).collect();
        out.push(x);
    }
    out.sort_by_key(|x| x.lex);
    (simulate(&out, 3, false, true, model).unwrap_or_default(), prio)
}

// ---------------------------------------------------------------- Want-order locator & main17

fn scratch_offsets(lines: &[String]) -> HashMap<i64, i64> {
    let mut off = 0i64;
    let mut out = HashMap::new();
    for l in lines {
        if l.starts_with("I ") {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 5 {
                if let (Ok(id), Ok(sz)) = (i64::from_str_radix(f[1].trim_start_matches("0x"), 16), f[4].parse::<i64>()) {
                    out.insert(id, off);
                    off += sz;
                }
            }
        }
    }
    out
}

fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for ch in s.trim().chars().chain(std::iter::once(' ')) {
        if ch == '"' {
            q = !q;
        } else if ch == ' ' && !q {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

pub fn final_offsets17(log: &str, func: &str, hk: usize) -> HashMap<i64, i64> {
    let mut final_map: HashMap<i64, Vec<String>> = HashMap::new();
    let mut cur: HashMap<i64, bool> = HashMap::new();
    let mut th = 0i64;
    for raw_ln in log.lines() {
        let ln = raw_ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("# thread ") {
            if let Ok(v) = rest.trim().parse::<i64>() {
                th = v;
            }
            continue;
        }
        if let Some(rest) = ln.strip_prefix("T ") {
            if cur.get(&th).copied().unwrap_or(false) {
                final_map.entry(th).or_default().push(rest.to_string());
            }
            continue;
        }
        if !ln.contains('|') || ln.starts_with('#') {
            continue;
        }
        cur.remove(&th);
        let (head, rest) = ln.split_once('|').unwrap();
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() >= 4 && f[0] == "E" && f[3].parse::<usize>().ok() == Some(hk) {
            let name = split_top(rest).into_iter().next().unwrap_or_default();
            if func_match(func, &name) {
                final_map.insert(th, Vec::new());
                cur.insert(th, true);
            }
        }
    }
    let mut out = HashMap::new();
    for lines in final_map.values() {
        out.extend(scratch_offsets(lines));
    }
    out
}

fn reg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(e[a-d]x|e[sd]i|ebp|[a-d][lhx]|[sd]il?|bp|xmm\d+|mm\d|st\(?\d?\)?|r[a-d]x|r[sd]i|rbp|r(?:8|9|1[0-5])[dwb]?|bpl)\b").unwrap()
    })
}

fn okey(ins: &(String, String)) -> (String, Vec<String>) {
    if ins.0 == "call" {
        return (ins.0.clone(), Vec::new());
    }
    let mut set: HashSet<String> = reg_re()
        .find_iter(&ins.1)
        .map(|m| m.as_str().to_string())
        .filter(|r| r != "esp" && r != "rsp")
        .collect();
    let mut v: Vec<String> = set.drain().collect();
    v.sort_unstable();
    (ins.0.clone(), v)
}

fn tkey(text: &str) -> (String, Vec<String>) {
    static TRE: OnceLock<Regex> = OnceLock::new();
    let tre = TRE.get_or_init(|| {
        Regex::new(r"\b(e[a-d]x|e[sd]i|ebp|[a-d][lhx]|xmm\d+|r[a-d]x|r[sd]i|rbp|r(?:8|9|1[0-5])[dwb]?|[sd]il|bpl)[=:]").unwrap()
    });
    let (op, ops) = text.split_once('|').unwrap_or((text, ""));
    let mn0 = op.split_whitespace().next().unwrap_or("?");
    let mn = match mn0 {
        "_epop" => "pop",
        "_epush" => "push",
        other => other,
    };
    if mn == "call" {
        return (mn.to_string(), Vec::new());
    }
    let mut set: HashSet<String> = tre.captures_iter(ops).map(|c| c[1].to_string()).collect();
    let mut v: Vec<String> = set.drain().collect();
    v.sort_unstable();
    (mn.to_string(), v)
}

fn norm_ins(ins: &(String, String)) -> (String, String) {
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    let ws = WS_RE.get_or_init(|| Regex::new(r"\s+").unwrap());
    (
        ins.0.to_ascii_lowercase(),
        ws.replace_all(&ins.1.to_ascii_lowercase(), " ").trim().to_string(),
    )
}

fn oshape(ins: &(String, String)) -> (String, String) {
    static ESP_RE: OnceLock<Regex> = OnceLock::new();
    let esp_re = ESP_RE.get_or_init(|| Regex::new(r"\[esp \+ (?:0x)?[0-9a-f]+\]|\[esp\]").unwrap());
    let low = ins.1.to_ascii_lowercase();
    let ops1 = esp_re.replace_all(&low, "[esp+N]");
    let ops2 = reg_re().replace_all(&ops1, "r");
    (ins.0.clone(), ops2.replace("[esp+n]", "[esp+N]"))
}

fn parse_c_int(s: &str) -> i64 {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        s.parse::<i64>().unwrap_or(0)
    }
}

fn esp_depths(instrs: &[(String, String)]) -> Vec<i64> {
    static M_RE: OnceLock<Regex> = OnceLock::new();
    let m_re = M_RE.get_or_init(|| Regex::new(r"^esp,(0x[0-9a-f]+|\d+)$").unwrap());
    let mut d = 0i64;
    let mut seen: HashMap<i64, usize> = HashMap::new();
    let mut out = Vec::with_capacity(instrs.len());
    for (mn, ops) in instrs {
        out.push(d);
        *seen.entry(d).or_insert(0) += 1;
        let o = ops.to_ascii_lowercase().replace(' ', "");
        if mn == "push" {
            d += 4;
        } else if mn == "pop" {
            d -= 4;
        } else if (mn == "sub" || mn == "add") && m_re.is_match(&o) {
            let cap = m_re.captures(&o).unwrap();
            let v = parse_c_int(&cap[1]);
            d += if mn == "sub" { v } else { -v };
        } else if mn == "ret" {
            d = seen.iter().max_by_key(|&(_, &c)| c).map(|(&k, _)| k).unwrap_or(0);
        }
    }
    out
}

fn ftext(ins: &(String, String), depth: i64) -> (String, String) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\[esp(?: \+ ((?:0x)?[0-9a-f]+))?\]").unwrap());
    let (mn, ops) = norm_ins(ins);
    let rep = re.replace_all(&ops, |c: &regex::Captures| {
        let disp = c.get(1).map_or(0, |m| parse_c_int(m.as_str()));
        format!("[f{}]", disp - depth)
    });
    (mn, rep.into_owned())
}

fn fshape(ins: &(String, String), depth: i64) -> (String, String) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\[esp(?: \+ ((?:0x)?[0-9a-f]+))?\]").unwrap());
    let low = ins.1.to_ascii_lowercase();
    let rep = re.replace_all(&low, |c: &regex::Captures| {
        let disp = c.get(1).map_or(0, |m| parse_c_int(m.as_str()));
        format!("[f{}]", disp - depth)
    });
    (ins.0.clone(), reg_re().replace_all(&rep, "r").into_owned())
}

pub fn anchor_map(ours: &[(String, String)], orig: &[(String, String)], text: bool) -> HashMap<usize, usize> {
    let a: Vec<(String, Vec<String>)> = ours.iter().map(okey).collect();
    let b: Vec<(String, Vec<String>)> = orig.iter().map(okey).collect();
    let mut m = HashMap::new();
    if !text {
        for blk in matching_blocks(&a, &b) {
            for k in 0..blk.size {
                m.insert(blk.a + k, blk.b + k);
            }
        }
        return m;
    }
    let ta: Vec<(String, String)> = ours.iter().map(norm_ins).collect();
    let tb: Vec<(String, String)> = orig.iter().map(norm_ins).collect();
    let mut pi = 0usize;
    let mut pj = 0usize;
    for blk in matching_blocks(&ta, &tb) {
        for b2 in matching_blocks(&a[pi..blk.a], &b[pj..blk.b]) {
            for k in 0..b2.size {
                m.insert(pi + b2.a + k, pj + b2.b + k);
            }
        }
        for k in 0..blk.size {
            m.insert(blk.a + k, blk.b + k);
        }
        pi = blk.a + blk.size;
        pj = blk.b + blk.size;
    }
    m
}

pub fn want_from_orig(
    reg: &Region17<'_>,
    orig: &[(String, String)],
    ours: Option<&[(String, String)]>,
    amap: Option<&HashMap<usize, usize>>,
) -> Option<(Vec<i64>, usize, usize)> {
    let keys: HashMap<i64, (String, Vec<String>)> = reg
        .node_info
        .keys()
        .map(|&t| (t, tkey(reg.txt.get(&t).map(|s| s.as_str()).unwrap_or("?"))))
        .collect();
    let n = keys.len();
    let ok: Vec<(String, Vec<String>)> = orig.iter().map(okey).collect();
    let mut want_cnt: HashMap<&(String, Vec<String>), usize> = HashMap::new();
    for k in keys.values() {
        *want_cnt.entry(k).or_insert(0) += 1;
    }

    let multiset_overlap = |slice: &[(String, Vec<String>)]| -> usize {
        let mut cur: HashMap<&(String, Vec<String>), usize> = HashMap::new();
        for x in slice {
            *cur.entry(x).or_insert(0) += 1;
        }
        want_cnt
            .iter()
            .map(|(k, &wv)| wv.min(cur.get(k).copied().unwrap_or(0)))
            .sum()
    };

    let mut starts: Vec<usize> = (0..1.max(ok.len().saturating_sub(n) + 1)).collect();
    if let (Some(ours_v), Some(am)) = (ours, amap) {
        let seq: Vec<&(String, Vec<String>)> = reg.order.iter().map(|t| &keys[t]).collect();
        let ko: Vec<(String, Vec<String>)> = ours_v.iter().map(okey).collect();
        let mut cand: Vec<(usize, usize)> = Vec::new();
        if ko.len() >= n {
            for s in 0..=(ko.len() - n) {
                if multiset_overlap(&ko[s..s + n]) + 1 >= n {
                    let eq = ko[s..s + n].iter().zip(seq.iter()).filter(|(x, y)| *x == **y).count();
                    cand.push((eq, s));
                }
            }
        }
        if cand.is_empty() {
            return None;
        }
        cand.sort_by(|a, b| b.cmp(a));
        if cand.len() > 1 && cand[1].0 == cand[0].0 {
            return None;
        }
        let s0 = cand[0].1;
        let lo = s0.saturating_sub(8);
        let hi = ko.len().min(s0 + n + 8);
        let mut near_cnt: HashMap<isize, usize> = HashMap::new();
        for k in lo..hi {
            if let Some(&ak) = am.get(&k) {
                let c_val = (ak as isize) - ((k as isize) - (s0 as isize));
                *near_cnt.entry(c_val).or_insert(0) += 1;
            }
        }
        if near_cnt.is_empty() {
            return None;
        }
        let c = near_cnt.into_iter().max_by_key(|x| x.1).unwrap().0;
        starts = (c - 2..=c + 2)
            .filter(|&x| x >= 0 && (x as usize) + n <= ok.len())
            .map(|x| x as usize)
            .collect();
    }

    let mut best: Option<(usize, usize)> = None;
    for s in starts {
        if s + n > ok.len() {
            continue;
        }
        let sc = multiset_overlap(&ok[s..s + n]);
        if best.map_or(true, |b| sc > b.0) {
            best = Some((sc, s));
        }
    }
    let unk = keys.values().filter(|k| k.0 == "?").count();
    let (best_sc, best_s) = best?;
    if best_sc + unk < n {
        return None;
    }
    let pool: Vec<i64> = reg.node_info.keys().copied().collect(); // BTreeMap is already sorted by lex
    let mut order = Vec::new();
    for k in &ok[best_s..best_s + n] {
        if let Some(&m) = pool.iter().find(|&&t| &keys[&t] == k && !order.contains(&t)) {
            order.push(m);
        }
    }
    for t in pool {
        if !order.contains(&t) {
            order.push(t);
        }
    }
    Some((order, best_s, best_sc))
}

fn step_tbl<K: PartialEq>(
    ts: &[i64],
    dj: &HashMap<i64, Option<isize>>,
    kt: &HashMap<i64, K>,
    kj: &[K],
    far: bool,
    near: usize,
    m_map: &mut HashMap<i64, usize>,
    used: &mut HashSet<usize>,
) {
    for &t in ts {
        if m_map.contains_key(&t) {
            continue;
        }
        let d = dj[&t].unwrap();
        if !far {
            if d >= 0 && (d as usize) < kj.len() && !used.contains(&(d as usize)) && kj[d as usize] == kt[&t] {
                m_map.insert(t, d as usize);
                used.insert(d as usize);
            }
            continue;
        }
        let lo = (d - near as isize).max(0) as usize;
        let hi = (kj.len()).min((d + near as isize + 1).max(0) as usize);
        let best_j = (lo..hi)
            .filter(|j| !used.contains(j) && kj[*j] == kt[&t])
            .min_by_key(|&j| (j as isize - d).abs());
        if let Some(j) = best_j {
            m_map.insert(t, j);
            used.insert(j);
        }
    }
}

/// A callee-saved register's save or restore (`push rbx`, `mov rbx, qword ptr [rsp + 0x38]`, `movaps [rsp + 0x20],
/// xmm6`): its stack slot follows the frame, so only its register says which game row it is.
fn save_restore(ins: &(String, String)) -> bool {
    let kept = |r: &str| {
        let r = r.trim();
        ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"].contains(&r) || r.strip_prefix("xmm").and_then(|n| n.parse::<u8>().ok()).map_or(false, |n| n >= 6)
    };
    let (mn, ops) = norm_ins(ins);
    match mn.trim_start_matches('_') {
        "push" | "pop" | "epush" | "epop" => kept(&ops),
        "mov" | "emov" | "movaps" | "movdqa" => ops.split_once(',').map_or(false, |(d, s)| (d.contains("[rsp") && kept(s)) || (s.contains("[rsp") && kept(d))),
        _ => false,
    }
}

/// want_from_listing's steps after the full-text ones (MINE: our node rows, ON: the original's, both norm_ins; FM / FO
/// their frame shapes): save / restore rows by their registers first (round 2 X9, 0x142750970: when only the slots
/// differ, ours `mov rbx, [rsp + 0x38]` took the game's `mov rbp, [rsp + 0x38]` by its shape and a false restore order
/// was reported), then frame shape, operand shape, mnemonic and register set.
#[allow(clippy::too_many_arguments)]
fn late_steps(
    ts: &[i64],
    dj: &HashMap<i64, Option<isize>>,
    mine: &HashMap<i64, (String, String)>,
    on: &[(String, String)],
    fm: &HashMap<i64, (String, String)>,
    fo: &[(String, String)],
    near: usize,
    m_map: &mut HashMap<i64, usize>,
    used: &mut HashSet<usize>,
) {
    let om: HashMap<i64, (String, String)> = mine.iter().map(|(&t, x)| (t, oshape(x))).collect();
    let oo: Vec<(String, String)> = on.iter().map(oshape).collect();
    let mm: HashMap<i64, String> = mine.iter().map(|(&t, x)| (t, x.0.clone())).collect();
    let mo: Vec<String> = on.iter().map(|x| x.0.clone()).collect();
    let km: HashMap<i64, (String, Vec<String>)> = mine.iter().map(|(&t, x)| (t, okey(x))).collect();
    let ko: Vec<(String, Vec<String>)> = on.iter().map(okey).collect();
    let sr: Vec<i64> = ts.iter().copied().filter(|t| save_restore(&mine[t])).collect();
    step_tbl(&sr, dj, &km, &ko, false, near, m_map, used);
    step_tbl(&sr, dj, &km, &ko, true, near, m_map, used);
    step_tbl(ts, dj, fm, fo, false, near, m_map, used);
    step_tbl(ts, dj, fm, fo, true, near, m_map, used);
    step_tbl(ts, dj, &om, &oo, false, near, m_map, used);
    step_tbl(ts, dj, &om, &oo, true, near, m_map, used);
    step_tbl(ts, dj, &mm, &mo, false, near, m_map, used);
    step_tbl(ts, dj, &km, &ko, true, near, m_map, used);
}

pub fn want_from_listing(
    reg: &Region17<'_>,
    offmap: &HashMap<i64, i64>,
    ours_addrs: &[i64],
    ours_cs: &[(String, String)],
    orig: &[(String, String)],
    amap: &HashMap<usize, usize>,
    near: usize,
    loose: bool,
) -> Option<(Vec<i64>, usize, usize)> {
    let at: HashMap<i64, usize> = ours_addrs.iter().enumerate().map(|(i, &o)| (o, i)).collect();
    let mut pos: HashMap<i64, usize> = HashMap::new();
    for &t in &reg.order {
        if let Some(&off) = offmap.get(&t) {
            if let Some(&idx) = at.get(&off) {
                pos.insert(t, idx);
            }
        }
    }
    let mut grp: HashMap<usize, Vec<i64>> = HashMap::new();
    for (&t, &p) in &pos {
        grp.entry(p).or_default().push(t);
    }
    let mn_of = |t: i64| -> String {
        let s = reg.txt.get(&t).map(|x| x.as_str()).unwrap_or("");
        if s.is_empty() {
            return "?".to_string();
        }
        let w = s.split_whitespace().next().unwrap_or("?").trim_start_matches('_').to_ascii_lowercase();
        w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()
    };
    for (p, ts) in grp {
        if ts.len() > 1 {
            let cs_mn = ours_cs[p].0.to_ascii_lowercase();
            let real: Vec<i64> = ts.iter().copied().filter(|&t| mn_of(t) == cs_mn).collect();
            if real.len() == 1 {
                for t in ts {
                    if t != real[0] {
                        pos.remove(&t);
                    }
                }
            }
        }
    }
    if pos.len() < 2 || amap.is_empty() {
        return None;
    }
    let mut anchors: Vec<usize> = amap.keys().copied().collect();
    anchors.sort_unstable();
    let diag = |p: usize| -> Option<isize> {
        let k = anchors.partition_point(|&x| x < p);
        let mut cand = Vec::new();
        if k > 0 {
            cand.push(anchors[k - 1]);
        }
        if k < anchors.len() {
            cand.push(anchors[k]);
        }
        let a = *cand.iter().min_by_key(|&&x| x.abs_diff(p))?;
        if a.abs_diff(p) <= 2 * near {
            Some(p as isize + amap[&a] as isize - a as isize)
        } else {
            None
        }
    };

    let on: Vec<(String, String)> = orig.iter().map(norm_ins).collect();
    let mine: HashMap<i64, (String, String)> = pos.iter().map(|(&t, &p)| (t, norm_ins(&ours_cs[p]))).collect();
    let dj: HashMap<i64, Option<isize>> = pos.iter().map(|(&t, &p)| (t, diag(p))).collect();
    let mut used: HashSet<usize> = HashSet::new();
    let mut m_map: HashMap<i64, usize> = HashMap::new();

    let dour = esp_depths(ours_cs);
    let dorig = esp_depths(orig);

    let tm: HashMap<i64, (String, String)> = pos.iter().map(|(&t, &p)| (t, ftext(&ours_cs[p], dour[p]))).collect();
    let to: Vec<(String, String)> = orig.iter().enumerate().map(|(j, x)| ftext(x, dorig[j])).collect();
    let fm: HashMap<i64, (String, String)> = pos.iter().map(|(&t, &p)| (t, fshape(&ours_cs[p], dour[p]))).collect();
    let fo: Vec<(String, String)> = orig.iter().enumerate().map(|(j, x)| fshape(x, dorig[j])).collect();

    let mut ts: Vec<i64> = pos.keys().copied().filter(|t| dj[t].is_some()).collect();
    ts.sort_by_key(|t| pos[t]);

    step_tbl(&ts, &dj, &tm, &to, false, near, &mut m_map, &mut used);
    step_tbl(&ts, &dj, &tm, &to, true, near, &mut m_map, &mut used);

    if m_map.len() >= 2 {
        let m0 = *m_map.values().min().unwrap();
        let m1 = *m_map.values().max().unwrap();
        let lo = m0.saturating_sub(near);
        let hi = (on.len().saturating_sub(1)).min(m1.max(m0 + reg.node_info.len()) + near);
        let mut all_pos: Vec<i64> = pos.keys().copied().collect();
        all_pos.sort_by_key(|t| pos[t]);
        for t in all_pos {
            if m_map.contains_key(&t) {
                continue;
            }
            let js: Vec<usize> = (lo..=hi).filter(|j| !used.contains(j) && to[*j] == tm[&t]).collect();
            if js.len() == 1 {
                m_map.insert(t, js[0]);
                used.insert(js[0]);
            }
        }
    }

    late_steps(&ts, &dj, &mine, &on, &fm, &fo, near, &mut m_map, &mut used);

    if loose {
        for &t in &ts {
            if m_map.contains_key(&t) {
                continue;
            }
            let d = dj[&t].unwrap();
            let lo = (d - near as isize).max(0) as usize;
            let hi = on.len().min((d + near as isize + 1).max(0) as usize);
            let best_j = (lo..hi)
                .filter(|j| !used.contains(j) && on[*j].0 == mine[&t].0)
                .min_by_key(|&j| (j as isize - d).abs());
            if let Some(j) = best_j {
                m_map.insert(t, j);
                used.insert(j);
            }
        }
    }

    if m_map.len() < 2 {
        return None;
    }
    let slots: Vec<usize> = reg
        .order
        .iter()
        .enumerate()
        .filter(|(_, t)| m_map.contains_key(t))
        .map(|(k, _)| k)
        .collect();
    let mut matched_ts: Vec<i64> = m_map.keys().copied().collect();
    matched_ts.sort_by_key(|t| m_map[t]);
    let mut order = reg.order.clone();
    for (k, t) in slots.into_iter().zip(matched_ts) {
        order[k] = t;
    }
    Some((order, *m_map.values().min().unwrap(), m_map.len()))
}

fn meaning17() -> Value {
    json!({
        "unalias": "X stops interfering with the region's other memory accesses (x64: their points-at sets do not meet, sched17.md 6.1 / 6.2): reach both through the same base pointer at disjoint offsets, read a local whose address is never taken, or memory through a pointer argument against a local",
        "alias": "X becomes a store whose points-at set meets the region's other stores: through another pointer variable (a copy loaded from memory, a pointer advanced in a loop) or an index that is not a constant, which pins the earlier stores above it and the later ones below it",
        "cut-memory": "as unalias, for this pair only",
        "cut-anti": "a register reuse: another allocation (c2trace regs / scratch), not a source edit as such",
        "cut-output": "a register reuse: another allocation",
        "cut-true": "X does not feed Y: Y computes from another value",
        "ns+1": "one more use of X's result inside the region (or X feeding a push)",
        "ns-1": "one use fewer of X's result inside the region",
        "move": "(x64) the statement of X moved to just before (<) / after (>) Y in the source: the DAG is rebuilt from the moved IL; only moves that cross none of X's register dependences are tried",
    })
}

fn prefix(a: &[i64], b: &[i64]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

pub struct Want17Args {
    pub log_path: String,
    pub asm_path: Option<String>,
    pub func: String,
    pub asm_func: Option<String>,
    pub orig_path: Option<String>,
    pub want_asm_path: Option<String>,
    pub region: Option<usize>,
    pub want_lex: Option<String>,
    pub depth: i64,
    pub top: i64,
    pub edges: bool,
    pub encode_hk: usize,
    /// print each node's offset in our listing (`  @+0x..`, f4pred's order report; schedwant.py has none)
    pub offsets: bool,
}

/// Why a function has nothing to replay (round 2 X14): it reached Schedule (`regions` = its region count) but no
/// region has a selection list, or it is not in the scheduler log at all (`names` = the functions that are).
pub fn not_scheduled(func: &str, regions: Option<usize>, names: &[&str]) -> String {
    if let Some(n) = regions {
        if n == 0 {
            return format!("function {:?} reached Schedule, but with no scheduling region", func);
        }
        return format!("function {:?} reached Schedule, but none of its {} regions has a selection list", func, n);
    }
    let mut seen: Vec<&str> = vec![];
    for n in names.iter().map(|n| n.trim_matches('"')) {
        if !seen.contains(&n) {
            seen.push(n);
        }
    }
    if seen.is_empty() {
        return format!("function {:?} is not in the scheduler log; no function reached Schedule", func);
    }
    let more = if seen.len() > 5 { format!(" (+{} more)", seen.len() - 5) } else { String::new() };
    format!("function {:?} is not in the scheduler log; functions there: {}{}", func, seen[..seen.len().min(5)].join(", "), more)
}

/// cl 17.00 never schedules a function with C++ EH unwind states: dop2_PreEncode's gate 1 skips Schedule when
/// FUNC+0xe4 & 0xa00000 (docs/c2/sched17.md 1.1). Traced (round 2 EH, c2trace -H 10092050 tdccc>0>0xe4 under /EHsc):
/// a local with a destructor sets 0x200000 (0x13606120), try/catch 0x800000 (0x13c06120), neither reached Schedule;
/// a plain function (0x6120) did. Our listing shows those states as a `$ip2state$NAME` table: NAME when FUNC has one.
pub fn eh_states_in(listing: &str, func: &str) -> Option<String> {
    listing.lines().find_map(|l| l.strip_prefix("$ip2state$")?.split_whitespace().next().filter(|n| func_match(func, n)).map(str::to_string))
}

/// Port of `schedwant.main17` (from trace log + optional listing/orig files).
pub fn run_want17(args: &Want17Args, out: &mut String) -> Result<i32, String> {
    let raw_log = std::fs::read(&args.log_path).map_err(|e| format!("{}: {}", args.log_path, e))?;
    let log = String::from_utf8_lossy(&raw_log);

    let all = parse17(&log);
    let fns: Vec<_> = all
        .iter()
        .filter(|f| func_match(&args.func, &f.func) && f.regions.iter().any(|r| !r.sel.is_empty()))
        .collect();
    if fns.is_empty() {
        let mine: Vec<_> = all.iter().filter(|f| func_match(&args.func, &f.func)).collect();
        let regions = (!mine.is_empty()).then(|| mine.iter().map(|f| f.regions.len()).sum());
        let names: Vec<&str> = all.iter().map(|f| f.func.as_str()).collect();
        let listing = args.asm_path.as_deref().and_then(|p| std::fs::read(p).ok()).map(|t| String::from_utf8_lossy(&t).into_owned());
        if let Some(n) = listing.filter(|_| regions.is_none()).and_then(|t| eh_states_in(&t, &args.func)) {
            return Err(format!("{:?} has C++ EH unwind states (our listing's $ip2state${}), and cl 17.00 never runs the scheduler on such a function (sched17.md 1.1 gate 1): no region to replay, its order is not the scheduler's", args.func, n));
        }
        return Err(not_scheduled(&args.func, regions, &names));
    }
    let f = fns[0];
    let afunc = args.asm_func.as_deref().unwrap_or(&args.func);

    let ours: Option<Instrs> = args
        .asm_path
        .as_deref()
        .and_then(|p| listing_instrs(Path::new(p), afunc, true).ok());
    let ours_cs: Option<Vec<(String, String)>> = ours.as_ref().map(|l| cs_text(l, true));

    let orig_cs: Option<Vec<(String, String)>> = if let Some(ref wp) = args.want_asm_path {
        let offs = listing_cs_offsets(Path::new(wp), afunc, true)
            .map_err(|_| format!("--want-src: {} not in the variant's listing", args.func))?;
        let v: Vec<(String, String)> = offs
            .into_iter()
            .map(|(_, x)| {
                let mut sp = x.splitn(2, char::is_whitespace);
                (
                    sp.next().unwrap_or("").to_string(),
                    sp.next().unwrap_or("").to_string(),
                )
            })
            .collect();
        if v.is_empty() {
            return Err(format!("--want-src: {} not in the variant's listing", args.func));
        }
        Some(v)
    } else if let Some(ref op) = args.orig_path {
        Some(orig_instrs(Path::new(op), true)?.raw)
    } else {
        None
    };

    let amap = ours_cs
        .as_ref()
        .zip(orig_cs.as_ref())
        .map(|(ocs, orig)| anchor_map(ocs, orig, true));

    let offid = if ours.as_ref().and_then(|l| l.addrs.as_ref()).is_some() {
        final_offsets17(&log, &args.func, args.encode_hk)
    } else {
        HashMap::new()
    };

    let model = f.model.as_str();
    let info = fn_alias_info(f);
    let regions: Vec<&Reg17> = f.regions.iter().filter(|r| !r.sel.is_empty()).collect();
    let _ = writeln!(out, "== {}: {} regions (x64, {} model)", f.func, regions.len(), model);

    let (mut same_n, mut differ_n, mut lost_n) = (0usize, 0usize, 0usize);
    let mean = meaning17();

    for (k, &r) in regions.iter().enumerate() {
        if args.region.map_or(false, |rk| k != rk) {
            continue;
        }
        if r.sel.len() < 2 {
            continue;
        }
        let reg = Region17::new(r, model, &info)?;
        let want: Vec<i64>;
        let mut node_off: HashMap<i64, i64> = HashMap::new(); // node -> final byte offset in our build
        if let Some(ref wl) = args.want_lex {
            let mut w: Vec<i64> = wl
                .split(',')
                .filter_map(|x| x.trim().parse::<i64>().ok())
                .filter(|t| reg.node_info.contains_key(t))
                .collect();
            for &t in reg.node_info.keys() {
                if !w.contains(&t) {
                    w.push(t);
                }
            }
            want = w;
            let _ = writeln!(out, "-- region {} ({} instrs)", k, reg.node_info.len());
        } else {
            let mut offmap = HashMap::new();
            for (&t, id_s) in &reg.tid {
                if let Ok(id_v) = i64::from_str_radix(id_s.trim_start_matches("0x"), 16) {
                    if let Some(&o) = offid.get(&id_v) {
                        offmap.insert(t, o);
                    }
                }
            }
            node_off = offmap.clone();
            let mut w = if !offmap.is_empty() {
                if let (Some(ref l_ours), Some(ref ocs), Some(ref orig), Some(ref am)) =
                    (&ours, &ours_cs, &orig_cs, &amap)
                {
                    if let Some(ref addrs) = l_ours.addrs {
                        want_from_listing(&reg, &offmap, addrs, ocs, orig, am, 8, true)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let mut how = "through our listing";
            if w.is_none() {
                if let Some(ref orig) = orig_cs {
                    let ocs_opt = if amap.is_some() { ours_cs.as_deref() } else { None };
                    w = want_from_orig(&reg, orig, ocs_opt, amap.as_ref());
                    how = "by instruction keys";
                }
            }
            let Some((w_ord, s, sc)) = w else {
                lost_n += 1;
                if args.region.is_some() {
                    let _ = writeln!(out, "-- region {}: no window of the original matches its instructions", k);
                }
                continue;
            };
            if w_ord == reg.order {
                same_n += 1;
                if args.region.is_some() {
                    let _ = writeln!(
                        out,
                        "-- region {}: the original has the traced order ({} of {} instructions matched {})",
                        k,
                        sc,
                        reg.node_info.len(),
                        how
                    );
                }
                continue;
            }
            want = w_ord;
            differ_n += 1;
            let _ = writeln!(
                out,
                "-- region {} ({} instrs; original window at line {}, {} of {} instructions matched {})",
                k,
                reg.node_info.len(),
                s + 1,
                sc,
                reg.node_info.len(),
                how
            );
        }

        let _ = writeln!(
            out,
            "   DAG: {}; static priorities recomputed from it: {} of {} equal",
            reg.how,
            reg.static_same,
            reg.node_info.len()
        );
        for (&t, &(ht, ns, prio, fl)) in &reg.node_info {
            let txt = short(reg.txt.get(&t).map(|s| s.as_str()).unwrap_or("?"));
            let at = node_off.get(&t).filter(|_| args.offsets).map_or(String::new(), |o| format!("  @+0x{:x}", o));
            let _ = writeln!(out, "   {:3} ht {:2} ns {} {:<4} {:8x}  {}{}", t, ht, ns, flags(fl), prio, txt, at);
        }

        // Build JSON request matching `want::analyse`
        let (base, _) = reg.replay(&reg.edges, &HashMap::new());
        let moves = if base != want && prefix(&base, &want) < base.len() {
            reg.moves(40)
        } else {
            Vec::new()
        };
        let nodes_j: Vec<Value> = reg
            .node_info
            .keys()
            .map(|&t| {
                let raw_t = reg.txt.get(&t).map(|s| s.as_str()).unwrap_or("");
                let lhs = raw_t.split("<-").next().unwrap_or("");
                let fl = reg.node_info[&t].3;
                let istore = ((fl >> 3) & 1) != 0 && lhs.contains('[');
                json!({"t": t, "lex": t, "name": reg.name(t), "istore": istore})
            })
            .collect();
        let sel_j: Vec<Value> = reg
            .sel
            .values()
            .map(|(s, orig_fl, _)| {
                let succ_j: Vec<Value> = s.succ.iter().map(|&(a, b)| json!([a, b])).collect();
                let mut obj = json!({
                    "lex": s.lex,
                    "node": s.node,
                    "static": s.stat,
                    "dyn": s.dyn_,
                    "succ": succ_j,
                    "op": s.op,
                    "u": s.u,
                    "lat": s.lat,
                    "opc": s.opc,
                    "flags": orig_fl,
                });
                if model == "atom" {
                    obj["port"] = json!(s.port);
                    obj["thr"] = json!(s.thr);
                } else {
                    obj["dec"] = json!(s.dec.flatten());
                }
                obj
            })
            .collect();
        let edges_j: Vec<Value> = reg.edges.iter().map(|&(a, b, c, d)| json!([a, b, c, d])).collect();
        let moves_j: Vec<Value> = moves.into_iter().map(|(l, o)| json!([l, o])).collect();
        let req = json!({
            "arch": "x64",
            "order": reg.order,
            "want": want,
            "edges": edges_j,
            "depth": args.depth,
            "top": args.top,
            "show_edges": args.edges,
            "cycles": true,
            "meaning": mean,
            "nodes": nodes_j,
            "sel": sel_j,
            "nn": reg.nn,
            "model": reg.model,
            "moves": moves_j,
        });
        want_analyse(&req, out).map_err(|e| e.0)?;
    }

    if args.want_lex.is_none() {
        let tot = same_n + differ_n + lost_n;
        let _ = writeln!(
            out,
            "# {} regions with 2+ instructions: {} in the original's order, {} differ{}, {} not located in the original{}",
            tot,
            same_n,
            differ_n,
            if differ_n != 0 { " (above)" } else { "" },
            lost_n,
            if offid.is_empty() {
                " (no final-IL offsets: matched by pre-schedule instruction keys only)"
            } else {
                ""
            }
        );
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_that_differ_only_in_slots_map_by_register() {
        // round 2 X9 (0x142750970): ours restores rbx / rbp from slots 8 higher than the game's
        let row = |m: &str, o: &str| (m.to_string(), o.to_string());
        let ours = [row("mov", "rbx, qword ptr [rsp + 0x38]"), row("mov", "rbp, qword ptr [rsp + 0x40]")];
        let orig = [row("mov", "rbx, qword ptr [rsp + 0x30]"), row("mov", "rbp, qword ptr [rsp + 0x38]")];
        let mine: HashMap<i64, (String, String)> = [(10, norm_ins(&ours[0])), (11, norm_ins(&ours[1]))].into_iter().collect();
        let on: Vec<(String, String)> = orig.iter().map(norm_ins).collect();
        let fm: HashMap<i64, (String, String)> = [(10, fshape(&ours[0], 0)), (11, fshape(&ours[1], 0))].into_iter().collect();
        let fo: Vec<(String, String)> = orig.iter().map(|x| fshape(x, 0)).collect();
        let dj: HashMap<i64, Option<isize>> = [(10, Some(0)), (11, Some(1))].into_iter().collect();
        let (mut m, mut used) = (HashMap::new(), HashSet::new());
        late_steps(&[10, 11], &dj, &mine, &on, &fm, &fo, 2, &mut m, &mut used);
        assert_eq!((m.get(&10), m.get(&11)), (Some(&0), Some(&1)));
        assert!(save_restore(&row("push", "rbx")) && save_restore(&row("movaps", "xmmword ptr [rsp + 0x20], xmm6")));
        assert!(!save_restore(&row("mov", "rcx, qword ptr [rsp + 0x38]")) && !save_restore(&row("mov", "rbx, qword ptr [rcx + 8]")));
    }

    #[test]
    fn not_scheduled_names_the_case() {
        // round 2 X14: one text served both "reached Schedule, no selection list" and "not in the log"
        let a = not_scheduled("?f@@YAXXZ", Some(3), &["?f@@YAXXZ"]);
        assert!(a.contains("reached Schedule, but none of its 3 regions"), "{}", a);
        let names = ["\"?a@@YAXXZ\"", "?b@@YAXXZ", "?a@@YAXXZ", "?c@@YAXXZ", "?d@@YAXXZ", "?e@@YAXXZ", "?g@@YAXXZ"];
        let b = not_scheduled("?f@@YAXXZ", None, &names);
        assert!(b.ends_with("functions there: ?a@@YAXXZ, ?b@@YAXXZ, ?c@@YAXXZ, ?d@@YAXXZ, ?e@@YAXXZ (+1 more)"), "{}", b);
        assert!(not_scheduled("?f@@YAXXZ", None, &[]).contains("no function reached Schedule"));
    }

    #[test]
    fn eh_states_say_why_schedule_never_ran() {
        // round 2 EH: with /EHsc a function with unwind states never reaches Schedule; its listing has $ip2state$
        let dir = std::env::temp_dir().join(format!("want17_eh_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (log, asm) = (dir.join("c2trace.log"), dir.join("t.asm"));
        std::fs::write(&log, "# c2trace base 63020000 hooks 3\n# func 1\n# end seq 0\n").unwrap();
        std::fs::write(&asm, "$ip2state$?dtor$0@?0??g@@YAXXZ@4HA DD 0\n$ip2state$?f@@YAXXZ DD imagerel ?f@@YAXXZ\n").unwrap();
        let mut a = Want17Args {
            log_path: log.display().to_string(), asm_path: Some(asm.display().to_string()), func: "f".into(), asm_func: None,
            orig_path: None, want_asm_path: None, region: None, want_lex: None, depth: 2, top: 5, edges: false, encode_hk: 3, offsets: true,
        };
        let e = run_want17(&a, &mut String::new()).unwrap_err();
        assert!(e.contains("C++ EH unwind states (our listing's $ip2state$?f@@YAXXZ)") && e.contains("never runs the scheduler"), "{}", e);
        a.func = "h".into(); // no EH table for h: the old text stays
        assert!(run_want17(&a, &mut String::new()).unwrap_err().contains("no function reached Schedule"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
