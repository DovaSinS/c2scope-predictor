//! whatif, why, explain, need, and compiler-temp support for ncolsim (tools/ncolsim.py, docs/c2/ncolor.md §10.5).

use crate::data::{Cand, Rec, Rg, State};
use crate::il::{self, Key, Tup};
use crate::model::{
    alias, blockof, free_since, il_prefwin_lists, klass, num, prio, regname, simulate_with,
    subtract, uniq_names, useable, walk_args, Watch, XMASTER,
};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;

pub fn short(name: &str) -> &str {
    name.split('$').next().unwrap_or(name)
}

pub fn is_temp(name: &str) -> bool {
    let s = short(name);
    let mut cs = s.chars();
    matches!(cs.next(), Some('t' | 's')) && {
        let rest = cs.as_str();
        !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
    }
}

pub fn named(n: &str) -> bool {
    !is_temp(n) && n != "?" && n != "-" && !n.starts_with('~')
}

fn py_hex_hash(n: i64) -> String {
    if n < 0 {
        format!("-0x{:x}", n.wrapping_neg() as u64)
    } else {
        format!("0x{:x}", n as u64)
    }
}

fn opt_str(v: Option<&str>) -> &str {
    v.unwrap_or("None")
}

fn opt_i64_str(v: Option<i64>) -> String {
    v.map_or_else(|| "None".to_string(), |x| x.to_string())
}

fn die_plain(msg: &str) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn cand_by_name<'a>(cands: &'a [Cand], name: &str) -> Option<&'a Cand> {
    cands
        .iter()
        .find(|c| c.name == name)
        .or_else(|| cands.iter().find(|c| short(&c.name) == name))
}

fn cand_idx_by_name(cands: &[Cand], name: &str) -> Option<usize> {
    cands
        .iter()
        .position(|c| c.name == name)
        .or_else(|| cands.iter().position(|c| short(&c.name) == name))
}

fn traced_prio_by_name(cands: &[Cand], name: &str) -> Option<i64> {
    let c = cand_by_name(cands, name)?;
    c.prio.map(|p| if p & 0x8000_0000 != 0 { p - (1i64 << 32) } else { p })
}

pub fn regs_of(cands: &[Cand]) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    for c in cands {
        let mut rs: Vec<String> = Vec::new();
        for r in &c.regions {
            let m = alias(&r.reg).unwrap_or(&r.reg).to_string();
            if !rs.contains(&m) {
                rs.push(m);
            }
        }
        if rs.is_empty() {
            rs.push("-".to_string());
        }
        out.entry(short(&c.name).to_string())
            .or_insert_with(|| rs.join("/"));
    }
    out
}

fn apps_by_block(cands: &[Cand], st: &State) -> IndexMap<String, HashMap<i64, i64>> {
    let mut out: IndexMap<String, HashMap<i64, i64>> = IndexMap::new();
    for c in cands {
        let d = out.entry(short(&c.name).to_string()).or_default();
        for &a in &c.apps {
            if let Some(b) = blockof(st, a) {
                *d.entry(b).or_insert(0) += 1;
            }
        }
    }
    out
}

fn byname_map(cands: &[Cand]) -> HashMap<String, usize> {
    let mut m = HashMap::new();
    for (i, c) in cands.iter().enumerate() {
        m.insert(short(&c.name).to_string(), i);
    }
    for (i, c) in cands.iter().enumerate() {
        m.insert(c.name.clone(), i);
    }
    m
}

// ---------------------------------------------------------------- lists & il helpers

pub fn il_types(tups: &[Tup]) -> HashMap<i64, i64> {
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

pub fn type_is_int(ty: i64) -> bool {
    ((1i64 << ((ty >> 12) & 0x1f)) & 0x1e) != 0
}

fn il_const_defs(tups: &[Tup]) -> HashMap<i64, bool> {
    let mut defs: HashMap<i64, Vec<&Tup>> = HashMap::new();
    for t in tups {
        if !t.is_i() {
            continue;
        }
        for (k, r) in t.dstk.iter().zip(t.dstr.iter()) {
            if *k == Some(1) {
                if let Some(rv) = r.filter(|&v| v != 0) {
                    defs.entry(rv).or_default().push(t);
                }
            }
        }
    }
    defs.into_iter()
        .map(|(r, ts)| {
            let ok = ts.len() == 1
                && !ts[0].srck.is_empty()
                && ts[0]
                    .srck
                    .iter()
                    .all(|k| matches!(k, Some(3) | Some(4) | Some(7)));
            (r, ok)
        })
        .collect()
}

pub fn traced_lists(f: &Rec, cands: &[Cand]) -> HashMap<String, i64> {
    let st = f.state.as_ref();
    let mut out = HashMap::new();
    let mut cur: i64 = -1;
    let mut prev: Option<(i64, i64)> = None;
    for (i, c) in cands.iter().enumerate() {
        let p = match c.prio {
            Some(v) if v & 0x8000_0000 != 0 => v - (1i64 << 32),
            Some(v) => v,
            None => 0,
        };
        let loc = if c.ranges.is_empty() {
            true
        } else if let Some(st) = st {
            blockof(st, c.first.unwrap_or(0)) == blockof(st, c.last.unwrap_or(0))
        } else {
            true
        };
        let is_xmm = klass(c) == "xmm";
        let allowed_all: &[i64] = if is_xmm { &[0, 1] } else { &[2, 3, 4, 5] };
        let allowed: Vec<i64> = allowed_all
            .iter()
            .copied()
            .filter(|&l| (l % 2 == 0) == loc)
            .collect();
        let idx = c.index.unwrap_or(0);
        let brk = prev.map_or(false, |(pp, pi)| p > pp || (p == pp && idx < pi));
        let nxt = cands.get(i + 1);
        let adj_cond = !loc
            && klass(c) == "int"
            && cur < 2
            && nxt.map_or(false, |nx| {
                klass(nx) == "int"
                    && st.map_or(false, |s| {
                        blockof(s, nx.first.unwrap_or(0)) == blockof(s, nx.last.unwrap_or(0))
                    })
            });
        let l = if adj_cond {
            2
        } else {
            allowed
                .iter()
                .copied()
                .find(|&x| x > cur || (x == cur && !brk))
                .unwrap_or_else(|| if cur >= 0 { cur } else { allowed[0] })
        };
        out.insert(c.name.clone(), l);
        cur = l;
        prev = Some((p, idx));
    }
    out
}

fn il_lists(f: &Rec, cands: &[Cand]) -> HashMap<String, i64> {
    let mut out = traced_lists(f, cands);
    let Some(lines) = f.il.as_ref() else {
        return out;
    };
    let Ok(tups) = il::il_parse(lines) else {
        return out;
    };
    let Ok(x) = il::il_inputs(lines) else {
        return out;
    };
    let ty = il_types(&tups);
    let cd = il_const_defs(&tups);
    for c in cands {
        let Some(s) = c.sym else { continue };
        let Some(&t) = ty.get(&s) else { continue };
        let y = x
            .cands
            .iter()
            .find(|(k, _)| k.is(Some(s)))
            .map(|(_, l)| l)
            .or_else(|| {
                x.cands
                    .iter()
                    .find(|(_, l)| l.name.as_deref() == Some(c.name.as_str()))
                    .map(|(_, l)| l)
            });
        let Some(y) = y else { continue };
        if y.ranges.is_empty() {
            continue;
        }
        let yf = y.first.unwrap_or(0) as usize;
        let yl = y.last.unwrap_or(0) as usize;
        let loc = x.blk.get(yf) == x.blk.get(yl);
        let l = if !type_is_int(t) {
            if loc { 0 } else { 1 }
        } else {
            (if loc { 2 } else { 3 }) + (if cd.get(&s).copied().unwrap_or(false) { 2 } else { 0 })
        };
        out.insert(c.name.clone(), l);
    }
    out
}

pub fn lists_of(f: &Rec, cands: &[Cand]) -> HashMap<String, i64> {
    if f.il.is_some() {
        il_lists(f, cands)
    } else {
        traced_lists(f, cands)
    }
}

pub fn bucket_edit(f: &Rec, cands: &[Cand], lists: &HashMap<String, i64>, e: &str) -> Result<(String, i64), String> {
    let (v, to) = e[7..].split_once('=').unwrap_or((&e[7..], ""));
    let Some(c) = cand_by_name(cands, v) else {
        return Err(format!("whatif: no candidate {}", v));
    };
    let st = f.st();
    let cur = *lists.get(&c.name).unwrap_or(&3);
    let loc = blockof(st, c.first.unwrap_or(0)) == blockof(st, c.last.unwrap_or(0));
    if let Ok(n) = to.parse::<i64>() {
        return Ok((c.name.clone(), n));
    }
    let base = if cur < 2 { 0 } else { 2 };
    let val = match to {
        "local" => base,
        "global" => base + 1,
        "aggr" | "struct" => if !loc { 1 } else { 0 },
        "const" => 4 + if !loc { 1 } else { 0 },
        _ => return Err(format!("KeyError: '{}'", to)),
    };
    Ok((c.name.clone(), val))
}

fn lists_after(f: &Rec, cands: &[Cand], edits: &[String]) -> Result<(Option<HashMap<String, i64>>, HashMap<String, i64>), String> {
    let bk: Vec<&String> = edits.iter().filter(|e| e.starts_with("bucket:")).collect();
    if bk.is_empty() {
        return Ok((None, HashMap::new()));
    }
    let mut lists = lists_of(f, cands);
    let mut pr = HashMap::new();
    let st = f.st();
    for e in bk {
        let (nm, l) = bucket_edit(f, cands, &lists, e)?;
        lists.insert(nm.clone(), l);
        if let Some(c) = cand_by_name(cands, &nm) {
            if matches!(l, 0 | 2 | 4)
                && blockof(st, c.first.unwrap_or(0)) != blockof(st, c.last.unwrap_or(0))
                && e.contains("=local")
            {
                pr.insert(nm, st.ntup - (c.last.unwrap_or(0) - c.first.unwrap_or(0)));
            }
        }
    }
    Ok((Some(lists), pr))
}

// ---------------------------------------------------------------- edits: live, index, prio, split

fn with_live(f: &Rec, edits: &[String]) -> Option<State> {
    let lv: Vec<&String> = edits.iter().filter(|e| e.starts_with("live:")).collect();
    if lv.is_empty() {
        return None;
    }
    let mut st = f.st().clone();
    for e in lv {
        let mut sp = e.split(':');
        let _k = sp.next();
        let b: usize = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let k: i64 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if b < st.live.len() {
            st.live[b] += k;
        }
    }
    let nt = st.ntup.max(0) as usize;
    let nblk = st.blk.iter().take(nt).copied().max().unwrap_or(0) + 1;
    st.maxlive = st.live.iter().take(nblk.max(0) as usize).copied().max().unwrap_or(0);
    Some(st)
}

fn pw_key(cands: &[Cand]) -> Vec<(i64, i64, Rg)> {
    cands
        .iter()
        .filter(|c| c.tied.is_some() && c.prefwin.is_some() && !c.apps.is_empty())
        .map(|c| (c.index.unwrap_or(0), c.tied.unwrap(), c.prefwin.unwrap()))
        .collect()
}

fn pw_relist(orig_cands: &[Cand], orig_st: &State, new_cands: &[Cand], st: &mut State) {
    let Some(ref st_pw) = orig_st.prefwin else {
        return;
    };
    let tv: HashMap<i64, Vec<Rg>> = st_pw
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(r, v)| (*r, v.clone()))
        .collect();
    if tv.is_empty() {
        return;
    }
    let (vis0, _) = il_prefwin_lists(&mut pw_key(orig_cands));
    let vis0_ne: HashMap<i64, Vec<Rg>> = vis0
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(r, v)| (*r, v.clone()))
        .collect();
    if vis0_ne != tv {
        return;
    }
    let (vis, _) = il_prefwin_lists(&mut pw_key(new_cands));
    if vis == vis0 {
        return;
    }
    let updated: Vec<(i64, Vec<Rg>)> = st_pw
        .iter()
        .map(|(r, v)| {
            if vis.contains_key(r) || tv.contains_key(r) {
                (*r, vis.get(r).cloned().unwrap_or_default())
            } else {
                (*r, v.clone())
            }
        })
        .collect();
    st.prefwin = Some(updated);
}

fn with_index(orig_cands: &[Cand], orig_st: &State, edits: &[String]) -> Option<(Vec<Cand>, Option<State>)> {
    let ix: Vec<&String> = edits
        .iter()
        .filter(|e| e.starts_with("index:") || e.starts_with("before:"))
        .collect();
    if ix.is_empty() {
        return None;
    }
    let mut cands = orig_cands.to_vec();
    for e in ix {
        if let Some(rest) = e.strip_prefix("index:") {
            let (v, k_s) = rest.split_once('=').unwrap_or((rest, "0"));
            if let (Some(idx), Ok(k)) = (cand_idx_by_name(&cands, v), k_s.parse::<i64>()) {
                cands[idx].index = Some(k);
            }
        } else {
            let mut sp = e.split(':');
            let _k = sp.next();
            let x = sp.next().unwrap_or("");
            let y = sp.next().unwrap_or("");
            if let (Some(ix_x), Some(ix_y)) = (cand_idx_by_name(&cands, x), cand_idx_by_name(&cands, y)) {
                let vx = cands[ix_x].index.unwrap_or(0);
                let vy = cands[ix_y].index.unwrap_or(0);
                if vx > vy {
                    cands[ix_x].index = Some(vy);
                    cands[ix_y].index = Some(vx);
                }
            }
        }
    }
    let mut st = orig_st.clone();
    pw_relist(orig_cands, orig_st, &cands, &mut st);
    Some((cands, Some(st)))
}

pub fn edited_prio(cands: &[Cand], st: &State, edits: &[String]) -> Result<HashMap<String, i64>, String> {
    let mut out = HashMap::new();
    let byname = byname_map(cands);
    for e in edits {
        if e.starts_with("prio:") || e.starts_with("split:") {
            if let Some(rest) = e.strip_prefix("prio:") {
                let (v, p_s) = rest.split_once('=').unwrap_or((rest, "0"));
                let &ci = byname
                    .get(v)
                    .ok_or_else(|| format!("KeyError: '{}'", v))?;
                let p = p_s
                    .parse::<i64>()
                    .map_err(|_| format!("ValueError: invalid int {}", p_s))?;
                out.insert(cands[ci].name.clone(), p);
            }
            continue;
        }
        if e.starts_with("bucket:") || e.starts_with("live:") {
            continue;
        }
        let sign = e.chars().next().unwrap_or(' ');
        let rest = &e[sign.len_utf8()..];
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() < 3 {
            return Err(format!("whatif: bad edit {}", e));
        }
        let v = parts[1];
        let b: i64 = parts[2]
            .parse()
            .map_err(|_| format!("whatif: bad block in {}", e))?;
        let n: usize = if parts.len() > 3 {
            parts[3].parse().map_err(|_| format!("whatif: bad count in {}", e))?
        } else {
            1
        };
        let &ci = byname
            .get(v)
            .ok_or_else(|| format!("KeyError: '{}'", v))?;
        let mut c = cands[ci].clone();
        let tups: Vec<i64> = (0..st.ntup)
            .filter(|&t| {
                blockof(st, t) == Some(b) && c.ranges.iter().any(|&(lo, hi)| lo <= t && t <= hi)
            })
            .collect();
        if tups.is_empty() {
            return Err(format!("whatif: {} is not live in block {}", v, b));
        }
        for _ in 0..n {
            if sign == '+' {
                c.apps.push(tups[0]);
            } else {
                let Some(pos) = c.apps.iter().rposition(|&a| blockof(st, a) == Some(b)) else {
                    return Err(format!("whatif: {} has no appearance left in block {}", v, b));
                };
                c.apps.remove(pos);
            }
        }
        if let Some(p) = prio(&c, Some(st)) {
            out.insert(c.name.clone(), p);
        }
    }
    Ok(out)
}

fn split_edits(cands: &[Cand], st: &State, edits: &[String]) -> Result<HashMap<String, Vec<i64>>, String> {
    let mut out = HashMap::new();
    let byname = byname_map(cands);
    for e in edits {
        let Some(body) = e.strip_prefix("split:") else {
            continue;
        };
        let (v, spec) = if let Some((a, b)) = body.split_once('=') {
            (a, b)
        } else if let Some((a, b)) = body.split_once('@') {
            if b.is_empty() {
                return Err(format!("whatif: {} needs =T1[,T2..] or @blocks", e));
            }
            (a, "@blocks")
        } else {
            return Err(format!("whatif: {} needs =T1[,T2..] or @blocks", e));
        };
        let Some(&ci) = byname.get(v) else {
            return Err(format!("whatif: no candidate {:?}", v));
        };
        let c = &cands[ci];
        let cuts = if spec == "@blocks" {
            let mut cs = Vec::new();
            for &(lo, hi) in &c.ranges {
                for t in (lo + 1)..=hi {
                    if blockof(st, t) != blockof(st, t - 1) {
                        cs.push(t);
                    }
                }
            }
            cs
        } else {
            let mut cs = Vec::new();
            for t_raw in spec.split(',') {
                let t_s = t_raw.trim();
                if t_s.is_empty() {
                    continue;
                }
                let t = if let Some(hx) = t_s.strip_prefix("0x") {
                    i64::from_str_radix(hx, 16).map_err(|_| format!("whatif: bad cut {}", t_s))?
                } else {
                    t_s.parse::<i64>().map_err(|_| format!("whatif: bad cut {}", t_s))?
                };
                cs.push(t);
            }
            let span: HashSet<i64> = c.ranges.iter().flat_map(|&(lo, hi)| lo..=hi).collect();
            let first0 = c.ranges.first().map(|r| r.0);
            if let Some(bad) = cs.iter().find(|&&t| !span.contains(&t) || Some(t) == first0) {
                return Err(format!(
                    "whatif: cut {} is not inside {}'s lifetime (or is its first tuple)",
                    bad, v
                ));
            }
            cs
        };
        out.insert(c.name.clone(), cuts);
    }
    Ok(out)
}

fn split_ranges(ranges: &[Rg], cuts: &[i64]) -> Vec<Rg> {
    let mut cs: Vec<i64> = cuts.to_vec();
    cs.sort_unstable();
    cs.dedup();
    let mut pieces = Vec::new();
    for &(lo, hi) in ranges {
        let mut bounds = vec![lo];
        for &t in &cs {
            if lo < t && t <= hi {
                bounds.push(t);
            }
        }
        bounds.push(hi + 1);
        for w in bounds.windows(2) {
            pieces.push((w[0], w[1] - 1));
        }
    }
    pieces
}

fn apply_splits(
    cands: Vec<Cand>,
    splits: &HashMap<String, Vec<i64>>,
    mut np: HashMap<String, i64>,
) -> (Vec<Cand>, HashMap<String, i64>) {
    let mut out_cands = Vec::new();
    let mut out_np = HashMap::new();
    for (cand_idx, c) in cands.into_iter().enumerate() {
        let Some(cuts) = splits.get(&c.name) else {
            out_cands.push(c);
            continue;
        };
        let p0 = match c.prio {
            Some(v) if v & 0x8000_0000 != 0 => v - (1i64 << 32),
            Some(v) => v,
            None => 0,
        };
        let pieces = split_ranges(&c.ranges, cuts);
        let parent_np = np.remove(&c.name);
        for (k, (lo, hi)) in pieces.into_iter().enumerate() {
            let mut pc = c.clone();
            pc.name = format!("{}#{}", c.name, k);
            pc.ranges = vec![(lo, hi)];
            pc.first = Some(lo);
            pc.last = Some(hi);
            pc.apps = c.apps.iter().copied().filter(|&a| lo <= a && a <= hi).collect();
            pc.sym = Some(-(1_000_000_000_000i64 + (cand_idx as i64) * 1000 + (k as i64)));
            pc.split = true;
            out_np.insert(pc.name.clone(), parent_np.unwrap_or(p0));
            out_cands.push(pc);
        }
    }
    for (k, v) in np {
        out_np.entry(k).or_insert(v);
    }
    (out_cands, out_np)
}

pub fn whatif_edits(edits: &[String]) -> Vec<String> {
    edits
        .iter()
        .filter(|e| {
            e.starts_with("+app:")
                || e.starts_with("-app:")
                || e.starts_with("prio:")
                || e.starts_with("bucket:")
        })
        .cloned()
        .collect()
}

pub struct PredState {
    pub rec: Rec,
    pub cands: Vec<Cand>,
    pub got: IndexMap<String, Option<&'static str>>,
}

pub fn predict(f: &Rec, edits: &[String], mut watch: Option<&mut Watch>) -> Result<PredState, String> {
    let w = whatif_edits(edits);
    let base_cands = f.cands.as_deref().unwrap_or(&[]);
    let base_st = f.st();

    let (cands1, st1_opt) = with_index(base_cands, base_st, edits)
        .unwrap_or_else(|| (base_cands.to_vec(), None));
    let mut g = f.clone_for_sim(Some(cands1), st1_opt);
    if let Some(st2) = with_live(&g, edits) {
        g.state = Some(st2);
    }
    let g_cands = g.cands.as_deref().unwrap_or(&[]);
    let g_st = g.st();
    let (lists, lp) = lists_after(&g, g_cands, &w)?;
    let mut pm = if w.is_empty() {
        HashMap::new()
    } else {
        edited_prio(g_cands, g_st, &w)?
    };
    for (k, v) in lp {
        pm.insert(k, v);
    }
    let pm_opt = if w.is_empty() && pm.is_empty() {
        None
    } else {
        Some(&pm)
    };
    if let Some(wt) = watch.as_deref_mut() {
        if !wt.name.is_empty() {
            if let Some(c) = cand_by_name(g_cands, &wt.name) {
                wt.name = c.name.clone();
            }
        }
    }
    let mut sim_cands = g_cands.to_vec();
    let _ = g.cand_syms.set(sim_cands.iter().map(|c| c.sym).collect());
    let got_raw = simulate_with(&g, &mut sim_cands, pm_opt, lists.as_ref(), watch, None);
    let mut got_short = IndexMap::new();
    for (k, v) in got_raw {
        got_short.insert(short(&k).to_string(), v);
    }
    Ok(PredState {
        rec: g,
        cands: sim_cands,
        got: got_short,
    })
}

// ---------------------------------------------------------------- need

type SideEffect = (String, Option<&'static str>, Option<&'static str>);

pub fn need(
    f: &Rec,
    want: &[(&str, &str)],
    maxn: usize,
    pairs: bool,
    limit: usize,
) -> Vec<(Vec<String>, IndexMap<String, Option<&'static str>>, Vec<SideEffect>)> {
    let st = f.st();
    let cands = f.cands.as_deref().unwrap_or(&[]);
    let base = match predict(f, &[], None) {
        Ok(p) => p.got,
        Err(_) => return Vec::new(),
    };
    let mut singles: Vec<Vec<String>> = Vec::new();
    let mut singles_set: HashSet<String> = HashSet::new();
    for c in cands {
        let v = short(&c.name);
        if !named(v) || c.ranges.is_empty() || prio(c, Some(st)).is_none() {
            continue;
        }
        let mut blocks: BTreeSet<i64> = BTreeSet::new();
        for &(lo, hi) in &c.ranges {
            for t in lo..=hi {
                if let Some(b) = blockof(st, t) {
                    blocks.insert(b);
                }
            }
        }
        let cnt_map = apps_by_block(std::slice::from_ref(c), st);
        let cnt = cnt_map.get(v);
        for b in blocks {
            let cb = cnt.and_then(|m| m.get(&b).copied()).unwrap_or(0);
            for n in 1..=maxn {
                let add = format!("+app:{}:{}:{}", v, b, n);
                singles.push(vec![add]);
                if cb >= n as i64 {
                    let sub = format!("-app:{}:{}:{}", v, b, n);
                    singles.push(vec![sub]);
                }
            }
        }
    }
    for x in cands {
        for y in cands {
            let vx = short(&x.name);
            let vy = short(&y.name);
            let tie = x.tied.is_some()
                && x.tied == y.tied
                && x.prefwin.is_some()
                && y.prefwin.is_some();
            let px = traced_prio_by_name(cands, vx);
            let py = traced_prio_by_name(cands, vy);
            if named(vx)
                && named(vy)
                && vx != vy
                && (px == py || tie)
                && x.index.unwrap_or(0) > y.index.unwrap_or(0)
            {
                let s = format!("before:{}:{}", vx, vy);
                if singles_set.insert(s.clone()) {
                    singles.push(vec![s]);
                }
            }
        }
    }

    let score = |ed: &[String]| -> Option<(IndexMap<String, Option<&'static str>>, Vec<SideEffect>)> {
        let got = predict(f, ed, None).ok()?.got;
        let mut side = Vec::new();
        for (k, &v) in &got {
            if named(k)
                && base.get(k).copied().flatten() != v
                && !want.iter().any(|&(wk, _)| wk == k)
            {
                side.push((k.clone(), base.get(k).copied().flatten(), v));
            }
        }
        Some((got, side))
    };

    let mut out: Vec<(usize, usize, Vec<String>, IndexMap<String, Option<&'static str>>, Vec<SideEffect>)> = Vec::new();
    let mut near: Vec<(usize, usize, Vec<String>, IndexMap<String, Option<&'static str>>, Vec<SideEffect>)> = Vec::new();

    for ed in &singles {
        let Some((got, side)) = score(ed) else {
            continue;
        };
        let ok = want
            .iter()
            .all(|&(k, w)| got.get(k).copied().flatten() == Some(w));
        let cost: usize = ed
            .iter()
            .map(|e| {
                if e.starts_with("+app:") || e.starts_with("-app:") {
                    e.rsplit_once(':').and_then(|(_, n)| n.parse().ok()).unwrap_or(1)
                } else {
                    1
                }
            })
            .sum();
        if ok {
            out.push((cost, side.len(), ed.clone(), got, side));
        } else {
            near.push((cost, side.len(), ed.clone(), got, side));
        }
    }

    if pairs && out.is_empty() {
        near.sort_by_key(|x| {
            let hits = want
                .iter()
                .filter(|&&(k, w)| x.3.get(k).copied().flatten() == Some(w))
                .count();
            (-(hits as isize), x.0)
        });
        let pool_len = near.len().min(40);
        for i in 0..pool_len {
            for j in (i + 1)..pool_len {
                let sx: Vec<&str> = near[i].2[0].split(':').collect();
                let sy: Vec<&str> = near[j].2[0].split(':').collect();
                if sx.get(1..3) == sy.get(1..3) {
                    continue;
                }
                let mut ed = near[i].2.clone();
                ed.extend(near[j].2.iter().cloned());
                if let Some((got, side)) = score(&ed) {
                    let ok = want
                        .iter()
                        .all(|&(k, w)| got.get(k).copied().flatten() == Some(w));
                    if ok {
                        out.push((near[i].0 + near[j].0, side.len(), ed, got, side));
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    out.into_iter()
        .take(limit)
        .map(|(_, _, ed, got, side)| (ed, got, side))
        .collect()
}

// ---------------------------------------------------------------- il_index / il_subsume / index_why

fn leaf_reg(t: &Tup, side: char, i: usize) -> Option<(&'static str, String)> {
    let (ops, ks, rs) = if side == 'd' {
        (&t.dst, &t.dstk, &t.dstr)
    } else {
        (&t.src, &t.srck, &t.srcr)
    };
    if i >= ops.len() || i >= ks.len() || ks[i] != Some(1) {
        return None;
    }
    let (c, ph) = il::regleaf(&ops[i]);
    if let Some(ph) = ph {
        if ph.starts_with("cc") {
            return None;
        }
        return alias(&ph).map(|g| ("phys", g.to_string()));
    }
    let val = rs
        .get(i)
        .and_then(|x| *x)
        .map(|v| v.to_string())
        .or(c)?;
    Some(("cand", val))
}

fn il_index(tups: &[Tup]) -> HashMap<i64, i64> {
    let mut cand: HashMap<i64, i64> = HashMap::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for t in tups {
        if !t.is_i() {
            continue;
        }
        for (ops, ks, rs) in [(&t.dst, &t.dstk, &t.dstr), (&t.src, &t.srck, &t.srcr)] {
            for (i, (k, x)) in ks.iter().zip(ops.iter()).enumerate() {
                if *k != Some(1) {
                    continue;
                }
                let (c, ph) = il::regleaf(x);
                let Some(r) = rs.get(i).and_then(|v| *v) else {
                    continue;
                };
                if seen.contains(&r) {
                    continue;
                }
                if c.is_some() {
                    seen.insert(r);
                    cand.insert(r, cand.len() as i64 + 1);
                } else if ph.is_some() && x.contains('=') {
                    seen.insert(r);
                }
            }
        }
    }
    cand
}

fn is_copy(t: &Tup) -> bool {
    t.is_i()
        && matches!(
            t.op.as_str(),
            "mov" | "movaps" | "movapd" | "movdqa" | "movdqu" | "movsdx" | "movss"
        )
        && t.dst.len() == 1
        && t.src.len() == 1
        && t.dstk.first() == Some(&Some(1))
        && t.srck.first() == Some(&Some(1))
}

fn il_subsume(pre: &[Tup], pre_lines: &[String], index: &HashMap<i64, i64>) -> HashMap<i64, i64> {
    let Ok(xpre) = il::il_inputs(pre_lines) else {
        return HashMap::new();
    };
    let Ok(blocks) = il::il_blocks(pre, false) else {
        return HashMap::new();
    };
    let mut by: HashMap<i64, &Tup> = HashMap::new();
    let mut syms: HashMap<i64, &Vec<i64>> = HashMap::new();
    for t in pre {
        by.insert(t.n, t);
        for x in t.ls().iter().flatten() {
            if !x.is_empty() {
                syms.entry(x[0]).or_insert(x);
            }
        }
    }
    let mut blk: HashMap<i64, usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        for &ti in &b.tups {
            blk.insert(pre[ti].n, i);
        }
    }
    struct LifeMut {
        ranges: Vec<[i64; 2]>,
        apps: Vec<i64>,
        defs: Vec<i64>,
        uses: Vec<i64>,
    }
    let mut lmap: HashMap<i64, LifeMut> = HashMap::new();
    for (k, y) in &xpre.cands {
        let Key::Int(r) = *k else { continue };
        let mut defs: BTreeSet<i64> = BTreeSet::new();
        let mut uses: BTreeSet<i64> = BTreeSet::new();
        for &n in &y.apps {
            if let Some(t) = by.get(&n) {
                if t.dstr.iter().any(|x| *x == Some(r)) {
                    defs.insert(n);
                }
                if t.srcr.iter().any(|x| *x == Some(r)) {
                    uses.insert(n);
                }
            }
        }
        lmap.insert(
            r,
            LifeMut {
                ranges: y.ranges.iter().map(|&(a, b)| [a, b]).collect(),
                apps: y.apps.clone(),
                defs: defs.into_iter().collect(),
                uses: uses.into_iter().collect(),
            },
        );
    }
    let mut alias: HashMap<i64, i64> = lmap.keys().map(|&r| (r, r)).collect();
    fn find(alias: &HashMap<i64, i64>, mut r: i64) -> i64 {
        while let Some(&p) = alias.get(&r) {
            if p == r {
                break;
            }
            r = p;
        }
        r
    }
    let is_temp_sym = |r: i64| -> bool {
        syms.get(&r).map_or(false, |s| {
            s.len() > 3 && (s[3] & 0xff) == 3 && (s.len() <= 7 || s[7] == 0)
        })
    };
    let sym_size = |r: i64| -> i64 {
        syms.get(&r)
            .and_then(|s| s.get(10).copied())
            .unwrap_or(8)
    };
    let reads = |alias: &HashMap<i64, i64>, n: i64, r: i64| -> bool {
        by.get(&n).map_or(false, |t| {
            t.srcr.iter().flatten().any(|&q| q != 0 && find(alias, q) == r)
        })
    };
    let modified = |alias: &HashMap<i64, i64>, lmap: &HashMap<i64, LifeMut>, a_id: i64, b_id: i64, skip: i64| -> bool {
        let a = &lmap[&a_id];
        let rg = &lmap[&b_id].ranges;
        for &d in &a.defs {
            for (k, &[lo, hi]) in rg.iter().enumerate() {
                if lo <= d && d <= hi && d != skip {
                    if d != hi {
                        return true;
                    }
                    let t = by[&d];
                    let d0 = t.dstr.first().and_then(|x| *x).map(|x| find(alias, x));
                    let s0 = t.srcr.first().and_then(|x| *x).map(|x| find(alias, x));
                    if is_copy(t) && d0 == Some(a_id) && s0 == Some(b_id) {
                        continue;
                    }
                    if reads(alias, d, b_id) && (k + 1 >= rg.len() || rg[k + 1][0] > d + 1) {
                        continue;
                    }
                    return true;
                }
            }
        }
        false
    };
    let merge_ranges = |a: &[[i64; 2]], b: &[[i64; 2]]| -> Vec<[i64; 2]> {
        let mut items: Vec<(i64, i64, u8)> = a
            .iter()
            .map(|&[lo, hi]| (lo, hi, 0))
            .chain(b.iter().map(|&[lo, hi]| (lo, hi, 1)))
            .collect();
        items.sort();
        let mut out: Vec<[i64; 2]> = Vec::new();
        for (lo, hi, _) in items {
            let touch = out.last().map_or(false, |last| {
                lo == last[1] + 1
                    && (blk.get(&lo) == blk.get(&last[1])
                        || blk.get(&lo).map_or(false, |lb| {
                            blk.get(&last[1])
                                .map_or(false, |&pb| blocks[pb].succ.contains(lb))
                        }))
            });
            if let Some(last) = out.last_mut() {
                if lo <= last[1] || touch {
                    last[1] = last[1].max(hi);
                    continue;
                }
            }
            out.push([lo, hi]);
        }
        out
    };

    let mut order: Vec<i64> = lmap.keys().copied().collect();
    order.sort_by_key(|r| index.get(r).copied().unwrap_or(1 << 30));
    let mut i = 0;
    while i < order.len() {
        let r = order[i];
        if find(&alias, r) != r {
            i += 1;
            continue;
        }
        let mut restart = false;
        let defs_copy = lmap[&r].defs.clone();
        for t_n in defs_copy {
            let t = by[&t_n];
            let d0 = t.dstr.first().and_then(|x| *x).map(|x| find(&alias, x));
            if !is_copy(t) || d0 != Some(r) {
                continue;
            }
            let dsym = t.ls().first().and_then(|x| x.as_ref());
            if dsym.map_or(false, |s| s.len() > 4 && s[4] != 0 && s[4] != s[0]) {
                continue;
            }
            let Some(("cand", sl_str)) = leaf_reg(t, 's', 0) else {
                continue;
            };
            let Ok(sl_id) = sl_str.parse::<i64>() else {
                continue;
            };
            let s_id = find(&alias, sl_id);
            let ssym = t.ls().get(t.dst.len()).and_then(|x| x.as_ref());
            if s_id == r || !lmap.contains_key(&s_id) || ssym.map_or(false, |s| s.len() > 11 && s[11] != 0) {
                continue;
            }
            if modified(&alias, &lmap, r, s_id, t_n) {
                continue;
            }
            if modified(&alias, &lmap, s_id, r, 0) {
                let la = &lmap[&s_id];
                let lb = &lmap[&r];
                let ok = la.uses.len() == 1
                    && la.defs.len() == 1
                    && blk.get(&la.defs[0]) == blk.get(&t_n)
                    && !lb.uses.iter().any(|&u| la.ranges[0][0] < u && u <= la.ranges.last().unwrap()[1]);
                if !ok {
                    continue;
                }
            }
            let dsz = t.dstv.first().and_then(|x| x.1).unwrap_or_else(|| sym_size(r));
            let ssz = sym_size(s_id);
            let (surv, dead) = if dsz > ssz {
                (r, s_id)
            } else if dsz < ssz {
                (s_id, r)
            } else if ssym.map_or(false, |s| s.len() > 4 && s[4] != 0 && s[4] != s[0]) {
                (s_id, r)
            } else if is_temp_sym(r) && !is_temp_sym(s_id) {
                (s_id, r)
            } else {
                (r, s_id)
            };
            if let Some(lr) = lmap.get_mut(&r) {
                lr.defs.retain(|&x| x != t_n);
                lr.apps.retain(|&x| x != t_n);
            }
            if let Some(ls) = lmap.get_mut(&s_id) {
                ls.uses.retain(|&x| x != t_n);
                ls.apps.retain(|&x| x != t_n);
            }
            let dead_val = lmap.insert(dead, LifeMut { ranges: vec![], apps: vec![], defs: vec![], uses: vec![] }).unwrap();
            let surv_val = lmap.get_mut(&surv).unwrap();
            surv_val.apps.extend(dead_val.apps);
            surv_val.apps.sort_unstable();
            surv_val.defs.extend(dead_val.defs);
            surv_val.defs.sort_unstable();
            surv_val.uses.extend(dead_val.uses);
            surv_val.uses.sort_unstable();
            surv_val.ranges = merge_ranges(&surv_val.ranges, &dead_val.ranges);
            alias.insert(dead, surv);
            restart = surv == r;
            break;
        }
        if !restart {
            i += 1;
        }
    }

    lmap.keys().map(|&q| (q, find(&alias, q))).collect()
}

fn sym_names(tups: &[Tup]) -> HashMap<i64, String> {
    let mut out = HashMap::new();
    for t in tups {
        if !t.is_i() {
            continue;
        }
        for (ops, rs) in [(&t.dst, &t.dstr), (&t.src, &t.srcr)] {
            for (x, r) in ops.iter().zip(rs.iter()) {
                let Some(r) = *r else { continue };
                if x.starts_with('[') || out.contains_key(&r) {
                    continue;
                }
                let base = x.split(':').next().unwrap_or(x);
                let leaf_txt = if base.contains('=') {
                    x.split_once('=').map(|(_, b)| b).unwrap_or(x)
                } else {
                    x.as_str()
                };
                let (nm, _) = il::regleaf(leaf_txt);
                if let Some(nm) = nm {
                    out.insert(r, nm.split(':').next().unwrap_or(&nm).to_string());
                }
            }
        }
    }
    out
}

fn index_why(f: &Rec, cands: &[Cand], name: &str) -> Option<String> {
    let c = cand_by_name(cands, name)?;
    let pre_lines = f.il_pre.as_ref()?;
    let sym = c.sym?;
    let pre = il::il_parse(pre_lines).ok()?;
    let ix = il_index(&pre);
    let alias = il_subsume(&pre, pre_lines, &ix);
    let nm = sym_names(&pre);
    let first = pre
        .iter()
        .find(|t| t.is_i() && (t.dstr.contains(&Some(sym)) || t.srcr.contains(&Some(sym))))
        .map(|t| t.n);
    let mut merged: Vec<(i64, i64)> = alias
        .iter()
        .filter(|(&q, &s)| s == sym && q != sym)
        .map(|(&q, _)| (ix.get(&q).copied().unwrap_or(1 << 30), q))
        .collect();
    merged.sort_unstable();
    let mut s = format!(
        "{}: index {}, first referenced at tuple {}",
        short(name),
        opt_i64_str(c.index),
        first.map_or_else(|| "?".to_string(), py_hex_hash)
    );
    if !merged.is_empty() {
        let mtxt: Vec<String> = merged
            .iter()
            .map(|&(i, q)| {
                let qn = nm.get(&q).cloned().unwrap_or_else(|| q.to_string());
                let idx_s = if i < (1 << 30) {
                    i.to_string()
                } else {
                    "-".to_string()
                };
                format!("{} (index {})", qn, idx_s)
            })
            .collect();
        s.push_str(&format!("; NColSubsumption merged into it: {}", mtxt.join(", ")));
        let ci = c.index.unwrap_or(0);
        let low: Vec<i64> = merged
            .iter()
            .filter(|&&(i, _)| i < ci)
            .map(|&(i, _)| i)
            .collect();
        if let Some(&mn) = low.iter().min() {
            s.push_str(&format!(
                " -- the survivor keeps its own index {}, not the merged lifetimes' lowest {}",
                opt_i64_str(c.index),
                mn
            ));
        }
    }
    Some(s)
}

// ---------------------------------------------------------------- explain

pub fn explain(f: &Rec, name: &str, want: Option<&str>, edits: &[String]) -> Vec<String> {
    let mut w = Watch {
        name: name.to_string(),
        av: None,
        pw: None,
        done: IndexMap::new(),
        got: None,
        prefs: Vec::new(),
    };
    let Ok(pred) = predict(f, edits, Some(&mut w)) else {
        return vec![format!("{}: the model could not run these edits", name)];
    };
    let g = &pred.rec;
    let cands = &pred.cands;
    let Some(c) = cand_by_name(cands, name) else {
        return vec![format!(
            "{}: not processed by the model (not an integer single-region candidate)",
            name
        )];
    };
    let Some(ref av) = w.av else {
        return vec![format!(
            "{}: not processed by the model (not an integer single-region candidate)",
            name
        )];
    };
    let st = g.st();
    let pw = w.pw.as_ref();
    let (lo, hi) = c.ranges[0];
    let u = useable(c);

    let mut owner: HashMap<(&'static str, Rg), Vec<&Cand>> = HashMap::new();
    for x in cands {
        if let (Some(tied), Some(pwin)) = (x.tied, x.prefwin) {
            if let Some(rn) = regname(tied) {
                let mr = alias(rn).unwrap_or(rn);
                owner.entry((mr, pwin)).or_default().push(x);
            }
        }
    }

    let mut holders: HashMap<&'static str, Vec<(&str, &Vec<Rg>)>> = HashMap::new();
    for x in cands {
        if let Some(list) = w.done.get(&x.sym) {
            for (reg, rg) in list {
                holders.entry(*reg).or_default().push((short(&x.name), rg));
            }
        }
    }

    let rg_str: Vec<String> = c
        .ranges
        .iter()
        .map(|&(a, b)| format!("{}..{}", py_hex_hash(a), py_hex_hash(b)))
        .collect();
    let pref_note = if w.prefs.is_empty() {
        String::new()
    } else {
        format!(" (preference list {})", w.prefs.join(" "))
    };
    let mut out = vec![format!(
        "{} (tuples {}..{}, ranges {}, priority {}, index {}): the model gives {}{}",
        short(name),
        opt_i64_str(c.first.map(|x| x)).pipe_opt_hex(c.first),
        opt_i64_str(c.last.map(|x| x)).pipe_opt_hex(c.last),
        rg_str.join(" "),
        opt_i64_str(c.prio),
        opt_i64_str(c.index),
        opt_str(w.got),
        pref_note
    )];

    let wa = walk_args(c, st, &None);
    let order = wa.order;
    let tail: Vec<&'static str> = want
        .filter(|w| order.contains(w))
        .and_then(|w| order.iter().copied().find(|&x| x == w))
        .into_iter()
        .collect();
    let stop = w
        .got
        .and_then(|gname| order.iter().position(|&x| x == gname))
        .unwrap_or_else(|| order.len().saturating_sub(1));

    enum Lever<'a> {
        Window(&'static str, &'a Cand),
        Holder(&'static str, &'a str),
    }
    let mut levers: Vec<Lever<'_>> = Vec::new();

    for (idx_r, &r) in order.iter().enumerate() {
        if idx_r > stop && !tail.contains(&r) {
            continue;
        }
        let n = num(r).unwrap();
        let mut why_parts: Vec<String> = Vec::new();
        let covers_r = av.has(n)
            && crate::model::covers(av.get(n), &c.ranges);
        if u.as_ref().map_or(false, |uset| !uset.contains(r)) {
            why_parts.push("not useable".to_string());
        } else if !covers_r {
            let hs: Vec<(&str, &Vec<Rg>)> = holders
                .get(r)
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|&(_, rg)| {
                            rg.iter().any(|&(a, b)| {
                                c.ranges.iter().any(|&(lo_, hi_)| a <= hi_ && lo_ <= b)
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !hs.is_empty() {
                let hstr: Vec<String> = hs
                    .iter()
                    .map(|&(v, rg)| {
                        let rgs: Vec<String> = rg
                            .iter()
                            .map(|&(a, b)| format!("{}..{}", py_hex_hash(a), py_hex_hash(b)))
                            .collect();
                        format!("{} over {}", v, rgs.join(" "))
                    })
                    .collect();
                why_parts.push(format!("held by {}", hstr.join(", ")));
                for &(v, _) in &hs {
                    levers.push(Lever::Holder(r, v));
                }
            } else {
                let av_slice = if av.has(n) { av.get(n).as_slice() } else { &[] };
                let busy = subtract(&c.ranges, av_slice);
                let bstr: Vec<String> = busy
                    .iter()
                    .map(|&(a, b)| format!("{}..{}", py_hex_hash(a), py_hex_hash(b)))
                    .collect();
                why_parts.push(format!(
                    "busy from the start over {} (a call's clobbers, an argument or return register)",
                    bstr.join(" ")
                ));
            }
        } else {
            let pw_key_n = if klass(c) == "xmm" && (XMASTER..XMASTER + 16).contains(&n) {
                n - 144 + XMASTER
            } else {
                n
            };
            let _ = pw_key_n;
            // match walk_args remapping: walk_args remaps XMASTER..XMASTER+16 -> 144+..; pw in Watch has raw keys!
            // Wait: in Python explain, watch["pw"] is raw pw.items(), and explain checks (pw or {}).get(n, [])!
            // We do the exact same lookup on `pw` using `n` (or for xmm, `n` is 144..160 and raw pw uses XMASTER=112..128 if unmapped, wait in Python walk_args creates a new dict, whereas explain uses `w["pw"]` directly!).
            let ws: Vec<Rg> = pw
                .and_then(|m| m.get(&n))
                .map(|v| {
                    v.iter()
                        .copied()
                        .filter(|&q| q.0 < hi && lo < q.1 && Some(q) != c.prefwin)
                        .collect()
                })
                .unwrap_or_default();
            if !ws.is_empty() {
                for q in ws {
                    let xs = owner.get(&(r, q)).map(|v| v.as_slice()).unwrap_or(&[]);
                    let onames: Vec<&str> = xs.iter().map(|x| short(&x.name)).collect();
                    let owner_str = if onames.is_empty() {
                        "?".to_string()
                    } else {
                        onames.join(", ")
                    };
                    why_parts.push(format!(
                        "inside the preference window {}..{} of {}",
                        py_hex_hash(q.0),
                        py_hex_hash(q.1),
                        owner_str
                    ));
                    for &x in xs {
                        levers.push(Lever::Window(r, x));
                    }
                }
            } else if Some(r) == w.got {
                why_parts.push("taken".to_string());
            } else {
                let gap = free_since(av.get(n), lo);
                why_parts.push(format!(
                    "free, but only {} tuples before the range (a later register with a longer gap won)",
                    opt_i64_str(gap)
                ));
            }
        }
        out.push(format!("  {:<4} {}", r, why_parts.join("; ")));
    }

    if let Some(wr) = want.filter(|&wr| Some(wr) != w.got) {
        for lv in levers {
            match lv {
                Lever::Window(r, x) if r == wr => {
                    let q = x.prefwin.unwrap();
                    let mut ys: Vec<&Cand> = cands
                        .iter()
                        .filter(|y| {
                            !std::ptr::eq(*y, x)
                                && y.tied == x.tied
                                && y.prefwin.map_or(false, |yp| yp.0 >= q.0)
                                && y.index.unwrap_or(0) > x.index.unwrap_or(0)
                        })
                        .collect();
                    ys.sort_by_key(|y| (!named(short(&y.name)), y.index.unwrap_or(0)));
                    let tail_msg = if ys.is_empty() {
                        format!(
                            "No lifetime tied to {} with a later window has a higher index.",
                            r
                        )
                    } else {
                        let ynames: Vec<String> = ys
                            .iter()
                            .map(|y| {
                                let sn = short(&y.name);
                                if named(sn) {
                                    sn.to_string()
                                } else {
                                    format!("{} (a temporary)", sn)
                                }
                            })
                            .collect();
                        let befores: Vec<String> = ys
                            .iter()
                            .map(|y| format!("before:{}:{}", short(&y.name), short(&x.name)))
                            .collect();
                        format!(
                            "Hidden when one of {}, tied to {} with a window beginning later, has a lower index than {} ({}).",
                            ynames.join(", "),
                            r,
                            short(&x.name),
                            befores.join(" / ")
                        )
                    };
                    out.push(format!(
                        "  lever: {}'s window on {} is on the list the order walk reads (NColAddRegPrefRange links the windows of the lifetimes tied to {} in lifetime-index order; one inserted before the list's head is off the walk). {}",
                        short(&x.name),
                        r,
                        r,
                        tail_msg
                    ));
                    for y in ys {
                        if let Some(iw) = index_why(g, cands, &y.name) {
                            out.push(format!("    {}", iw));
                        }
                    }
                    if let Some(iw) = index_why(g, cands, &x.name) {
                        out.push(format!("    {}", iw));
                    }
                }
                Lever::Holder(r, x) if r == wr => {
                    out.push(format!(
                        "  lever: {} holds {} over the range: processed before {} (priority / index), or its range moved (+app / -app / before:)",
                        x,
                        r,
                        short(name)
                    ));
                }
                _ => {}
            }
        }
    }

    out
}

trait OptHexExt {
    fn pipe_opt_hex(self, v: Option<i64>) -> String;
}
impl OptHexExt for String {
    fn pipe_opt_hex(self, v: Option<i64>) -> String {
        let _ = self;
        match v {
            Some(x) => py_hex_hash(x),
            None => "None".to_string(),
        }
    }
}

pub struct WhyNeedReport {
    pub explain_lines: Vec<String>,
    pub answers: Vec<String>,
}

/// Fallible in-process wrapper exposing `explain` + bounded `need` on a single `&Rec` (no `die_plain`).
pub fn why_and_need_inproc(
    f: &Rec,
    name: &str,
    want_reg: Option<&str>,
    edits: &[String],
    maxn: usize,
    pairs: bool,
    limit: usize,
) -> Result<WhyNeedReport, String> {
    crate::model::set_walk(
        crate::model::WALK_FULL
            .iter()
            .map(|s| s.to_string())
            .collect(),
    );
    let st = f
        .state
        .as_ref()
        .ok_or_else(|| "ncolsim: missing state in record".to_string())?;
    if st.avail.is_none() {
        return Err("ncolsim: missing register availability in state".to_string());
    }
    let cands = f
        .cands
        .as_deref()
        .ok_or_else(|| "ncolsim: missing candidates in record".to_string())?;
    if cand_by_name(cands, name).is_none() {
        return Err(format!("ncolsim: candidate {:?} not found", name));
    }

    let want_norm = want_reg.map(|r| alias(r).unwrap_or(r));
    let explain_lines = explain(f, name, want_norm, edits);
    let mut answers = Vec::new();
    // limit 0: explain only (the need search runs one simulation per edit: too slow on big functions)
    if let Some(wr) = want_norm.filter(|_| limit > 0) {
        let sn = short(name);
        for (ed, got, side) in need(f, &[(sn, wr)], maxn, pairs, limit) {
            let gval = got.get(sn).copied().flatten();
            let side_str = if side.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = side
                    .into_iter()
                    .map(|(k, b, a)| format!("{} {}->{}", k, opt_str(b), opt_str(a)))
                    .collect();
                format!("  side: {}", parts.join(" "))
            };
            answers.push(format!(
                "answer: {:<30} {}={}{}",
                ed.join(" "),
                sn,
                opt_str(gval),
                side_str
            ));
        }
    }
    Ok(WhyNeedReport {
        explain_lines,
        answers,
    })
}

// ---------------------------------------------------------------- CLI commands

pub fn cmd_whatif(fns: &[Rec], func: &str, edits: &[String], out: &mut String) -> i32 {
    let Some(f0) = fns.iter().find(|f| f.func.contains(func)) else {
        die_plain(&format!("whatif: no function {}", func));
    };
    let mut base_cands = f0.cands.clone().unwrap_or_default();
    uniq_names(&mut base_cands);
    let mut f = f0.clone_for_sim(Some(base_cands), None);
    if let Some(st2) = with_live(&f, edits) {
        f.state = Some(st2);
    }
    let f_cands = f.cands.as_deref().unwrap_or(&[]);
    let f_st = f.st();

    let np0 = match edited_prio(f_cands, f_st, edits) {
        Ok(m) => m,
        Err(msg) if msg.starts_with("whatif:") => die_plain(&msg),
        Err(msg) => crate::die(&msg),
    };
    let (lists, lp) = match lists_after(f_cands_rec(&f), f_cands, edits) {
        Ok(v) => v,
        Err(msg) if msg.starts_with("whatif:") => die_plain(&msg),
        Err(msg) => crate::die(&msg),
    };
    let mut np = np0;
    for (k, v) in lp {
        np.insert(k, v);
    }
    let sp = match split_edits(f_cands, f_st, edits) {
        Ok(m) => m,
        Err(msg) if msg.starts_with("whatif:") => die_plain(&msg),
        Err(msg) => crate::die(&msg),
    };
    if !sp.is_empty() && lists.is_some() {
        die_plain("whatif: a bucket: edit and a split: edit on one candidate cannot be combined");
    }

    let (f2, mut cands2, np_final) = if sp.is_empty() {
        (f.clone_for_sim(None, None), f_cands.to_vec(), np)
    } else {
        let (nc, nnp) = apply_splits(f_cands.to_vec(), &sp, np);
        (f.clone_for_sim(Some(nc.clone()), None), nc, nnp)
    };
    let _ = f2.cand_syms.set(cands2.iter().map(|c| c.sym).collect());

    let mut base_sim_cands = f0.cands.clone().unwrap_or_default();
    uniq_names(&mut base_sim_cands);
    let f_base = f0.clone_for_sim(Some(base_sim_cands.clone()), None);
    let _ = f_base.cand_syms.set(base_sim_cands.iter().map(|c| c.sym).collect());
    let base = simulate_with(&f_base, &mut base_sim_cands, None, None, None, None);

    let pm_opt = if np_final.is_empty() { None } else { Some(&np_final) };
    let new_map = simulate_with(&f2, &mut cands2, pm_opt, lists.as_ref(), None, None);

    let orig_st = f0.st();
    let f2_st = f2.st();
    let st_changed = edits.iter().any(|e| e.starts_with("live:"));
    for c in &cands2 {
        let Some(&new_r) = new_map.get(&c.name) else {
            continue;
        };
        let p0 = prio(c, Some(orig_st));
        let p1 = np_final
            .get(&c.name)
            .copied()
            .or_else(|| if st_changed { prio(c, Some(f2_st)) } else { p0 });
        let pchg = if np_final.contains_key(&c.name) || (p1.is_some() && p1 != p0) {
            format!(" -> {}", opt_i64_str(p1))
        } else {
            String::new()
        };
        let b0 = match base.get(&c.name) {
            Some(r) => opt_str(*r),
            None => "-",
        };
        let n_str = opt_str(new_r);
        let mark = if base.get(&c.name).copied().flatten() != new_r && !(b0 == "-" && new_r.is_none()) {
            "   *"
        } else {
            ""
        };
        // Exact match to Python `b0 != new[c["name"]]`: note `b0` is `"-"` when missing, `None` when value is None
        let star = if b0 != n_str { "   *" } else { "" };
        let _ = mark;
        let _ = writeln!(
            out,
            "  {:<14} prio {:<8}{}  {:<5} -> {:<5}{}",
            c.name,
            opt_i64_str(p0),
            pchg,
            b0,
            n_str,
            star
        );
    }
    0
}

fn f_cands_rec(f: &Rec) -> &Rec {
    f
}

pub fn cmd_why(
    fns: &[Rec],
    func: &str,
    name: &str,
    want_reg: Option<&str>,
    edits: &[String],
    out: &mut String,
) -> i32 {
    let Some(f0) = fns.iter().find(|f| f.func.contains(func)) else {
        die_plain(&format!("why: no function {}", func));
    };
    let lines = explain(f0, name, want_reg, edits);
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    if let Some(wr) = want_reg {
        let sn = short(name);
        for (ed, got, side) in need(f0, &[(sn, wr)], 4, true, 12) {
            let gval = got.get(sn).copied().flatten();
            let side_str = if side.is_empty() {
                String::new()
            } else {
                let parts: Vec<String> = side
                    .into_iter()
                    .map(|(k, b, a)| format!("{} {}->{}", k, opt_str(b), opt_str(a)))
                    .collect();
                format!("  side: {}", parts.join(" "))
            };
            let _ = writeln!(
                out,
                "answer: {:<30} {}={}{}",
                ed.join(" "),
                sn,
                opt_str(gval),
                side_str
            );
        }
    }
    0
}
