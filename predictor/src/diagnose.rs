use c2core::listing::{opcodes, Opcode};
use regex::Regex;
use serde::Serialize;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Debug, Serialize)]
pub struct AnalyzerHint {
    pub tool: String,
    pub status: String,
    pub summary: String,
    pub details: Vec<String>,
    pub suggested_lines: Vec<usize>,
}

fn cap_detail(s: &str) -> String {
    let clean = s.trim();
    if clean.chars().count() <= 160 {
        clean.to_string()
    } else {
        let mut out: String = clean.chars().take(157).collect();
        out.push_str("...");
        out
    }
}

fn cap_details(items: Vec<String>) -> Vec<String> {
    items.into_iter().take(6).map(|s| cap_detail(&s)).collect()
}

#[derive(Default)]
struct NcolCandTrack {
    cand: ncolsim::data::Cand,
    first_choice: Option<String>,
    final_reg: Option<String>,
}

#[derive(Default)]
struct NcolFnTrack {
    func: String,
    cands: Vec<NcolCandTrack>,
    cur_cand: Option<usize>,
    state: Option<ncolsim::data::State>,
    givebacks: Vec<String>,
}

fn symtext_ncol(name_tok: &str, num_tok: &str, kind_tok: &str) -> String {
    let nm = name_tok.trim_matches('"');
    if !nm.is_empty() && nm != "?" {
        return nm.to_string();
    }
    let k = trace::py_hex(kind_tok).unwrap_or(0) & 0xff;
    let n = trace::py_hex(num_tok).unwrap_or(0);
    if k == 3 {
        format!("t{}", n)
    } else {
        format!("s{}", n)
    }
}

fn parse_hex_arr(tok: &str) -> Vec<i64> {
    let inner = tok.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split_whitespace()
        .map(|x| if x == "?" { 0 } else { trace::py_hex(x).unwrap_or(0) })
        .collect()
}

fn first_reg_diff(orig_norm: &[String], mine_norm: &[String]) -> Option<(String, String)> {
    let reg_re = c2core::listing::reg_regex(true);
    for op in opcodes(orig_norm, mine_norm) {
        if let Opcode::Replace(i1, i2, j1, j2) = op {
            for k in 0..(i2 - i1).min(j2 - j1) {
                let o_ins = &orig_norm[i1 + k];
                let m_ins = &mine_norm[j1 + k];
                let o_regs: Vec<&str> = reg_re.find_iter(o_ins).map(|m| m.as_str()).collect();
                let m_regs: Vec<&str> = reg_re.find_iter(m_ins).map(|m| m.as_str()).collect();
                if o_regs.len() == m_regs.len() {
                    for (&mr, &or) in m_regs.iter().zip(o_regs.iter()) {
                        let mc = ncolsim::model::alias(mr).unwrap_or(mr);
                        let oc = ncolsim::model::alias(or).unwrap_or(or);
                        if mc != oc {
                            return Some((mc.to_string(), oc.to_string()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn build_ncol_export_hooks(build: &c2core::Build, light: bool) -> Option<(Vec<String>, bool)> {
    let hooks = build.get("hooks")?;
    let ncol_arr = hooks.get("ncol").and_then(|v| v.as_array())?;
    let ncol: Vec<String> = ncol_arr
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    if ncol.len() != 5 {
        return None;
    }
    let ncol_fn = hooks.get("ncol_fn").and_then(|v| v.as_str())?;

    if !light {
        if let (Some(ncol_state_tpl), Some(ncol_pref)) = (
            hooks.get("ncol_state").and_then(|v| v.as_str()),
            hooks.get("ncol_pref").and_then(|v| v.as_str()),
        ) {
            const NAPP: usize = 32;
            const NRNG: usize = 16;
            const NBLK: usize = 256;
            const NTUP: usize = 8192;
            const NAVAIL: usize = 64;
        let why_specs = [
            format!("ecx>0x1c*{}:4", NAPP),
            format!("ecx>0x10*{}", NRNG),
            "ecx>0x3c>8".to_string(),
            "ecx>0x3c>0xc".to_string(),
            "ecx>0x38>0x20".to_string(),
            "ecx>4>0x44".to_string(),
            "ecx".to_string(),
            "tf640>0".to_string(),
            "ecx>4".to_string(),
        ];
        let mut st = ncol_state_tpl
            .replace("%(nblk)d", &NBLK.to_string())
            .replace("%(ntup)d", &NTUP.to_string())
            .replace("%(ninfo)d", &(13 * NBLK).to_string());
        for r in (1..=16).chain(320..=351) {
            st.push_str(&format!(",tf65c>0>{}*{}", 4 * r, NAVAIL));
        }
        for r in (1..=16).chain(112..=127) {
            st.push_str(&format!(",tf6a0>0>{}*{}", 4 * r, NAVAIL));
        }
        st.push_str(",t119c8>0,t119cc>0,t119d0>0");

        let mut out = Vec::with_capacity(8);
        out.push(format!("{},{}", ncol[0], why_specs.join(",")));
        out.extend_from_slice(&ncol[1..5]);
        out.push(st);
        out.push(ncol_fn.to_string());
            out.push(ncol_pref.to_string());
            return Some((out, true));
        }
    }
    let mut out = ncol;
    out.push(ncol_fn.to_string());
    Some((out, false))
}

fn parse_ncol_trace_and_why(
    log: &str,
    func_pat: &str,
    has_export: bool,
    reg_diff: Option<(&str, &str)>,
) -> AnalyzerHint {
    let fn_kind = if has_export { 6 } else { 5 };
    let mut recs: Vec<NcolFnTrack> = Vec::new();
    let mut ctx_map: HashMap<usize, usize> = HashMap::new();
    let mut th: usize = 0;

    let ensure_rec = |recs: &mut Vec<NcolFnTrack>, ctx_map: &mut HashMap<usize, usize>, th_id: usize| -> usize {
        if let Some(&idx) = ctx_map.get(&th_id) {
            idx
        } else {
            let idx = recs.len();
            recs.push(NcolFnTrack::default());
            ctx_map.insert(th_id, idx);
            idx
        }
    };

    let unq = |s: &str| s.trim_matches('"').to_string();

    for ln in log.lines() {
        if let Some(rest_th) = ln.strip_prefix("# thread ") {
            if let Ok(t) = rest_th.trim().parse::<usize>() {
                th = t;
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        let Some((head, rest)) = ln.split_once('|') else {
            continue;
        };
        let Some(kind) = head.split_whitespace().nth(3).and_then(|s| s.parse::<usize>().ok()) else {
            continue;
        };
        let v = trace::split(rest);
        if kind == fn_kind {
            let fn_name = v.first().map(|s| unq(s)).unwrap_or_default();
            let idx = recs.len();
            recs.push(NcolFnTrack {
                func: fn_name,
                ..Default::default()
            });
            ctx_map.insert(th, idx);
            continue;
        }

        let r_idx = ensure_rec(&mut recs, &mut ctx_map, th);
        let rec = &mut recs[r_idx];
        match kind {
            0 => {
                // CAND
                let nm = symtext_ncol(
                    v.first().map(|s| s.as_str()).unwrap_or(""),
                    v.get(1).map(|s| s.as_str()).unwrap_or("0"),
                    v.get(2).map(|s| s.as_str()).unwrap_or("0"),
                );
                let prio = v.get(3).and_then(|s| if s == "?" { None } else { trace::py_hex(s) });
                let first = v.get(4).and_then(|s| trace::py_hex(s));
                let last = v.get(5).and_then(|s| trace::py_hex(s));
                let mut cand = ncolsim::data::Cand {
                    name: nm,
                    prio,
                    first,
                    last,
                    ..Default::default()
                };
                if has_export && v.len() >= 8 && v[6].starts_with('[') {
                    let apps = parse_hex_arr(&v[6]);
                    let rg_raw = parse_hex_arr(&v[7]);
                    cand.apps_json = apps.clone();
                    cand.apps = apps;
                    cand.ranges = rg_raw.chunks_exact(2).map(|w| (w[0], w[1])).collect();
                    if v.len() >= 11 {
                        let g = |idx: usize| v.get(idx).and_then(|s| if s == "?" { None } else { trace::py_hex(s) });
                        if let (Some(p0), Some(p1)) = (g(8), g(9)) {
                            cand.prefwin = Some((p0, p1));
                        }
                        cand.tied = g(10).filter(|&t| t != 0);
                        if let (Some(cptr), Some(arr_base)) = (g(12), g(13)) {
                            if arr_base != 0 {
                                cand.index = Some((cptr - arr_base) / 0x5c);
                            }
                        }
                        cand.sym = g(14);
                    }
                }
                let ci = rec.cands.len();
                rec.cands.push(NcolCandTrack {
                    cand,
                    first_choice: None,
                    final_reg: None,
                });
                rec.cur_cand = Some(ci);
            }
            1 => {
                // FIRST
                if let Some(ci) = rec.cur_cand {
                    if let Some(r) = v.first() {
                        rec.cands[ci].first_choice = Some(unq(r));
                    }
                }
            }
            2 => {
                // STORE
                if let Some(ci) = rec.cur_cand {
                    if let Some(r) = v.first() {
                        let reg = unq(r);
                        let first = v.get(1).and_then(|s| trace::py_hex(s)).unwrap_or(0);
                        let last = v.get(2).and_then(|s| trace::py_hex(s)).unwrap_or(0);
                        rec.cands[ci].cand.regions.push(ncolsim::data::Region { reg, first, last });
                    }
                }
            }
            3 => {
                // GIVEBACK
                if let Some(r) = v.first() {
                    let rn = unq(r);
                    if !rn.is_empty() && rn != "?" && !rec.givebacks.contains(&rn) {
                        rec.givebacks.push(rn);
                    }
                }
            }
            4 => {
                // REWRITE
                let nm = symtext_ncol(
                    v.first().map(|s| s.as_str()).unwrap_or(""),
                    v.get(1).map(|s| s.as_str()).unwrap_or("0"),
                    v.get(2).map(|s| s.as_str()).unwrap_or("0"),
                );
                let regs: Vec<String> = v
                    .iter()
                    .skip(3)
                    .map(|s| unq(s))
                    .filter(|s| !s.is_empty() && s != "?" && s != "noreg")
                    .collect();
                if let Some(c) = rec.cands.iter_mut().rev().find(|c| c.cand.name == nm) {
                    if let Some(first_r) = regs.first() {
                        c.final_reg = Some(first_r.clone());
                    }
                }
            }
            5 if has_export => {
                // STATE
                if v.len() >= 6 {
                    let maxlive = trace::py_hex(&v[0]).unwrap_or(0);
                    let ntup = trace::py_hex(&v[1]).unwrap_or(0);
                    let live = parse_hex_arr(&v[2]);
                    let blk = parse_hex_arr(&v[3]);
                    let info = parse_hex_arr(&v[4]);
                    let speed = trace::py_hex(&v[5]).unwrap_or(0) != 0;
                    const AVAIL_COUNT: usize = 16 + 32;
                    const PREFWIN_COUNT: usize = 16 + 16;
                    let mut avail_map = None;
                    let mut prefwin_map = None;
                    let mut anti = Vec::new();
                    if v.len() >= 6 + AVAIL_COUNT {
                        let mut av = Vec::with_capacity(AVAIL_COUNT);
                        let avail_regs: Vec<i64> = (1..=16).chain(320..=351).collect();
                        for (&r, tok) in avail_regs.iter().zip(&v[6..6 + AVAIL_COUNT]) {
                            let pairs = if tok.starts_with('[') {
                                parse_hex_arr(tok).chunks_exact(2).map(|w| (w[0], w[1])).collect()
                            } else {
                                Vec::new()
                            };
                            av.push((r, pairs));
                        }
                        avail_map = Some(av);

                        let np = 6 + AVAIL_COUNT;
                        if v.len() >= np + PREFWIN_COUNT {
                            let mut pw = Vec::with_capacity(PREFWIN_COUNT);
                            let pref_regs: Vec<i64> = (1..=16).chain(112..=127).collect();
                            for (&r, tok) in pref_regs.iter().zip(&v[np..np + PREFWIN_COUNT]) {
                                let pairs = if tok.starts_with('[') {
                                    parse_hex_arr(tok).chunks_exact(2).map(|w| (w[0], w[1])).collect()
                                } else {
                                    Vec::new()
                                };
                                pw.push((r, pairs));
                            }
                            if !pw.is_empty() {
                                prefwin_map = Some(pw);
                            }
                            let na = np + PREFWIN_COUNT;
                            if v.len() >= na + 3 {
                                anti = v[na..na + 3]
                                    .iter()
                                    .map(|s| if s == "?" { 0 } else { trace::py_hex(s).unwrap_or(0) })
                                    .collect();
                            }
                        }
                    }
                    rec.state = Some(ncolsim::data::State {
                        maxlive,
                        ntup,
                        live,
                        blk,
                        info,
                        speed,
                        avail: avail_map,
                        prefwin: prefwin_map,
                        prefwin_hidden: None,
                        anti,
                    });
                }
            }
            7 if has_export => {
                // PREF
                if let Some(ci) = rec.cur_cand {
                    let c = &mut rec.cands[ci].cand;
                    if c.prefs0.is_empty() {
                        if let Some(tok) = v.first().filter(|s| s.starts_with('[')) {
                            let arr = parse_hex_arr(tok);
                            c.prefs0 = arr.chunks_exact(2).map(|w| w[0]).collect();
                        }
                        if let Some(ar) = v.get(1).and_then(|s| if s == "?" { None } else { trace::py_hex(s) }) {
                            c.anti_r0 = ar;
                        }
                        if let Some(utok) = v.get(2).filter(|s| s.starts_with('[')) {
                            let u = parse_hex_arr(utok);
                            if !u.is_empty() {
                                c.useable0 = Some(u);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let target_rec = recs
        .iter()
        .find(|r| {
            !r.cands.is_empty() && (func_pat.is_empty() || c2core::func_match(func_pat, &r.func))
        })
        .or_else(|| recs.iter().find(|r| !r.cands.is_empty()));

    let Some(target) = target_rec else {
        return AnalyzerHint {
            tool: "ncolsim".to_string(),
            status: "ok".to_string(),
            summary: "0 candidates allocated (target function not seen in NColor trace)".to_string(),
            details: Vec::new(),
            suggested_lines: Vec::new(),
        };
    };

    let cands_total = target.cands.len();
    let mut split_cands = Vec::new();
    let mut missed_first = Vec::new();
    for c in &target.cands {
        if c.cand.regions.len() > 1 {
            let regs: Vec<&str> = c.cand.regions.iter().map(|r| r.reg.as_str()).collect();
            split_cands.push(format!("split {}: [{}]", c.cand.name, regs.join(", ")));
        }
        if let Some(ref fc) = c.first_choice {
            let got = c
                .final_reg
                .as_deref()
                .or_else(|| c.cand.regions.first().map(|r| r.reg.as_str()));
            if let Some(g) = got {
                if g != fc && !g.starts_with("spill") {
                    missed_first.push(format!("{} wanted {} -> got {}", c.cand.name, fc, g));
                }
            } else if c.cand.regions.is_empty() {
                missed_first.push(format!("{} wanted {} -> spilled/none", c.cand.name, fc));
            }
        }
    }

    let mut why_details = Vec::new();
    let mut why_summary_tag = String::new();
    if has_export {
        if let (Some((mine_reg, orig_reg)), Some(ref st)) = (reg_diff, &target.state) {
            if st.avail.is_some() {
                let mut sim_cands: Vec<ncolsim::data::Cand> =
                    target.cands.iter().map(|c| c.cand.clone()).collect();
                ncolsim::model::uniq_names(&mut sim_cands);
                let sim_rec = ncolsim::data::Rec {
                    func: target.func.clone(),
                    cands: Some(sim_cands.clone()),
                    state: Some(st.clone()),
                    il: None,
                    il_pre: None,
                    regsets: Vec::new(),
                    no_adjust: false,
                    tmap: OnceCell::new(),
                    blkof: OnceCell::new(),
                    bc: OnceCell::new(),
                    folds: OnceCell::new(),
                    cand_syms: OnceCell::new(),
                    regorder: OnceCell::new(),
                };

                let mut matched_indices: Vec<usize> = target
                    .cands
                    .iter()
                    .enumerate()
                    .filter(|(_, ct)| {
                        let reg_hit = ct.cand.regions.iter().any(|r| {
                            ncolsim::model::alias(&r.reg).unwrap_or(r.reg.as_str()) == mine_reg
                        });
                        let fin_hit = ct.final_reg.as_deref().map_or(false, |fr| {
                            ncolsim::model::alias(fr).unwrap_or(fr) == mine_reg
                        });
                        reg_hit || fin_hit
                    })
                    .map(|(idx, _)| idx)
                    .collect();
                matched_indices.sort_by_key(|&idx| {
                    let c = &sim_cands[idx];
                    (!ncolsim::why::named(&c.name), c.regions.len() != 1, idx)
                });

                for idx in matched_indices.into_iter().take(3) {
                    let cand_name = &sim_cands[idx].name;
                    if let Ok(rep) = ncolsim::why::why_and_need_inproc(
                        &sim_rec,
                        cand_name,
                        Some(orig_reg),
                        &[],
                        3,
                        true,
                        5,
                    ) {
                        let rejected = rep
                            .explain_lines
                            .iter()
                            .any(|l| l.contains("not processed by the model"));
                        if rejected {
                            continue;
                        }
                        why_summary_tag = format!(
                            "; {} ({} -> want {})",
                            ncolsim::why::short(cand_name),
                            mine_reg,
                            orig_reg
                        );
                        if let Some(head) = rep.explain_lines.first() {
                            why_details.push(head.clone());
                        }
                        for l in rep.explain_lines.iter().skip(1) {
                            let t = l.trim();
                            if t.starts_with(orig_reg) || t.starts_with("lever:") {
                                why_details.push(t.to_string());
                            }
                        }
                        for ans in rep.answers.into_iter().take(3) {
                            why_details.push(ans);
                        }
                        break;
                    }
                }
            }
        }
    }

    let mut details = Vec::new();
    details.extend(why_details);
    if details.len() < 6 {
        details.extend(split_cands.into_iter().take(2));
    }
    if details.len() < 6 {
        details.extend(missed_first.into_iter().take(3));
    }
    if details.len() < 6 && !target.givebacks.is_empty() {
        details.push(format!("callee-saved givebacks: {}", target.givebacks.join(", ")));
    }
    AnalyzerHint {
        tool: "ncolsim".to_string(),
        status: "ok".to_string(),
        summary: format!(
            "{} candidates allocated; {} notes (givebacks={}){}",
            cands_total,
            details.len(),
            target.givebacks.len(),
            why_summary_tag
        ),
        details: cap_details(details),
        suggested_lines: Vec::new(),
    }
}

fn reg_swap_from_full_lines(lines: &[String], offset: Option<&str>) -> Option<(String, String)> {
    static OFF_LINE_RE: OnceLock<Regex> = OnceLock::new();
    let off_re = OFF_LINE_RE.get_or_init(|| {
        Regex::new(r"^\s*[!+-]?\s*(\+0x[0-9a-fA-F]+)\s+(.*)$").unwrap()
    });
    let norm_off = offset.map(|s| {
        let low = s.trim().to_ascii_lowercase();
        let hex = low.strip_prefix("+0x").or_else(|| low.strip_prefix("0x")).unwrap_or(&low);
        format!("+0x{:04x}", u64::from_str_radix(hex, 16).unwrap_or(0))
    });
    for ln in lines {
        let Some(caps) = off_re.captures(ln) else { continue };
        let row_off = caps[1].to_ascii_lowercase();
        if let Some(ref want) = norm_off {
            // Compare numeric offset value so +0x2ff matches +0x02ff
            let r_hex = row_off.strip_prefix("+0x").unwrap_or(&row_off);
            let w_hex = want.strip_prefix("+0x").unwrap_or(want);
            if u64::from_str_radix(r_hex, 16).ok() != u64::from_str_radix(w_hex, 16).ok() {
                continue;
            }
        } else if !ln.trim_start().starts_with('!') {
            continue;
        }
        let body = &caps[2];
        let Some((left, right)) = body.split_once('|') else { continue };
        let l = left.trim();
        let r = right.trim();
        if l.is_empty() || r.is_empty() {
            continue;
        }
        if let Some(pair) = first_reg_diff(&[l.to_string()], &[r.to_string()]) {
            return Some(pair);
        }
    }
    None
}

pub fn run_regwhy_cmd(args: &[String]) -> i32 {
    let mut src: Option<String> = None;
    let mut func: Option<String> = None;
    let mut full_path: Option<String> = None;
    let mut offset: Option<String> = None;
    let mut swap: Option<String> = None;
    let mut flags = "/O2,/GS-".to_string();
    let mut c2_build = "17.00".to_string();
    let mut trim = false;
    let mut json_out = false;
    let mut light = true;
    let mut no_cache = false;
    let mut extra_inc: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--func" => {
                i += 1;
                if i < args.len() {
                    func = Some(args[i].clone());
                }
            }
            "--full" => {
                i += 1;
                if i < args.len() {
                    full_path = Some(args[i].clone());
                }
            }
            "--offset" => {
                i += 1;
                if i < args.len() {
                    offset = Some(args[i].clone());
                }
            }
            "--swap" => {
                i += 1;
                if i < args.len() {
                    swap = Some(args[i].clone());
                }
            }
            "--flags" => {
                i += 1;
                if i < args.len() {
                    flags = args[i].clone();
                }
            }
            "--c2" => {
                i += 1;
                if i < args.len() {
                    c2_build = args[i].clone();
                }
            }
            "--include" | "-I" => {
                i += 1;
                if i < args.len() {
                    extra_inc.push(format!("/I{}", args[i]));
                }
            }
            "--trim" => trim = true,
            "--json" => json_out = true,
            "--light" => light = true,
            "--deep" => light = false,
            "--no-cache" => no_cache = true,
            s if !s.starts_with('-') && src.is_none() => src = Some(s.to_string()),
            other => {
                eprintln!("f4pred regwhy: unknown option {}", other);
                return 2;
            }
        }
        i += 1;
    }

    let Some(src_path) = src else {
        eprintln!("usage: f4pred regwhy SRC.cpp --func F (--full DIFF.full [--offset +0x02ff] | --swap MINE:ORIG) [--flags /O2,/GS-] [--c2 17.00] [--include DIR] [--trim] [--json]");
        return 2;
    };
    let func_name = func.unwrap_or_default();
    let mut reg_pair: Option<(String, String)> = if let Some(ref sw) = swap {
        let Some((m, o)) = sw.split_once(':') else {
            eprintln!("f4pred regwhy: --swap expects MINE:ORIG");
            return 2;
        };
        Some((m.trim().to_string(), o.trim().to_string()))
    } else {
        None
    };
    if reg_pair.is_none() {
        if let Some(ref fp) = full_path {
            let Ok(txt) = std::fs::read_to_string(fp) else {
                eprintln!("f4pred regwhy: failed to read {}", fp);
                return 2;
            };
            let lines: Vec<String> = txt.lines().map(|s| s.to_string()).collect();
            reg_pair = reg_swap_from_full_lines(&lines, offset.as_deref());
            if reg_pair.is_none() {
                eprintln!("f4pred regwhy: no register swap found in {} (offset {:?})", fp, offset);
            }
        }
    }

    let build = match c2core::Build::try_select(Some(&c2_build)) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("f4pred regwhy: {}", e);
            return 2;
        }
    };
    let Some((hooks, has_export)) = build_ncol_export_hooks(&build, light) else {
        eprintln!("f4pred regwhy: c2 build {} has no ncol hooks", c2_build);
        return 2;
    };

    let src_abs = std::path::PathBuf::from(&src_path);
    let src_abs = std::fs::canonicalize(&src_abs).unwrap_or(src_abs);
    let mut cl_args = vec!["/TP".to_string()];
    for f in flags.split(',').filter(|s| !s.is_empty()) {
        cl_args.push(f.to_string());
    }
    cl_args.extend(["/Gy".to_string(), "/W3".to_string(), "/Zc:wchar_t".to_string(), "/Zc:forScope".to_string()]);
    if let Some(p) = src_abs.parent() {
        cl_args.push(format!("/I{}", p.display()));
    }
    cl_args.extend(extra_inc);
    for start in [src_abs.parent(), std::env::current_dir().ok().as_deref()]
        .into_iter()
        .flatten()
    {
        if let Some(f4inc) = start
            .ancestors()
            .map(|a| a.join("f4check").join("include"))
            .find(|p| p.is_dir())
        {
            cl_args.push(format!("/I{}", f4inc.display()));
            break;
        }
    }

    let func_filter = func_name.chars().take(60).collect::<String>();
    let ncol_cache_path = format!("{}.ncol.txt", src_abs.with_extension("").display());
    let cache_key = format!(
        "v1|build={}|flags={}|func={}|trim={}|light={}",
        c2_build, flags, func_filter, trim, light
    );
    let src_mtime = std::fs::metadata(&src_abs).and_then(|m| m.modified()).ok();
    let cached_log: Option<String> = if !no_cache {
        let ok_fresh = std::fs::metadata(&ncol_cache_path).ok().map_or(false, |meta| {
            meta.len() > 200
                && match (meta.modified().ok(), src_mtime) {
                    (Some(pm), Some(sm)) => pm >= sm,
                    _ => false,
                }
        });
        if ok_fresh {
            std::fs::read_to_string(&ncol_cache_path).ok().and_then(|txt| {
                let first_line = txt.lines().next().unwrap_or("");
                if first_line == format!("# ncol_cache {}", cache_key) {
                    Some(txt)
                } else {
                    None
                }
            })
        } else {
            None
        }
    } else {
        None
    };

    let log_res: Result<String, String> = if let Some(log_text) = cached_log {
        Ok(log_text)
    } else {
        let mut trace_src_path = src_abs.clone();
        let nc_dir = std::env::temp_dir().join(format!("f4pred_regwhy_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&nc_dir);
        if trim && !func_name.is_empty() {
            if let Ok(raw) = std::fs::read_to_string(&src_abs) {
                if let Some((lo, hi)) = crate::trim::find_func_span(&raw, &func_name) {
                    if let Some((plan, _, _)) = crate::trim::build_trim_plan(&raw, lo, hi, Some(&src_abs)) {
                        let trimmed = plan.make(&raw);
                        let tpath = nc_dir.join("trimmed.cpp");
                        if std::fs::write(&tpath, trimmed.as_bytes()).is_ok() {
                            trace_src_path = tpath;
                        }
                    }
                }
            }
        }
        let res = trace::runner::run_trace_inproc(
            &c2_build,
            &trace_src_path,
            &nc_dir,
            Some(func_filter.as_str()),
            &hooks,
            &cl_args,
            false,
            None,
            false,
        );
        let _ = std::fs::remove_dir_all(&nc_dir);
        match res {
            Ok(out) => {
                if !no_cache {
                    let cached = format!("# ncol_cache {}\n{}", cache_key, out.log_text);
                    let _ = std::fs::write(&ncol_cache_path, cached.as_bytes());
                }
                Ok(out.log_text)
            }
            Err(e) => Err(e),
        }
    };
    match log_res {
        Err(e) => {
            eprintln!("f4pred regwhy: trace failed: {}", e);
            1
        }
        Ok(log_text) => {
            let rp = reg_pair.as_ref().map(|(m, o)| (m.as_str(), o.as_str()));
            let hint = parse_ncol_trace_and_why(&log_text, &func_name, has_export, rp);
            if json_out {
                println!("{}", serde_json::to_string_pretty(&hint).unwrap_or_default());
            } else {
                println!("regwhy [{}]: {}", hint.status, hint.summary);
                for d in &hint.details {
                    println!("  {}", d);
                }
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_swap_from_full_matches_offset_and_first_diff() {
        let lines = vec![
            "  +0x02f8  movaps xmmword ptr [rbp + 0x200], xmm0 | movaps xmmword ptr [rbp + 0x200], xmm0".to_string(),
            "! +0x02ff  movdqa xmm14, xmm12                    | movdqa xmm13, xmm12".to_string(),
        ];
        assert_eq!(
            reg_swap_from_full_lines(&lines, Some("+0x2ff")),
            Some(("xmm13".to_string(), "xmm14".to_string()))
        );
        assert_eq!(
            reg_swap_from_full_lines(&lines, None),
            Some(("xmm13".to_string(), "xmm14".to_string()))
        );
    }
}
