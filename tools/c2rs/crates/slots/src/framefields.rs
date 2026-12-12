//! Rust port of `tools/c2slots.py` x64 (`orig_slots64`, `align_ins`, `_our_fields`, `orig_map`,
//! `print_orig_info`, `side_by_side`, `offline orig`) and `tools/framefields.py`.

use crate::model::{base_run, int, opt, truthy, Err, Res, Snap};
use crate::search;
use c2core::listing::{canon_listing, cs_text, listing_instrs, opcodes, Instrs, Opcode};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

pub const ALIGNED: i64 = -(1 << 20);

fn frameop64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\[(r[a-z0-9]+)(?:\s*\+\s*r[a-z0-9]+(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]")
            .unwrap()
    })
}

fn opsym_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)").unwrap())
}

fn lstop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)([_$A-Za-z0-9?@]+)\[(rsp|rbp|r1[0-5]|esp|ebp)\b([^\]]*)\]").unwrap())
}

fn reg64_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])|r(?:[89]|1[0-5])[dwb]|e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p|[sb]pl|[xy]mm\d+|st\(\d\))$").unwrap()
    })
}

fn r64_base_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5]))$").unwrap())
}

fn parse_num(t: &str) -> Result<i64, String> {
    let s = t.trim().to_ascii_lowercase();
    let neg = s.starts_with('-');
    let body = s.trim_start_matches(['+', '-']).trim();
    let v = if let Some(h) = body.strip_prefix("0x") {
        i64::from_str_radix(h, 16).map_err(|e| e.to_string())?
    } else if let Some(h) = body.strip_suffix('h') {
        i64::from_str_radix(h, 16).map_err(|e| e.to_string())?
    } else {
        body.parse::<i64>().map_err(|e| e.to_string())?
    };
    Ok(if neg { -v } else { v })
}

fn in_sub_reg(r: &str, name: &str) -> bool {
    match r {
        "rax" => matches!(name, "rax" | "eax" | "ax" | "al" | "ah"),
        "rbx" => matches!(name, "rbx" | "ebx" | "bx" | "bl" | "bh"),
        "rcx" => matches!(name, "rcx" | "ecx" | "cx" | "cl" | "ch"),
        "rdx" => matches!(name, "rdx" | "edx" | "dx" | "dl" | "dh"),
        "rsi" => matches!(name, "rsi" | "esi" | "si" | "sil"),
        "rdi" => matches!(name, "rdi" | "edi" | "di" | "dil"),
        "rbp" => matches!(name, "rbp" | "ebp" | "bp" | "bpl"),
        "rsp" => matches!(name, "rsp" | "esp" | "sp" | "spl"),
        _ if r.starts_with('r') && r[1..].chars().all(|c| c.is_ascii_digit()) => {
            if let Some(rest) = name.strip_prefix(r) {
                matches!(rest, "" | "d" | "w" | "b")
            } else {
                false
            }
        }
        _ => name == r,
    }
}

fn writes_reg(mn: &str, ops: &str, r: &str) -> bool {
    if mn == "pop" {
        return in_sub_reg(r, ops.trim());
    }
    if matches!(
        mn,
        "cmp" | "test" | "push" | "call" | "bt" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
    ) || mn.starts_with('j')
    {
        return false;
    }
    let dst = ops.split(',').next().unwrap_or("").trim();
    if (mn == "xchg" || mn == "xadd") && ops.contains(',') {
        let rhs = ops.split(',').nth(1).unwrap_or("").trim();
        return in_sub_reg(r, dst) || in_sub_reg(r, rhs);
    }
    in_sub_reg(r, dst)
}

#[derive(Clone, Debug)]
pub struct OrigInfo64 {
    pub reached: usize,
    pub total: usize,
    pub conflicts: usize,
    pub frame: Option<i64>,
    pub pushed: Option<i64>,
    pub fregs: Vec<String>,
    pub body: i64,
    pub states: HashMap<usize, (i64, Vec<(String, Option<i64>)>)>,
    pub pairs: usize,
    pub ours: usize,
    pub orig: usize,
    pub shift: i64,
    pub pshift: i64,
    pub absolute: Option<i64>,
    /// c2slots.orig_map's `region` (x64 argarea frames only): 1 a home / stack argument, else a packed local (agent N: c2force64)
    pub region: HashMap<i64, i64>,
}

pub fn orig_slots64(ins: &[(i64, String, String)]) -> (Vec<(usize, Vec<i64>)>, OrigInfo64) {
    static EAX_IMM_RE: OnceLock<Regex> = OnceLock::new();
    let eax_imm_re = EAX_IMM_RE.get_or_init(|| Regex::new(r"^eax, (0x[0-9a-f]+|\d+)$").unwrap());

    if ins.is_empty() {
        return (
            Vec::new(),
            OrigInfo64 {
                reached: 0,
                total: 0,
                conflicts: 0,
                frame: None,
                pushed: None,
                fregs: Vec::new(),
                body: 0,
                states: HashMap::new(),
                pairs: 0,
                ours: 0,
                orig: 0,
                shift: 0,
                pshift: 0,
                absolute: None,
                region: HashMap::new(),
            },
        );
    }

    let mut by: HashMap<i64, usize> = HashMap::new();
    for (k, (a, _, _)) in ins.iter().enumerate() {
        by.insert(*a, k);
    }
    let mut nxt: HashMap<i64, i64> = HashMap::new();
    for k in 0..ins.len().saturating_sub(1) {
        nxt.insert(ins[k].0, ins[k + 1].0);
    }

    let mut depth: HashMap<i64, (i64, Vec<(String, Option<i64>)>)> = HashMap::new();
    let mut depth_order: Vec<(i64, Vec<(String, Option<i64>)>)> = Vec::new();
    let mut work: Vec<(i64, i64, Vec<(String, Option<i64>)>)> = vec![(ins[0].0, 0, Vec::new())];
    let mut conflicts = 0usize;
    let mut pushed: Option<i64> = None;
    let mut frame_f: Option<i64> = None;
    let mut fregs: BTreeSet<String> = BTreeSet::new();
    let mut seeded = false;

    while !work.is_empty() || !seeded {
        if work.is_empty() {
            seeded = true;
            if depth.is_empty() {
                break;
            }
            let mut counts: Vec<(&(i64, Vec<(String, Option<i64>)>), usize)> = Vec::new();
            for st in &depth_order {
                if let Some(entry) = counts.iter_mut().find(|x| x.0 == st) {
                    entry.1 += 1;
                } else {
                    counts.push((st, 1));
                }
            }
            let best_st = counts.into_iter().max_by_key(|x| x.1).unwrap().0.clone();
            let mut add: Vec<(i64, i64, Vec<(String, Option<i64>)>)> = ins
                .iter()
                .filter(|(a, _, _)| !depth.contains_key(a))
                .map(|(a, _, _)| (*a, best_st.0, best_st.1.clone()))
                .collect();
            add.reverse();
            work = add;
            if work.is_empty() {
                break;
            }
        }

        let (mut a, mut d, fp_vec) = work.pop().unwrap();
        if seeded && depth.contains_key(&a) {
            continue;
        }
        let mut fp: BTreeMap<String, Option<i64>> = fp_vec.into_iter().collect();
        let mut eax: Option<i64> = None;

        while let Some(&k) = by.get(&a) {
            if let Some(prev) = depth.get(&a) {
                if prev.0 != d {
                    conflicts += 1;
                }
                break;
            }
            let fp_snap: Vec<(String, Option<i64>)> = fp.iter().map(|(rk, rv)| (rk.clone(), *rv)).collect();
            depth.insert(a, (d, fp_snap.clone()));
            depth_order.push((d, fp_snap));

            let (_, ref mn, ref ops) = ins[k];
            let o: Vec<&str> = ops.split(',').map(|x| x.trim()).collect();
            if mn == "push" {
                d += 8;
                if frame_f.is_none() {
                    pushed = Some(pushed.unwrap_or(0) + 8);
                }
            } else if mn == "pop" {
                d -= 8;
            } else if (mn == "sub" || mn == "add") && o.len() == 2 && o[0] == "rsp" {
                let n_opt = if o[1] == "rax" && eax.is_some() {
                    eax
                } else {
                    parse_num(o[1]).ok()
                };
                if let Some(n) = n_opt {
                    d += if mn == "sub" { n } else { -n };
                    if mn == "sub" && frame_f.is_none() {
                        frame_f = Some(n);
                        if pushed.is_none() {
                            pushed = Some(0);
                        }
                    }
                }
            } else if (mn == "mov" || mn == "lea") && o.len() == 2 && o[0] == "rsp" {
                let (src, disp) = if mn == "lea" {
                    if let Some(c) = frameop64_re().captures(o[1]).filter(|c| c.get(0).unwrap().as_str() == o[1]) {
                        let s = c.get(1).unwrap().as_str();
                        let dv = match (c.get(2), c.get(3)) {
                            (Some(sg), Some(nv)) => {
                                let v = parse_num(nv.as_str()).unwrap_or(0);
                                if sg.as_str() == "+" { v } else { -v }
                            }
                            _ => 0,
                        };
                        (s, dv)
                    } else {
                        ("", 0)
                    }
                } else {
                    (o[1], 0)
                };
                if let Some(Some(fval)) = fp.get(src) {
                    d = *fval - disp;
                }
            }

            if mn == "mov" && eax_imm_re.is_match(ops) {
                if let Some(rhs) = ops.split(',').nth(1) {
                    eax = parse_num(rhs.trim()).ok();
                }
            }

            let cur_regs: Vec<String> = fp.keys().cloned().collect();
            for r in cur_regs {
                if mn == "and" && o[0] == r {
                    fp.insert(r, None);
                } else if writes_reg(mn, ops, &r)
                    && !(matches!(mn.as_str(), "mov" | "lea")
                        && o[0] == r
                        && o.get(1).map_or(false, |s| s.starts_with("rsp") || s.starts_with("[rsp")))
                {
                    fp.remove(&r);
                }
            }

            if o.len() == 2 && r64_base_re().is_match(o[0]) && o[0] != "rsp" {
                if mn == "mov" && o[1] == "rsp" {
                    fp.insert(o[0].to_string(), Some(d));
                    fregs.insert(o[0].to_string());
                } else if mn == "lea" && o[1].starts_with("[rsp") {
                    if let Some(c) = frameop64_re().captures(o[1]).filter(|c| c.get(0).unwrap().as_str() == o[1]) {
                        let plus_minus = o[1].matches('+').count() + o[1].matches('-').count();
                        if !o[1].contains('*') && plus_minus <= 1 {
                            let disp = match (c.get(2), c.get(3)) {
                                (Some(sg), Some(nv)) => {
                                    let v = parse_num(nv.as_str()).unwrap_or(0);
                                    if sg.as_str() == "+" { v } else { -v }
                                }
                                _ => 0,
                            };
                            fp.insert(o[0].to_string(), Some(d - disp));
                            if o[0] == "rbp" || o[0] == "r13" {
                                fregs.insert(o[0].to_string());
                            }
                        }
                    }
                }
            }

            if mn == "ret" {
                break;
            }
            if mn.starts_with('j') && ops.starts_with("0x") && ops[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(tgt) = i64::from_str_radix(&ops[2..], 16) {
                    let snap: Vec<(String, Option<i64>)> = fp.iter().map(|(rk, rv)| (rk.clone(), *rv)).collect();
                    work.push((tgt, d, snap));
                }
                if mn == "jmp" {
                    break;
                }
            } else if mn == "jmp" {
                break;
            }
            match nxt.get(&a) {
                Some(&na) => a = na,
                None => break,
            }
        }
    }

    let mut out = Vec::new();
    for (k, (a, mn, ops)) in ins.iter().enumerate() {
        let Some((d, fp_vec)) = depth.get(a) else { continue };
        if mn == "nop" || mn.starts_with("prefetch") {
            continue;
        }
        let fp_map: HashMap<&str, Option<i64>> = fp_vec.iter().map(|(rk, rv)| (rk.as_str(), *rv)).collect();
        let mut keys = Vec::new();
        for c in frameop64_re().find_iter_bytes_workaround(ops) {
            let r = c.1;
            let disp = c.2;
            if r == "rsp" {
                keys.push(disp - *d);
            } else if let Some(&fpv) = fp_map.get(r) {
                keys.push(match fpv {
                    Some(v) => disp - v,
                    None => ALIGNED + disp,
                });
            }
        }
        if !keys.is_empty() {
            out.push((k, keys));
        }
    }

    let body = depth.values().map(|v| v.0).max().unwrap_or(0);
    let states: HashMap<usize, (i64, Vec<(String, Option<i64>)>)> = ins
        .iter()
        .enumerate()
        .filter_map(|(k, (a, _, _))| depth.get(a).map(|st| (k, st.clone())))
        .collect();

    (
        out,
        OrigInfo64 {
            reached: depth.len(),
            total: ins.len(),
            conflicts,
            frame: frame_f,
            pushed,
            fregs: fregs.into_iter().collect(),
            body,
            states,
            pairs: 0,
            ours: 0,
            orig: ins.len(),
            shift: 0,
            pshift: 0,
            absolute: None,
                region: HashMap::new(),
        },
    )
}

trait FrameOpIter<'t> {
    fn find_iter_bytes_workaround(&'t self, ops: &'t str) -> Vec<(&'t str, &'t str, i64)>;
}

impl<'t> FrameOpIter<'t> for Regex {
    fn find_iter_bytes_workaround(&'t self, ops: &'t str) -> Vec<(&'t str, &'t str, i64)> {
        self.captures_iter(ops)
            .map(|c| {
                let full = c.get(0).unwrap().as_str();
                let r = c.get(1).unwrap().as_str();
                let disp = match (c.get(2), c.get(3)) {
                    (Some(sg), Some(nv)) => {
                        let v = parse_num(nv.as_str()).unwrap_or(0);
                        if sg.as_str() == "+" { v } else { -v }
                    }
                    _ => 0,
                };
                (full, r, disp)
            })
            .collect()
    }
}

pub fn shape64(ins: &(String, String)) -> String {
    static PTR_RE: OnceLock<Regex> = OnceLock::new();
    static MEM_RE: OnceLock<Regex> = OnceLock::new();
    let ptr_re = PTR_RE.get_or_init(|| {
        Regex::new(r"\b(?:xmmword|ymmword|mmword|tbyte|dword|qword|word|byte|short)\s+ptr\b|\bshort\b|\boffset\b").unwrap()
    });
    let mem_re = MEM_RE.get_or_init(|| Regex::new(r"[^,]*\[[^\]]*\][^,]*").unwrap());

    let low = ins.1.to_ascii_lowercase();
    let o1 = ptr_re.replace_all(&low, "");
    let o2 = mem_re.replace_all(&o1, "M");
    let rre = reg64_re();
    let parts: Vec<&str> = o2
        .split(',')
        .map(|raw| {
            let o = raw.trim();
            if o == "M" {
                "M"
            } else if rre.is_match(o) {
                "R"
            } else if !o.is_empty() {
                "I"
            } else {
                ""
            }
        })
        .collect();
    format!("{} {}", ins.0.to_ascii_lowercase(), parts.join(","))
}

pub fn align_ins_x64(ours: &[(String, String)], orig: &[(String, String)]) -> Vec<(usize, usize)> {
    let a: Vec<String> = ours.iter().map(shape64).collect();
    let b: Vec<String> = orig.iter().map(shape64).collect();
    let mut pairs = Vec::new();
    for op in opcodes(&a, &b) {
        match op {
            Opcode::Equal(i1, i2, j1, _j2) => {
                for off in 0..(i2 - i1) {
                    pairs.push((i1 + off, j1 + off));
                }
            }
            Opcode::Replace(i1, i2, j1, j2) if i2 - i1 == j2 - j1 => {
                for off in 0..(i2 - i1) {
                    if a[i1 + off] == b[j1 + off] {
                        pairs.push((i1 + off, j1 + off));
                    }
                }
            }
            _ => {}
        }
    }
    pairs
}

fn regmap_norm(ins: &(String, String)) -> (String, String) {
    static X87_TWO: OnceLock<Regex> = OnceLock::new();
    let x87_two = X87_TWO.get_or_init(|| Regex::new(r"^\s*(st\(\d\))\s*,\s*(st\(\d\))\s*$").unwrap());
    let mn = ins.0.to_ascii_lowercase();
    let mut ops = ins.1.to_ascii_lowercase();
    if mn.starts_with('f') {
        if let Some(c) = x87_two.captures(&ops) {
            let a = &c[1];
            let b = &c[2];
            ops = if a == "st(0)" { b.to_string() } else { a.to_string() };
        }
    }
    (mn, ops)
}

fn our_fields(s: &Snap, lst: &Instrs, ours: &[(String, String)]) -> HashMap<(usize, usize), i64> {
    static IDX_RE: OnceLock<Regex> = OnceLock::new();
    static DISP_RE: OnceLock<Regex> = OnceLock::new();
    let idx_re = IDX_RE.get_or_init(|| Regex::new(r"\b\w+\s*\*\s*\d+").unwrap());
    let disp_re = DISP_RE.get_or_init(|| Regex::new(r"([+-])\s*(0x[0-9a-fA-F]+|\d+)\b").unwrap());

    let (Some(dec), Some(addrs)) = (lst.decoded.as_ref(), lst.addrs.as_ref()) else {
        return HashMap::new();
    };
    let mine: Vec<(i64, String, String)> = addrs
        .iter()
        .zip(cs_text(lst, true))
        .map(|(&a, (mn, ops))| (a, mn, ops))
        .collect();
    let _ = dec;
    let (slots, info) = orig_slots64(&mine);
    let okeys: HashMap<usize, Vec<i64>> = slots.into_iter().collect();

    let fr_val = s.func.get("frame");
    let lrsp = fr_val.and_then(|v| v.get("lrsp")).map_or(true, |v| v.as_bool().unwrap_or(true));
    let prsp = fr_val.and_then(|v| v.get("prsp")).map_or(true, |v| v.as_bool().unwrap_or(true));

    let mut out = HashMap::new();
    for (i, (_mn, ops)) in ours.iter().enumerate() {
        let ms: Vec<_> = lstop_re().captures_iter(ops).collect();
        let Some(ks) = okeys.get(&i) else { continue };
        let Some((d, fp_vec)) = info.states.get(&i) else { continue };
        if ms.is_empty() || ms.len() != ks.len() {
            continue;
        }
        let fp_map: HashMap<&str, Option<i64>> = fp_vec.iter().map(|(r, v)| (r.as_str(), *v)).collect();
        for (q, (m, &k)) in ms.iter().zip(ks.iter()).enumerate() {
            let reg = m[2].to_ascii_lowercase();
            let rest = idx_re.replace_all(&m[3], "");
            let mut sum_x = 0i64;
            for c in disp_re.captures_iter(&rest) {
                let start = c.get(0).unwrap().end();
                if rest[start..].trim_start().starts_with('*') {
                    continue;
                }
                if let Ok(v) = parse_num(&c[2]) {
                    sum_x += if &c[1] == "-" { -v } else { v };
                }
            }
            let mut x0 = 0i64;
            let use_rsp_rule = if k > 0 { prsp } else { lrsp };
            if reg != "rsp" && use_rsp_rule {
                if let Some(Some(fpv)) = fp_map.get(reg.as_str()).copied() {
                    x0 = fpv - *d;
                }
            }
            out.insert((i, q), sum_x - x0);
        }
    }
    out
}

pub fn frame_deltas(fr: &Map<String, Value>) -> (i64, i64) {
    let lrsp = fr.get("lrsp").map_or(true, |v| v.as_bool().unwrap_or(true));
    let prsp = fr.get("prsp").map_or(true, |v| v.as_bool().unwrap_or(true));
    let f_val = int(fr.get("F")).unwrap_or(0);
    let a_val = int(fr.get("A")).unwrap_or(0);
    let b_val = int(fr.get("B")).unwrap_or(0);
    let pushed = int(fr.get("pushed")).unwrap_or(0);
    let fend = int(fr.get("Fend"));
    let gone = if fend == Some(0) && f_val != 0 { f_val } else { 0 };
    (
        if lrsp && b_val == a_val { a_val } else { a_val - b_val },
        f_val + pushed - (if prsp { 0 } else { b_val }) - gone,
    )
}

fn region_of(k: i64) -> i64 {
    if k < ALIGNED / 2 {
        2
    } else if k > 0 {
        1
    } else {
        0
    }
}

pub fn read_orig(orig_path: &Path) -> Result<Vec<(i64, String, String)>, String> {
    static HDR_RE: OnceLock<Regex> = OnceLock::new();
    static BYTES_RE: OnceLock<Regex> = OnceLock::new();
    static ALPHA_RE: OnceLock<Regex> = OnceLock::new();
    let hdr_re = HDR_RE.get_or_init(|| Regex::new(r"^(?:0x)?[0-9a-fA-F]+$").unwrap());
    let bytes_re = BYTES_RE.get_or_init(|| Regex::new(r"^[0-9a-f]{2,}$").unwrap());
    let alpha_re = ALPHA_RE.get_or_init(|| Regex::new(r"^[a-z]+$").unwrap());

    let raw_bytes = std::fs::read(orig_path).map_err(|e| format!("{}: {}", orig_path.display(), e))?;
    let text = String::from_utf8_lossy(&raw_bytes);
    let mut out = Vec::new();
    for ln in text.lines() {
        let trimmed = ln.trim_start();
        let mut ws1 = trimmed.splitn(2, char::is_whitespace);
        let Some(p0) = ws1.next().filter(|s| !s.is_empty()) else { continue };
        let rest1 = ws1.next().unwrap_or("").trim_start();
        let mut ws2 = rest1.splitn(2, char::is_whitespace);
        let Some(p1) = ws2.next().filter(|s| !s.is_empty()) else { continue };
        let p2 = ws2.next().unwrap_or("").trim();
        if !hdr_re.is_match(p0) {
            continue;
        }
        let (mn, ops) = if !p2.is_empty() && bytes_re.is_match(p1) && !alpha_re.is_match(p1) {
            let mut ws3 = p2.splitn(2, char::is_whitespace);
            (
                ws3.next().unwrap_or("").to_ascii_lowercase(),
                ws3.next().unwrap_or("").trim().to_ascii_lowercase(),
            )
        } else {
            (p1.to_ascii_lowercase(), p2.to_ascii_lowercase())
        };
        if let Ok(va) = i64::from_str_radix(p0.trim_start_matches("0x").trim_start_matches("0X"), 16) {
            out.push((va, mn, ops));
        }
    }
    Ok(out)
}

pub fn orig_map64(
    s: &Snap,
    asm_path: &Path,
    orig: &[(i64, String, String)],
) -> Result<(Vec<(i64, (i64, usize, usize))>, OrigInfo64), String> {
    let func = s.func_name.as_str();
    let lst = listing_instrs(asm_path, func, true)?;
    let ours: Vec<(String, String)> = lst
        .raw
        .iter()
        .map(|(mn, ops)| regmap_norm(&canon_listing(mn, ops, true)))
        .collect();
    let orig_pairs_in: Vec<(String, String)> = orig.iter().map(|(_, mn, ops)| (mn.clone(), ops.clone())).collect();
    let pairs = if lst.decoded.is_some() {
        align_ins_x64(&cs_text(&lst, true), &orig_pairs_in)
    } else {
        align_ins_x64(&ours, &orig_pairs_in)
    };
    let field = our_fields(s, &lst, &ours);
    let (slots, mut info) = orig_slots64(orig);
    let okeys: HashMap<usize, Vec<i64>> = slots.into_iter().collect();

    // lower case: `ours` went through regmap_norm, which lower-cases operands. Keyed by the listing's own case, every
    // local with a capital letter (`remapTable$`) was missed: 8 of 19 game functions placed 0 elements and printed a
    // false "shift differs by +body depth" note (the fork's fix 2026-12-01; test upper_case_names_are_placed)
    let mut name2i: HashMap<String, i64> = HashMap::new();
    for (&i, le) in &s.listing {
        if let Some(ref ln) = le.lname {
            name2i.insert(ln.to_ascii_lowercase(), i);
        }
    }

    let mut vote_order: Vec<i64> = Vec::new();
    let mut votes: HashMap<i64, Vec<(i64, usize)>> = HashMap::new();
    let mut diffs_true: HashMap<i64, usize> = HashMap::new();
    let mut diffs_false: HashMap<i64, usize> = HashMap::new();
    let mut diffs_false_order: Vec<i64> = Vec::new();
    let mut diffs_true_order: Vec<i64> = Vec::new();

    for &(i, j) in &pairs {
        let ns: Vec<&str> = opsym_re()
            .captures_iter(&ours[i].1)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        let ks = okeys.get(&j).map(|v| v.as_slice()).unwrap_or(&[]);
        if ns.is_empty() || ns.len() != ks.len() {
            continue;
        }
        for (q, (&n, &raw_key)) in ns.iter().zip(ks.iter()).enumerate() {
            let Some(&e) = name2i.get(n) else { continue };
            let key = raw_key - field.get(&(i, q)).copied().unwrap_or(0);
            if !votes.contains_key(&e) {
                vote_order.push(e);
            }
            let ev = votes.entry(e).or_default();
            if let Some(item) = ev.iter_mut().find(|x| x.0 == key) {
                item.1 += 1;
            } else {
                ev.push((key, 1));
            }
            if let Some(loff) = s.listing.get(&e).and_then(|l| l.loff) {
                let d = key - loff;
                if key > 0 {
                    if !diffs_true.contains_key(&d) {
                        diffs_true_order.push(d);
                    }
                    *diffs_true.entry(d).or_insert(0) += 1;
                } else {
                    if !diffs_false.contains_key(&d) {
                        diffs_false_order.push(d);
                    }
                    *diffs_false.entry(d).or_insert(0) += 1;
                }
            }
        }
    }

    let most_common_key = |v: &[(i64, usize)]| -> (i64, usize) {
        let mut best = v[0];
        for &item in v.iter().skip(1) {
            if item.1 > best.1 {
                best = item;
            }
        }
        best
    };

    let cl = if diffs_false.is_empty() {
        0
    } else {
        *diffs_false_order
            .iter()
            .max_by_key(|&&c| {
                let mut n = 0usize;
                for &e in &vote_order {
                    let key = most_common_key(&votes[&e]).0;
                    if key <= 0 {
                        if let Some(loff) = s.listing.get(&e).and_then(|l| l.loff) {
                            if key - c == loff {
                                n += 1;
                            }
                        }
                    }
                }
                (n, diffs_false[&c])
            })
            .unwrap()
    };

    let cp = if diffs_true.is_empty() {
        if truthy(s.func.get("ebp")) { cl } else { cl - 4 }
    } else {
        *diffs_true_order.iter().max_by_key(|&&c| diffs_true[&c]).unwrap()
    };

    let mut out: Vec<(i64, (i64, usize, usize))> = Vec::new();
    let fr = if truthy(s.func.get("argarea")) {
        s.func.get("frame").and_then(|v| v.as_object())
    } else {
        None
    };

    if let Some(fr) = fr {
        let dl = frame_deltas(fr).0;
        let a_area = int(fr.get("A")).unwrap_or(0);
        for &e in &vote_order {
            let v = &votes[&e];
            let (key, n) = most_common_key(v);
            let tot: usize = v.iter().map(|x| x.1).sum();
            let r = region_of(key);
            info.region.insert(e, r);
            let packed = if r == 1 {
                key
            } else if r == 2 {
                key - ALIGNED - dl
            } else {
                key + info.body - a_area
            };
            out.push((e, (packed, n, tot)));
        }
        let abs_val = if !truthy(fr.get("dyn")) && !diffs_false.is_empty() {
            Some(-(info.body - a_area + dl))
        } else {
            None
        };
        info.pairs = pairs.len();
        info.ours = ours.len();
        info.orig = orig.len();
        info.shift = cl;
        info.pshift = cp;
        info.absolute = abs_val;
        return Ok((out, info));
    }

    for &e in &vote_order {
        let v = &votes[&e];
        let (key, n) = most_common_key(v);
        let tot: usize = v.iter().map(|x| x.1).sum();
        let shift = if key > 0 { cp } else { cl };
        out.push((e, (key - shift, n, tot)));
    }
    info.pairs = pairs.len();
    info.ours = ours.len();
    info.orig = orig.len();
    info.shift = cl;
    info.pshift = cp;
    Ok((out, info))
}

pub fn print_orig_info64(oi: &OrigInfo64, out: &mut dyn Write) {
    let fregs_s = if oi.fregs.is_empty() {
        String::new()
    } else {
        format!(", frame registers {}", oi.fregs.join(" "))
    };
    let shift_s = match oi.absolute {
        Some(abs) if abs != oi.shift => format!(
            " (the best-fitting shift differs by {:+}: another argument area or frame?)",
            oi.shift - abs
        ),
        _ => String::new(),
    };
    let fr_s = match oi.frame {
        Some(v) => v.to_string(),
        None => "None".to_string(),
    };
    let _ = writeln!(
        out,
        "\n# original: {} instructions, {} reached ({} depth conflicts), {} aligned with ours; frame: {} pushed, sub rsp {}, body depth {}{}; locals: packed = key + {} - A{}",
        oi.total,
        oi.reached,
        oi.conflicts,
        oi.pairs,
        oi.pushed.unwrap_or(0),
        fr_s,
        oi.body,
        fregs_s,
        oi.body,
        shift_s
    );
}

pub fn side_by_side(s: &Snap, om: &[(i64, (i64, usize, usize))], res: &Res, out: &mut dyn Write) -> usize {
    let agree = om.iter().filter(|&&(i, (o, _, _))| res.offs.get(&i).copied().flatten() == Some(o)).count();
    let _ = writeln!(out, "\n## ours against the original (offsets in our packer's coordinates)");
    let _ = writeln!(out, "# {} of {} elements seen in both are at the original's offset", agree, om.len());
    let _ = writeln!(
        out,
        "{:<28} {:>5} {:>5} {:>7} {:>7} {}",
        "element", "size", "uses", "ours", "orig", "votes"
    );
    let mut rows: Vec<(i64, (i64, usize, usize))> = om.to_vec();
    rows.sort_by_key(|&(i, _)| res.offs.get(&i).copied().flatten().unwrap_or(0));
    for (i, (o, n, t)) in rows {
        let mine = res.offs.get(&i).copied().flatten();
        let nm: String = s.ename(i).chars().take(28).collect();
        let arrow = if mine == Some(o) { "" } else { "  <-" };
        let _ = writeln!(
            out,
            "{:<28} {:>5} {:>5} {:>7} {:>7} {}/{}{}",
            nm,
            s.elems[&i].size,
            s.elems[&i].uses,
            opt(mine),
            o.to_string(),
            n,
            t,
            arrow
        );
    }
    agree
}

// ---------------------------------------------------------------- framefields report

fn ptr_width(text: &str) -> i64 {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)\b(byte|word|dword|qword|xmmword|ymmword) ptr\b").unwrap());
    if text.split_whitespace().next().map_or(false, |w| w.eq_ignore_ascii_case("lea")) {
        return 1;
    }
    if let Some(c) = re.captures(text) {
        return match c[1].to_ascii_lowercase().as_str() {
            "byte" => 1,
            "word" => 2,
            "dword" => 4,
            "qword" => 8,
            "xmmword" => 16,
            "ymmword" => 32,
            _ => 4,
        };
    }
    4
}

pub fn run_framefields(
    s: &Snap,
    asm_path: &Path,
    orig_ins: &[(i64, String, String)],
    show_all: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let func = s.func_name.as_str();
    let lst = listing_instrs(asm_path, func, true)?;
    let (Some(dec), Some(addrs)) = (lst.decoded.as_ref(), lst.addrs.as_ref()) else {
        return Err(format!("no decodable listing for {}", func));
    };
    let _ = dec;
    let ours_txt = lst.raw.clone();
    let ours_cs_pairs: Vec<(String, String)> = dec.iter().map(|d| (d.mn.clone(), d.ops.clone())).collect();
    let ours_cs: Vec<(i64, String, String)> = addrs
        .iter()
        .zip(&ours_cs_pairs)
        .map(|(&a, (mn, ops))| (a, mn.clone(), ops.clone()))
        .collect();

    let (okeys_v, _) = orig_slots64(orig_ins);
    let okeys: HashMap<usize, Vec<i64>> = okeys_v.into_iter().collect();
    let (mkeys_v, _) = orig_slots64(&ours_cs);
    let mkeys: HashMap<usize, Vec<i64>> = mkeys_v.into_iter().collect();

    let a: Vec<(String, String)> = ours_txt
        .iter()
        .map(|(mn, ops)| regmap_norm(&canon_listing(mn, ops, true)))
        .collect();
    let b: Vec<(String, String)> = orig_ins.iter().map(|(_, mn, ops)| (mn.clone(), ops.clone())).collect();
    let pairs = align_ins_x64(&ours_cs_pairs, &b);

    let mut row_order: Vec<String> = Vec::new();
    let mut rows: HashMap<String, Vec<(i64, i64, String, String, bool)>> = HashMap::new();
    let mut seen_orig: HashSet<i64> = HashSet::new();
    for &(i, j) in &pairs {
        let ns: Vec<&str> = opsym_re()
            .captures_iter(&a[i].1)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        let ko = mkeys.get(&i).map(|v| v.as_slice()).unwrap_or(&[]);
        let kg = okeys.get(&j).map(|v| v.as_slice()).unwrap_or(&[]);
        if ns.is_empty() || ns.len() != ko.len() || ko.len() != kg.len() {
            continue;
        }
        for ((&n, &x), &y) in ns.iter().zip(ko.iter()).zip(kg.iter()) {
            let our_s = format!("{} {}", ours_txt[i].0, ours_txt[i].1);
            let orig_s = format!("{} {}", b[j].0, b[j].1);
            if !rows.contains_key(n) {
                row_order.push(n.to_string());
            }
            rows.entry(n.to_string()).or_default().push((x, y, our_s, orig_s, a[i].0 == "lea"));
            seen_orig.insert(y);
        }
    }
    let mut allorig: BTreeSet<i64> = BTreeSet::new();
    for ks in okeys.values() {
        for &k in ks {
            allorig.insert(k);
        }
    }

    let mut size: HashMap<String, i64> = HashMap::new();
    for (&i, le) in &s.listing {
        if let Some(ref ln) = le.lname {
            if let Some(elem) = s.elems.get(&i) {
                size.insert(ln.to_ascii_lowercase(), elem.size);
            }
        }
    }

    let _ = writeln!(out, "# {}", func);
    let _ = writeln!(out, "# {} aligned instruction pairs; {} elements referenced in both", pairs.len(), rows.len());

    let mut names_sorted: Vec<String> = row_order;
    names_sorted.sort_by_key(|n| rows[n].iter().map(|r| r.0).min().unwrap_or(0));

    let mut moved: Vec<(String, Option<i64>, (i64, i64), (i64, i64), Vec<(i64, i64)>)> = Vec::new();
    let mut covered: HashSet<i64> = HashSet::new();

    for n in names_sorted {
        let rs = &rows[&n];
        let lea: Vec<_> = rs.iter().filter(|r| r.4).collect();
        let bo = if !lea.is_empty() {
            lea[0].0
        } else {
            rs.iter().map(|r| r.0).min().unwrap_or(0)
        };
        let bg = if !lea.is_empty() {
            lea[0].1
        } else {
            let mut sh_order: Vec<i64> = Vec::new();
            let mut sh_cnt: HashMap<i64, usize> = HashMap::new();
            for r in rs {
                let d = r.1 - r.0;
                if !sh_cnt.contains_key(&d) {
                    sh_order.push(d);
                }
                *sh_cnt.entry(d).or_insert(0) += 1;
            }
            let mut sh: Vec<(i64, usize, usize)> = sh_order
                .iter()
                .enumerate()
                .map(|(ord, &d)| (d, sh_cnt[&d], ord))
                .collect();
            sh.sort_by_key(|&(d, cnt, _ord)| (-(cnt as isize), d.abs()));
            // Note Python's sh = Counter.most_common() sorted by key=(-c[1], abs(c[0])):
            // Python sort is stable; first most_common() sorts descending by cnt preserving insertion order,
            // then sort(key=lambda c: (-c[1], abs(c[0]))) preserves insertion order on ties too!
            let fit: Vec<_> = sh
                .iter()
                .copied()
                .filter(|&(c, _, _)| rs.iter().map(|r| r.1 - (bo + c)).min().unwrap_or(0) >= 0)
                .collect();
            let pick = if !fit.is_empty() { fit[0].0 } else { sh[0].0 };
            bo + pick
        };

        let d: Vec<(i64, i64)> = rs.iter().map(|r| (r.0 - bo, r.1 - bg)).collect();
        let sz = size.get(&n).copied();
        if sz.map_or(false, |v| v <= 8) && !show_all {
            continue;
        }
        let lim = sz.unwrap_or(1 << 20);
        let noise: Vec<bool> = d
            .iter()
            .map(|&(x, y)| !(x >= 0 && x < lim && y >= -8 && y < lim + 8))
            .collect();
        let bad: Vec<(i64, i64)> = d
            .iter()
            .zip(&noise)
            .filter(|&(&(x, y), &z)| x != y && !z)
            .map(|(&p, _)| p)
            .collect();
        let mut go: Vec<i64> = d.iter().zip(&noise).filter(|(_, &z)| !z).map(|(p, _)| p.1).collect();
        if go.is_empty() {
            go.push(0);
        }
        let min_go = *go.iter().min().unwrap();
        let max_go = *go.iter().max().unwrap();
        for k in (bg + min_go)..(bg + max_go + 4) {
            covered.insert(k);
        }
        if bad.is_empty() && !show_all {
            continue;
        }
        let mut do_v: Vec<i64> = d.iter().zip(&noise).filter(|(_, &z)| !z).map(|(p, _)| p.0).collect();
        if do_v.is_empty() {
            do_v.push(0);
        }
        let ok_rows: Vec<_> = d.iter().zip(rs).zip(&noise).filter(|(_, &z)| !z).map(|((x, r), _)| (*x, r)).collect();
        let ext_o = (
            *do_v.iter().min().unwrap(),
            ok_rows.iter().map(|(x, r)| x.0 + ptr_width(&r.2)).max().unwrap_or(4),
        );
        let ext_g = (
            min_go,
            ok_rows.iter().map(|(x, r)| x.1 + ptr_width(&r.3)).max().unwrap_or(4),
        );

        let sz_s = sz.map_or_else(|| "?".to_string(), |v| v.to_string());
        let tail = if bad.is_empty() { "  fields agree" } else { "" };
        let _ = writeln!(out, "\n## {} ({} bytes ours){}", n, sz_s, tail);
        let _ = writeln!(
            out,
            "   accesses cover ours +{}..+{}, the original's +{}..+{} (access widths from the operands)",
            ext_o.0,
            ext_o.1 - 1,
            ext_g.0,
            ext_g.1 - 1
        );
        for ((&(x, y), r), &z) in d.iter().zip(rs).zip(&noise) {
            let mark = if z { '?' } else if x == y { ' ' } else { '*' };
            let r2_cut: String = r.2.chars().take(40).collect();
            let r3_cut: String = r.3.chars().take(40).collect();
            let _ = writeln!(
                out,
                "   ours {:>+4} -> orig {:>+4} {}  {:<40} | {}",
                x, y, mark, r2_cut, r3_cut
            );
        }
        let sx: HashSet<i64> = d.iter().zip(&noise).filter(|(_, &z)| !z).map(|(&(x, _), _)| x).collect();
        let sy: HashSet<i64> = d.iter().zip(&noise).filter(|(_, &z)| !z).map(|(&(_, y), _)| y).collect();
        if !bad.is_empty() && sx == sy {
            let _ = writeln!(
                out,
                "   the same fields on both sides, paired differently: an order difference (which store comes first), not a layout one"
            );
        } else if !bad.is_empty() {
            moved.push((n, sz, ext_o, ext_g, bad));
        }
    }

    let stray: Vec<i64> = allorig
        .into_iter()
        .filter(|k| !seen_orig.contains(k) && !covered.contains(k) && *k < 0)
        .collect();
    if !moved.is_empty() {
        let _ = writeln!(out, "\n## summary");
        for (n, _sz, eo, eg, bad) in &moved {
            let grow = (eg.1 - eg.0) - (eo.1 - eo.0);
            let gnote = if grow > 0 {
                format!(" (+{}: the original's type is larger, e.g. a key or header field in front)", grow)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "   {}: {} of its references touch another field in the original; extent {} bytes ours, {} the original's{}",
                n,
                bad.len(),
                eo.1 - eo.0,
                eg.1 - eg.0,
                gnote
            );
            let mut m: BTreeMap<(i64, i64), usize> = BTreeMap::new();
            for &p in bad {
                *m.entry(p).or_insert(0) += 1;
            }
            let pairs_s: Vec<String> = m.keys().map(|&(a, b)| format!("+{}->+{}", a, b)).collect();
            let _ = writeln!(out, "     field map ours -> original: {}", pairs_s.join(", "));
        }
    }
    if !stray.is_empty() {
        let ss: Vec<String> = stray.iter().map(|k| k.to_string()).collect();
        let _ = writeln!(out, "\n# original frame keys referenced by no aligned access of ours: {}", ss.join(", "));
    }
    if moved.is_empty() {
        let _ = writeln!(out, "\n# no layout difference found (every aggregate touches the same fields in both)");
    }
    Ok(())
}

// ---------------------------------------------------------------- CLI entrypoints

pub fn run_orig_cmd(args: &[String], out: &mut dyn Write) -> Result<(), Err> {
    let mut orig_p = None;
    let mut k = 0usize;
    while k < args.len() {
        if args[k] == "--orig" && k + 1 < args.len() {
            orig_p = Some(args[k + 1].clone());
            k += 2;
        } else {
            return Err(Err::Exit(format!("c2scope slots orig: unknown arg {:?}", args[k])));
        }
    }
    let p = orig_p.ok_or_else(|| Err::Exit("orig needs --orig ORIG.s".into()))?;
    let ins = read_orig(Path::new(&p)).map_err(Err::Crash)?;
    let (slots, info) = orig_slots64(&ins);
    let mut cnt: BTreeMap<i64, usize> = BTreeMap::new();
    for (_, ks) in slots {
        for k in ks {
            *cnt.entry(k).or_insert(0) += 1;
        }
    }
    let fr_s = match info.frame {
        Some(f) => format!(", frame 0x{:x}", f),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "# {} instructions, {} reached, {} depth conflicts{}",
        info.total, info.reached, info.conflicts, fr_s
    );
    for (k, v) in cnt {
        let _ = writeln!(out, "{:>6}  {:>4} refs", k, v);
    }
    Ok(())
}

pub fn run_origmap_cmd(args: &[String], out: &mut dyn Write) -> Result<(), Err> {
    if args.is_empty() {
        return Err(Err::Exit("usage: c2scope slots origmap SNAP.json --asm OUR.asm --orig ORIG.s [--search] [--top K] [--limit N]".into()));
    }
    let s = Snap::load(&args[0]);
    let (mut asm_p, mut orig_p, mut do_search, mut top, mut limit) = (None, None, false, 15usize, 800usize);
    let mut k = 1usize;
    while k < args.len() {
        match args[k].as_str() {
            "--asm" => { asm_p = args.get(k + 1).cloned(); k += 2; }
            "--orig" => { orig_p = args.get(k + 1).cloned(); k += 2; }
            "--search" => { do_search = true; k += 1; }
            "--top" => { top = args.get(k + 1).and_then(|x| x.parse().ok()).unwrap_or(15); k += 2; }
            "--limit" => { limit = args.get(k + 1).and_then(|x| x.parse().ok()).unwrap_or(800); k += 2; }
            a => return Err(Err::Exit(format!("c2scope slots origmap: unknown argument {:?}", a))),
        }
    }
    let asm = asm_p.ok_or_else(|| Err::Exit("origmap: --asm OUR.asm is required".into()))?;
    let orig = orig_p.ok_or_else(|| Err::Exit("origmap: --orig ORIG.s is required".into()))?;
    let ins = read_orig(Path::new(&orig)).map_err(Err::Crash)?;
    let (om, oi) = orig_map64(&s, Path::new(&asm), &ins).map_err(Err::Crash)?;
    print_orig_info64(&oi, out);
    let res = base_run(&s)?;
    side_by_side(&s, &om, &res, out);
    if do_search {
        let mut target: Vec<(i64, Option<i64>)> = om.iter().map(|&(i, (o, _, _))| (i, Some(o))).collect();
        target.sort_by_key(|x| x.0);
        search(&s, &target, top, limit, out)?;
    }
    Ok(())
}

pub fn run_framefields_cmd(args: &[String], out: &mut dyn Write) -> Result<(), Err> {
    if args.is_empty() {
        return Err(Err::Exit("usage: c2scope slots framefields SNAP.json --asm OUR.asm (--orig ORIG.s | --orig-asm ASM2 --orig-func F2) [--all]".into()));
    }
    let s = Snap::load(&args[0]);
    let (mut asm_p, mut orig_p, mut orig_asm_p, mut orig_func, mut show_all) = (None, None, None, None, false);
    let mut k = 1usize;
    while k < args.len() {
        match args[k].as_str() {
            "--asm" => { asm_p = args.get(k + 1).cloned(); k += 2; }
            "--orig" => { orig_p = args.get(k + 1).cloned(); k += 2; }
            "--orig-asm" => { orig_asm_p = args.get(k + 1).cloned(); k += 2; }
            "--orig-func" => { orig_func = args.get(k + 1).cloned(); k += 2; }
            "--all" => { show_all = true; k += 1; }
            a => return Err(Err::Exit(format!("c2scope slots framefields: unknown argument {:?}", a))),
        }
    }
    let asm = asm_p.ok_or_else(|| Err::Exit("framefields: --asm is required".into()))?;
    let orig_ins = if let Some(oa) = orig_asm_p {
        let f2 = orig_func.unwrap_or_default();
        let lst2 = listing_instrs(Path::new(&oa), &f2, true).map_err(Err::Crash)?;
        let (Some(dec2), Some(addrs)) = (lst2.decoded.as_ref(), lst2.addrs.as_ref()) else {
            return Err(Err::Exit(format!("no decodable listing for {}", f2)));
        };
        addrs.iter().zip(dec2).map(|(&a, d)| (a, d.mn.clone(), d.ops.clone())).collect()
    } else if let Some(op) = orig_p {
        read_orig(Path::new(&op)).map_err(Err::Crash)?
    } else {
        return Err(Err::Exit("framefields: need --orig or --orig-asm".into()));
    };
    run_framefields(&s, Path::new(&asm), &orig_ins, show_all, out).map_err(Err::Exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// orig_map64 places a local whatever the case of its listing name (the golden game functions' `remapTable$`):
    /// the fixture gen_use_f46 with every `vN$` renamed `VN$` must give the same map as the original names, and no
    /// "shift differs" note when it has votes.
    #[test]
    fn upper_case_names_are_placed() {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../tests/data/slots17orig");
        let orig = read_orig(&d.join("gen_use_f46.s")).unwrap();
        let map = |json: &Path, lst: &Path| {
            let s = Snap::load(json.to_str().unwrap());
            let (om, oi) = orig_map64(&s, lst, &orig).unwrap();
            let mut v: Vec<(i64, i64)> = om.iter().map(|&(i, (o, _, _))| (i, o)).collect();
            v.sort();
            (v, oi.absolute.map(|a| a == oi.shift))
        };
        let want = map(&d.join("gen_use_f46.json"), &d.join("gen_use_f46.lst"));
        assert_eq!(want.0.len(), 16);
        let up = regex::Regex::new(r"\bv(\d+\$)").unwrap();
        let tmp = std::env::temp_dir().join(format!("slots_upper_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        for ext in ["json", "lst"] {
            let t = std::fs::read_to_string(d.join(format!("gen_use_f46.{}", ext))).unwrap();
            std::fs::write(tmp.join(format!("f.{}", ext)), up.replace_all(&t, "V$1").as_ref()).unwrap();
        }
        let got = map(&tmp.join("f.json"), &tmp.join("f.lst"));
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(got, want);
    }
}
