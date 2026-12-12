//! Port of `c2trace.listing_proc`, `tsweep.listing_instrs` / `orig_instrs` / `cs_text` / `_bside`,
//! and Python `difflib.SequenceMatcher(None, a, b, autojunk=False)`.

use crate::capstone::Disassembler;
use crate::pe::coff_obj_relocs;
use crate::{anon_ns, func_pat};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::path::Path;
use std::sync::OnceLock;

// ---------------------------------------------------------------- Python difflib.SequenceMatcher (autojunk=False)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub a: usize,
    pub b: usize,
    pub size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    Equal(usize, usize, usize, usize),
    Replace(usize, usize, usize, usize),
    Delete(usize, usize, usize, usize),
    Insert(usize, usize, usize, usize),
}

/// Exact port of Python `difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks()`.
pub fn matching_blocks<T: Eq + Hash>(a: &[T], b: &[T]) -> Vec<Match> {
    let la = a.len();
    let lb = b.len();
    let mut b2j: HashMap<&T, Vec<usize>> = HashMap::new();
    for (i, elt) in b.iter().enumerate() {
        b2j.entry(elt).or_default().push(i);
    }

    let find_longest_match = |alo: usize, ahi: usize, blo: usize, bhi: usize| -> (usize, usize, usize) {
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut newj2len: HashMap<usize, usize> = HashMap::new();
            if let Some(js) = b2j.get(&a[i]) {
                for &j in js {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = j2len.get(&(j.wrapping_sub(1))).copied().unwrap_or(0) + 1;
                    // When j == 0, j.wrapping_sub(1) == usize::MAX is not in j2len (since valid j < lb).
                    let k = if j == 0 { 1 } else { k };
                    newj2len.insert(j, k);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        while besti > alo && bestj > blo && a[besti - 1] == b[bestj - 1] {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi && bestj + bestsize < bhi && a[besti + bestsize] == b[bestj + bestsize] {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    };

    let mut queue = vec![(0usize, la, 0usize, lb)];
    let mut raw = Vec::new();
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = find_longest_match(alo, ahi, blo, bhi);
        if k > 0 {
            raw.push((i, j, k));
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    raw.sort_unstable();

    let (mut i1, mut j1, mut k1) = (0usize, 0usize, 0usize);
    let mut non_adjacent = Vec::new();
    for (i2, j2, k2) in raw {
        if i1 + k1 == i2 && j1 + k1 == j2 {
            k1 += k2;
        } else {
            if k1 > 0 {
                non_adjacent.push(Match { a: i1, b: j1, size: k1 });
            }
            i1 = i2;
            j1 = j2;
            k1 = k2;
        }
    }
    if k1 > 0 {
        non_adjacent.push(Match { a: i1, b: j1, size: k1 });
    }
    non_adjacent.push(Match { a: la, b: lb, size: 0 });
    non_adjacent
}

pub fn opcodes<T: Eq + Hash>(a: &[T], b: &[T]) -> Vec<Opcode> {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut out = Vec::new();
    for m in matching_blocks(a, b) {
        if i < m.a && j < m.b {
            out.push(Opcode::Replace(i, m.a, j, m.b));
        } else if i < m.a {
            out.push(Opcode::Delete(i, m.a, j, m.b));
        } else if j < m.b {
            out.push(Opcode::Insert(i, m.a, j, m.b));
        }
        i = m.a + m.size;
        j = m.b + m.size;
        if m.size > 0 {
            out.push(Opcode::Equal(m.a, i, m.b, j));
        }
    }
    out
}

// ---------------------------------------------------------------- listing_proc & Instrs

/// Port of `c2trace.listing_proc`: returns `(start, end)` byte offsets in `text` of `PROC..ENDP`.
pub fn listing_proc(text: &str, func: &str) -> Result<(usize, usize), String> {
    static PROC_RE: OnceLock<Regex> = OnceLock::new();
    let re = PROC_RE.get_or_init(|| Regex::new(r"(?m)^(\S+)[ \t]+PROC\b").unwrap());
    let pat = anon_ns(&func_pat(func));
    let mut first = None;
    for cap in re.captures_iter(text) {
        let full = cap.get(0).unwrap();
        let nm = anon_ns(cap.get(1).unwrap().as_str());
        if nm == pat {
            let end = text[full.end()..].find("ENDP").map(|o| full.end() + o).ok_or_else(|| "missing ENDP".to_string())?;
            return Ok((full.start(), end));
        }
        if first.is_none() && (pat.is_empty() || nm.contains(&pat)) {
            first = Some(full);
        }
    }
    if let Some(m) = first {
        let end = text[m.end()..].find("ENDP").map(|o| m.end() + o).ok_or_else(|| "missing ENDP".to_string())?;
        return Ok((m.start(), end));
    }
    Err(format!("{} PROC not in the listing", func))
}

#[derive(Clone, Debug)]
pub struct DecodedIns {
    pub mn: String,
    pub ops: String,
    pub imm_sym: bool,
    pub mem_sym: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Instrs {
    pub raw: Vec<(String, String)>,
    pub decoded: Option<Vec<DecodedIns>>,
    pub addrs: Option<Vec<i64>>,
    pub va0: Option<i64>,
    pub listing: bool,
}

pub fn reg_regex(x64: bool) -> &'static Regex {
    static RE64: OnceLock<Regex> = OnceLock::new();
    static RE32: OnceLock<Regex> = OnceLock::new();
    if x64 {
        RE64.get_or_init(|| {
            Regex::new(r"\b(r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\)|xmm\d+)\b").unwrap()
        })
    } else {
        RE32.get_or_init(|| {
            Regex::new(r"\b(e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|st\(\d\))\b").unwrap()
        })
    }
}

fn regop_regex(x64: bool) -> &'static Regex {
    static RE64: OnceLock<Regex> = OnceLock::new();
    static RE32: OnceLock<Regex> = OnceLock::new();
    if x64 {
        RE64.get_or_init(|| {
            Regex::new(r"(?i)^(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)$").unwrap()
        })
    } else {
        RE32.get_or_init(|| {
            Regex::new(r"(?i)^(?:e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)$").unwrap()
        })
    }
}

pub fn split_ops(ops: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in ops.chars() {
        if ch == ',' && depth == 0 {
            out.push(cur);
            cur = String::new();
            continue;
        }
        if ch == '[' {
            depth += 1;
        } else if ch == ']' {
            depth -= 1;
        }
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

pub fn canon_listing(mn: &str, ops: &str, x64: bool) -> (String, String) {
    static PTR_RE: OnceLock<Regex> = OnceLock::new();
    let ptr_re = PTR_RE.get_or_init(|| Regex::new(r"(?i)\[|\bPTR\b").unwrap());
    let low = mn.to_ascii_lowercase();
    if low == "test" || low == "xchg" {
        let o: Vec<String> = split_ops(ops).into_iter().map(|s| s.trim().to_string()).collect();
        let rop = regop_regex(x64);
        if o.len() == 2 && rop.is_match(&o[0]) && (rop.is_match(&o[1]) || ptr_re.is_match(&o[1])) {
            return (mn.to_string(), format!("{}, {}", o[1], o[0]));
        }
    }
    let mapped = match low.as_str() {
        "fcomip" => "fcompi",
        "fucomip" => "fucompi",
        _ => return (mn.to_string(), ops.to_string()),
    };
    (mapped.to_string(), ops.to_string())
}

pub fn cs_text(lst: &Instrs, x64: bool) -> Vec<(String, String)> {
    if !lst.listing {
        return lst.raw.clone();
    }
    let dec = lst.decoded.as_deref();
    let mut out = Vec::with_capacity(lst.raw.len());
    for (k, x) in lst.raw.iter().enumerate() {
        match dec.and_then(|v| v.get(k)) {
            Some(d) if d.mn == "npad" || d.mn == "db" => out.push(x.clone()),
            Some(d) => {
                let s = format!("{} {}", d.mn, d.ops);
                let mut parts = s.splitn(2, char::is_whitespace);
                let a = parts.next().unwrap_or("").to_string();
                let b = parts.next().unwrap_or("").trim().to_string();
                out.push((a, b));
            }
            None => out.push(canon_listing(&x.0, &x.1, x64)),
        }
    }
    out
}

fn hex_bytes(toks: &[&str]) -> Vec<u8> {
    toks.iter()
        .filter_map(|t| u8::from_str_radix(t, 16).ok())
        .collect()
}

fn to_hex_str(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

fn decode_ins(
    cs: &Disassembler,
    off: i64,
    code: &[u8],
    mn: &str,
    ops_in: &str,
    rel: Option<&HashSet<i64>>,
    x64: bool,
) -> DecodedIns {
    if mn == "npad" {
        return DecodedIns {
            mn: "npad".to_string(),
            ops: String::new(),
            imm_sym: false,
            mem_sym: false,
        };
    }
    let Some(ins) = cs.disasm_one(code, off as u64).filter(|x| x.size as usize == code.len()) else {
        return DecodedIns {
            mn: "db".to_string(),
            ops: to_hex_str(code),
            imm_sym: false,
            mem_sym: false,
        };
    };

    static RE_OFF_WORD: OnceLock<Regex> = OnceLock::new();
    static RE_PFX: OnceLock<Regex> = OnceLock::new();
    static RE_PTR_MEM: OnceLock<Regex> = OnceLock::new();
    static RE_SZ_PTR: OnceLock<Regex> = OnceLock::new();
    static RE_SEG: OnceLock<Regex> = OnceLock::new();
    static RE_SYM: OnceLock<Regex> = OnceLock::new();
    static RE_ESBP: OnceLock<Regex> = OnceLock::new();

    let re_off_word = RE_OFF_WORD.get_or_init(|| Regex::new(r"\bOFFSET\b").unwrap());
    let re_pfx = RE_PFX.get_or_init(|| Regex::new(r"^\s*\w+\s*").unwrap());
    let re_ptr_mem = RE_PTR_MEM.get_or_init(|| Regex::new(r"\bPTR\b|\[|^\s*[cdefgs]s:").unwrap());
    let re_sz_ptr = RE_SZ_PTR.get_or_init(|| {
        Regex::new(r"^(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+").unwrap()
    });
    let re_seg = RE_SEG.get_or_init(|| Regex::new(r"^[cdefgs]s:").unwrap());
    let re_sym = RE_SYM.get_or_init(|| Regex::new(r"^([\w?@$.]+)\s*(\[[^\]]*\])?").unwrap());
    let re_esbp = RE_ESBP.get_or_init(|| Regex::new(r"^\[\s*[er][sb]p\b").unwrap());

    let reg_lit_re = {
        static RE64: OnceLock<Regex> = OnceLock::new();
        static RE32: OnceLock<Regex> = OnceLock::new();
        if x64 {
            RE64.get_or_init(|| {
                Regex::new(r"^(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|e?[a-d]x|[a-d][lh]|e?[sd]i|e?[sb]p|st|st\(\d\)|xmm\d+|mm\d|-?[0-9][0-9a-f]*h?)$").unwrap()
            })
        } else {
            RE32.get_or_init(|| {
                Regex::new(r"^(?:e?[a-d]x|[a-d][lh]|e?[sd]i|e?[sb]p|st|st\(\d\)|xmm\d+|mm\d|-?[0-9][0-9a-f]*h?)$").unwrap()
            })
        }
    };

    let mut imm_sym = re_off_word.is_match(ops_in);
    let mut mem_sym = false;
    let ops_clean = if matches!(mn, "lock" | "rep" | "repe" | "repne" | "repz" | "repnz") {
        re_pfx.replace(ops_in, "").into_owned()
    } else {
        ops_in.to_string()
    };
    if let Some(relset) = rel {
        if ins.imm_size > 0 && relset.contains(&(off + ins.imm_offset as i64)) {
            imm_sym = true;
        }
        if ins.disp_size > 0 && relset.contains(&(off + ins.disp_offset as i64)) {
            mem_sym = true;
        }
    }
    for o0 in split_ops(&ops_clean) {
        let mem = re_ptr_mem.is_match(&o0);
        let o1 = re_sz_ptr.replace(o0.trim(), "");
        let o2 = re_seg.replace(&o1, "");
        let o = o2.strip_prefix("FLAT:").unwrap_or(&o2);
        let Some(cap) = re_sym.captures(o) else { continue };
        let g1 = cap.get(1).unwrap().as_str();
        if o.contains("OFFSET") || reg_lit_re.is_match(&g1.to_ascii_lowercase()) {
            continue;
        }
        if let Some(g2) = cap.get(2) {
            if re_esbp.is_match(g2.as_str()) {
                continue;
            }
        }
        if mem {
            mem_sym = true;
        } else {
            imm_sym = true;
        }
    }
    DecodedIns {
        mn: ins.mnemonic,
        ops: ins.op_str,
        imm_sym,
        mem_sym,
    }
}

pub fn listing_instrs(path: &Path, func: &str, x64: bool) -> Result<Instrs, String> {
    let raw_bytes = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&raw_bytes);
    let (i, j) = listing_proc(&text, func)?;
    let body = &text[i..j];

    static LINE_RE: OnceLock<Regex> = OnceLock::new();
    static CMT_RE: OnceLock<Regex> = OnceLock::new();
    let line_re = LINE_RE.get_or_init(|| {
        Regex::new(r"^(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+)\s*(.*))?$").unwrap()
    });
    let cmt_re = CMT_RE.get_or_init(|| Regex::new(r"\s*;.*").unwrap());

    let mut out = Instrs {
        listing: true,
        ..Instrs::default()
    };
    let mut dec_inputs: Vec<(i64, Vec<u8>, String, String)> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut off = 0i64;
    for ln in body.lines() {
        let ln = ln.trim_end_matches('\r');
        let Some(m) = line_re.captures(ln) else { continue };
        if let Some(g1) = m.get(1) {
            buf.clear();
            off = i64::from_str_radix(g1.as_str(), 16).unwrap_or(0);
        }
        let hex_toks: Vec<&str> = m.get(2).unwrap().as_str().split_whitespace().collect();
        buf.extend(hex_bytes(&hex_toks));
        if let Some(g3) = m.get(3) {
            let mn = g3.as_str().to_string();
            let raw_ops = m.get(4).map(|g| g.as_str()).unwrap_or("");
            let ops = cmt_re.replace(raw_ops, "").into_owned();
            out.raw.push((mn.clone(), ops.clone()));
            dec_inputs.push((off, std::mem::take(&mut buf), mn, ops));
        }
    }

    if !out.raw.is_empty() && dec_inputs.iter().all(|d| !d.1.is_empty()) {
        if let Ok(cs) = Disassembler::new(x64) {
            let sym_name = text[i..].split_whitespace().next().unwrap_or("");
            let rel = coff_obj_relocs(path, sym_name);
            let main_end = (1..dec_inputs.len())
                .find(|&k| dec_inputs[k].0 < dec_inputs[k - 1].0)
                .unwrap_or(dec_inputs.len());
            let decoded: Vec<DecodedIns> = dec_inputs
                .iter()
                .enumerate()
                .map(|(k, d)| decode_ins(&cs, d.0, &d.1, &d.2, &d.3, if k < main_end { rel.as_ref() } else { None }, x64))
                .collect();
            out.decoded = Some(decoded);
            out.addrs = Some(dec_inputs.iter().map(|d| d.0).collect());
        }
    }
    Ok(out)
}

pub fn listing_cs_offsets(path: &Path, func: &str, x64: bool) -> Result<Vec<(i64, String)>, String> {
    let lst = listing_instrs(path, func, x64)?;
    if let Some(addrs) = lst.addrs.as_ref() {
        let cs = cs_text(&lst, x64);
        let mut out: Vec<(i64, String)> = addrs
            .iter()
            .zip(cs)
            .map(|(&a, (mn, ops))| (a, format!("{} {}", mn, ops).trim().to_string()))
            .collect();
        out.sort_by_key(|x| x.0);
        return Ok(out);
    }
    let raw = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&raw);
    let (i, j) = listing_proc(&text, func)?;
    static M_RE: OnceLock<Regex> = OnceLock::new();
    static C_RE: OnceLock<Regex> = OnceLock::new();
    static CMT_RE: OnceLock<Regex> = OnceLock::new();
    let m_re = M_RE.get_or_init(|| Regex::new(r"^\s+([0-9a-f]{5})\t[0-9a-f ]+(?:\t+ (\w+)\s*(.*))?$").unwrap());
    let c_re = C_RE.get_or_init(|| Regex::new(r"^\t[0-9a-f ]+\t+ (\w+)\s*(.*)").unwrap());
    let cmt_re = CMT_RE.get_or_init(|| Regex::new(r"\s*;.*").unwrap());
    let mut map: HashMap<i64, String> = HashMap::new();
    let mut pend: Option<i64> = None;
    for ln in text[i..j].lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(m) = m_re.captures(ln) {
            let off = i64::from_str_radix(m.get(1).unwrap().as_str(), 16).unwrap_or(0);
            if let Some(g2) = m.get(2) {
                let raw_ops = m.get(3).map(|g| g.as_str()).unwrap_or("");
                let ops = cmt_re.replace(raw_ops, "");
                let s = format!("{} {}", g2.as_str(), ops).trim().to_string();
                let mut sp = s.splitn(2, char::is_whitespace);
                let (mn, o2) = canon_listing(sp.next().unwrap_or(""), sp.next().unwrap_or(""), x64);
                map.insert(off, format!("{} {}", mn, o2).trim().to_string());
                pend = None;
            } else {
                pend = Some(off);
            }
        } else if let Some(p) = pend {
            if let Some(c) = c_re.captures(ln) {
                let raw_ops = c.get(2).map(|g| g.as_str()).unwrap_or("");
                let ops = cmt_re.replace(raw_ops, "");
                let s = format!("{} {}", c.get(1).unwrap().as_str(), ops).trim().to_string();
                let mut sp = s.splitn(2, char::is_whitespace);
                let (mn, o2) = canon_listing(sp.next().unwrap_or(""), sp.next().unwrap_or(""), x64);
                map.insert(p, format!("{} {}", mn, o2).trim().to_string());
                pend = None;
            }
        }
    }
    let mut out: Vec<(i64, String)> = map.into_iter().collect();
    out.sort_by_key(|x| x.0);
    Ok(out)
}

fn num_u32(t: &str) -> Option<u32> {
    let mut s = t.trim().to_ascii_lowercase();
    let neg = s.starts_with('-');
    if neg || s.starts_with('+') {
        s = s.trim_start_matches(['+', '-']).trim().to_string();
    }
    let v = if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()?
    } else if let Some(h) = s.strip_suffix('h') {
        u64::from_str_radix(h, 16).ok()?
    } else {
        s.parse::<u64>().ok()?
    };
    let sv = if neg { (v as i64).wrapping_neg() } else { v as i64 };
    Some((sv as u64 & 0xffff_ffff) as u32)
}

pub fn ins_key(mn: &str, ops: &str, x64: bool) -> (String, Vec<String>) {
    static MOVS_RE: OnceLock<Regex> = OnceLock::new();
    static SYM_STRIP_RE: OnceLock<Regex> = OnceLock::new();
    static NPAD_LEA_RE: OnceLock<Regex> = OnceLock::new();
    let movs_re = MOVS_RE.get_or_init(|| Regex::new(r"^(movs|stos|lods|scas|cmps)[bwd]$").unwrap());
    let sym_strip_re = SYM_STRIP_RE.get_or_init(|| Regex::new(r"[\w?@$]*[?@$][\w?@$]*").unwrap());
    let npad_lea_re = NPAD_LEA_RE.get_or_init(|| {
        Regex::new(r"^\s*\w+\s*,\s*(?:dword ptr\s*)?\[\s*\w+\s*(?:\+\s*0x0*0?\s*|\+\s*0\s*)?\]\s*$").unwrap()
    });

    if matches!(mn, "rep" | "repe" | "repne") {
        let first = ops.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        return (mn.to_string(), vec![first]);
    }
    let ops_low = ops.to_ascii_lowercase();
    if movs_re.is_match(mn) && !ops_low.contains("xmm") {
        return (mn.to_string(), Vec::new());
    }
    let cleaned = sym_strip_re.replace_all(&ops_low, " ");
    let mut regs: Vec<String> = reg_regex(x64)
        .find_iter(&cleaned)
        .map(|m| m.as_str().to_string())
        .collect();
    if mn == "imul" && regs.len() == 2 && regs[0] == regs[1] && ops.matches(',').count() == 2 {
        regs.truncate(1);
    }
    if mn == "npad" || (mn == "lea" && regs.len() == 2 && regs[0] == regs[1] && npad_lea_re.is_match(&ops_low)) {
        return ("npad".to_string(), Vec::new());
    }
    if mn == "nop" || (mn == "mov" && regs.as_slice() == ["edi", "edi"]) {
        return ("npad".to_string(), Vec::new());
    }
    let out_mn = match mn {
        "fcompi" => "fcomip",
        "fucompi" => "fucomip",
        _ => mn,
    };
    (out_mn.to_string(), regs)
}

fn strip_jrel_plus(ops: &str) -> String {
    let bytes = ops.as_bytes();
    let mut out = String::with_capacity(ops.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' && ops[i + 1..].starts_with("0x") {
            let prev_ok = i == 0 || {
                let p = bytes[i - 1];
                !(p.is_ascii_alphanumeric() || p == b'_' || p == b']')
            };
            let rest = &ops[i + 3..];
            let hex_len = rest.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
            let next_ok = hex_len > 0
                && rest.as_bytes().get(hex_len).map_or(true, |&b| !(b.is_ascii_alphanumeric() || b == b'_'));
            if prev_ok && next_ok {
                i += 1;
                continue;
            }
        }
        let ch = ops[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn orig_instrs(path: &Path, x64: bool) -> Result<Instrs, String> {
    let raw_bytes = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&raw_bytes);

    static VA_HDR_RE: OnceLock<Regex> = OnceLock::new();
    static HEX_VA_RE: OnceLock<Regex> = OnceLock::new();
    static MOV_IMM_RE: OnceLock<Regex> = OnceLock::new();
    static JMP_TAB_RE: OnceLock<Regex> = OnceLock::new();
    static MOVZX_TAB_RE: OnceLock<Regex> = OnceLock::new();

    let va_hdr_re = VA_HDR_RE.get_or_init(|| Regex::new(r"^(?:0x)?[0-9a-fA-F]+:?$").unwrap());
    let hex_va_re = HEX_VA_RE.get_or_init(|| Regex::new(r"^(?:0x)?[0-9a-f]+$").unwrap());
    let mov_imm_re = MOV_IMM_RE.get_or_init(|| Regex::new(r"^\w+, (?:0x[0-9a-f]+|\d+)$").unwrap());
    let jmp_tab_re = JMP_TAB_RE.get_or_init(|| Regex::new(r"\[\w+\*4 \+ (0x[0-9a-f]+)\]$").unwrap());
    let movzx_tab_re = MOVZX_TAB_RE.get_or_init(|| Regex::new(r"^\w+, byte ptr \[\w+ \+ (0x[0-9a-f]+)\]$").unwrap());

    let mut out: Vec<(String, String)> = Vec::new();
    let mut va: Vec<String> = Vec::new();
    let mut offs = false;
    for ln in text.lines() {
        let p: Vec<&str> = ln.split_whitespace().take(3).collect();
        if p.len() < 2 {
            continue;
        }
        // Re-split preserving rest of operands cleanly
        let trimmed = ln.trim_start();
        let mut ws = trimmed.splitn(2, char::is_whitespace);
        let p0 = ws.next().unwrap_or("");
        let rest = ws.next().unwrap_or("").trim_start();
        let mut ws2 = rest.splitn(2, char::is_whitespace);
        let p1 = ws2.next().unwrap_or("");
        let p2 = ws2.next().unwrap_or("").trim();

        let (va_s, ops_s) = if let Some(s) = p0.strip_prefix("+0x") {
            offs = true;
            let o2 = if p1.starts_with('j') || p1.starts_with("loop") {
                strip_jrel_plus(p2)
            } else {
                p2.to_string()
            };
            (s.to_string(), o2)
        } else if va_hdr_re.is_match(p0) {
            (p0.to_ascii_lowercase().trim_end_matches(':').to_string(), p2.to_string())
        } else {
            continue;
        };
        out.push((p1.to_string(), ops_s));
        va.push(va_s);
    }

    let parse_va = |t: &str| -> Option<i64> {
        let t = t.trim().to_ascii_lowercase();
        if hex_va_re.is_match(&t) {
            i64::from_str_radix(t.strip_prefix("0x").unwrap_or(&t), 16).ok()
        } else {
            None
        }
    };
    let vn: Vec<Option<i64>> = va.iter().map(|v| parse_va(v)).collect();
    if out.len() >= 3 {
        for i in 0..(out.len() - 2) {
            if out[i].0 != "jmp" || ins_key(&out[i + 1].0, &out[i + 1].1, x64) != ("npad".to_string(), vec![]) {
                continue;
            }
            let Some(x) = parse_va(&out[i].1) else { continue };
            let mut k = i + 1;
            while k < out.len() && vn[k] != Some(x) {
                let is_npad = ins_key(&out[k].0, &out[k].1, x64) == ("npad".to_string(), vec![]);
                let is_jmp_in = out[k].0 == "jmp"
                    && parse_va(&out[k].1).zip(vn[k]).map_or(false, |(t, cur)| cur < t && t <= x);
                if !(is_npad || is_jmp_in) {
                    break;
                }
                k += 1;
            }
            if k < out.len() && vn[k] == Some(x) {
                for q in i..k {
                    if out[q].0 == "jmp" {
                        out[q] = ("npad".to_string(), String::new());
                    }
                }
            }
        }
    }

    let mut dec: Vec<DecodedIns> = out
        .iter()
        .map(|(mn, ops)| DecodedIns {
            mn: mn.clone(),
            ops: ops.clone(),
            imm_sym: false,
            mem_sym: false,
        })
        .collect();
    if x64 {
        for i in 0..out.len() {
            let (ref mn, ref ops) = out[i];
            if mn == "mov"
                && mov_imm_re.is_match(ops)
                && (i.saturating_sub(4)..i).any(|k| out[k].1.contains("gs:[0x58]"))
            {
                dec[i].imm_sym = true;
            }
        }
    }

    let mut res = Instrs {
        raw: out,
        decoded: Some(dec),
        addrs: None,
        va0: None,
        listing: false,
    };
    let vas: Result<Vec<i64>, _> = va
        .iter()
        .map(|v| i64::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16))
        .collect();
    if let Ok(mut vas) = vas {
        res.va0 = vas.first().copied();
        if !offs && !vas.is_empty() {
            let mut tabs = Vec::new();
            for (mn, ops) in &res.raw {
                let cap = if mn == "jmp" {
                    jmp_tab_re.captures(ops)
                } else if mn == "movzx" {
                    movzx_tab_re.captures(ops)
                } else {
                    None
                };
                if let Some(c) = cap {
                    if let Ok(v) = i64::from_str_radix(c.get(1).unwrap().as_str().trim_start_matches("0x"), 16) {
                        if vas[0] < v && v <= *vas.last().unwrap() {
                            tabs.push(v);
                        }
                    }
                }
            }
            if let Some(&min_tab) = tabs.iter().min() {
                let cut = vas.iter().position(|&v| v >= min_tab).unwrap_or(vas.len());
                if let Some(ref mut d) = res.decoded {
                    d.truncate(cut);
                }
                vas.truncate(cut);
            }
        }
        res.addrs = Some(vas);
    }
    Ok(res)
}

pub fn listing_overrun(ins: &[(String, String)]) -> Option<usize> {
    if ins.len() < 2 {
        return None;
    }
    for k in 0..(ins.len() - 1) {
        if ins[k].0 != "ret" {
            continue;
        }
        let nx = &ins[k + 1];
        if nx.0 == "int3"
            || (nx.0 == "push"
                && nx.1 == "ebp"
                && k + 2 < ins.len()
                && ins[k + 2].0 == "mov"
                && ins[k + 2].1.replace(' ', "") == "ebp,esp")
        {
            return Some(k);
        }
    }
    None
}

// ---------------------------------------------------------------- tsweep._bside / _bshape

fn addr_range(va0: Option<i64>) -> (u32, u32) {
    const LO: u32 = 0x0040_0000;
    const HI: u32 = 0x0400_0000;
    match va0 {
        None => (LO, HI),
        Some(v) if (v as u64) < HI as u64 => (LO, HI),
        Some(v) => {
            let base = (v as u64 & 0xff00_0000) as u32;
            (base, base.wrapping_add(0x0400_0000))
        }
    }
}

fn bop(o_in: &str, mn: &str, imm_sym: bool, mut mem_sym: bool, rng: (u32, u32), x64: bool) -> String {
    static BRACKET_RE: OnceLock<Regex> = OnceLock::new();
    static TERM_RE: OnceLock<Regex> = OnceLock::new();
    static DISP_NUM_RE: OnceLock<Regex> = OnceLock::new();
    static SCALE_RE: OnceLock<Regex> = OnceLock::new();
    static WORD_SYM_RE: OnceLock<Regex> = OnceLock::new();
    static IDENT_CALL_RE: OnceLock<Regex> = OnceLock::new();
    static INT_RE: OnceLock<Regex> = OnceLock::new();

    let bracket_re = BRACKET_RE.get_or_init(|| Regex::new(r"^((?:\w+ ptr )?(?:[cdefgs]s:)?)\[(.*)\]$").unwrap());
    let term_re = TERM_RE.get_or_init(|| Regex::new(r"([+-]?)\s*([^+-]+)").unwrap());
    let disp_num_re = DISP_NUM_RE.get_or_init(|| Regex::new(r"^(?:0x[0-9a-f]+|\d+)$").unwrap());
    let scale_re = SCALE_RE.get_or_init(|| Regex::new(r"^\w+\*\d$").unwrap());
    let word_sym_re = WORD_SYM_RE.get_or_init(|| Regex::new(r"[A-Za-z_?@$][\w?@$]*").unwrap());
    let ident_call_re = IDENT_CALL_RE.get_or_init(|| Regex::new(r"^[A-Za-z_?@$][\w?@$:<>.]*$").unwrap());
    let int_re = INT_RE.get_or_init(|| Regex::new(r"^-?(?:0x[0-9a-f]+|\d+)$").unwrap());

    let reg_re = reg_regex(x64);
    let o = o_in.trim();
    if let Some(m) = bracket_re.captures(o) {
        let prefix = m.get(1).unwrap().as_str();
        let inner = m.get(2).unwrap().as_str();
        let mut regs: Vec<String> = Vec::new();
        let mut disp: u32 = 0;
        for c in term_re.captures_iter(inner) {
            let sign = c.get(1).unwrap().as_str();
            let t = c.get(2).unwrap().as_str().trim();
            if disp_num_re.is_match(t) {
                if let Some(v) = num_u32(t) {
                    disp = if sign == "-" {
                        disp.wrapping_sub(v)
                    } else {
                        disp.wrapping_add(v)
                    };
                }
            } else {
                regs.push(t.replace(' ', ""));
            }
        }
        let has_rip_or_sym = regs.iter().any(|r| {
            r == "rip" || (word_sym_re.is_match(r) && !reg_re.is_match(r) && !scale_re.is_match(r))
        });
        if has_rip_or_sym {
            regs.retain(|r| r != "rip" && (reg_re.is_match(r) || scale_re.is_match(r)));
            mem_sym = true;
        }
        let d = if mem_sym || regs.is_empty() || (disp >= rng.0 && disp < rng.1) {
            if regs.is_empty() { "A".to_string() } else { "+A".to_string() }
        } else if disp != 0 {
            let sv = if (disp & 0x8000_0000) != 0 {
                (disp as i64) - (1i64 << 32)
            } else {
                disp as i64
            };
            format!("{:+}", sv)
        } else {
            String::new()
        };
        return format!("{}[{}{}]", prefix, regs.join("+"), d);
    }
    if (mn == "call" || mn == "jmp") && ident_call_re.is_match(o) && !reg_re.is_match(o) {
        return "T".to_string();
    }
    if int_re.is_match(o) {
        if mn == "call" {
            return "T".to_string();
        }
        if mn.starts_with('j') || mn.starts_with("loop") {
            return "L".to_string();
        }
        let v = num_u32(o).unwrap_or(0);
        return if imm_sym || (v >= rng.0 && v < rng.1) {
            "A".to_string()
        } else {
            format!("0x{:x}", v)
        };
    }
    o.to_string()
}

pub fn bkey(d: &DecodedIns, rng: (u32, u32), x64: bool) -> Vec<String> {
    static MOVS_RE: OnceLock<Regex> = OnceLock::new();
    static ADD_ZERO_RE: OnceLock<Regex> = OnceLock::new();
    let movs_re = MOVS_RE.get_or_init(|| Regex::new(r"^(?:rep\w* )?(?:movs|stos|lods|scas|cmps)[bwd]$").unwrap());
    let add_zero_re = ADD_ZERO_RE.get_or_init(|| Regex::new(r"^eax,\s*0(?:x0+)?$").unwrap());

    let mut mn = d.mn.clone();
    let mut ops = d.ops.clone();
    if matches!(mn.as_str(), "rep" | "repe" | "repne" | "repz" | "repnz" | "lock") && !ops.is_empty() {
        let mut sp = ops.splitn(2, ' ');
        let w = sp.next().unwrap_or("");
        let rest = sp.next().unwrap_or("").to_string();
        mn = format!("{} {}", mn, w);
        ops = rest;
    }
    if movs_re.is_match(&mn) {
        return vec![mn];
    }
    let k = ins_key(&mn, &ops, x64);
    if (k.0 == "npad" && k.1.is_empty()) || (mn == "add" && add_zero_re.is_match(&ops)) {
        return vec!["npad".to_string()];
    }
    let mut out = vec![mn.clone()];
    for o in split_ops(&ops) {
        out.push(bop(&o, &mn, d.imm_sym, d.mem_sym, rng, x64));
    }
    out
}

pub fn bside(lst: &Instrs, va0: Option<i64>, x64: bool) -> (Vec<Vec<String>>, HashMap<i64, usize>, HashMap<usize, u32>) {
    let owned_dec;
    let dec: &[DecodedIns] = if let Some(d) = lst.decoded.as_deref() {
        d
    } else {
        owned_dec = lst
            .raw
            .iter()
            .map(|(mn, ops)| DecodedIns {
                mn: mn.clone(),
                ops: ops.clone(),
                imm_sym: false,
                mem_sym: false,
            })
            .collect::<Vec<_>>();
        &owned_dec
    };
    let rng = addr_range(va0.or(lst.va0));
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut at: HashMap<i64, usize> = HashMap::new();
    let mut tg: HashMap<usize, u32> = HashMap::new();
    for (idx, d) in dec.iter().enumerate() {
        if d.mn == "db" {
            continue;
        }
        let k = bkey(d, rng, x64);
        if !(k.len() == 1 && k[0] == "npad" && out.last().map_or(false, |prev| prev.len() == 1 && prev[0] == "npad")) {
            out.push(k.clone());
        }
        if let Some(va) = lst.addrs.as_ref().and_then(|v| v.get(idx).copied()) {
            let pos = out.len() - 1;
            at.entry(va).or_insert(pos);
            if k.last().map_or(false, |s| s == "L") {
                if let Some(v) = num_u32(&d.ops) {
                    tg.insert(pos, v);
                }
            }
        }
    }
    (out, at, tg)
}

pub fn bshape(k: &[String], x64: bool) -> (String, Vec<Vec<String>>) {
    let r = reg_regex(x64);
    let mn = k.first().cloned().unwrap_or_default();
    let ops = k[1..]
        .iter()
        .map(|o| r.find_iter(o).map(|m| m.as_str().to_string()).collect())
        .collect();
    (mn, ops)
}
