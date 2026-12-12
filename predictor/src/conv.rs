use c2core::listing::matching_blocks;
use c2core::{func_match, read_json, Build};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use symkeys::engine::{h16, Model, Params, NK};
use symkeys::model::{load as load_funcs, short, Cls, Ev, Func, Op, Sort, WNode, WN};

fn log(msg: &str) {
    eprintln!("conv: {}", msg);
    let _ = std::io::stderr().flush();
}

fn cls_id(c: Cls) -> usize {
    match c {
        Cls::Frame => 0,
        Cls::Glob => 1,
        Cls::Tmp => 2,
        Cls::Other => 3,
        Cls::Hash => 4,
    }
}

fn g_of(c: Cls) -> Option<char> {
    match c {
        Cls::Frame | Cls::Glob => Some('n'),
        Cls::Tmp | Cls::Hash => Some('t'),
        Cls::Other => None,
    }
}

fn gval(g: char, key: i64) -> i64 {
    if g == 'n' {
        h16(key)
    } else {
        (key << 6) & 0xffff
    }
}

#[inline]
fn s64(n: i128) -> i64 {
    n as i64
}

#[inline]
fn fold16(v: u64) -> i64 {
    let v = (v ^ (v >> 32)) & 0xffffffff;
    ((v ^ (v >> 16)) & 0xffff) as i64
}

fn read_text_universal(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let s = String::from_utf8_lossy(&bytes);
    Ok(s.replace("\r\n", "\n").replace('\r', "\n"))
}

/// 1-based lines of SRC_TEXT that declare NAME (`Type NAME =`, `Type& NAME,`, a parameter or a local, also the later
/// names of a list `Type a, NAME;`; `//` comments skipped). Every declaration is returned: a helper local and a
/// parameter can share a name.
pub fn decl_lines(src_text: &str, name: &str) -> Vec<usize> {
    const NOT_TYPE: [&str; 8] = ["return", "else", "case", "delete", "new", "throw", "goto", "sizeof"];
    let n = regex::escape(name);
    let (Ok(re), Ok(list)) = (
        Regex::new(&format!(r"([A-Za-z_][\w:<>]*)[\s*&]+{}\s*(?:[=;\[(,)]|$)", n)),
        Regex::new(&format!(r"^\s*(?:const\s+)?([A-Za-z_][\w:<>]*)[\s*&]+[\w\s,*&\[\]]*,[\s*&]*{}\s*[,;=\[]", n)),
    ) else {
        return Vec::new();
    };
    src_text
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let code = l.split("//").next().unwrap_or("");
            re.captures_iter(code).chain(list.captures_iter(code)).any(|c| !NOT_TYPE.contains(&&c[1]))
        })
        .map(|(ln, _)| ln + 1)
        .collect()
}

fn extract_func_ident(hint: &str) -> Option<String> {
    let s = hint.trim();
    if s.is_empty() {
        return None;
    }
    let cand = if let Some(rest) = s.strip_prefix("??$") {
        rest.split('@').next().unwrap_or("")
    } else if let Some(rest) = s.strip_prefix('?') {
        let trimmed = rest.trim_start_matches('?');
        trimmed.split('@').next().unwrap_or("")
    } else {
        let before_paren = s.split('(').next().unwrap_or(s);
        let before_tmpl = before_paren.split('<').next().unwrap_or(before_paren);
        before_tmpl.rsplit("::").next().unwrap_or(before_tmpl).trim()
    };
    let mut chars = cand.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == '~') {
        return None;
    }
    if cand.len() == 1 && first == '~' {
        return None;
    }
    Some(cand.to_string())
}

pub fn find_func_base_line(src_path: &str, func_hint: &str) -> Option<i32> {
    let ident = extract_func_ident(func_hint)?;
    let text = read_text_universal(src_path).ok()?;

    // Strip C/C++ comments while preserving 1-based line structure.
    let mut clean_lines: Vec<String> = Vec::new();
    let mut in_block = false;
    for raw in text.lines() {
        let mut out = String::with_capacity(raw.len());
        let b = raw.as_bytes();
        let mut i = 0usize;
        let mut in_str: Option<u8> = None;
        while i < b.len() {
            if in_block {
                if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                    in_block = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(q) = in_str {
                out.push(' ');
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    in_str = None;
                }
                i += 1;
                continue;
            }
            if b[i] == b'"' || b[i] == b'\'' {
                in_str = Some(b[i]);
                out.push(' ');
                i += 1;
                continue;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
                break;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                in_block = true;
                i += 2;
                continue;
            }
            out.push(b[i] as char);
            i += 1;
        }
        clean_lines.push(out);
    }

    let is_ident_char = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let ident_bytes = ident.as_bytes();

    for (line_idx, ln) in clean_lines.iter().enumerate() {
        let lb = ln.as_bytes();
        let mut search_from = 0usize;
        while let Some(rel) = ln[search_from..].find(&ident) {
            let pos = search_from + rel;
            search_from = pos + ident_bytes.len();

            let before_ok = pos == 0 || !is_ident_char(lb[pos - 1]);
            let after_pos = pos + ident_bytes.len();
            let after_ok = after_pos >= lb.len() || !is_ident_char(lb[after_pos]);
            if !before_ok || !after_ok {
                continue;
            }

            // Scan across lines from `after_pos` for `<...>` (optional) then `(...)` then `{` or `;`.
            let mut cur_li = line_idx;
            let mut cur_ci = after_pos;
            let mut tmpl_depth = 0i32;
            let mut saw_tmpl = false;
            let mut paren_depth = 0i32;
            let mut saw_paren = false;
            let mut started = false;
            let mut found_brace: Option<usize> = None;
            let mut aborted = false;

            while cur_li < clean_lines.len() && !aborted && found_brace.is_none() {
                let bytes = clean_lines[cur_li].as_bytes();
                while cur_ci < bytes.len() {
                    let c = bytes[cur_ci];
                    cur_ci += 1;
                    if !started {
                        if c.is_ascii_whitespace() {
                            continue;
                        }
                        if c == b'<' {
                            started = true;
                            saw_tmpl = true;
                            tmpl_depth = 1;
                            continue;
                        } else if c == b'(' {
                            started = true;
                            saw_paren = true;
                            paren_depth = 1;
                            continue;
                        } else {
                            aborted = true;
                            break;
                        }
                    }

                    if saw_tmpl && tmpl_depth > 0 {
                        if c == b'<' {
                            tmpl_depth += 1;
                        } else if c == b'>' {
                            tmpl_depth -= 1;
                        }
                        continue;
                    }

                    if !saw_paren {
                        if c.is_ascii_whitespace() {
                            continue;
                        }
                        if c == b'(' {
                            saw_paren = true;
                            paren_depth = 1;
                            continue;
                        } else {
                            aborted = true;
                            break;
                        }
                    }

                    if paren_depth > 0 {
                        if c == b'(' {
                            paren_depth += 1;
                        } else if c == b')' {
                            paren_depth -= 1;
                        }
                        continue;
                    }

                    // Past parameter list (paren_depth == 0)
                    if c == b';' {
                        aborted = true;
                        break;
                    }
                    if c == b'{' {
                        found_brace = Some(cur_li);
                        break;
                    }
                }
                cur_li += 1;
                cur_ci = 0;
            }

            if let Some(brace_idx) = found_brace {
                return Some(brace_idx as i32);
            }
        }
    }
    None
}

fn split_comma_outside_brackets(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = (depth - 1).max(0),
            ',' if depth == 0 => {
                let part = s[start..idx].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

#[derive(Clone, Debug)]
struct IlTuple {
    idx: usize,
    addr: String,
    op: String,
    line: i64,
    dsts: Vec<String>,
    srcs: Vec<String>,
    notes: String,
}

fn nm(o: &str) -> &str {
    match o.rsplit_once(':') {
        Some((a, _)) => a,
        None => o,
    }
}

fn il_tysize(x: &str) -> i64 {
    let hex_part = x.rsplit(':').next().unwrap_or("0");
    i64::from_str_radix(hex_part, 16).unwrap_or(0) & 0xff
}

fn intrin(t: &IlTuple) -> Option<i64> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"intrin=(\d+)").unwrap());
    re.captures(&t.notes)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<i64>().ok())
}

fn il_parse(path: &str) -> Result<Vec<Vec<IlTuple>>, String> {
    let text = read_text_universal(path)?;
    let mut passes: Vec<Vec<IlTuple>> = Vec::new();
    for ln in text.lines() {
        if ln.starts_with("E ") {
            passes.push(Vec::new());
            continue;
        }
        if !ln.starts_with("T I ") {
            continue;
        }
        let Some(cur) = passes.last_mut() else { continue };
        let after = &ln[2..];
        let (head, rest) = after.split_once(" | ").unwrap_or((after, ""));
        let f: Vec<&str> = head.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let (body, notes) = rest.split_once(" ; ").unwrap_or((rest, ""));
        let (d, sr) = body.split_once("<-").unwrap_or((body, ""));
        cur.push(IlTuple {
            idx: cur.len(),
            addr: f[1].to_string(),
            op: f[2].to_string(),
            line: f[3].parse::<i64>().unwrap_or(0),
            dsts: d.split_whitespace().map(|s| s.to_string()).collect(),
            srcs: sr.split_whitespace().map(|s| s.to_string()).collect(),
            notes: notes.trim().to_string(),
        });
    }
    Ok(passes)
}

// ---------------------------------------------------------------- SSE selects

#[derive(Clone, Debug, PartialEq, Eq)]
enum SelLeaf {
    Unknown,
    Sym(i64),
    Tmp(i64),
    Tree,
    Name(String),
}

impl SelLeaf {
    fn tag_eq(&self, o: &SelLeaf) -> bool {
        self == o
    }
}

#[derive(Clone, Debug)]
struct IlSelect {
    mask: SelLeaf,
    val: SelLeaf,
    fal: SelLeaf,
    line: i64,
    is_float: bool,
}

fn il_selects(passes: &[IlPass]) -> Vec<IlSelect> {
    // (and_id, andn_id, or_id): SSE2 integer (pand, pandn, por) and SSE float (andps, andnps, orps)
    const TRIOS: [(i64, i64, i64); 2] = [(728, 727, 729), (456, 457, 458)];
    if passes.len() < 2 {
        return Vec::new();
    }
    let tlist = &passes[1].tuples;
    let mut defs: HashMap<String, Vec<usize>> = HashMap::new();
    let mut uses: HashMap<String, usize> = HashMap::new();
    for (ti, t) in tlist.iter().enumerate() {
        for d in &t.dsts {
            defs.entry(nm(d).to_string()).or_default().push(ti);
        }
        for s in &t.srcs {
            *uses.entry(nm(s).to_string()).or_insert(0) += 1;
        }
    }

    let lastdef = |name: &str, before: usize| -> Option<&IlTuple> {
        let v = defs.get(name)?;
        v.iter().rev().find(|&&idx| idx < before).map(|&idx| &tlist[idx])
    };

    let under = |t: &IlTuple, k: usize| -> (Option<String>, Option<&IlTuple>) {
        let Some(a) = lastdef(nm(&t.srcs[k]), t.idx) else {
            return (None, None);
        };
        if a.op != "OPARG" || a.srcs.is_empty() {
            return (None, None);
        }
        let src = nm(&a.srcs[0]).to_string();
        let d = if src.starts_with('t') {
            lastdef(&src, a.idx)
        } else {
            None
        };
        (Some(src), d)
    };

    let leaf = |t: &IlTuple, k: usize| -> SelLeaf {
        let (Some(s), d) = under(t, k) else {
            return SelLeaf::Unknown;
        };
        let rest = &s[1..];
        if s.starts_with('s') && !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return SelLeaf::Sym(rest.parse::<i64>().unwrap_or(0));
        }
        if s.starts_with('t') && !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(dt) = d {
                if dt.op == "OPINTRINSIC" && uses.get(&s).copied().unwrap_or(0) == 1 {
                    return SelLeaf::Tree;
                }
            }
            return SelLeaf::Tmp(rest.parse::<i64>().unwrap_or(0));
        }
        SelLeaf::Name(s)
    };

    let mut out = Vec::new();
    for t in tlist {
        if t.op != "OPINTRINSIC" || t.srcs.len() != 2 {
            continue;
        }
        let Some(ti) = intrin(t) else { continue };
        let Some(&(and_id, andn_id, _)) = TRIOS.iter().find(|&&(_, _, or_id)| or_id == ti) else {
            continue;
        };
        let (_, d0) = under(t, 0);
        let (_, d1) = under(t, 1);
        let (Some(d0), Some(d1)) = (d0, d1) else { continue };
        let (Some(i0), Some(i1)) = (intrin(d0), intrin(d1)) else { continue };
        let (a_tup, n_tup) = if i0 == and_id && i1 == andn_id {
            (d0, d1)
        } else if i1 == and_id && i0 == andn_id {
            (d1, d0)
        } else {
            continue;
        };
        if a_tup.srcs.len() < 2 || n_tup.srcs.len() < 2 {
            continue;
        }
        let a = [leaf(a_tup, 0), leaf(a_tup, 1)];
        let n = [leaf(n_tup, 0), leaf(n_tup, 1)];
        let mk = &n[0];
        let mi = if a[0].tag_eq(mk) {
            Some(0)
        } else if a[1].tag_eq(mk) {
            Some(1)
        } else {
            None
        };
        let Some(mi) = mi else { continue };
        out.push(IlSelect {
            mask: mk.clone(),
            val: a[1 - mi].clone(),
            fal: n[1].clone(),
            line: t.line,
            is_float: ti == 458,
        });
    }
    out
}

fn stage1_index(s: &[IlSelect]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if i + 1 < s.len() && s[i + 1].mask.tag_eq(&s[i].mask) {
            out.push(i);
            out.push(i + 1);
            i += 6;
        } else {
            out.push(i);
            i += 3;
        }
    }
    out
}

fn listing_pairs(path: &str) -> Result<Vec<(Option<String>, Option<String>)>, String> {
    Ok(listing_pairs_off(path)?.into_iter().map(|(_, g, o)| (g, o)).collect())
}

/// listing_pairs with each row's game offset (a row only ours has takes the offset of the game row above it)
fn listing_pairs_off(path: &str) -> Result<Vec<(u32, Option<String>, Option<String>)>, String> {
    static OFF_RE: OnceLock<Regex> = OnceLock::new();
    let off_re = OFF_RE.get_or_init(|| Regex::new(r"^\+0x([0-9a-f]+)\s+(.*)$").unwrap());
    let text = read_text_universal(path)?;
    let mut out = Vec::new();
    let mut last_off = 0u32;
    for l in text.lines() {
        let p = match l.find(" | ") {
            Some(idx) => idx,
            None => {
                let r = l.trim_end();
                if !r.ends_with('|') {
                    continue;
                }
                r.len().saturating_sub(2)
            }
        };
        let left = if p >= 2 { l[2..p].trim() } else { "" };
        let right = if p + 3 <= l.len() {
            l[p + 3..].trim()
        } else {
            ""
        };
        let g = if let Some(c) = off_re.captures(left) {
            last_off = u32::from_str_radix(&c[1], 16).unwrap_or(last_off);
            c.get(2).map_or("", |m| m.as_str()).trim()
        } else {
            left
        };
        out.push((
            last_off,
            if g.is_empty() { None } else { Some(g.to_string()) },
            if right.is_empty() {
                None
            } else {
                Some(right.to_string())
            },
        ));
    }
    Ok(out)
}

fn listing_rows(path: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let pairs = listing_pairs(path)?;
    let mut g = Vec::new();
    let mut o = Vec::new();
    for (gi, oi) in pairs {
        if let Some(gs) = gi {
            g.push(gs);
        }
        if let Some(os) = oi {
            o.push(os);
        }
    }
    Ok((g, o))
}

#[derive(Clone, Debug)]
enum SelProv {
    Unk,
    Mem,
    Load,
    Val {
        imm: String,
        vsrc_is_mem: bool,
    },
    Mask(usize),
    Pand {
        order: &'static str,
        imm: Option<String>,
        vsrc_is_mem: bool,
        mask: Option<usize>,
        pos: usize,
    },
    Pandn,
    Sel,
    Other,
}

#[derive(Clone, Debug)]
struct AsmSel {
    and_: &'static str,
    or_: &'static str,
    row: usize,
    is_float: bool,
    is_tree: bool,
}

fn is_xmm(s: &str) -> bool {
    s.starts_with("xmm") && s.len() > 3 && s[3..].bytes().all(|b| b.is_ascii_digit())
}

fn asm_selects(seq: &[(usize, String)]) -> Vec<AsmSel> {
    static INS_RE: OnceLock<Regex> = OnceLock::new();
    let ins_re = INS_RE.get_or_init(|| Regex::new(r"^(\w+) (xmm\d+), (.*)$").unwrap());
    let mut prov: HashMap<String, SelProv> = HashMap::new();
    let mut out = Vec::new();
    let mut ncmp = 0usize;
    for &(row, ref s) in seq {
        let Some(c) = ins_re.captures(s) else {
            if s.starts_with("j") || s.starts_with("call") || s.starts_with("ret") {
                prov.clear();
            }
            continue;
        };
        let op = &c[1];
        let d = &c[2];
        let src = &c[3];
        let sreg = if is_xmm(src) { Some(src) } else { None };
        let sp = match sreg {
            Some(r) => prov.get(r).cloned().unwrap_or(SelProv::Unk),
            None => SelProv::Mem,
        };
        let dp = prov.get(d).cloned().unwrap_or(SelProv::Unk);
        if (op.starts_with("cmp") && op.ends_with("ps")) || op.starts_with("pcmp") {
            ncmp += 1;
            prov.insert(d.to_string(), SelProv::Mask(ncmp));
            continue;
        }
        match op {
            "pshufd" | "shufps" => {
                let (a, imm) = src.rsplit_once(", ").unwrap_or((src, ""));
                prov.insert(
                    d.to_string(),
                    SelProv::Val {
                        imm: imm.to_string(),
                        vsrc_is_mem: a.contains('['),
                    },
                );
            }
            "movdqa" | "movaps" | "movups" | "movdqu" => {
                prov.insert(
                    d.to_string(),
                    if sreg.is_some() { sp } else { SelProv::Load },
                );
            }
            "pand" | "andps" => {
                let (order, val, mask) = if matches!(dp, SelProv::Mask(_)) {
                    ("M", sp, dp)
                } else if matches!(sp, SelProv::Mask(_)) {
                    ("V", dp, sp)
                } else {
                    ("?", dp, sp)
                };
                let (imm, vsrc_is_mem) = match val {
                    SelProv::Val { imm, vsrc_is_mem } => (Some(imm), vsrc_is_mem),
                    _ => (None, false),
                };
                let m_num = match mask {
                    SelProv::Mask(n) => Some(n),
                    _ => None,
                };
                prov.insert(
                    d.to_string(),
                    SelProv::Pand {
                        order,
                        imm,
                        vsrc_is_mem,
                        mask: m_num,
                        pos: row,
                    },
                );
            }
            "pandn" | "andnps" => {
                prov.insert(d.to_string(), SelProv::Pandn);
            }
            "por" | "orps" => {
                let pick = match (&dp, &sp) {
                    (SelProv::Pand { .. }, SelProv::Pandn) => Some(("A", dp)),
                    (SelProv::Pandn, SelProv::Pand { .. }) => Some(("N", sp)),
                    _ => None,
                };
                if let Some((or_, SelProv::Pand { order, imm, .. })) = pick {
                    out.push(AsmSel {
                        and_: order,
                        or_,
                        row,
                        is_float: op == "orps",
                        is_tree: imm.is_some(),
                    });
                }
                prov.insert(d.to_string(), SelProv::Sel);
            }
            _ => {
                prov.insert(d.to_string(), SelProv::Other);
            }
        }
    }
    out
}

// ---------------------------------------------------------------- generic SSE intrinsic sites & raw IL

const ILK_INTRIN_WORD: usize = 18;
const ILK_KEY_WORD: usize = 8;

#[derive(Clone, Debug)]
struct IlRawOp {
    opc: i64,
    c64: u64,
    disp: i64,
    skind: Option<i64>,
    sdef: Option<String>,
    key: Option<i64>,
}

#[derive(Clone, Debug)]
struct IlRawTuple {
    opc: Option<i64>,
    ops: Vec<IlRawOp>,
}

struct IlPass {
    tuples: Vec<IlTuple>,
    keys: HashMap<String, Vec<Option<i64>>>,
    raws: HashMap<String, IlRawTuple>,
}

fn parse_hex_u64(s: &str) -> u64 {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u64::from_str_radix(clean, 16).unwrap_or(0)
}

fn parse_hex_i64(s: &str) -> i64 {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    i64::from_str_radix(clean, 16).unwrap_or(0)
}

fn ilk_parse(path: &str) -> Result<Vec<IlPass>, String> {
    let text = read_text_universal(path)?;
    let mut passes: Vec<IlPass> = Vec::new();
    let mut cur_addr: Option<String> = None;

    for ln in text.lines() {
        if ln.starts_with("E ") {
            passes.push(IlPass {
                tuples: Vec::new(),
                keys: HashMap::new(),
                raws: HashMap::new(),
            });
            cur_addr = None;
            continue;
        }
        let Some(p) = passes.last_mut() else { continue };
        if ln.starts_with("T I ") {
            let after = &ln[2..];
            let (head, rest) = after.split_once(" | ").unwrap_or((after, ""));
            let f: Vec<&str> = head.split_whitespace().collect();
            if f.len() < 4 {
                continue;
            }
            let body = rest.split_once(" ; ").map(|x| x.0).unwrap_or(rest);
            let (d, sr) = body.split_once("<-").unwrap_or((body, ""));
            let addr = f[1].to_string();
            p.tuples.push(IlTuple {
                idx: p.tuples.len(),
                addr: addr.clone(),
                op: f[2].to_string(),
                line: f[3].parse::<i64>().unwrap_or(0),
                dsts: d.split_whitespace().map(|s| s.to_string()).collect(),
                srcs: sr.split_whitespace().map(|s| s.to_string()).collect(),
                notes: String::new(),
            });
            p.keys.entry(addr.clone()).or_default();
            p.raws.entry(addr.clone()).or_insert(IlRawTuple {
                opc: None,
                ops: Vec::new(),
            });
            cur_addr = Some(addr);
        } else if ln.starts_with("T R ") {
            if let Some(ref addr) = cur_addr {
                let w: Vec<&str> = ln.split_whitespace().collect();
                let rw = p.raws.get_mut(addr).unwrap();
                let tup = p.tuples.last_mut().unwrap();
                if w.len() > 2 && w[2] == addr && rw.opc.is_none() {
                    rw.opc = Some(if w.len() > 5 { parse_hex_i64(w[5]) } else { 0 });
                    if tup.op == "OPINTRINSIC" && w.len() > 3 + ILK_INTRIN_WORD {
                        tup.notes = format!("intrin={}", parse_hex_i64(w[3 + ILK_INTRIN_WORD]));
                    }
                } else if w.len() > 17 {
                    let lo = parse_hex_u64(w[13]);
                    let hi = parse_hex_u64(w[14]);
                    rw.ops.push(IlRawOp {
                        opc: parse_hex_i64(w[5]),
                        c64: lo | (hi << 32),
                        disp: parse_hex_i64(w[17]),
                        skind: None,
                        sdef: None,
                        key: None,
                    });
                } else {
                    rw.ops.push(IlRawOp {
                        opc: if w.len() > 5 { parse_hex_i64(w[5]) } else { 0 },
                        c64: 0,
                        disp: 0,
                        skind: None,
                        sdef: None,
                        key: None,
                    });
                }
            }
        } else if ln.starts_with("T S ") {
            if let Some(ref addr) = cur_addr {
                let w: Vec<&str> = ln.split_whitespace().collect();
                let key = if w.len() > 3 + ILK_KEY_WORD && w[2] != "0" {
                    Some(parse_hex_i64(w[3 + ILK_KEY_WORD]))
                } else {
                    None
                };
                p.keys.get_mut(addr).unwrap().push(key);
                let rw = p.raws.get_mut(addr).unwrap();
                if let (Some(last_op), Some(k)) = (rw.ops.last_mut(), key) {
                    if w.len() > 9 {
                        last_op.skind = Some(parse_hex_i64(w[5]) & 0xff);
                        last_op.sdef = if w[9] != "0" {
                            Some(w[9].to_string())
                        } else {
                            None
                        };
                        last_op.key = Some(k);
                    }
                }
            }
        } else if ln.starts_with("T B ") || ln.starts_with("T L ") || ln.starts_with("T K ") {
            cur_addr = None;
        }
    }
    Ok(passes)
}

fn op_key_field(raw_op: &Value) -> Option<i64> {
    raw_op.get("key").and_then(|v| v.as_i64())
}

fn op_dkey2_field(raw_op: &Value) -> Option<i64> {
    raw_op.get("dkey2").and_then(|v| v.as_i64())
}

fn intrinsic_sorts(f: &Func) -> HashMap<Vec<i64>, Vec<(i64, i64)>> {
    let mut out = HashMap::new();
    for so in &f.sorts {
        if so.pass == 2 && so.opn == "OPINTRINSIC" {
            let mut ks: Vec<i64> = so
                .ops
                .iter()
                .map(|o| o.key.unwrap_or(i64::MIN))
                .collect();
            ks.sort();
            ks.dedup();
            let ev: Vec<(i64, i64)> = so
                .ops
                .iter()
                .map(|o| (o.key.unwrap_or(i64::MIN), o.w.unwrap_or(0)))
                .collect();
            out.insert(ks, ev);
        }
    }
    out
}

fn tkey(s: &str) -> Option<i64> {
    let b = nm(s);
    if b.starts_with('t') && b.len() > 1 && b[1..].bytes().all(|c| c.is_ascii_digit()) {
        b[1..].parse::<i64>().ok()
    } else {
        None
    }
}

#[derive(Clone, Debug)]
enum Inode {
    Leaf {
        key: Option<i64>,
        g: Option<char>,
        c: i64,
        sig: String,
        mult: i64,
        /// Sethi-Ullman number and node count (pass-2 sorts compare SU, then the count, then the hash): 0 and 1
        /// for a modelled leaf; a measured leaf (below) carries the sort event's
        su: i64,
        cnt: i64,
        /// false: a load through a single-use temp address (`[t+0]`, t = node + 0x40): its address tree's hash, SU
        /// and count are not modelled, so a site above it takes its operands' weights from the sort event
        known: bool,
    },
    Node {
        intrin: i64,
        sorted: bool,
        ch: [usize; 2],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RawShape {
    X,
    D,
    I(i64, Vec<RawShape>),
    O(String, Vec<RawShape>),
    F(String, Vec<RawShape>),
}

fn shape_repr(sh: &RawShape) -> String {
    fn tuple_repr(items: &[RawShape]) -> String {
        if items.is_empty() {
            "()".to_string()
        } else if items.len() == 1 {
            format!("({},)", shape_repr(&items[0]))
        } else {
            let parts: Vec<String> = items.iter().map(shape_repr).collect();
            format!("({})", parts.join(", "))
        }
    }
    match sh {
        RawShape::X => "'x'".to_string(),
        RawShape::D => "'d'".to_string(),
        RawShape::I(n, ch) => format!("({}, {})", n, tuple_repr(ch)),
        RawShape::O(m, ch) => format!("('o', '{}', {})", m, tuple_repr(ch)),
        RawShape::F(f, ch) => format!("('{}', {})", f, tuple_repr(ch)),
    }
}

#[derive(Clone, Debug)]
struct IntrinSite {
    node: Option<usize>,
    intrin: i64,
    line: i64,
    ours: Option<[usize; 2]>,
    csig: Option<[String; 2]>,
    cpos: Option<usize>,
    sig: Option<(i64, [String; 2])>,
    ev: Vec<(i64, i64)>,
    keys: Vec<Option<i64>>,
    shape: RawShape,
    wb: bool,
    /// the IL tuple's address and its OPARG tuples' (cl puts the instruction at one of them in the final pass)
    addrs: Vec<String>,
}

const SSE_WB_COMMUTE: [i64; 4] = [439, 443, 603, 611];

fn sse_writeback(tlist: &[IlTuple], u: &IlTuple) -> bool {
    if u.srcs.len() != 2 || u.dsts.len() != 1 {
        return false;
    }
    fn back(tlist: &[IlTuple], n: &str, i: usize, depth: usize, out: &mut HashSet<String>) {
        out.insert(n.to_string());
        for t in tlist[..i].iter().rev() {
            if !t.dsts.is_empty() && nm(&t.dsts[0]) == n {
                if depth < 8
                    && (t.op == "OPARG" || t.op == "OPASSIGN")
                    && t.srcs.len() == 1
                    && !t.srcs[0].starts_with('[')
                {
                    back(tlist, nm(&t.srcs[0]), t.idx, depth + 1, out);
                }
                return;
            }
        }
    }
    let mut ops = HashSet::new();
    back(tlist, nm(&u.srcs[0]), u.idx, 0, &mut ops);
    back(tlist, nm(&u.srcs[1]), u.idx, 0, &mut ops);

    let mut w_set = HashSet::new();
    let mut todo = vec![(nm(&u.dsts[0]).to_string(), u.idx)];
    while let Some((n, i)) = todo.pop() {
        for t in &tlist[i + 1..] {
            if t.op == "OPASSIGN"
                && t.srcs.len() == 1
                && nm(&t.srcs[0]) == n
                && !t.dsts.is_empty()
                && !t.dsts[0].starts_with('[')
            {
                let d = nm(&t.dsts[0]).to_string();
                if w_set.insert(d.clone()) {
                    todo.push((d, t.idx));
                }
            }
            if !t.dsts.is_empty() && nm(&t.dsts[0]) == n {
                break;
            }
        }
    }
    w_set.iter().any(|x| ops.contains(x))
}

fn il_shape(
    t: &IlTuple,
    tlist: &[IlTuple],
    defs: &HashMap<String, Vec<usize>>,
    depth: usize,
) -> RawShape {
    if depth >= 12 {
        return RawShape::X;
    }
    let lastdef = |name: &str, before: usize| -> Option<&IlTuple> {
        let v = defs.get(name)?;
        v.iter().rev().find(|&&idx| idx < before).map(|&idx| &tlist[idx])
    };
    let mut ch = Vec::with_capacity(t.srcs.len());
    for s in &t.srcs {
        let mut d = lastdef(nm(s), t.idx);
        let mut n = 0;
        while let Some(dt) = d {
            if (dt.op == "OPARG" || dt.op == "OPASSIGN") && dt.srcs.len() == 1 && n < 8 {
                d = lastdef(nm(&dt.srcs[0]), dt.idx);
                n += 1;
            } else {
                break;
            }
        }
        if let Some(dt) = d {
            if dt.op == "OPINTRINSIC" && !dt.srcs.is_empty() {
                ch.push(il_shape(dt, tlist, defs, depth + 1));
                continue;
            }
        }
        ch.push(RawShape::X);
    }
    RawShape::I(intrin(t).unwrap_or(-1), ch)
}

const SHAPE_DEPTH: usize = 4;
const SSE_NODST: [&str; 5] = ["mov", "cvt", "sqrt", "rcp", "rsqrt"];
const SSE_SHUF: [&str; 3] = ["pshufd", "pshuflw", "pshufhw"];

fn shape_norm(
    sh: &RawShape,
    fam: &HashMap<i64, String>,
    depth: usize,
    ops: Option<&HashMap<i64, String>>,
) -> RawShape {
    let RawShape::I(id, ref ch_raw) = *sh else {
        return RawShape::X;
    };
    let Some(f) = fam.get(&id) else {
        let Some(opm) = ops.and_then(|m| m.get(&id)) else {
            return RawShape::X;
        };
        if depth >= SHAPE_DEPTH {
            return RawShape::D;
        }
        let mut ch: Vec<RawShape> = ch_raw
            .iter()
            .map(|c| shape_norm(c, fam, depth + 1, ops))
            .collect();
        ch.sort_by_key(shape_repr);
        return RawShape::O(opm.clone(), ch);
    };
    if depth >= SHAPE_DEPTH {
        return RawShape::D;
    }
    let mut ch = Vec::new();
    for c in ch_raw {
        if f.starts_with('v') {
            if let RawShape::I(cid, _) = *c {
                if fam.get(&cid).map(|s| s == f).unwrap_or(false) {
                    if let RawShape::F(_, sub_ch) = shape_norm(c, fam, depth, ops) {
                        ch.extend(sub_ch);
                        continue;
                    }
                }
            }
        }
        ch.push(shape_norm(c, fam, depth + 1, ops));
    }
    ch.sort_by_key(shape_repr);
    RawShape::F(f.clone(), ch)
}

fn il_intrinsic_sites(
    passes: &[IlPass],
    snap: &HashMap<i64, usize>,
    f: &Func,
    names: &HashMap<usize, String>,
    isorts: &HashMap<Vec<i64>, Vec<(i64, i64)>>,
) -> Result<(Vec<Inode>, Vec<IntrinSite>, usize), String> {
    if passes.len() < 3 {
        return Err("conv: --ilk trace has fewer than 3 passes".to_string());
    }
    let t1 = &passes[1].tuples;
    let k1 = &passes[1].keys;
    let t2 = &passes[2].tuples;

    let sortev = |t: &IlTuple| -> Option<&Vec<(i64, i64)>> {
        if t.op != "OPINTRINSIC" || t.srcs.len() != 2 {
            return None;
        }
        let mut ks = Vec::new();
        for s in &t.srcs {
            let k = tkey(s)?;
            if !ks.contains(&k) {
                ks.push(k);
            }
        }
        ks.sort();
        isorts.get(&ks)
    };

    let mut defs: HashMap<String, Vec<usize>> = HashMap::new();
    let mut uses: HashMap<String, usize> = HashMap::new();
    for (ti, t) in t1.iter().enumerate() {
        for d in &t.dsts {
            defs.entry(nm(d).to_string()).or_default().push(ti);
        }
        for s in &t.srcs {
            *uses.entry(nm(s).to_string()).or_insert(0) += 1;
        }
    }
    let mut by2: HashMap<&str, &IlTuple> = HashMap::new();
    for t in t2 {
        by2.insert(t.addr.as_str(), t);
    }

    let lastdef = |name: &str, before: usize| -> Option<&IlTuple> {
        let v = defs.get(name)?;
        v.iter().rev().find(|&&idx| idx < before).map(|&idx| &t1[idx])
    };

    struct Ctx<'a> {
        t1: &'a [IlTuple],
        k1: &'a HashMap<String, Vec<Option<i64>>>,
        defs: &'a HashMap<String, Vec<usize>>,
        uses: &'a HashMap<String, usize>,
        snap: &'a HashMap<i64, usize>,
        f: &'a Func,
        names: &'a HashMap<usize, String>,
        isorts: &'a HashMap<Vec<i64>, Vec<(i64, i64)>>,
        nodes: Vec<Inode>,
        memo: HashMap<String, Option<usize>>,
    }

    impl<'a> Ctx<'a> {
        fn lastdef(&self, name: &str, before: usize) -> Option<&'a IlTuple> {
            let v = self.defs.get(name)?;
            v.iter().rev().find(|&&idx| idx < before).map(|&idx| &self.t1[idx])
        }
        fn leaf_of(&mut self, arg_t: &IlTuple) -> Option<usize> {
            let src0 = nm(&arg_t.srcs[0]);
            let ks = self.k1.get(&arg_t.addr);
            let nd = arg_t.dsts.len();
            let mut key = ks.and_then(|v| v.get(nd).copied()).flatten();
            let mut src = src0.to_string();
            let rest_digit = src.strip_prefix('-').unwrap_or(&src);
            if !rest_digit.is_empty() && rest_digit.bytes().all(|b| b.is_ascii_digit()) {
                let parsed = src.parse::<i64>().ok()?;
                let c = fold16(parsed as u64);
                self.nodes.push(Inode::Leaf {
                    key: None,
                    g: None,
                    c,
                    sig: format!("c{}", src),
                    mult: 1,
                    su: 0,
                    cnt: 1,
                    known: true,
                });
                return Some(self.nodes.len() - 1);
            }
            let mem = src.starts_with('[');
            if mem {
                if arg_t.srcs.len() != 2 || src0 != format!("[{}+0]", arg_t.srcs[1]) {
                    return None;
                }
                src = nm(&arg_t.srcs[1]).to_string();
                key = ks.and_then(|v| v.get(nd + 1).copied()).flatten();
            }
            let k = key?;
            let mut known = true;
            if src.starts_with('t') && src.len() > 1 && src[1..].bytes().all(|b| b.is_ascii_digit()) {
                if let Some(d) = self.lastdef(&src, arg_t.idx) {
                    if self.uses.get(&src).copied().unwrap_or(0) == 1 {
                        if !mem && d.op == "OPINTRINSIC" && d.srcs.len() == 2 {
                            return self.tree(d);
                        }
                        if !mem {
                            return None;
                        }
                        known = false;
                    }
                }
            }
            let &si = self.snap.get(&k)?;
            let g = g_of(self.f.syms[si].cls)?;
            let sname = self.names.get(&si).map(|s| s.as_str()).unwrap_or("?");
            self.nodes.push(Inode::Leaf {
                key: Some(k),
                g: Some(g),
                c: if mem { 8 } else { 0 },
                sig: if mem {
                    format!("[{}]", sname)
                } else {
                    sname.to_string()
                },
                mult: if mem { 256 } else { 1 },
                su: 0,
                cnt: 1,
                known,
            });
            Some(self.nodes.len() - 1)
        }

        fn tree(&mut self, t: &IlTuple) -> Option<usize> {
            if let Some(&res) = self.memo.get(&t.addr) {
                return res;
            }
            let mut ch = [0usize; 2];
            for k in 0..2 {
                let Some(a) = self.lastdef(nm(&t.srcs[k]), t.idx) else {
                    self.memo.insert(t.addr.clone(), None);
                    return None;
                };
                if a.op != "OPARG" || a.srcs.is_empty() {
                    self.memo.insert(t.addr.clone(), None);
                    return None;
                }
                let Some(nid) = self.leaf_of(a) else {
                    self.memo.insert(t.addr.clone(), None);
                    return None;
                };
                ch[k] = nid;
            }
            let mut ks = Vec::new();
            let mut ok = t.op == "OPINTRINSIC" && t.srcs.len() == 2;
            if ok {
                for s in &t.srcs {
                    if let Some(kv) = tkey(s) {
                        if !ks.contains(&kv) {
                            ks.push(kv);
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            ks.sort();
            let sorted = ok && self.isorts.contains_key(&ks);
            let intr = intrin(t).unwrap_or(0);
            self.nodes.push(Inode::Node {
                intrin: intr,
                sorted,
                ch,
            });
            let idx = self.nodes.len() - 1;
            self.memo.insert(t.addr.clone(), Some(idx));
            Some(idx)
        }
    }

    fn sig_of(nodes: &[Inode], n: usize) -> String {
        match &nodes[n] {
            Inode::Leaf { sig, .. } => sig.clone(),
            Inode::Node { intrin, sorted, ch } => {
                let mut c = [sig_of(nodes, ch[0]), sig_of(nodes, ch[1])];
                if *sorted {
                    c.sort();
                }
                format!("I{}({},{})", intrin, c[0], c[1])
            }
        }
    }

    let mut ctx = Ctx {
        t1,
        k1,
        defs: &defs,
        uses: &uses,
        snap,
        f,
        names,
        isorts,
        nodes: Vec::new(),
        memo: HashMap::new(),
    };

    let mut sites = Vec::new();
    let mut unknown = 0usize;
    for t in t1 {
        let Some(ev) = sortev(t).cloned() else { continue };
        let n = ctx.tree(t);
        let u = by2.get(t.addr.as_str()).copied();
        let intr = intrin(t).unwrap_or(0);
        let mut addrs = vec![t.addr.clone()];
        for s in &t.srcs {
            if let Some(d) = lastdef(nm(s), t.idx) {
                if d.op == "OPARG" {
                    addrs.push(d.addr.clone());
                }
            }
        }
        let wb = u.map_or(false, |ut| {
            SSE_WB_COMMUTE.contains(&intr) && sse_writeback(t2, ut)
        });
        let ours = if let Some(ut) = u {
            if ut.srcs.len() == 2 {
                let a = nm(&t.srcs[0]);
                let b = nm(&t.srcs[1]);
                let c0 = nm(&ut.srcs[0]);
                let c1 = nm(&ut.srcs[1]);
                if c0 == a && c1 == b {
                    Some([0, 1])
                } else if c0 == b && c1 == a {
                    Some([1, 0])
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let keys: Vec<Option<i64>> = t.srcs.iter().map(|s| tkey(s)).collect();
        let sh = il_shape(t, t1, &defs, 0);
        let cpos = u.map(|ut| ut.idx);
        let Some(n_id) = n else {
            unknown += 1;
            sites.push(IntrinSite {
                node: None,
                intrin: intr,
                line: t.line,
                ours,
                csig: None,
                cpos,
                sig: None,
                ev,
                keys,
                shape: sh,
                wb,
                addrs: addrs.clone(),
            });
            continue;
        };
        let cs = match &ctx.nodes[n_id] {
            Inode::Node { ch, .. } => [sig_of(&ctx.nodes, ch[0]), sig_of(&ctx.nodes, ch[1])],
            _ => unreachable!(),
        };
        let mut sorted_cs = cs.clone();
        sorted_cs.sort();
        sites.push(IntrinSite {
            node: Some(n_id),
            intrin: intr,
            line: t.line,
            ours,
            csig: Some(cs),
            cpos,
            sig: Some((intr, sorted_cs)),
            ev,
            keys,
            shape: sh,
            wb,
            addrs: addrs.clone(),
        });
    }
    let _ = lastdef;
    Ok((ctx.nodes, sites, unknown))
}

// ---------------------------------------------------------------- integer leaves from IL

const INT_FAM: [(&str, &str); 5] = [
    ("OPADD", "add"),
    ("OPOR", "or"),
    ("OPAND", "and"),
    ("OPMUL", "mul"),
    ("OPXOR", "xor"),
];
const ILFAM: [(&str, &str); 10] = [
    ("add", "add"),
    ("OPADD", "add"),
    ("OPAND", "and"),
    ("and", "and"),
    ("OPOR", "or"),
    ("or", "or"),
    ("OPXOR", "xor"),
    ("xor", "xor"),
    ("OPMUL", "mul"),
    ("imul", "mul"),
];
const IL_SORTED: [&str; 7] = ["OPADD", "OPMUL", "OPAND", "OPOR", "OPXOR", "OPEQ", "OPNE"];
const IL_OPBASE: i64 = 0x4f6;

fn int_fam_of(op: &str) -> Option<&'static str> {
    INT_FAM.iter().find(|&&(k, _)| k == op).map(|&(_, v)| v)
}

fn il_fam_of(op: &str) -> Option<&'static str> {
    ILFAM.iter().find(|&&(k, _)| k == op).map(|&(_, v)| v)
}

#[derive(Clone)]
struct IntVal {
    h: i64,
    cnt: i64,
    su: i64,
    plain: bool,
    terms: BTreeMap<(i64, char), i64>,
}

fn int_leaves(
    p1: &IlPass,
    sorts: &[&Sort],
) -> HashMap<(usize, usize), BTreeMap<(i64, char), i64>> {
    let tlist = &p1.tuples;
    let rmap = &p1.raws;
    let mut by: HashMap<&str, &IlTuple> = HashMap::new();
    let mut opsub: Option<i64> = None;
    for t in tlist {
        by.insert(t.addr.as_str(), t);
        if opsub.is_none() && t.op == "OPSUB" {
            if let Some(rw) = rmap.get(&t.addr) {
                if rw.opc.is_some() {
                    opsub = rw.opc;
                }
            }
        }
    }

    struct Ctx<'a> {
        rmap: &'a HashMap<String, IlRawTuple>,
        by: &'a HashMap<&'a str, &'a IlTuple>,
        opsub: Option<i64>,
        rmemo: HashMap<String, (Vec<usize>, HashMap<usize, Option<usize>>)>,
        memo: HashMap<String, Option<IntVal>>,
    }

    impl<'a> Ctx<'a> {
        fn real(&mut self, t: &IlTuple) -> (Vec<usize>, HashMap<usize, Option<usize>>) {
            if let Some(r) = self.rmemo.get(&t.addr) {
                return r.clone();
            }
            let rec = &self.rmap[&t.addr].ops;
            let nd = t.dsts.len();
            let mut base = HashMap::new();
            let mut used: HashSet<usize> = HashSet::new();
            for (i, x) in t.srcs.iter().enumerate() {
                if nd + i < rec.len() && rec[nd + i].opc == 0x4fe {
                    let nx = nm(x);
                    let inner = if nx.len() >= 2 { &nx[1..nx.len() - 1] } else { "" };
                    let want = inner.rsplit_once('+').map(|p| p.0).unwrap_or(inner);
                    let mut found = None;
                    for j in (i + 1)..t.srcs.len() {
                        if !used.contains(&j) && t.srcs[j] == want {
                            found = Some(j);
                            break;
                        }
                    }
                    if let Some(fj) = found {
                        used.insert(fj);
                    }
                    base.insert(i, found);
                }
            }
            let ridx: Vec<usize> = (0..t.srcs.len()).filter(|i| !used.contains(i)).collect();
            let res = (ridx, base);
            self.rmemo.insert(t.addr.clone(), res.clone());
            res
        }

        fn operand(&mut self, t: &IlTuple, i: usize) -> Option<IntVal> {
            let rec = &self.rmap[&t.addr].ops;
            let nd = t.dsts.len();
            if nd + i >= rec.len() {
                return None;
            }
            let ro = &rec[nd + i];
            if ro.opc == 0x4f7 {
                return Some(IntVal {
                    h: fold16(ro.c64),
                    cnt: 0,
                    su: 0,
                    plain: false,
                    terms: BTreeMap::new(),
                });
            }
            if ro.opc == 0x4fe {
                let (_, bmap) = self.real(t);
                let j = bmap.get(&i).copied().flatten()?;
                let b = self.operand(t, j)?;
                if !b.plain {
                    if ro.disp != 0 {
                        return None;
                    }
                    return Some(IntVal {
                        h: b.h,
                        cnt: b.cnt,
                        su: b.su,
                        plain: false,
                        terms: b.terms,
                    });
                }
                let mut terms = BTreeMap::new();
                for (k, m) in b.terms {
                    terms.insert(k, (m << 8) & 0xffff);
                }
                return Some(IntVal {
                    h: (fold16(ro.disp as u64) + 8 + (b.h << 8)) & 0xffff,
                    cnt: b.cnt,
                    su: b.su,
                    plain: false,
                    terms,
                });
            }
            if (ro.opc == 0x4fb || ro.opc == 0x4fc) && ro.key.is_some() {
                let k = ro.key.unwrap();
                let d = ro.sdef.as_deref().and_then(|s| self.by.get(s).copied());
                if ro.skind == Some(3) {
                    if let Some(dt) = d {
                        return self.tup(dt);
                    }
                    let mut terms = BTreeMap::new();
                    terms.insert((k, 't'), 1);
                    return Some(IntVal {
                        h: (k << 6) & 0xffff,
                        cnt: 1,
                        su: 0,
                        plain: true,
                        terms,
                    });
                }
                let mut terms = BTreeMap::new();
                terms.insert((k, 'n'), 1);
                return Some(IntVal {
                    h: h16(k),
                    cnt: 1,
                    su: 0,
                    plain: true,
                    terms,
                });
            }
            if ro.opc == 0x50c {
                return Some(IntVal {
                    h: 0,
                    cnt: 1,
                    su: 0,
                    plain: false,
                    terms: BTreeMap::new(),
                });
            }
            if ro.opc == 0x4fd && ro.key.is_some() {
                let k = ro.key.unwrap();
                if t.srcs[i].ends_with(":1008") {
                    let mut terms = BTreeMap::new();
                    terms.insert((k, 'k'), 1);
                    return Some(IntVal {
                        h: k & 0xffff,
                        cnt: 1,
                        su: 0,
                        plain: false,
                        terms,
                    });
                }
                let mut terms = BTreeMap::new();
                terms.insert((k, 'n'), 1);
                return Some(IntVal {
                    h: h16(k),
                    cnt: 1,
                    su: 0,
                    plain: false,
                    terms,
                });
            }
            None
        }

        fn tup(&mut self, t: &IlTuple) -> Option<IntVal> {
            if let Some(r) = self.memo.get(&t.addr) {
                return r.clone();
            }
            self.memo.insert(t.addr.clone(), None);
            let (idx, _) = self.real(t);
            let mut rs = Vec::with_capacity(idx.len());
            for &i in &idx {
                let Some(v) = self.operand(t, i) else {
                    return None;
                };
                rs.push(v);
            }
            let rw = &self.rmap[&t.addr];
            let Some(mut opc) = rw.opc else { return None };
            if t.op == "OPASSIGN" && rs.len() == 1 {
                let res = rs.into_iter().next().unwrap();
                self.memo.insert(t.addr.clone(), Some(res.clone()));
                return Some(res);
            }
            let c_neg = if rs.len() == 2 {
                let c = &rw.ops[t.dsts.len() + idx[1]];
                t.op == "OPADD" && c.opc == 0x4f7 && nm(&t.srcs[idx[1]]).starts_with('-')
            } else {
                false
            };
            if c_neg {
                let Some(osub) = self.opsub else { return None };
                let parsed = nm(&t.srcs[idx[1]]).parse::<i64>().ok()?;
                rs[1] = IntVal {
                    h: fold16(parsed.wrapping_neg() as u64),
                    cnt: 0,
                    su: 0,
                    plain: false,
                    terms: BTreeMap::new(),
                };
                opc = osub;
            } else if IL_SORTED.contains(&t.op.as_str()) {
                rs.sort_by_key(|r| -((r.su << 24) | (r.cnt << 16) | r.h));
            }
            let mut h = opc - IL_OPBASE;
            let mut terms: BTreeMap<(i64, char), i64> = BTreeMap::new();
            let mut cnt_sum = 0i64;
            let mut su_max = 0i64;
            for (n, r) in rs.iter().enumerate() {
                let sh = n & 7;
                h += r.h << sh;
                for (&k, &m) in &r.terms {
                    let e = terms.entry(k).or_insert(0);
                    *e = (*e + (m << sh)) & 0xffff;
                }
                cnt_sum += r.cnt;
                let cand_su = if n == 0 { r.su } else { r.su + 1 };
                if n == 0 || cand_su > su_max {
                    su_max = cand_su;
                }
            }
            let su = if rs.is_empty() { 0 } else { su_max }
                + if t.op == "OPINTRINSIC" { 5 } else { 0 };
            let res = IntVal {
                h: h & 0xffff,
                cnt: 1 + cnt_sum,
                su,
                plain: false,
                terms,
            };
            self.memo.insert(t.addr.clone(), Some(res.clone()));
            Some(res)
        }

        fn inner_of(&self, t: &IlTuple, i: usize) -> Option<&'a IlTuple> {
            let rec = &self.rmap[&t.addr].ops;
            let nd = t.dsts.len();
            if nd + i >= rec.len() {
                return None;
            }
            let sdef = rec[nd + i].sdef.as_deref()?;
            let d = self.by.get(sdef).copied()?;
            if d.op == t.op && d.addr != t.addr {
                Some(d)
            } else {
                None
            }
        }

        fn chain(&mut self, t: &'a IlTuple, depth: usize, out: &mut Vec<(&'a IlTuple, usize)>) {
            let (idx, _) = self.real(t);
            for i in idx {
                if depth < 64 {
                    if let Some(d) = self.inner_of(t, i) {
                        self.chain(d, depth + 1, out);
                        continue;
                    }
                }
                out.push((t, i));
            }
        }
    }

    let mut ctx = Ctx {
        rmap,
        by: &by,
        opsub,
        rmemo: HashMap::new(),
        memo: HashMap::new(),
    };

    let mut inner: HashSet<&str> = HashSet::new();
    for t in tlist {
        if int_fam_of(&t.op).is_some() {
            let (idx, _) = ctx.real(t);
            for i in idx {
                if let Some(d) = ctx.inner_of(t, i) {
                    inner.insert(d.addr.as_str());
                }
            }
        }
    }

    let mut cands: HashMap<(String, Vec<i64>), Vec<Vec<BTreeMap<(i64, char), i64>>>> = HashMap::new();
    for t in tlist {
        if int_fam_of(&t.op).is_some() && !inner.contains(t.addr.as_str()) {
            let mut ch = Vec::new();
            ctx.chain(t, 0, &mut ch);
            let mut r = Vec::with_capacity(ch.len());
            let mut ok = true;
            for (a, i) in ch {
                if let Some(v) = ctx.operand(a, i) {
                    r.push(v);
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok || r.len() < 2 {
                continue;
            }
            r.sort_by_key(|x| -((x.su << 24) | (x.cnt << 16) | x.h));
            let ws: Vec<i64> = r.iter().map(|x| (x.su << 24) | (x.cnt << 16) | x.h).collect();
            let terms: Vec<BTreeMap<(i64, char), i64>> = r.into_iter().map(|x| x.terms).collect();
            cands.entry((t.op.clone(), ws)).or_default().push(terms);
        }
    }

    let mut out = HashMap::new();
    for (ei, so) in sorts.iter().enumerate() {
        let key_w: Vec<i64> = so.ops.iter().map(|o| o.w.unwrap_or(0)).collect();
        if let Some(c) = cands.get_mut(&(so.opn.clone(), key_w)) {
            if !c.is_empty() {
                let first = c.remove(0);
                for (j, terms) in first.into_iter().enumerate() {
                    out.insert((ei, j), terms);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- SSE mnemonics & listing provenance

const NOWRITE: [&str; 12] = [
    "cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "ptest", "bt", "push", "jmp", "call",
    "ret",
];
const XMOV: [&str; 5] = ["movdqa", "movaps", "movapd", "movdqu", "movups"];

fn _ops(ins: &str) -> (String, Vec<String>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(\w+)\s*(.*)$").unwrap());
    let Some(c) = re.captures(ins.trim()) else {
        return (String::new(), Vec::new());
    };
    let op = c[1].to_string();
    let args = split_comma_outside_brackets(&c[2])
        .into_iter()
        .map(|x| x.to_string())
        .collect();
    (op, args)
}

fn writer(seq: &[(usize, String, Vec<String>)], k: usize, reg: &str, depth: usize) -> Option<usize> {
    for j in (0..k).rev() {
        let (_, ref op, ref a) = seq[j];
        if !a.is_empty()
            && a[0] == reg
            && !NOWRITE.contains(&op.as_str())
            && !op.starts_with('j')
        {
            if XMOV.contains(&op.as_str()) && a.len() == 2 && a[1].starts_with("xmm") && depth < 16 {
                return writer(seq, j, &a[1], depth + 1);
            }
            return Some(j);
        }
    }
    None
}

const SSE_INTRIN_1700: &[(i64, &str)] = &[
    (16, "andps"), (438, "addss"), (439, "addps"), (440, "subss"), (441, "subps"),
    (442, "mulss"), (443, "mulps"), (444, "divss"), (445, "divps"), (446, "sqrtss"),
    (447, "sqrtps"), (448, "rcpss"), (449, "rcpps"), (450, "rsqrtss"), (451, "rsqrtps"),
    (452, "minss"), (453, "minps"), (454, "maxss"), (455, "maxps"), (456, "andps"),
    (457, "andnps"), (458, "orps"), (459, "xorps"), (460, "cmpeqss"), (461, "cmpeqps"),
    (462, "cmpltss"), (463, "cmpltps"), (464, "cmpless"), (465, "cmpleps"), (466, "cmpltss"),
    (467, "cmpltps"), (468, "cmpless"), (469, "cmpleps"), (470, "cmpneqss"), (471, "cmpneqps"),
    (472, "cmpnltss"), (473, "cmpnltps"), (474, "cmpnless"), (475, "cmpnleps"), (476, "cmpnltss"),
    (477, "cmpnltps"), (478, "cmpnless"), (479, "cmpnleps"), (480, "cmpordss"), (481, "cmpordps"),
    (482, "cmpunordss"), (483, "cmpunordps"), (488, "cvtsi2ss"), (490, "shufps"), (491, "unpckhps"),
    (492, "unpcklps"), (497, "movmskps"), (509, "shufps"), (512, "xorps"), (514, "shufps"),
    (516, "shufps"), (519, "shufps"), (521, "shufps"), (532, "movlhps"), (533, "movhlps"),
    (577, "comiss"), (578, "comiss"), (579, "comiss"), (580, "comiss"), (581, "comiss"),
    (582, "comiss"), (583, "ucomiss"), (584, "ucomiss"), (585, "ucomiss"), (586, "ucomiss"),
    (587, "ucomiss"), (588, "ucomiss"), (602, "addsd"), (603, "addpd"), (604, "divsd"),
    (605, "divpd"), (606, "maxsd"), (607, "maxpd"), (608, "minsd"), (609, "minpd"),
    (610, "mulsd"), (611, "mulpd"), (612, "sqrtsd"), (613, "sqrtpd"), (614, "subsd"),
    (615, "subpd"), (616, "andnpd"), (617, "andpd"), (618, "orpd"), (619, "xorpd"),
    (620, "cmpeqpd"), (621, "cmpltpd"), (622, "cmplepd"), (623, "cmpltpd"), (624, "cmplepd"),
    (625, "cmpordpd"), (626, "cmpunordpd"), (627, "cmpneqpd"), (628, "cmpnltpd"), (629, "cmpnlepd"),
    (630, "cmpnltpd"), (631, "cmpnlepd"), (632, "cmpeqsd"), (633, "cmpltsd"), (634, "cmplesd"),
    (635, "cmpltsd"), (636, "cmplesd"), (637, "cmpordsd"), (638, "cmpunordsd"), (639, "cmpneqsd"),
    (640, "cmpnltsd"), (641, "cmpnlesd"), (642, "cmpnltsd"), (643, "cmpnlesd"), (644, "comisd"),
    (645, "comisd"), (646, "comisd"), (647, "comisd"), (648, "comisd"), (649, "comisd"),
    (650, "ucomisd"), (651, "ucomisd"), (652, "ucomisd"), (653, "ucomisd"), (654, "ucomisd"),
    (655, "ucomisd"), (656, "cvtpd2ps"), (657, "cvtps2pd"), (658, "cvtdq2pd"), (659, "cvtpd2dq"),
    (661, "cvtsd2ss"), (662, "cvtsi2sd"), (663, "cvtss2sd"), (664, "cvttpd2dq"), (666, "cvtdq2ps"),
    (667, "cvtps2dq"), (668, "cvttps2dq"), (672, "unpckhpd"), (673, "unpcklpd"), (674, "movmskpd"),
    (675, "shufpd"), (677, "shufpd"), (678, "shufpd"), (684, "unpcklpd"), (685, "unpcklpd"),
    (686, "unpcklpd"), (687, "xorps"), (690, "shufpd"), (693, "shufpd"), (696, "paddb"),
    (697, "paddw"), (698, "paddd"), (700, "paddq"), (701, "paddsb"), (702, "paddsw"),
    (703, "paddusb"), (704, "paddusw"), (705, "pavgb"), (706, "pavgw"), (707, "pmaddwd"),
    (708, "pmaxsw"), (709, "pmaxub"), (710, "pminsw"), (711, "pminub"), (712, "pmulhw"),
    (713, "pmulhuw"), (714, "pmullw"), (716, "pmuludq"), (717, "psadbw"), (718, "psubb"),
    (719, "psubw"), (720, "psubd"), (722, "psubq"), (723, "psubsb"), (724, "psubsw"),
    (725, "psubusb"), (726, "psubusw"), (727, "pandn"), (728, "pand"), (729, "por"),
    (730, "pxor"), (731, "pslldq"), (732, "psllw"), (733, "psllw"), (734, "pslld"),
    (735, "pslld"), (736, "psllq"), (737, "psllq"), (738, "psraw"), (739, "psraw"),
    (740, "psrad"), (741, "psrad"), (742, "psrldq"), (743, "psrlw"), (744, "psrlw"),
    (745, "psrld"), (746, "psrld"), (747, "psrlq"), (748, "psrlq"), (749, "pcmpeqb"),
    (750, "pcmpeqw"), (751, "pcmpeqd"), (752, "pcmpgtb"), (753, "pcmpgtw"), (754, "pcmpgtd"),
    (755, "pcmpgtb"), (756, "pcmpgtw"), (757, "pcmpgtd"), (760, "packsswb"), (761, "packssdw"),
    (762, "packuswb"), (763, "pextrw"), (764, "pinsrw"), (765, "pmovmskb"), (766, "pshufd"),
    (767, "pshufhw"), (768, "pshuflw"), (769, "punpckhbw"), (770, "punpckhwd"), (771, "punpckhdq"),
    (772, "punpckhqdq"), (773, "punpcklbw"), (774, "punpcklwd"), (775, "punpckldq"), (776, "punpcklqdq"),
    (785, "pshufd"), (793, "xorps"), (1341, "cvtsi2sd"), (1342, "cvtsi2ss"), (1350, "punpcklqdq"),
    (1351, "punpcklqdq"), (1489, "addsubps"), (1490, "addsubpd"), (1491, "haddps"), (1492, "haddpd"),
    (1493, "hsubps"), (1494, "hsubpd"), (1497, "movddup"), (1498, "movddup"), (1499, "movshdup"),
    (1500, "movsldup"), (1640, "phaddw"), (1641, "phaddd"), (1642, "phaddsw"), (1643, "phsubw"),
    (1644, "phsubd"), (1645, "phsubsw"), (1646, "pmaddubsw"), (1647, "pmulhrsw"), (1648, "pshufb"),
    (1649, "psignb"), (1650, "psignw"), (1651, "psignd"), (1652, "palignr"), (1653, "pabsb"),
    (1654, "pabsw"), (1655, "pabsd"), (1865, "extrq"), (1866, "extrq"), (1867, "insertq"),
    (1881, "cvtsi2sd"), (1886, "cvtsi2ss"), (1887, "pblendvb"), (1888, "pblendw"), (1889, "blendps"),
    (1890, "blendvps"), (1891, "blendpd"), (1892, "blendvpd"), (1893, "dpps"), (1894, "dppd"),
    (1895, "pcmpeqq"), (1896, "pcmpgtq"), (1897, "pminsb"), (1898, "pmaxsb"), (1899, "pminuw"),
    (1900, "pmaxuw"), (1901, "pminsd"), (1902, "pmaxsd"), (1903, "pminud"), (1904, "pmaxud"),
    (1905, "pmulld"), (1906, "pmuldq"), (1907, "ptest"), (1908, "ptest"), (1909, "ptest"),
    (1910, "insertps"), (1911, "extractps"), (1912, "pinsrb"), (1913, "pinsrd"), (1914, "pinsrq"),
    (1915, "pextrb"), (1916, "pextrd"), (1917, "pextrq"), (1918, "phminposuw"), (1919, "roundpd"),
    (1920, "roundsd"), (1921, "roundps"), (1922, "roundss"), (1923, "pmovsxbd"), (1924, "pmovsxwd"),
    (1925, "pmovsxbq"), (1926, "pmovsxdq"), (1927, "pmovsxwq"), (1928, "pmovsxbw"), (1929, "pmovzxbd"),
    (1930, "pmovzxwd"), (1931, "pmovzxbq"), (1932, "pmovzxdq"), (1933, "pmovzxwq"), (1934, "pmovzxbw"),
    (1935, "packusdw"), (1936, "mpsadbw"), (1938, "pcmpistri"), (1939, "pcmpistrm"), (1940, "pcmpistri"),
    (1941, "pcmpistri"), (1942, "pcmpistri"), (1943, "pcmpistri"), (1944, "pcmpistri"), (1945, "pcmpestri"),
    (1946, "pcmpestrm"), (1947, "pcmpestri"), (1948, "pcmpestri"), (1949, "pcmpestri"), (1950, "pcmpestri"),
    (1951, "pcmpestri"),
];

fn sse_intrin_1700_lookup(id: i64) -> Option<&'static str> {
    SSE_INTRIN_1700
        .iter()
        .find(|&&(k, _)| k == id)
        .map(|&(_, v)| v)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ProdTag {
    I(i64),
    X,
}

fn intrin_mnemonics(
    passes: &[IlPass],
    full_path: &str,
) -> Result<(HashMap<i64, String>, HashMap<i64, f64>), String> {
    let t1 = &passes[1].tuples;
    let t2 = &passes[2].tuples;
    let alive: HashSet<&str> = t2.iter().map(|t| t.addr.as_str()).collect();
    let mut defs: HashMap<String, Vec<usize>> = HashMap::new();
    for (ti, t) in t1.iter().enumerate() {
        for d in &t.dsts {
            defs.entry(nm(d).to_string()).or_default().push(ti);
        }
    }
    let lastdef = |name: &str, before: usize| -> Option<&IlTuple> {
        let v = defs.get(name)?;
        v.iter().rev().find(|&&idx| idx < before).map(|&idx| &t1[idx])
    };
    let is_var = |s: &str| {
        let n = nm(s);
        (n.starts_with('t') || n.starts_with('s'))
            && n.len() > 1
            && n[1..].bytes().all(|b| b.is_ascii_digit())
    };
    let mut ilp: HashMap<i64, Vec<Vec<ProdTag>>> = HashMap::new();
    for t in t1 {
        if t.op == "OPINTRINSIC" && alive.contains(t.addr.as_str()) {
            let mut prods = Vec::new();
            for s in &t.srcs {
                if !is_var(s) {
                    continue;
                }
                let mut d = lastdef(nm(s), t.idx);
                let mut n = 0;
                while let Some(dt) = d {
                    if (dt.op == "OPARG" || dt.op == "OPASSIGN")
                        && dt.srcs.len() == 1
                        && is_var(&dt.srcs[0])
                        && n < 8
                    {
                        d = lastdef(nm(&dt.srcs[0]), dt.idx);
                        n += 1;
                    } else {
                        break;
                    }
                }
                if let Some(dt) = d {
                    if dt.op == "OPINTRINSIC" {
                        if let Some(iv) = intrin(dt) {
                            prods.push(ProdTag::I(iv));
                            continue;
                        }
                    }
                }
                prods.push(ProdTag::X);
            }
            if let Some(iv) = intrin(t) {
                ilp.entry(iv).or_default().push(prods);
            }
        }
    }

    let pairs = listing_pairs(full_path)?;
    let mut seq = Vec::new();
    for (r, (_, o)) in pairs.into_iter().enumerate() {
        if let Some(os) = o {
            let (op, a) = _ops(&os);
            seq.push((r, op, a));
        }
    }
    let mut lsp: HashMap<String, Vec<Vec<Option<usize>>>> = HashMap::new();
    for (k, (_, op, a)) in seq.iter().enumerate() {
        if !a.iter().any(|v| v.starts_with("xmm")) || XMOV.contains(&op.as_str()) {
            continue;
        }
        let reads: &[String] = if SSE_SHUF.contains(&op.as_str()) {
            if a.len() >= 2 { &a[1..a.len() - 1] } else { &[] }
        } else if SSE_NODST.iter().any(|p| op.starts_with(p)) {
            if !a.is_empty() { &a[1..] } else { &[] }
        } else {
            &a[..]
        };
        let row: Vec<Option<usize>> = reads
            .iter()
            .filter(|v| !v.starts_with("0x") && !v.starts_with('-'))
            .map(|v| {
                if !v.starts_with("xmm") {
                    None
                } else {
                    writer(&seq, k, v, 0)
                }
            })
            .collect();
        lsp.entry(op.clone()).or_default().push(row);
    }

    let m_map: HashMap<i64, String> = ilp
        .keys()
        .filter_map(|&i| sse_intrin_1700_lookup(i).map(|mn| (i, mn.to_string())))
        .collect();
    let mv: HashSet<&str> = m_map.values().map(|s| s.as_str()).collect();
    let icnt: HashSet<usize> = ilp.values().map(|v| v.len()).collect();
    let lcnt: HashSet<usize> = lsp.values().map(|v| v.len()).collect();

    let mut agree = HashMap::new();
    for (&i, mn) in &m_map {
        let mut ca: HashMap<Vec<String>, usize> = HashMap::new();
        for ps in &ilp[&i] {
            let mut row: Vec<String> = ps
                .iter()
                .map(|p| match p {
                    ProdTag::I(pid) => {
                        if let Some(mname) = m_map.get(pid) {
                            mname.clone()
                        } else if let Some(v) = ilp.get(pid) {
                            if lcnt.contains(&v.len()) {
                                format!("n{}", v.len())
                            } else {
                                "x".to_string()
                            }
                        } else {
                            "x".to_string()
                        }
                    }
                    ProdTag::X => "x".to_string(),
                })
                .collect();
            row.sort();
            *ca.entry(row).or_insert(0) += 1;
        }
        let mut cb: HashMap<Vec<String>, usize> = HashMap::new();
        if let Some(lrows) = lsp.get(mn.as_str()) {
            for ps in lrows {
                let mut row: Vec<String> = ps
                    .iter()
                    .map(|jopt| match jopt {
                        None => "x".to_string(),
                        Some(j) => {
                            let sop = &seq[*j].1;
                            if mv.contains(sop.as_str()) {
                                sop.clone()
                            } else if let Some(v) = lsp.get(sop.as_str()) {
                                if icnt.contains(&v.len()) {
                                    format!("n{}", v.len())
                                } else {
                                    "x".to_string()
                                }
                            } else {
                                "x".to_string()
                            }
                        }
                    })
                    .collect();
                row.sort();
                *cb.entry(row).or_insert(0) += 1;
            }
        }
        let mut common = 0usize;
        for (k, v1) in &ca {
            if let Some(v2) = cb.get(k) {
                common += (*v1).min(*v2);
            }
        }
        let denom = ilp[&i].len().max(1) as f64;
        agree.insert(i, common as f64 / denom);
    }
    Ok((m_map, agree))
}

// ---------------------------------------------------------------- Vals hash-consing & x64 analysis

#[derive(Clone, PartialEq, Eq, Hash)]
enum VNode {
    C(i64),
    In(String),
    Lo(i64, usize),
    Ins(i64, usize, usize),
    RipName(String),
    RipAnon(usize),
    Seg(String, Option<String>),
    Ld(i64, usize),
    T(String),
    Sum(i64, Vec<(usize, i64)>),
    N(String, Vec<usize>),
    N2(String, usize, usize),
    Ext(String, i64, usize),
    Fl(String, usize, Option<usize>),
    Ret(usize, String),
    Clob(usize, String),
    OpSimple(String, usize),
    OpMulDiv(String, char, usize, usize, usize),
    OpCmov(String, usize, usize, usize),
    OpGeneric(String, usize, Vec<usize>),
}

struct Vals {
    ids: HashMap<VNode, usize>,
    node: Vec<VNode>,
}

impl Vals {
    fn new() -> Self {
        Self {
            ids: HashMap::new(),
            node: Vec::new(),
        }
    }

    fn mk(&mut self, n: VNode) -> usize {
        if let Some(&i) = self.ids.get(&n) {
            return i;
        }
        let i = self.node.len();
        self.ids.insert(n.clone(), i);
        self.node.push(n);
        i
    }

    fn c(&mut self, n: i64) -> usize {
        self.mk(VNode::C(n))
    }

    fn lin(&mut self, terms: &[(usize, i64)], c_in: i64) -> usize {
        let mut c: i128 = c_in as i128;
        let mut acc: HashMap<usize, i128> = HashMap::new();
        for &(v, k) in terms {
            match self.node[v].clone() {
                VNode::C(cv) => c += (k as i128) * (cv as i128),
                VNode::Sum(sc, sts) => {
                    c += (k as i128) * (sc as i128);
                    for (v2, k2) in sts {
                        *acc.entry(v2).or_insert(0) += (k as i128) * (k2 as i128);
                    }
                }
                _ => *acc.entry(v).or_insert(0) += k as i128,
            }
        }
        let c64 = s64(c);
        let mut ts: Vec<(usize, i64)> = acc
            .into_iter()
            .map(|(v, k)| (v, s64(k)))
            .filter(|&(_, k)| k != 0)
            .collect();
        ts.sort();
        if ts.is_empty() {
            return self.c(c64);
        }
        if c64 == 0 && ts.len() == 1 && ts[0].1 == 1 {
            return ts[0].0;
        }
        self.mk(VNode::Sum(c64, ts))
    }

    fn comm(&mut self, op: &str, vs: &[usize]) -> usize {
        let mut flat = Vec::new();
        for &v in vs {
            if let VNode::N(ref nop, ref nargs) = self.node[v] {
                if nop == op {
                    flat.extend_from_slice(nargs);
                    continue;
                }
            }
            flat.push(v);
        }
        if op == "mul" {
            let mut k: i128 = 1;
            let mut rest = Vec::new();
            for &v in &flat {
                if let VNode::C(cv) = self.node[v] {
                    k = s64(k * (cv as i128)) as i128;
                } else {
                    rest.push(v);
                }
            }
            let k64 = s64(k);
            if rest.is_empty() || k64 == 0 {
                return self.c(k64);
            }
            if rest.len() == 1 {
                return self.lin(&[(rest[0], k64)], 0);
            }
            flat = rest;
            if k64 != 1 {
                flat.push(self.c(k64));
            }
        } else if op == "xor" || op == "vxor" {
            let mut cnt: HashMap<usize, usize> = HashMap::new();
            for &v in &flat {
                *cnt.entry(v).or_insert(0) += 1;
            }
            flat = cnt
                .into_iter()
                .filter(|&(_, n)| (n & 1) == 1)
                .map(|(v, _)| v)
                .collect();
        } else {
            flat.sort_unstable();
            flat.dedup();
        }
        if flat.is_empty() {
            return self.c(0);
        }
        if flat.len() == 1 {
            return flat[0];
        }
        flat.sort_unstable();
        self.mk(VNode::N(op.to_string(), flat))
    }
}

fn val_shape(
    v_pool: &Vals,
    v: usize,
    depth: usize,
    ops: Option<&HashSet<String>>,
) -> RawShape {
    let (f, ch): (&str, Vec<usize>) = match &v_pool.node[v] {
        VNode::N(op, args) if op == "vand" || op == "vor" || op == "vxor" => {
            (op.as_str(), args.clone())
        }
        VNode::N2(op, a, b) => (op.as_str(), vec![*a, *b]),
        VNode::OpGeneric(mn, _, vs) if ops.map_or(false, |o| o.contains(mn)) => {
            if depth >= SHAPE_DEPTH {
                return RawShape::D;
            }
            let slice = if SSE_NODST.iter().any(|p| mn.starts_with(p))
                || SSE_SHUF.iter().any(|p| mn.starts_with(p))
            {
                if vs.is_empty() { &[] } else { &vs[1..] }
            } else {
                &vs[..]
            };
            let mut subs: Vec<RawShape> = slice
                .iter()
                .map(|&c| val_shape(v_pool, c, depth + 1, ops))
                .collect();
            subs.sort_by_key(shape_repr);
            return RawShape::O(mn.clone(), subs);
        }
        _ => return RawShape::X,
    };
    if depth >= SHAPE_DEPTH {
        return RawShape::D;
    }
    let mut subs: Vec<RawShape> = ch
        .iter()
        .map(|&c| val_shape(v_pool, c, depth + 1, ops))
        .collect();
    subs.sort_by_key(shape_repr);
    RawShape::F(f.to_string(), subs)
}

/// `val_shape` with each load keyed by its address: `[c+0x40]` (a computed base: several terms or a scaled one, as a
/// tree node pointer `idx*0x70 + base`) or `[l+0x50]` (one plain register: a leaf pointer), and the operands of a
/// non-commutative op in their order. Tells apart the look-alike compares of one and/and-not tree (x/y/z: q.lo <=
/// node.hi against node.lo <= q.hi), whose plain shapes are the same.
fn val_detail(v_pool: &Vals, v: usize, depth: usize) -> String {
    if depth >= SHAPE_DEPTH + 2 {
        return "d".to_string();
    }
    match &v_pool.node[v] {
        VNode::Ld(_, a) => match &v_pool.node[*a] {
            VNode::Sum(c, ts) if ts.len() == 1 && ts[0].1 == 1 => format!("[l{:+#x}]", c),
            VNode::Sum(c, _) => format!("[c{:+#x}]", c),
            _ => "[l+0x0]".to_string(),
        },
        VNode::OpGeneric(mn, _, vs) => {
            let skip = SSE_NODST.iter().chain(SSE_SHUF.iter()).any(|p| mn.starts_with(p)) as usize;
            let ch: Vec<String> = vs.iter().skip(skip).map(|&c| val_detail(v_pool, c, depth + 1)).collect();
            format!("{}({})", mn, ch.join(","))
        }
        VNode::N(op, args) => {
            let mut ch: Vec<String> = args.iter().map(|&c| val_detail(v_pool, c, depth + 1)).collect();
            ch.sort();
            format!("{}({})", op, ch.join(","))
        }
        VNode::N2(op, a, b) => {
            let mut ch = [val_detail(v_pool, *a, depth + 1), val_detail(v_pool, *b, depth + 1)];
            ch.sort();
            format!("{}({})", op, ch.join(","))
        }
        _ => "x".to_string(),
    }
}

fn x64_regs_map() -> &'static HashMap<String, (&'static str, i64)> {
    static MAP: OnceLock<HashMap<String, (&'static str, i64)>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut r = HashMap::new();
        let base = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        for n in base {
            r.insert(n.to_string(), (n, 8));
            r.insert(format!("e{}", &n[1..]), (n, 4));
            r.insert(n[1..].to_string(), (n, 2));
        }
        let low1 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
        for (a, n) in low1.iter().zip(base.iter()) {
            r.insert((*a).to_string(), (*n, 1));
        }
        let hi1 = ["ah", "ch", "dh", "bh"];
        for (a, n) in hi1.iter().zip(["rax", "rcx", "rdx", "rbx"].iter()) {
            r.insert((*a).to_string(), (*n, 0));
        }
        const R8_15: [&str; 8] = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        for n in R8_15 {
            r.insert(n.to_string(), (n, 8));
            r.insert(format!("{}d", n), (n, 4));
            r.insert(format!("{}w", n), (n, 2));
            r.insert(format!("{}b", n), (n, 1));
        }
        for i in 0..32 {
            let xname: &'static str = Box::leak(format!("xmm{}", i).into_boxed_str());
            r.insert(xname.to_string(), (xname, 16));
            r.insert(format!("ymm{}", i), (xname, 32));
        }
        r
    })
}

fn x64_size_lookup(s: &str) -> i64 {
    match s {
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "qword" => 8,
        "xmmword" => 16,
        "ymmword" => 32,
        "tbyte" => 10,
        "fword" => 6,
        _ => 0,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum X64Op {
    Reg(&'static str, i64),
    Mem {
        size: i64,
        base: Option<&'static str>,
        index: Option<&'static str>,
        scale: i64,
        disp: i64,
        rip_name: Option<String>,
        seg: Option<String>,
    },
    Imm(i64),
    Text(String),
}

fn parse_py_int(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let u = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i128::from_str_radix(h, 16).ok()?
    } else if let Some(o) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
        i128::from_str_radix(o, 8).ok()?
    } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        i128::from_str_radix(b, 2).ok()?
    } else {
        body.parse::<i128>().ok()?
    };
    Some(s64(if neg { -u } else { u }))
}

fn x64_op(x: &str) -> X64Op {
    static MEM_RE: OnceLock<Regex> = OnceLock::new();
    let regs = x64_regs_map();
    if let Some(&(r64, w)) = regs.get(x) {
        return X64Op::Reg(r64, w);
    }
    let mem_re = MEM_RE.get_or_init(|| Regex::new(r"^(?:(\w+) ptr )?(?:(\w\w):)?\[(.*)\]$").unwrap());
    if let Some(c) = mem_re.captures(x) {
        let size = c.get(1).map_or(0, |m| x64_size_lookup(m.as_str()));
        let seg = c.get(2).map(|m| m.as_str().to_string());
        let inner = c[3].trim();
        if inner.starts_with("rip") {
            let rname = inner
                .split_once("-> ")
                .map(|p| p.1.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            return X64Op::Mem {
                size,
                base: None,
                index: None,
                scale: 1,
                disp: 0,
                rip_name: rname,
                seg: Some("rip".to_string()),
            };
        }
        let mut base: Option<&'static str> = None;
        let mut index: Option<&'static str> = None;
        let mut scale: i64 = 1;
        let mut disp: i64 = 0;

        // Split on " + " or " - " just like Python re.split(r" ([+-]) ", inner)
        let mut tokens: Vec<(bool, &str)> = Vec::new();
        let mut pos = 0usize;
        let mut cur_neg = false;
        while let Some(rel) = inner[pos..].find(" + ").or_else(|| inner[pos..].find(" - ")) {
            // Find earliest occurrence of either " + " or " - "
            let p_plus = inner[pos..].find(" + ");
            let p_minus = inner[pos..].find(" - ");
            let (off, is_minus) = match (p_plus, p_minus) {
                (Some(a), Some(b)) => {
                    if a <= b { (a, false) } else { (b, true) }
                }
                (Some(a), None) => (a, false),
                (None, Some(b)) => (b, true),
                (None, None) => {
                    let _ = rel;
                    unreachable!()
                }
            };
            tokens.push((cur_neg, inner[pos..pos + off].trim()));
            pos += off + 3;
            cur_neg = is_minus;
        }
        tokens.push((cur_neg, inner[pos..].trim()));

        for (neg, t) in tokens {
            let (r, sc) = match t.split_once('*') {
                Some((a, b)) => (a, Some(b)),
                None => (t, None),
            };
            if let Some(&(r64, _)) = regs.get(r) {
                if sc.is_some() || base.is_some() {
                    index = Some(r64);
                    scale = sc.and_then(|s| s.parse::<i64>().ok()).unwrap_or(1);
                } else {
                    base = Some(r64);
                }
            } else if let Some(val) = parse_py_int(t) {
                let d: i128 = if neg {
                    (disp as i128) - (val as i128)
                } else {
                    (disp as i128) + (val as i128)
                };
                disp = s64(d);
            } else {
                return X64Op::Text(x.to_string());
            }
        }
        return X64Op::Mem {
            size,
            base,
            index,
            scale,
            disp,
            rip_name: None,
            seg,
        };
    }
    if let Some(val) = parse_py_int(x) {
        return X64Op::Imm(val);
    }
    X64Op::Text(x.to_string())
}

fn x64_ins(text: &str) -> (String, Vec<X64Op>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^(?:(?:rep\w*|lock|notrack|bnd)\s+)?(\w+)\s*(.*)$").unwrap()
    });
    let Some(c) = re.captures(text.trim()) else {
        return (String::new(), Vec::new());
    };
    let ops = split_comma_outside_brackets(&c[2])
        .into_iter()
        .map(x64_op)
        .collect();
    (c[1].to_string(), ops)
}

const X64_COPY: [&str; 10] = [
    "mov", "movabs", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movq", "movd",
];
const INT_NOWRITE: [&str; 12] = [
    "cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "ptest", "bt", "nop", "ret", "jmp",
    "int3",
];
const X64_VBIT: [(&str, &str); 9] = [
    ("andps", "and"), ("andpd", "and"), ("pand", "and"), ("orps", "or"), ("orpd", "or"),
    ("por", "or"), ("xorps", "xor"), ("xorpd", "xor"), ("pxor", "xor"),
];
const X64_VCOMM: [&str; 28] = [
    "paddb", "paddw", "paddd", "paddq", "pmullw", "pmulld", "pmuludq", "pmaddwd", "pcmpeqb",
    "pcmpeqw", "pcmpeqd", "pcmpeqq", "pminub", "pmaxub", "pminsw", "pmaxsw", "pminsd", "pmaxsd",
    "pminud", "pmaxud", "pavgb", "pavgw", "addps", "addpd", "mulps", "mulpd", "minps", "maxps",
];
// Note: cmpeqps too! Let's include cmpeqps via helper function.
fn x64_vbit_of(mn: &str) -> Option<&'static str> {
    X64_VBIT.iter().find(|&&(k, _)| k == mn).map(|&(_, v)| v)
}

fn is_x64_vcomm(mn: &str) -> bool {
    mn == "cmpeqps" || X64_VCOMM.contains(&mn)
}

fn x64_ext_of(mn: &str) -> Option<&'static str> {
    match mn {
        "movzx" => Some("zx"),
        "movsx" | "movsxd" => Some("sx"),
        _ => None,
    }
}

fn x64_fam_of(mn: &str) -> Option<&'static str> {
    match mn {
        "add" => Some("add"),
        "or" => Some("or"),
        "and" | "test" => Some("and"),
        "xor" => Some("xor"),
        "imul" => Some("mul"),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SiteKey {
    Sib(String, i64),
    Bin(String, i64),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum SiteExtra {
    Sib(String, usize, i64, i64),
    Bin(String, i64),
}

#[derive(Clone, Debug)]
struct AsmSite {
    kind: &'static str,
    fam: &'static str,
    k: usize,
    row: usize,
    ops: Vec<usize>,
    spine: usize,
    prev: Option<isize>,
    cand: Vec<(usize, &'static str, Option<usize>)>,
    dreg: Option<&'static str>,
    key: SiteKey,
    extra: SiteExtra,
    root: bool,
    forced: Option<&'static str>,
}

fn asm_values(
    v_pool: &mut Vals,
    seq: &[(usize, String)],
    mut sse: Option<&mut HashMap<usize, (String, usize, usize)>>,
    fwd: bool,
) -> Vec<AsmSite> {
    let mut reg: HashMap<&'static str, usize> = HashMap::new();
    let mut ver: HashMap<&'static str, usize> = HashMap::new();
    let mut uses: HashMap<usize, usize> = HashMap::new();
    let mut sites: Vec<AsmSite> = Vec::new();
    let mut at: HashMap<usize, usize> = HashMap::new();
    let mut ncall = 0usize;
    let mut nrip = 0usize;
    let mut flags = v_pool.mk(VNode::In("flags".to_string()));
    let mut slots: HashMap<(i64, usize), usize> = HashMap::new();

    let raw = |vp: &mut Vals, rmap: &HashMap<&'static str, usize>, r: &'static str| -> usize {
        if let Some(&id) = rmap.get(r) {
            id
        } else {
            vp.mk(VNode::In(r.to_string()))
        }
    };

    let rd = |vp: &mut Vals,
              rmap: &HashMap<&'static str, usize>,
              vmap: &HashMap<&'static str, usize>,
              umap: &mut HashMap<usize, usize>,
              r: &'static str,
              w: i64| -> usize {
        if let Some(&kv) = vmap.get(r) {
            *umap.entry(kv).or_insert(0) += 1;
        }
        let rv = raw(vp, rmap, r);
        if w >= 4 {
            rv
        } else {
            vp.mk(VNode::Lo(w, rv))
        }
    };

    for (k, (row, text)) in seq.iter().enumerate() {
        let (mn, p) = x64_ins(text);
        if mn.is_empty() || mn == "nop" {
            continue;
        }
        let mut a_addrs = Vec::with_capacity(p.len());
        for o in &p {
            match o {
                X64Op::Mem { base, index, scale, disp, rip_name, seg, .. } => {
                    if seg.as_deref() == Some("rip") {
                        if let Some(rn) = rip_name {
                            a_addrs.push(Some(v_pool.mk(VNode::RipName(rn.clone()))));
                        } else {
                            nrip += 1;
                            a_addrs.push(Some(v_pool.mk(VNode::RipAnon(nrip))));
                        }
                    } else if let Some(s) = seg {
                        a_addrs.push(Some(v_pool.mk(VNode::Seg(s.clone(), Some(disp.to_string())))));
                    } else {
                        let mut ts = Vec::new();
                        if let Some(b) = base {
                            ts.push((rd(v_pool, &reg, &ver, &mut uses, b, 8), 1));
                        }
                        if let Some(ix) = index {
                            ts.push((rd(v_pool, &reg, &ver, &mut uses, ix, 8), *scale));
                        }
                        a_addrs.push(Some(v_pool.lin(&ts, *disp)));
                    }
                }
                _ => a_addrs.push(None),
            }
        }
        for (j, o) in p.iter().enumerate() {
            if let X64Op::Mem { size, base: Some(b), index: Some(ix), scale: 1, disp, .. } = o {
                if b != ix {
                    let rb = raw(v_pool, &reg, b);
                    let ri = raw(v_pool, &reg, ix);
                    sites.push(AsmSite {
                        kind: "sib",
                        fam: "add",
                        k,
                        row: *row,
                        ops: vec![rb, ri],
                        spine: 0,
                        prev: None,
                        cand: vec![(0, b, ver.get(b).copied())],
                        dreg: None,
                        key: SiteKey::Sib(
                            if mn == "lea" { "lea".to_string() } else { size.to_string() },
                            *disp,
                        ),
                        extra: SiteExtra::Sib(mn.clone(), j, *size, *disp),
                        root: false,
                        forced: None,
                    });
                }
            }
        }

        let val = |j: usize,
                   vp: &mut Vals,
                   rmap: &HashMap<&'static str, usize>,
                   vmap: &HashMap<&'static str, usize>,
                   umap: &mut HashMap<usize, usize>,
                   smap: &HashMap<(i64, usize), usize>| -> usize {
            match &p[j] {
                X64Op::Reg(r, w) => rd(vp, rmap, vmap, umap, r, *w),
                X64Op::Mem { size, .. } => {
                    let addr_v = a_addrs[j].unwrap();
                    if let Some(&sv) = smap.get(&(*size, addr_v)) {
                        sv
                    } else {
                        vp.mk(VNode::Ld(*size, addr_v))
                    }
                }
                X64Op::Imm(n) => vp.c(*n),
                X64Op::Text(t) => vp.mk(VNode::T(t.clone())),
            }
        };

        let write = |v: usize,
                     vp: &mut Vals,
                     rmap: &mut HashMap<&'static str, usize>,
                     vmap: &mut HashMap<&'static str, usize>| {
            if let X64Op::Reg(r, w) = p[0] {
                let stored = if w >= 4 {
                    v
                } else {
                    let rv = raw(vp, rmap, r);
                    vp.mk(VNode::Ins(w, rv, v))
                };
                rmap.insert(r, stored);
                vmap.insert(r, k);
            }
        };

        let n = p.len();
        if sse.is_some() && fwd && n > 0 {
            if let X64Op::Mem { size, base: Some(b), index: None, seg: None, .. } = p[0] {
                if b == "rsp" || b == "rbp" {
                    let key_slot = (size, a_addrs[0].unwrap());
                    if X64_COPY.contains(&mn.as_str()) && n == 2 {
                        let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
                        slots.insert(key_slot, v1);
                    } else {
                        slots.remove(&key_slot);
                    }
                }
            }
        }

        if X64_COPY.contains(&mn.as_str()) && n == 2 {
            let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
            write(v1, v_pool, &mut reg, &mut ver);
        } else if let Some(ek) = x64_ext_of(&mn).filter(|_| n == 2) {
            let w_in = match &p[1] {
                X64Op::Reg(_, w) => *w,
                X64Op::Mem { size, .. } => *size,
                _ => 0,
            };
            let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
            let ext_v = v_pool.mk(VNode::Ext(ek.to_string(), w_in, v1));
            write(ext_v, v_pool, &mut reg, &mut ver);
        } else if mn == "lea" && n == 2 {
            if let Some(av) = a_addrs[1] {
                write(av, v_pool, &mut reg, &mut ver);
            }
        } else if matches!(mn.as_str(), "add" | "sub" | "and" | "or" | "xor" | "test")
            || (mn == "imul" && n == 2)
        {
            let same = match (&p[0], &p[1]) {
                (X64Op::Reg(r0, _), X64Op::Reg(r1, _)) => r0 == r1,
                _ => false,
            };
            let res = if same && (mn == "xor" || mn == "sub") {
                v_pool.c(0)
            } else {
                let mut pv = Vec::new();
                for j in 0..2 {
                    if let X64Op::Reg(r, _) = p[j] {
                        pv.push((j, r, ver.get(r).copied()));
                    }
                }
                let a = val(0, v_pool, &reg, &ver, &mut uses, &slots);
                let b = val(1, v_pool, &reg, &ver, &mut uses, &slots);
                let res = if mn == "add" || mn == "sub" {
                    v_pool.lin(&[(a, 1), (b, if mn == "add" { 1 } else { -1 })], 0)
                } else {
                    v_pool.comm(x64_fam_of(&mn).unwrap(), &[a, b])
                };
                if let Some(fam) = x64_fam_of(&mn) {
                    let p0_rm = matches!(p[0], X64Op::Reg(..) | X64Op::Mem { .. });
                    let p1_rm = matches!(p[1], X64Op::Reg(..) | X64Op::Mem { .. });
                    if p0_rm && p1_rm && !same {
                        let forced = if mn == "test"
                            && (matches!(p[0], X64Op::Mem { .. })
                                || matches!(p[1], X64Op::Mem { .. }))
                        {
                            Some("`test` with a memory operand has one encoding: the order does not show")
                        } else {
                            None
                        };
                        let dreg = match p[0] {
                            X64Op::Reg(r, _) if mn != "test" => Some(r),
                            _ => None,
                        };
                        let cand = if mn == "test" {
                            pv
                        } else if matches!(p[0], X64Op::Reg(..)) {
                            pv.into_iter().take(1).collect()
                        } else {
                            Vec::new()
                        };
                        let w = match p[0] {
                            X64Op::Reg(_, w) => w,
                            X64Op::Mem { size, .. } => size,
                            _ => 0,
                        };
                        at.insert(k, sites.len());
                        sites.push(AsmSite {
                            kind: "bin",
                            fam,
                            k,
                            row: *row,
                            ops: vec![a, b],
                            spine: 0,
                            prev: None,
                            cand,
                            dreg,
                            key: SiteKey::Bin(fam.to_string(), w),
                            extra: SiteExtra::Bin(mn.clone(), w),
                            root: false,
                            forced,
                        });
                    }
                }
                res
            };
            flags = v_pool.mk(VNode::Fl(mn.clone(), res, None));
            if mn != "test" {
                write(res, v_pool, &mut reg, &mut ver);
            }
        } else if mn == "imul" && n == 3 {
            if let X64Op::Imm(imm) = p[2] {
                let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
                let lv = v_pool.lin(&[(v1, imm)], 0);
                write(lv, v_pool, &mut reg, &mut ver);
            }
        } else if (mn == "inc" || mn == "dec") && n == 1 {
            let v0 = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let res = v_pool.lin(&[(v0, 1)], if mn == "inc" { 1 } else { -1 });
            flags = v_pool.mk(VNode::Fl(mn.clone(), res, None));
            write(res, v_pool, &mut reg, &mut ver);
        } else if mn == "neg" && n == 1 {
            let v0 = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let res = v_pool.lin(&[(v0, -1)], 0);
            write(res, v_pool, &mut reg, &mut ver);
        } else if (mn == "shl" || mn == "sal") && n == 2 {
            if let X64Op::Imm(sh) = p[1] {
                if (0..64).contains(&sh) {
                    let v0 = val(0, v_pool, &reg, &ver, &mut uses, &slots);
                    let res = v_pool.lin(&[(v0, 1i64 << sh)], 0);
                    write(res, v_pool, &mut reg, &mut ver);
                }
            }
        } else if mn == "cmp" && n == 2 {
            let v0 = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
            flags = v_pool.mk(VNode::Fl("cmp".to_string(), v0, Some(v1)));
        } else if mn == "push" {
            if n > 0 {
                let _ = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            }
            let rr = raw(v_pool, &reg, "rsp");
            let nv = v_pool.lin(&[(rr, 1)], -8);
            reg.insert("rsp", nv);
        } else if mn == "pop" && n == 1 {
            let rr = raw(v_pool, &reg, "rsp");
            let ld = v_pool.mk(VNode::Ld(8, rr));
            write(ld, v_pool, &mut reg, &mut ver);
            let rr2 = raw(v_pool, &reg, "rsp");
            let nv = v_pool.lin(&[(rr2, 1)], 8);
            reg.insert("rsp", nv);
        } else if mn == "call" {
            if n > 0 && matches!(p[0], X64Op::Reg(..) | X64Op::Mem { .. }) {
                let _ = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            }
            ncall += 1;
            let vol: [&'static str; 13] = [
                "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3",
                "xmm4", "xmm5",
            ];
            for r in vol {
                let node = if r == "rax" {
                    VNode::Ret(ncall, r.to_string())
                } else {
                    VNode::Clob(ncall, r.to_string())
                };
                let vid = v_pool.mk(node);
                reg.insert(r, vid);
                ver.insert(r, k);
            }
        } else if mn == "xchg" && n == 2 {
            if let (X64Op::Reg(r0, _), X64Op::Reg(r1, _)) = (&p[0], &p[1]) {
                let a = val(0, v_pool, &reg, &ver, &mut uses, &slots);
                let b = val(1, v_pool, &reg, &ver, &mut uses, &slots);
                reg.insert(r0, b);
                reg.insert(r1, a);
                ver.insert(r0, k);
                ver.insert(r1, k);
            }
        } else if mn == "cdqe" || mn == "cwde" {
            let ra = rd(v_pool, &reg, &ver, &mut uses, "rax", 8);
            let w = if mn == "cdqe" { 4 } else { 2 };
            let ev = v_pool.mk(VNode::Ext("sx".to_string(), w, ra));
            reg.insert("rax", ev);
            ver.insert("rax", k);
        } else if mn == "cdq" || mn == "cqo" {
            let ra = rd(v_pool, &reg, &ver, &mut uses, "rax", 8);
            let ov = v_pool.mk(VNode::OpSimple(mn.clone(), ra));
            reg.insert("rdx", ov);
            ver.insert("rdx", k);
        } else if matches!(mn.as_str(), "div" | "idiv" | "mul") || (mn == "imul" && n == 1) {
            let a = rd(v_pool, &reg, &ver, &mut uses, "rax", 8);
            let d = rd(v_pool, &reg, &ver, &mut uses, "rdx", 8);
            let x = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let va = v_pool.mk(VNode::OpMulDiv(mn.clone(), 'a', a, d, x));
            let vd = v_pool.mk(VNode::OpMulDiv(mn.clone(), 'd', a, d, x));
            reg.insert("rax", va);
            reg.insert("rdx", vd);
            ver.insert("rax", k);
            ver.insert("rdx", k);
        } else if mn.starts_with("set") && n == 1 {
            let ov = v_pool.mk(VNode::OpSimple(mn.clone(), flags));
            write(ov, v_pool, &mut reg, &mut ver);
        } else if mn.starts_with("cmov") && n == 2 {
            let v0 = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let v1 = val(1, v_pool, &reg, &ver, &mut uses, &slots);
            let ov = v_pool.mk(VNode::OpCmov(mn.clone(), flags, v0, v1));
            write(ov, v_pool, &mut reg, &mut ver);
        } else if let Some(vb) = x64_vbit_of(&mn).filter(|_| n == 2) {
            if p[0] != p[1] || vb != "xor" {
                let a = val(0, v_pool, &reg, &ver, &mut uses, &slots);
                let b = val(1, v_pool, &reg, &ver, &mut uses, &slots);
                if let Some(ref mut smap) = sse {
                    smap.insert(k, (mn.clone(), a, b));
                }
                let cv = v_pool.comm(&format!("v{}", vb), &[a, b]);
                write(cv, v_pool, &mut reg, &mut ver);
            } else {
                let z = v_pool.c(0);
                write(z, v_pool, &mut reg, &mut ver);
            }
        } else if is_x64_vcomm(&mn) && n == 2 {
            let a = val(0, v_pool, &reg, &ver, &mut uses, &slots);
            let b = val(1, v_pool, &reg, &ver, &mut uses, &slots);
            if let Some(ref mut smap) = sse {
                smap.insert(k, (mn.clone(), a, b));
            }
            let n2 = v_pool.mk(VNode::N2(mn.clone(), a.min(b), a.max(b)));
            write(n2, v_pool, &mut reg, &mut ver);
        } else if mn.starts_with('j') || INT_NOWRITE.contains(&mn.as_str()) {
            for j in 0..n {
                if matches!(p[j], X64Op::Reg(..) | X64Op::Mem { .. }) {
                    let _ = val(j, v_pool, &reg, &ver, &mut uses, &slots);
                }
            }
        } else {
            let vs: Vec<usize> = (0..n)
                .map(|j| val(j, v_pool, &reg, &ver, &mut uses, &slots))
                .collect();
            if n > 0 && matches!(p[0], X64Op::Reg(..)) {
                let fl = if mn == "adc" || mn == "sbb" { flags } else { 0 };
                let ov = v_pool.mk(VNode::OpGeneric(mn.clone(), fl, vs));
                write(ov, v_pool, &mut reg, &mut ver);
            }
        }
    }

    for i in 0..sites.len() {
        let mut ok = Vec::new();
        for &(j, r, popt) in &sites[i].cand {
            if let Some(p) = popt {
                if let Some(&ati) = at.get(&p) {
                    if sites[ati].fam == sites[i].fam
                        && sites[ati].dreg == Some(r)
                        && uses.get(&p).copied().unwrap_or(0) == 1
                    {
                        ok.push((j, ati));
                    }
                }
            }
        }
        if ok.len() == 1 {
            sites[i].spine = ok[0].0;
            sites[i].prev = Some(ok[0].1 as isize);
        } else if ok.len() > 1 {
            sites[i].prev = Some(-1);
        }
    }
    let prevs: HashSet<isize> = sites.iter().filter_map(|s| s.prev).collect();
    for (i, s) in sites.iter_mut().enumerate() {
        s.root = !prevs.contains(&(i as isize));
    }
    sites
}

fn listing_columns(path: &str, cols: &str) -> Result<Vec<Vec<(usize, String)>>, String> {
    static RE0: OnceLock<Regex> = OnceLock::new();
    static RE1: OnceLock<Regex> = OnceLock::new();
    let r0 = RE0.get_or_init(|| Regex::new(r"\[rip -> [^\]]*\]").unwrap());
    let r1 = RE1.get_or_init(|| Regex::new(r" \+ 0x[0-9a-f]{5,}\]").unwrap());

    let mut rows: Vec<(Option<String>, Option<String>)> = Vec::new();
    for (g, mut o) in listing_pairs(path)? {
        if let (Some(ref gs), Some(ref os)) = (&g, &o) {
            if gs != os {
                if r0.replace_all(gs, "[rip]") == os.as_str()
                    || r1.replace_all(gs, "]") == os.as_str()
                {
                    o = Some(gs.clone());
                }
            }
        }
        rows.push((g, o));
    }
    Ok(cols
        .chars()
        .map(|c| {
            rows.iter()
                .enumerate()
                .filter_map(|(r, (g, o))| {
                    let pick = if c == 'g' { g } else { o };
                    pick.as_ref().map(|t| (r, t.clone()))
                })
                .collect()
        })
        .collect())
}

fn sse_game_orders(
    path: &str,
    ops: Option<&HashSet<String>>,
) -> Result<HashMap<String, Vec<(usize, RawShape, RawShape, Option<&'static str>)>>, String> {
    let cols = listing_columns(path, "go")?;
    let (game, ours) = (&cols[0], &cols[1]);
    let extract_ins = |seq: &[(usize, String)]| -> Vec<(usize, usize, String)> {
        seq.iter()
            .enumerate()
            .filter_map(|(k, (row, text))| {
                let (mn, _) = x64_ins(text);
                if mn.is_empty() || mn == "nop" {
                    None
                } else {
                    Some((k, *row, mn))
                }
            })
            .collect()
    };
    let g_ins = extract_ins(game);
    let o_ins = extract_ins(ours);
    let g_mnems: Vec<String> = g_ins.iter().map(|x| x.2.clone()).collect();
    let o_mnems: Vec<String> = o_ins.iter().map(|x| x.2.clone()).collect();
    let mut o_to_g: HashMap<usize, usize> = HashMap::new();
    for blk in matching_blocks(&g_mnems, &o_mnems) {
        for t in 0..blk.size {
            let (gk, grow, _) = &g_ins[blk.a + t];
            let (ok, orow, _) = &o_ins[blk.b + t];
            if blk.size >= 2 || grow == orow {
                o_to_g.insert(*ok, *gk);
            }
        }
    }

    let mut runs: Vec<Vec<(usize, String, RawShape, RawShape, Option<&'static str>)>> = Vec::new();
    for fwd in [true, false] {
        let mut vp = Vals::new();
        let mut sg = HashMap::new();
        let mut so = HashMap::new();
        asm_values(&mut vp, game, Some(&mut sg), fwd);
        asm_values(&mut vp, ours, Some(&mut so), fwd);
        let key_of = |x: &(String, usize, usize)| -> (String, usize, usize) {
            (x.0.clone(), x.1.min(x.2), x.1.max(x.2))
        };
        let mut gk: HashMap<(String, usize, usize), Vec<(usize, usize)>> = HashMap::new();
        let mut sg_keys: Vec<usize> = sg.keys().copied().collect();
        sg_keys.sort_unstable();
        for k in sg_keys {
            let x = &sg[&k];
            gk.entry(key_of(x)).or_default().push((x.1, x.2));
        }
        let mut ok_cnt: HashMap<(String, usize, usize), usize> = HashMap::new();
        for x in so.values() {
            *ok_cnt.entry(key_of(x)).or_insert(0) += 1;
        }
        let mut seen: HashMap<(String, usize, usize), usize> = HashMap::new();
        let mut res = Vec::new();
        let mut so_keys: Vec<usize> = so.keys().copied().collect();
        so_keys.sort_unstable();
        for k in so_keys {
            let (ref mn, a, b) = so[&k];
            let kk = key_of(&(mn.clone(), a, b));
            let gl = gk.get(&kk);
            let s_idx = *seen.get(&kk).unwrap_or(&0);
            let v = if a != b {
                if let Some(&g_idx) = o_to_g.get(&k) {
                    if let Some((gmn, ga, gb)) = sg.get(&g_idx) {
                        if gmn == mn {
                            if (a, b) == (*ga, *gb) {
                                Some("same")
                            } else if (a, b) == (*gb, *ga) {
                                Some("swap")
                            } else if game[g_idx].1 == ours[k].1 && {
                                // the same text with the two inputs' contents swapped (the twin's z compare pair:
                                // both andps xmm2, xmm0) is a swap
                                let d = |x: usize| val_detail(&vp, x, 0);
                                let (da, db) = (d(a), d(b));
                                da == db || (da, db) != (d(*gb), d(*ga))
                            } {
                                Some("same")
                            } else {
                                let sha = shape_repr(&val_shape(&vp, a, 2, ops));
                                let shb = shape_repr(&val_shape(&vp, b, 2, ops));
                                let shga = shape_repr(&val_shape(&vp, *ga, 2, ops));
                                let shgb = shape_repr(&val_shape(&vp, *gb, 2, ops));
                                // equal shapes: the loads' addresses tell them apart (val_detail)
                                let (sha, shb, shga, shgb) = if sha != shb {
                                    (sha, shb, shga, shgb)
                                } else {
                                    let d = |x: usize| val_detail(&vp, x, 0);
                                    (d(a), d(b), d(*ga), d(*gb))
                                };
                                if sha != shb {
                                    if (&sha, &shb) == (&shga, &shgb) {
                                        Some("same")
                                    } else if (&sha, &shb) == (&shgb, &shga) {
                                        Some("swap")
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else if gl.map_or(0, |v| v.len()) == ok_cnt[&kk] {
                    let (ga, gb) = gl.unwrap()[s_idx];
                    if (a, b) == (ga, gb) {
                        Some("same")
                    } else if (a, b) == (gb, ga) {
                        Some("swap")
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            *seen.entry(kk).or_insert(0) += 1;
            let f = x64_vbit_of(mn)
                .map(|vb| format!("v{}", vb))
                .unwrap_or_else(|| mn.clone());
            let mk_sh = |vp_ref: &Vals, ops_opt: Option<&HashSet<String>>| -> RawShape {
                let mut ch = vec![
                    val_shape(vp_ref, a, 1, ops_opt),
                    val_shape(vp_ref, b, 1, ops_opt),
                ];
                ch.sort_by_key(shape_repr);
                RawShape::F(f.clone(), ch)
            };
            res.push((k, mn.clone(), mk_sh(&vp, None), mk_sh(&vp, ops), v));
        }
        runs.push(res);
    }
    let mut out: HashMap<String, Vec<(usize, RawShape, RawShape, Option<&'static str>)>> =
        HashMap::new();
    for (r0, r1) in runs[0].iter().zip(runs[1].iter()) {
        let v1 = r0.4;
        let v2 = r1.4;
        let v = if v2.is_none() || v1 == v2 {
            v1
        } else if v1.is_none() {
            v2
        } else {
            None
        };
        out.entry(r0.1.clone())
            .or_default()
            .push((r0.0, r0.2.clone(), r0.3.clone(), v));
    }
    Ok(out)
}

fn sse_game_wants(
    sites: &[IntrinSite],
    passes: &[IlPass],
    full_path: &str,
) -> Result<HashMap<usize, [usize; 2]>, String> {
    let (mn_map, agree) = intrin_mnemonics(passes, full_path)?;
    let mut fam: HashMap<i64, String> = HashMap::new();
    let mut ops_map: HashMap<i64, String> = HashMap::new();
    let mut ops_set: HashSet<String> = HashSet::new();
    for (&i, m) in &mn_map {
        if let Some(vb) = x64_vbit_of(m) {
            fam.insert(i, format!("v{}", vb));
        } else if is_x64_vcomm(m) {
            fam.insert(i, m.clone());
        } else {
            ops_map.insert(i, m.clone());
            ops_set.insert(m.clone());
        }
    }
    let go = sse_game_orders(full_path, Some(&ops_set))?;
    let mut out = HashMap::new();
    let mut intrs: Vec<i64> = sites.iter().map(|s| s.intrin).collect();
    intrs.sort_unstable();
    intrs.dedup();
    for intr in intrs {
        let Some(mnem) = mn_map.get(&intr) else {
            log(&format!(
                "--game-full: intrinsic {}: not in the measured table: not read",
                intr
            ));
            continue;
        };
        log(&format!(
            "--game-full: intrinsic {} = {} (measured table; operand producers agree {:.0}%)",
            intr,
            mnem,
            100.0 * agree.get(&intr).copied().unwrap_or(0.0)
        ));
        if !fam.contains_key(&intr) {
            log(&format!(
                "--game-full: {}: not an and/or/xor/add/mul... (no value model): not read",
                mnem
            ));
            continue;
        }
        let shape_of = |i: usize, opm: Option<&HashMap<i64, String>>| -> String {
            let RawShape::I(_, ref ch_raw) = sites[i].shape else {
                return "()".to_string();
            };
            let mut ch: Vec<RawShape> = ch_raw
                .iter()
                .map(|c| shape_norm(c, &fam, 1, opm))
                .collect();
            ch.sort_by_key(shape_repr);
            shape_repr(&RawShape::F(fam[&intr].clone(), ch))
        };
        let s_indices: Vec<usize> = sites
            .iter()
            .enumerate()
            .filter(|(_, x)| x.intrin == intr && x.cpos.is_some())
            .map(|(i, _)| i)
            .collect();
        let mut ils: HashMap<String, Vec<usize>> = HashMap::new();
        for &i in &s_indices {
            ils.entry(shape_of(i, None)).or_default().push(i);
        }
        let mut lis: HashMap<String, Vec<(String, Option<&'static str>)>> = HashMap::new();
        if let Some(rows) = go.get(mnem.as_str()) {
            for (_, sh, shr, v) in rows {
                lis.entry(shape_repr(sh))
                    .or_default()
                    .push((shape_repr(shr), *v));
            }
        }
        let mut linked_n = 0usize;
        let mut mixed_n = 0usize;
        let mut read_n = 0usize;
        let mut swap_n = 0usize;

        let mut try_read = |id_list: &[usize], vs: &[Option<&'static str>]| -> bool {
            let mut rem: Vec<Option<&'static str>> = vs.to_vec();
            for &i in id_list {
                if sites[i].wb {
                    if let Some(pos) = rem.iter().position(|&x| x == Some("same")) {
                        rem.remove(pos);
                    } else {
                        return false;
                    }
                }
            }
            if rem.is_empty() {
                return true;
            }
            let first = rem[0];
            if rem.iter().any(|&x| x != first) || (first.is_none() && rem.len() > 1) {
                return false;
            }
            if let Some(v0) = first {
                for &i in id_list {
                    if sites[i].wb {
                        continue;
                    }
                    if let (Some(o), Some(_)) = (sites[i].ours, sites[i].node) {
                        out.insert(i, if v0 == "same" { o } else { [o[1], o[0]] });
                        read_n += 1;
                        if v0 == "swap" {
                            swap_n += 1;
                        }
                    }
                }
            }
            true
        };

        for (sh, il_group) in &ils {
            let l_group = lis.get(sh).map(|v| v.as_slice()).unwrap_or(&[]);
            if l_group.len() != il_group.len() {
                continue;
            }
            linked_n += il_group.len();
            let vs: Vec<Option<&'static str>> = l_group.iter().map(|x| x.1).collect();
            if try_read(il_group, &vs) {
                continue;
            }
            let mut ir: HashMap<String, Vec<usize>> = HashMap::new();
            let mut lr: HashMap<String, Vec<Option<&'static str>>> = HashMap::new();
            for &i in il_group {
                ir.entry(shape_of(i, Some(&ops_map))).or_default().push(i);
            }
            for (shr, v) in l_group {
                lr.entry(shr.clone()).or_default().push(*v);
            }
            for (shr, j_list) in ir {
                let l_sub = lr.get(&shr).map(|v| v.as_slice()).unwrap_or(&[]);
                if l_sub.len() != j_list.len() || !try_read(&j_list, l_sub) {
                    mixed_n += j_list.len();
                }
            }
        }
        // Fallback for look-alike groups: align IL sites and listing SSE instructions by
        // matching_blocks on their mnemonic sequence, checking shape_of(i, None) for safety.
        if mixed_n > 0 || linked_n < s_indices.len() {
            let mut t2_sites: Vec<usize> = sites
                .iter()
                .enumerate()
                .filter(|(_, x)| x.cpos.is_some() && mn_map.contains_key(&x.intrin))
                .map(|(i, _)| i)
                .collect();
            t2_sites.sort_by_key(|&i| sites[i].cpos.unwrap());
            // aligned by mnemonic and plain shape, over the mnemonics the IL sites have (a listing-only orps or
            // pand row between them would break the runs)
            let site_shape = |i: usize| -> String {
                let RawShape::I(id, ref ch_raw) = sites[i].shape else { return "()".to_string() };
                let Some(fm) = fam.get(&id) else { return "()".to_string() };
                let mut ch: Vec<RawShape> = ch_raw.iter().map(|c| shape_norm(c, &fam, 1, None)).collect();
                ch.sort_by_key(shape_repr);
                shape_repr(&RawShape::F(fm.clone(), ch))
            };
            let t2_set: HashSet<&str> = t2_sites.iter().map(|&i| mn_map[&sites[i].intrin].as_str()).collect();
            let mut o_entries: Vec<(usize, &str, String, Option<&'static str>)> = Vec::new();
            for (m_name, rows) in go.iter().filter(|(m, _)| t2_set.contains(m.as_str())) {
                for (o_k, sh, _, v) in rows {
                    o_entries.push((*o_k, m_name.as_str(), shape_repr(sh), *v));
                }
            }
            o_entries.sort_by_key(|x| x.0);
            let t2_mnems: Vec<String> = t2_sites
                .iter()
                .map(|&i| format!("{} {}", mn_map[&sites[i].intrin], site_shape(i)))
                .collect();
            let o_mnems: Vec<String> = o_entries.iter().map(|x| format!("{} {}", x.1, x.2)).collect();
            for blk in matching_blocks(&t2_mnems, &o_mnems) {
                if blk.size < 3 {
                    continue;
                }
                for t in 0..blk.size {
                    let si = t2_sites[blk.a + t];
                    if sites[si].intrin != intr || sites[si].wb || out.contains_key(&si) {
                        continue;
                    }
                    let (_, _, ref o_sh, o_v) = o_entries[blk.b + t];
                    if shape_of(si, None) != *o_sh {
                        continue;
                    }
                    if let (Some(v0), Some(o), Some(_)) = (o_v, sites[si].ours, sites[si].node) {
                        out.insert(si, if v0 == "same" { o } else { [o[1], o[0]] });
                        read_n += 1;
                        if v0 == "swap" {
                            swap_n += 1;
                        }
                        if mixed_n > 0 {
                            mixed_n -= 1;
                        }
                    }
                }
            }
        }
        let wb_n = s_indices.iter().filter(|&&i| sites[i].wb).count();
        log(&format!(
            "--game-full: {}: {} sites, {} linked to our listing by shape ({} shapes), {} of them in look-alike groups not read, {} written back into an operand (never read), wanted order read for {}, {} want another order than ours",
            mnem, s_indices.len(), linked_n, ils.len(), mixed_n, wb_n, read_n, swap_n
        ));
    }
    Ok(out)
}

fn site_ops(sites: &[AsmSite], idx: usize) -> Option<Vec<usize>> {
    let s = &sites[idx];
    match s.prev {
        None => Some(s.ops.clone()),
        Some(-1) => None,
        Some(p) => {
            let mut f = site_ops(sites, p as usize)?;
            f.push(s.ops[1 - s.spine]);
            Some(f)
        }
    }
}

fn asm_roots(path: &str, cols: &str) -> Result<(Vals, Vec<(AsmSite, Option<Vec<usize>>)>, Vec<(AsmSite, Option<Vec<usize>>)>), String> {
    let mut vp = Vals::new();
    let seqs = listing_columns(path, cols)?;
    let mut out = Vec::with_capacity(2);
    for seq in seqs {
        let s = asm_values(&mut vp, &seq, None, true);
        let roots: Vec<(AsmSite, Option<Vec<usize>>)> = s
            .iter()
            .enumerate()
            .filter(|(_, x)| x.root)
            .map(|(i, x)| (x.clone(), site_ops(&s, i)))
            .collect();
        out.push(roots);
    }
    let second = out.pop().unwrap();
    let first = out.pop().unwrap();
    Ok((vp, first, second))
}

#[derive(Clone)]
enum IntVerdict {
    Matched(Vec<usize>),
    Why(&'static str),
    OwnedWhy(String),
}

fn int_game_order(
    game: &[(AsmSite, Option<Vec<usize>>)],
    ours: &[(AsmSite, Option<Vec<usize>>)],
) -> Vec<IntVerdict> {
    type MKey = (&'static str, &'static str, SiteExtra, Vec<usize>);
    let mkey = |s: &AsmSite, fl: &Option<Vec<usize>>| -> Option<MKey> {
        let f = fl.as_ref()?;
        let mut sf = f.clone();
        sf.sort_unstable();
        Some((s.kind, s.fam, s.extra.clone(), sf))
    };
    let mut g_map: HashMap<Option<MKey>, Vec<&Vec<usize>>> = HashMap::new();
    for (s, fl) in game {
        if let Some(ref f) = fl {
            g_map.entry(mkey(s, fl)).or_default().push(f);
        }
    }
    let mut o_map: HashMap<Option<MKey>, Vec<usize>> = HashMap::new();
    for (i, (s, fl)) in ours.iter().enumerate() {
        o_map.entry(mkey(s, fl)).or_default().push(i);
    }
    let mut res = vec![IntVerdict::Why(""); ours.len()];
    for (key, idx) in o_map {
        for (n, &i) in idx.iter().enumerate() {
            let (_, ref fl) = ours[i];
            if key.is_none() {
                res[i] = IntVerdict::Why("chain not followable");
                continue;
            }
            let f = fl.as_ref().unwrap();
            let uniq: HashSet<usize> = f.iter().copied().collect();
            if uniq.len() < f.len() {
                res[i] = IntVerdict::Why("two operands hold the same value");
                continue;
            }
            let g_vec = g_map.get(&key).map(|v| v.as_slice()).unwrap_or(&[]);
            if g_vec.len() != idx.len() {
                res[i] = if g_vec.is_empty() {
                    IntVerdict::Why("no game site with these operand values")
                } else {
                    IntVerdict::OwnedWhy(format!("game has {} such sites, ours {}", g_vec.len(), idx.len()))
                };
                continue;
            }
            let gf = g_vec[n];
            let perm: Vec<usize> = gf
                .iter()
                .map(|v| f.iter().position(|x| x == v).unwrap())
                .collect();
            res[i] = IntVerdict::Matched(perm);
        }
    }
    res
}

// ---------------------------------------------------------------- codegen IL -> ILSites

#[derive(Clone, Debug)]
struct IlMem {
    b: Option<String>,
    i: Option<String>,
    s: String,
    d: i64,
    ty: i64,
}

fn parse_ilmem(x: &str) -> Option<IlMem> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^\[(?:([^:\[\]]+?:[0-9a-f]+)\+)?(?:([^\[\]+*]+:[0-9a-f]+)\*(\d+)\+)?(-?\d+)\]:([0-9a-f]+)$").unwrap()
    });
    let c = re.captures(x)?;
    Some(IlMem {
        b: c.get(1).map(|m| m.as_str().to_string()),
        i: c.get(2).map(|m| m.as_str().to_string()),
        s: c.get(3).map_or(String::new(), |m| m.as_str().to_string()),
        d: c[4].parse::<i64>().unwrap_or(0),
        ty: i64::from_str_radix(&c[5], 16).unwrap_or(0),
    })
}

fn is_ilconst(x: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-?\d+:[0-9a-f]+$").unwrap()).is_match(x)
}

#[derive(Clone, Debug)]
enum IlOpRef {
    Base(String),
    Src(usize),
}

#[derive(Clone, Debug)]
struct IlSite {
    kind: &'static str,
    fam: &'static str,
    t_idx: usize,
    ops: Vec<IlOpRef>,
    prev: Option<usize>,
    key: (SiteKey, usize),
    root: bool,
    disp: i64,
    dst: Option<String>,
    forced: bool,
}

struct IlSites<'a> {
    tlist: &'a [IlTuple],
    kmap: &'a HashMap<String, Vec<Option<i64>>>,
    defs: HashMap<String, Vec<usize>>,
    uses: HashMap<String, usize>,
    nreal: HashMap<String, usize>,
    sites: Vec<IlSite>,
    roots: Vec<usize>,
}

impl<'a> IlSites<'a> {
    fn new(tlist: &'a [IlTuple], kmap: &'a HashMap<String, Vec<Option<i64>>>) -> Self {
        let mut defs: HashMap<String, Vec<usize>> = HashMap::new();
        let mut uses: HashMap<String, usize> = HashMap::new();
        let mut nreal: HashMap<String, usize> = HashMap::new();
        for (ti, t) in tlist.iter().enumerate() {
            let mut need: HashMap<String, usize> = HashMap::new();
            for x in t.dsts.iter().chain(t.srcs.iter()) {
                if let Some(m) = parse_ilmem(x) {
                    if let Some(b) = m.b {
                        *need.entry(b.clone()).or_insert(0) += 1;
                        *uses.entry(nm(&b).to_string()).or_insert(0) += 1;
                    }
                    if let Some(ix) = m.i {
                        *need.entry(ix.clone()).or_insert(0) += 1;
                        *uses.entry(nm(&ix).to_string()).or_insert(0) += 1;
                    }
                }
            }
            let mut n = t.srcs.len();
            while n > 0 && need.get(&t.srcs[n - 1]).copied().unwrap_or(0) > 0 {
                *need.get_mut(&t.srcs[n - 1]).unwrap() -= 1;
                n -= 1;
            }
            nreal.insert(t.addr.clone(), n);
            for x in &t.srcs[..n] {
                if !x.starts_with('[') && !is_ilconst(x) {
                    *uses.entry(nm(x).to_string()).or_insert(0) += 1;
                }
            }
            for d in &t.dsts {
                if !d.starts_with('[') {
                    defs.entry(nm(d).to_string()).or_default().push(ti);
                }
            }
        }
        let mut sites = Vec::new();
        let mut by: HashMap<String, usize> = HashMap::new();
        for (ti, t) in tlist.iter().enumerate() {
            let nr = nreal[&t.addr];
            let real = &t.srcs[..nr];
            for x in t.dsts.iter().chain(real.iter()) {
                if let Some(m) = parse_ilmem(x) {
                    if let (Some(b), Some(ix)) = (m.b, m.i) {
                        if m.s == "1" && b != ix {
                            let skey = SiteKey::Sib(
                                if t.op == "lea" { "lea".to_string() } else { (m.ty & 0xff).to_string() },
                                m.d,
                            );
                            sites.push(IlSite {
                                kind: "sib",
                                fam: "add",
                                t_idx: ti,
                                ops: vec![IlOpRef::Base(b), IlOpRef::Base(ix)],
                                prev: None,
                                key: (skey, 0),
                                root: false,
                                disp: m.d,
                                dst: None,
                                forced: false,
                            });
                        }
                    }
                }
            }
            if t.op == "lea" && real.len() == 1 && t.dsts.len() == 1 {
                if let Some(m) = parse_ilmem(&real[0]) {
                    if m.b.is_none() && m.s == "1" {
                        let ix = m.i.unwrap();
                        sites.push(IlSite {
                            kind: "bin",
                            fam: "hidden",
                            t_idx: ti,
                            ops: vec![IlOpRef::Base(ix.clone()), IlOpRef::Base(ix)],
                            prev: None,
                            key: (SiteKey::Bin("add".to_string(), il_tysize(&t.dsts[0])), 0),
                            root: false,
                            disp: 0,
                            dst: Some(nm(&t.dsts[0]).to_string()),
                            forced: true,
                        });
                    }
                }
            }
            if let Some(fam) = il_fam_of(&t.op) {
                if real.len() == 2
                    && !real.iter().any(|x| is_ilconst(x))
                    && real[0] != real[1]
                    && t.dsts.len() == 1
                {
                    let dst = nm(&t.dsts[0]).to_string();
                    let forced = real.iter().any(|r| r == &t.dsts[0]);
                    by.insert(t.addr.clone(), sites.len());
                    sites.push(IlSite {
                        kind: "bin",
                        fam,
                        t_idx: ti,
                        ops: vec![IlOpRef::Src(0), IlOpRef::Src(1)],
                        prev: None,
                        key: (SiteKey::Bin(fam.to_string(), il_tysize(&t.dsts[0])), 0),
                        root: false,
                        disp: 0,
                        dst: Some(dst),
                        forced,
                    });
                }
            }
        }
        for i in 0..sites.len() {
            let ti = sites[i].t_idx;
            let x = match &sites[i].ops[0] {
                IlOpRef::Base(s) => s.as_str(),
                IlOpRef::Src(_) => tlist[ti].srcs[0].as_str(),
            };
            let nmx = nm(x);
            if !x.starts_with('[') && uses.get(nmx).copied().unwrap_or(0) == 1 {
                if let Some(dv) = defs.get(nmx) {
                    if dv.len() == 1 {
                        let d_addr = &tlist[dv[0]].addr;
                        if let Some(&prev_idx) = by.get(d_addr) {
                            if sites[prev_idx].fam == sites[i].fam
                                && sites[prev_idx].dst.as_deref() == Some(nmx)
                            {
                                sites[i].prev = Some(prev_idx);
                            }
                        }
                    }
                }
            }
        }
        let prevs: HashSet<usize> = sites.iter().filter_map(|z| z.prev).collect();
        let mut res = Self {
            tlist,
            kmap,
            defs,
            uses,
            nreal,
            sites,
            roots: Vec::new(),
        };
        for i in 0..res.sites.len() {
            let nops = res.site_ops(i).len();
            res.sites[i].key.1 = nops;
            res.sites[i].root = !prevs.contains(&i);
            if res.sites[i].root {
                res.roots.push(i);
            }
        }
        res
    }

    fn site_ops(&self, zi: usize) -> Vec<(usize, String)> {
        let z = &self.sites[zi];
        let t = &self.tlist[z.t_idx];
        let own: Vec<(usize, String)> = z
            .ops
            .iter()
            .map(|o| match o {
                IlOpRef::Base(s) => (z.t_idx, s.clone()),
                IlOpRef::Src(idx) => (z.t_idx, t.srcs[*idx].clone()),
            })
            .collect();
        match z.prev {
            None => own,
            Some(p) => {
                let mut f = self.site_ops(p);
                f.extend_from_slice(&own[1..]);
                f
            }
        }
    }

    fn key_of(&self, t_idx: usize, x: &str) -> Option<i64> {
        let t = &self.tlist[t_idx];
        let ks = self.kmap.get(&t.addr)?;
        for j in (0..t.srcs.len()).rev() {
            if t.srcs[j] == x && ks.len() > t.dsts.len() + j {
                return ks[t.dsts.len() + j];
            }
        }
        None
    }

    fn is_tmp_name(n: &str) -> bool {
        n.starts_with('t') && n.len() > 1 && n[1..].bytes().all(|b| b.is_ascii_digit())
    }

    fn leaf(&self, mut t_idx: usize, mut x: String) -> (Vec<Option<i64>>, bool) {
        let mut keys = Vec::new();
        for _ in 0..8 {
            if x.starts_with('[') {
                return (keys, true);
            }
            keys.push(self.key_of(t_idx, &x));
            let nmx = nm(&x);
            let d = self.defs.get(nmx).map(|v| v.as_slice()).unwrap_or(&[]);
            if !(Self::is_tmp_name(nmx) && d.len() == 1) {
                return (keys, false);
            }
            let dt = &self.tlist[d[0]];
            let nr = self.nreal[&dt.addr];
            let r = &dt.srcs[..nr];
            if !((dt.op == "OPASSIGN" || dt.op == "mov")
                && r.len() == 1
                && !r[0].starts_with('[')
                && !is_ilconst(&r[0]))
            {
                return (keys, true);
            }
            t_idx = d[0];
            x = r[0].clone();
        }
        (keys, false)
    }

    fn tree_srcs(&self, mut t_idx: usize, mut x: String) -> Vec<Vec<Option<i64>>> {
        for _ in 0..8 {
            if x.starts_with('[') {
                return Vec::new();
            }
            let nmx = nm(&x);
            let d = self.defs.get(nmx).map(|v| v.as_slice()).unwrap_or(&[]);
            if d.len() != 1 {
                return Vec::new();
            }
            let dt = &self.tlist[d[0]];
            let nr = self.nreal[&dt.addr];
            let r = &dt.srcs[..nr];
            if !((dt.op == "OPASSIGN" || dt.op == "mov")
                && r.len() == 1
                && !r[0].starts_with('[')
                && !is_ilconst(&r[0]))
            {
                return r.iter().map(|y| self.leaf(d[0], y.clone()).0).collect();
            }
            t_idx = d[0];
            x = r[0].clone();
        }
        let _ = t_idx;
        Vec::new()
    }
}

fn int_match_events(il: &IlSites, sorts: &[&Sort]) -> HashMap<usize, usize> {
    let mut used: HashSet<usize> = HashSet::new();
    let mut out: HashMap<usize, usize> = HashMap::new();
    let fulls: Vec<Vec<(usize, String)>> = il.roots.iter().map(|&zi| il.site_ops(zi)).collect();

    let fits = |nc: &[&Value], ri: usize| -> bool {
        for (o, (t_idx, x)) in nc.iter().zip(fulls[ri].iter()) {
            let (keys, tree) = il.leaf(*t_idx, x.clone());
            let kind = o["kind"].as_i64().unwrap_or(0);
            if kind == 2 {
                let Some(ok) = op_key_field(o) else { return false };
                if !keys.contains(&Some(ok)) {
                    return false;
                }
            } else {
                let ks = il.tree_srcs(*t_idx, x.clone());
                if !tree {
                    return false;
                }
                if let Some(dk) = o.get("dkey").and_then(|v| v.as_i64()) {
                    if !(!ks.is_empty() && ks[0].contains(&Some(dk))) {
                        return false;
                    }
                }
                if let Some(dk2) = op_dkey2_field(o) {
                    if !(ks.len() > 1 && ks[1].contains(&Some(dk2))) {
                        return false;
                    }
                }
            }
        }
        true
    };

    for anyline in [false, true] {
        for (ei, so) in sorts.iter().enumerate() {
            if out.contains_key(&ei) {
                continue;
            }
            let Some(fam) = int_fam_of(&so.opn) else { continue };
            let raw_ops = so.raw.as_array().map(|v| v.as_slice()).unwrap_or(&[]);
            let nc: Vec<&Value> = raw_ops
                .iter()
                .filter(|o| !matches!(o["kind"].as_i64().unwrap_or(0), 7 | 8 | 9))
                .collect();
            let cs: Vec<&Value> = raw_ops
                .iter()
                .filter(|o| matches!(o["kind"].as_i64().unwrap_or(0), 7 | 8 | 9))
                .collect();
            if nc.len() < 2 {
                continue;
            }
            let mut best: Option<(bool, usize)> = None;
            for (ri, &zi) in il.roots.iter().enumerate() {
                let z = &il.sites[zi];
                if used.contains(&ri)
                    || z.fam != fam
                    || fulls[ri].len() != nc.len()
                    || (il.tlist[z.t_idx].line != so.line) != anyline
                    || (anyline && z.kind != "sib")
                {
                    continue;
                }
                let ok_fit = fits(&nc, ri)
                    || (z.forced && nc.len() == 2 && {
                        let rev = [nc[1], nc[0]];
                        fits(&rev, ri)
                    });
                if !ok_fit {
                    continue;
                }
                let dfit = if cs.is_empty() {
                    z.disp == 0
                } else {
                    cs.len() == 1
                        && fold16(z.disp as u64) == (cs[0]["w"].as_i64().unwrap_or(0) & 0xffff)
                };
                let cand = (!dfit, ri);
                if best.map_or(true, |b| cand < b) {
                    best = Some(cand);
                }
            }
            if let Some((_, ri)) = best {
                used.insert(ri);
                out.insert(ei, il.roots[ri]);
            }
        }
    }
    out
}

const IL_EH_MARKS: [&str; 6] = [
    "OPNEWSTATE",
    "OPPUSHSTATE",
    "OPPOPSTATE",
    "OPDTORACTION",
    "OPCATCH",
    "OPEHTRY",
];

fn final_pass(passes: &[IlPass]) -> Option<&[IlTuple]> {
    if passes.len() < 4 {
        return None;
    }
    let f = &passes[3].tuples;
    if f.iter()
        .any(|t| t.op.starts_with("OP") && !IL_EH_MARKS.contains(&t.op.as_str()))
    {
        None
    } else {
        Some(f.as_slice())
    }
}

fn final_rows(f: &[IlTuple], oseq: &[(usize, String)]) -> HashMap<String, Vec<usize>> {
    let rep = |m: String| -> String {
        if matches!(m.as_str(), "repe" | "repne" | "repz" | "repnz") {
            "rep".to_string()
        } else {
            m
        }
    };
    let fi: Vec<(&str, String)> = f
        .iter()
        .filter(|t| !t.op.starts_with('_') && !t.op.starts_with("OP"))
        .map(|t| (t.addr.as_str(), rep(t.op.to_ascii_lowercase())))
        .collect();
    let mut li: Vec<(usize, String)> = Vec::new();
    for (r, x) in oseq {
        if let Some(tok) = x.split_whitespace().next() {
            let low = tok.to_ascii_lowercase();
            if low != "npad" && low != "db" {
                li.push((*r, rep(low)));
            }
        }
    }
    let a: Vec<String> = fi.iter().map(|x| x.1.clone()).collect();
    let b: Vec<String> = li.iter().map(|x| x.1.clone()).collect();
    let mut out: HashMap<String, Vec<usize>> = HashMap::new();
    for blk in matching_blocks(&a, &b) {
        for k in 0..blk.size {
            out.entry(fi[blk.a + k].0.to_string())
                .or_default()
                .push(li[blk.b + k].0);
        }
    }
    out
}

#[derive(Clone)]
struct IntOrderRec {
    status: &'static str,
    want: String,
    why: String,
    tie: bool,
}

fn int_game_orders(
    sorts: &[&Sort],
    p2: &IlPass,
    full_path: &str,
    final_il: Option<&[IlTuple]>,
) -> Result<(Vec<IntOrderRec>, Vec<String>), String> {
    let il = IlSites::new(&p2.tuples, &p2.keys);
    let m = int_match_events(&il, sorts);
    let (_, game, ours) = asm_roots(full_path, "go")?;
    let verdict = int_game_order(&game, &ours);

    let mut ilg: IndexMap<(SiteKey, usize), Vec<usize>> = IndexMap::new();
    for &zi in &il.roots {
        ilg.entry(il.sites[zi].key.clone()).or_default().push(zi);
    }
    let mut og: HashMap<(SiteKey, usize), Vec<usize>> = HashMap::new();
    for (i, (s, fl)) in ours.iter().enumerate() {
        let len = fl.as_ref().map_or(0, |v| v.len());
        og.entry((s.key.clone(), len)).or_default().push(i);
    }

    let mut notes = Vec::new();
    for (key, zs) in &ilg {
        let llen = og.get(key).map_or(0, |v| v.len());
        if llen != zs.len() {
            notes.push(format!(
                "IL has {} sites of kind {:?}, our listing {}",
                zs.len(),
                key,
                llen
            ));
        }
    }

    let mut asm_of: HashMap<usize, Result<usize, String>> = HashMap::new();
    if let Some(fil) = final_il {
        let ocol = listing_columns(full_path, "go")?.pop().unwrap();
        let rows = final_rows(fil, &ocol);
        let mut by_row: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, (s, _)) in ours.iter().enumerate() {
            by_row.entry(s.row).or_default().push(i);
        }
        for (key, zs) in &ilg {
            for &zi in zs {
                let t_addr = &il.tlist[il.sites[zi].t_idx].addr;
                let mut c = Vec::new();
                if let Some(rvec) = rows.get(t_addr) {
                    for &r in rvec {
                        if let Some(ivec) = by_row.get(&r) {
                            for &i in ivec {
                                let (ref os, ref ofl) = ours[i];
                                let olen = ofl.as_ref().map_or(0, |v| v.len());
                                if (os.key.clone(), olen) == *key {
                                    c.push(i);
                                }
                            }
                        }
                    }
                }
                if c.len() == 1 {
                    asm_of.insert(zi, Ok(c[0]));
                } else {
                    asm_of.insert(
                        zi,
                        Err(format!(
                            "the final IL links this tuple to {} instructions of this kind in our listing",
                            c.len()
                        )),
                    );
                }
            }
        }
        notes.push("IL sites linked to our listing through the final IL".to_string());
    } else {
        let mut mixed = 0usize;
        for (key, zs) in &ilg {
            let l_list = og.get(key).map(|v| v.as_slice()).unwrap_or(&[]);
            if l_list.len() != zs.len() {
                for &zi in zs {
                    asm_of.insert(
                        zi,
                        Err(format!(
                            "IL has {} sites of kind {:?}, our listing {}",
                            zs.len(),
                            key,
                            l_list.len()
                        )),
                    );
                }
                continue;
            }
            let mut vs: HashSet<Option<Vec<usize>>> = HashSet::new();
            for &i in l_list {
                match &verdict[i] {
                    IntVerdict::Matched(perm) => {
                        vs.insert(Some(perm.clone()));
                    }
                    _ => {
                        vs.insert(None);
                    }
                }
            }
            let all_same = vs.len() == 1;
            for (n, &zi) in zs.iter().enumerate() {
                if all_same {
                    asm_of.insert(zi, Ok(l_list[n]));
                } else {
                    asm_of.insert(
                        zi,
                        Err(format!(
                            "trace without the final IL: the {} sites of kind {:?} have different verdicts in our listing, not linked one by one",
                            zs.len(),
                            key
                        )),
                    );
                }
            }
            if !all_same {
                mixed += zs.len();
            }
        }
        notes.push(format!(
            "trace without the final IL (no EncEmitFunc block): kind groups read only when all their listing verdicts agree; {} sites in mixed groups not read",
            mixed
        ));
    }

    if let Some(stem) = full_path.strip_suffix(".full") {
        let fj = format!("{}.f4.json", stem);
        if let Ok(txt) = std::fs::read_to_string(&fj) {
            static FLAGS_RE: OnceLock<Regex> = OnceLock::new();
            static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
            let f_re = FLAGS_RE.get_or_init(|| Regex::new(r#""flags":\s*\[([^\]]*)\]"#).unwrap());
            let q_re = QUOTED_RE.get_or_init(|| Regex::new(r#""([^"]+)""#).unwrap());
            if let Some(mc) = f_re.captures(&txt) {
                let fl: Vec<&str> = q_re
                    .captures_iter(&mc[1])
                    .map(|c| c.get(1).unwrap().as_str())
                    .collect();
                notes.push(format!(
                    "listing built with flags {} (must be the trace's flags)",
                    fl.join(" ")
                ));
            }
        }
    }

    let mut recs = Vec::with_capacity(sorts.len());
    for (i, so) in sorts.iter().enumerate() {
        let raw_ops = so.raw.as_array().map(|v| v.as_slice()).unwrap_or(&[]);
        let nc: Vec<usize> = raw_ops
            .iter()
            .enumerate()
            .filter(|(_, o)| !matches!(o["kind"].as_i64().unwrap_or(0), 7 | 8 | 9))
            .map(|(j, _)| j)
            .collect();
        let hi: Vec<i64> = nc
            .iter()
            .map(|&j| raw_ops[j]["w"].as_i64().unwrap_or(0) >> 16)
            .collect();
        let hi_set: HashSet<i64> = hi.iter().copied().collect();
        let mut r = IntOrderRec {
            status: "unknown",
            want: "-".to_string(),
            why: String::new(),
            tie: hi_set.len() < hi.len(),
        };
        if int_fam_of(&so.opn).is_none() {
            r.status = "other";
            r.why = "not an integer commutative op".to_string();
        } else if nc.len() < 2 {
            r.status = "fixed";
            r.want = (0..raw_ops.len())
                .map(|k| k.to_string())
                .collect::<Vec<_>>()
                .join(",");
            r.why = "constant operand sorts last".to_string();
        } else if !m.contains_key(&i) {
            r.why = "no codegen IL site holds these operands in order (scaled index, a local's address, folded or removed)".to_string();
        } else {
            let zi = m[&i];
            let z = &il.sites[zi];
            if z.forced {
                r.why = "the destination is one of the operands (`x = x op y`): coded as `op x, y` whatever the sort says".to_string();
            } else if z.kind == "sib"
                && nc.iter().any(|&j| raw_ops[j]["kind"].as_i64() == Some(6))
            {
                r.why = "an address [a + b] with a value loaded from memory: the compiler places the loaded value itself (the index of a store or lea, whatever the sort says): not read".to_string();
            } else {
                match &asm_of[&zi] {
                    Err(why) => r.why = why.clone(),
                    Ok(ai) => {
                        let s = &ours[*ai].0;
                        match (&verdict[*ai], s.forced) {
                            (_, Some(fwhy)) => r.why = fwhy.to_string(),
                            (IntVerdict::Why(w), None) => r.why = (*w).to_string(),
                            (IntVerdict::OwnedWhy(w), None) => r.why = w.clone(),
                            (IntVerdict::Matched(perm), None) => {
                                let p_hi: Vec<i64> = perm
                                    .iter()
                                    .map(|&b| raw_ops[nc[b]]["w"].as_i64().unwrap_or(0) >> 16)
                                    .collect();
                                if p_hi.windows(2).any(|w| w[0] < w[1]) {
                                    r.status = "shape";
                                    let pstr = perm
                                        .iter()
                                        .map(|&b| nc[b].to_string())
                                        .collect::<Vec<_>>()
                                        .join(",");
                                    r.why = format!(
                                        "the game's order {} puts an operand with a lower SU/count first: no key edit gives it (the expression shape differs)",
                                        pstr
                                    );
                                } else {
                                    let mut want: Vec<usize> = (0..raw_ops.len()).collect();
                                    for (a, &b) in perm.iter().enumerate() {
                                        want[nc[a]] = nc[b];
                                    }
                                    r.want = want
                                        .iter()
                                        .map(|x| x.to_string())
                                        .collect::<Vec<_>>()
                                        .join(",");
                                    let mut sorted_perm = perm.clone();
                                    sorted_perm.sort_unstable();
                                    r.status = if *perm == sorted_perm { "same" } else { "swap" };
                                }
                            }
                        }
                    }
                }
            }
        }
        recs.push(r);
    }

    let mut grp: HashMap<(&str, Vec<usize>), Vec<(usize, Vec<usize>)>> = HashMap::new();
    for (i, so) in sorts.iter().enumerate() {
        let raw_ops = so.raw.as_array().map(|v| v.as_slice()).unwrap_or(&[]);
        let nc: Vec<usize> = raw_ops
            .iter()
            .enumerate()
            .filter(|(_, o)| !matches!(o["kind"].as_i64().unwrap_or(0), 7 | 8 | 9))
            .map(|(j, _)| j)
            .collect();
        if (recs[i].status == "same" || recs[i].status == "swap")
            && nc.iter().all(|&j| {
                raw_ops[j]["kind"].as_i64() == Some(2) && so.ops[j].sym.is_some()
            })
        {
            let order: Vec<usize> = recs[i]
                .want
                .split(',')
                .filter_map(|p| p.parse::<usize>().ok())
                .filter(|&j| raw_ops[j]["kind"].as_i64() == Some(2))
                .map(|j| so.ops[j].sym.unwrap())
                .collect();
            let mut key_syms: Vec<usize> = nc.iter().map(|&j| so.ops[j].sym.unwrap()).collect();
            key_syms.sort_unstable();
            key_syms.dedup();
            grp.entry((so.opn.as_str(), key_syms))
                .or_default()
                .push((i, order));
        }
    }
    for g in grp.values() {
        let first_ord = &g[0].1;
        if g.iter().any(|(_, o)| o != first_ord) {
            for &(i, _) in g {
                recs[i].status = "unknown";
                recs[i].want = "-".to_string();
                recs[i].why = "sorts on the same symbols read with different orders".to_string();
            }
        }
    }
    Ok((recs, notes))
}

/// Pass-2 operand weight per node: SU << 32 | count << 16 | hash16 (the sort compares SU first, then the count and
/// the hash). An intrinsic's SU is max(su0, su1 + 1) + 5 over its operands in issue order.
/// A site whose operand holds a leaf the model cannot weigh (a load through a computed address), or a site measured
/// below, takes both operands' weights from its pass-2 sort event (SU << 24 | count << 16 | hash16) as constant
/// leaves: exact for the order, blind to key shifts there. The new leaves are appended, then the nodes renumbered
/// children first (node_weights and the predictor read them in that order). Returns how many sites were measured.
fn measure_unknown_operands(nodes: &mut Vec<Inode>, sites: &mut [IntrinSite]) -> usize {
    let mut known: Vec<bool> = Vec::with_capacity(nodes.len());
    for x in nodes.iter() {
        known.push(match x {
            Inode::Leaf { known, .. } => *known,
            Inode::Node { ch, .. } => known[ch[0]] && known[ch[1]],
        });
    }
    let mut order: Vec<usize> = (0..sites.len()).filter(|&i| sites[i].node.is_some()).collect();
    order.sort_by_key(|&i| sites[i].node);
    let mut n = 0;
    for i in order {
        let x = &sites[i];
        let nid = x.node.unwrap();
        let Inode::Node { ch, .. } = nodes[nid] else { continue };
        let evw: HashMap<i64, i64> = x.ev.iter().copied().collect();
        let w: Vec<Option<i64>> = (0..2).map(|j| x.keys.get(j).copied().flatten().and_then(|k| evw.get(&k).copied())).collect();
        if known[ch[0]] && known[ch[1]] || x.keys.get(0) == x.keys.get(1) || w.iter().any(|w| w.is_none()) {
            continue;
        }
        let mut nch = ch;
        for j in 0..2 {
            let ew = w[j].unwrap();
            nodes.push(Inode::Leaf {
                key: None,
                g: None,
                c: (ew & 0xffff) - 0x17,
                sig: format!("m{:x}", ew),
                mult: 1,
                su: ew >> 24,
                cnt: (ew >> 16) & 0xff,
                known: true,
            });
            known.push(true);
            nch[j] = nodes.len() - 1;
        }
        if let Inode::Node { ch, .. } = &mut nodes[nid] {
            *ch = nch; // known[nid] stays false: a site above takes its weight from its own event too
        }
        n += 1;
    }
    if n > 0 {
        fn visit(nodes: &[Inode], i: usize, seen: &mut [bool], post: &mut Vec<usize>) {
            if std::mem::replace(&mut seen[i], true) {
                return;
            }
            if let Inode::Node { ch, .. } = &nodes[i] {
                visit(nodes, ch[0], seen, post);
                visit(nodes, ch[1], seen, post);
            }
            post.push(i);
        }
        let (mut seen, mut post) = (vec![false; nodes.len()], Vec::with_capacity(nodes.len()));
        for i in 0..nodes.len() {
            visit(nodes, i, &mut seen, &mut post);
        }
        let mut at = vec![0usize; nodes.len()];
        post.iter().enumerate().for_each(|(k, &i)| at[i] = k);
        let mut out: Vec<Inode> = post.iter().map(|&i| nodes[i].clone()).collect();
        for x in out.iter_mut() {
            if let Inode::Node { ch, .. } = x {
                *ch = [at[ch[0]], at[ch[1]]];
            }
        }
        *nodes = out;
        sites.iter_mut().for_each(|x| x.node = x.node.map(|i| at[i]));
    }
    n
}

fn node_weights(nodes: &[Inode]) -> (Vec<i64>, Vec<Option<[usize; 2]>>) {
    let mut w: Vec<i64> = Vec::with_capacity(nodes.len());
    let mut order = Vec::with_capacity(nodes.len());
    for x in nodes {
        match x {
            Inode::Leaf { key, g, c, mult, su, cnt, .. } => {
                let h = match (key, g) {
                    (Some(k), Some(gc)) => *c + *mult * gval(*gc, *k),
                    _ => *c,
                };
                w.push((su << 32) | (cnt << 16) | ((h + 0x17) & 0xffff));
                order.push(None);
            }
            Inode::Node { sorted, ch, .. } => {
                let ws = [w[ch[0]], w[ch[1]]];
                let o = if *sorted && ws[1] > ws[0] { [1, 0] } else { [0, 1] };
                let cnt = 1 + ((ws[0] >> 16) & 0xffff) + ((ws[1] >> 16) & 0xffff);
                let su = (ws[o[0]] >> 32).max((ws[o[1]] >> 32) + 1) + 5;
                w.push((su << 32) | (cnt << 16) | ((ws[o[0]] + 2 * ws[o[1]] + 0x74) & 0xffff));
                order.push(Some(o));
            }
        }
    }
    (w, order)
}

// ---------------------------------------------------------------- symkeys helpers matching conv.py

fn pass2_alive(f: &Func, raw_events: &[Value]) -> HashMap<i64, usize> {
    let mut alive = HashMap::new();
    let mut nopt = 0usize;
    for (ei, ev) in f.events.iter().enumerate() {
        match ev {
            Ev::Alloc(si) => {
                alive.insert(f.syms[*si].key, *si);
            }
            Ev::Free { .. } => {
                if let Some(arr) = raw_events.get(ei).and_then(|v| v.as_array()) {
                    if let Some(klist) = arr.get(1).and_then(|v| v.as_array()) {
                        for kv in klist {
                            if let Some(k) = kv.as_i64() {
                                alive.remove(&k);
                            }
                        }
                    } else if let Some(k) = arr.get(1).and_then(|v| v.as_i64()) {
                        alive.remove(&k);
                    }
                }
            }
            Ev::Other => {
                if let Some(arr) = raw_events.get(ei).and_then(|v| v.as_array()) {
                    if arr.get(0).and_then(|v| v.as_str()) == Some("mark")
                        && arr.get(1).and_then(|v| v.as_str()) == Some("OptFuncExpr")
                    {
                        nopt += 1;
                        if nopt == 2 {
                            return alive;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    alive
}

fn stable_names(m: &Model, nocallee: bool) -> HashMap<usize, String> {
    static A: OnceLock<Regex> = OnceLock::new();
    static B: OnceLock<Regex> = OnceLock::new();
    static C: OnceLock<Regex> = OnceLock::new();
    static D: OnceLock<Regex> = OnceLock::new();
    let a = A.get_or_init(|| Regex::new(r"\$T\d+").unwrap());
    let b = B.get_or_init(|| Regex::new(r"^\$o\d+").unwrap());
    let c = C.get_or_init(|| Regex::new(r"#\d+$").unwrap());
    let d = D.get_or_init(|| Regex::new(r"@.*$").unwrap());
    let mut out = HashMap::new();
    let mut cnt: HashMap<String, usize> = HashMap::new();
    for (i, s) in m.f.syms.iter().enumerate() {
        if !m.visible(i, false) {
            continue;
        }
        let mut n = a.replace_all(&s.label, "$$T").into_owned();
        n = b.replace(&n, "$$o").into_owned();
        n = c.replace(&n, "").into_owned();
        if nocallee {
            n = d.replace(&n, "@").into_owned();
        }
        let e = cnt.entry(n.clone()).or_insert(0);
        *e += 1;
        out.insert(i, format!("{}~{}", n, e));
    }
    out
}

fn wt_canon(wn: &[WN], i: usize, names: &HashMap<usize, String>) -> String {
    let n = &wn[i];
    match &n.n {
        WNode::Sym { s, .. } => names.get(s).cloned().unwrap_or_else(|| "?".into()),
        WNode::Fix => format!("#{:x}", n.w.unwrap_or(0) & 0xffff),
        WNode::Unk => "?".into(),
        WNode::Mem { c, a } => format!("[{}+{:x}]", wt_canon(wn, *a, names), c),
        WNode::Op { c, a, srt } => {
            let mut v: Vec<String> = a.iter().map(|&x| wt_canon(wn, x, names)).collect();
            if *srt {
                v.sort();
            }
            format!("{:x}({})", c, v.join(","))
        }
    }
}

fn wt_syms(wn: &[WN], i: usize, out: &mut Vec<usize>) {
    match &wn[i].n {
        WNode::Sym { s, .. } => out.push(*s),
        WNode::Mem { a, .. } => wt_syms(wn, *a, out),
        WNode::Op { a, .. } => a.iter().for_each(|&x| wt_syms(wn, x, out)),
        _ => {}
    }
}

fn wt_name(wn: &[WN], i: usize, names: &HashMap<usize, String>) -> String {
    let mut h: u32 = 0x811c9dc5;
    for b in wt_canon(wn, i, names).bytes() {
        h = (h ^ b as u32).wrapping_mul(0x01000193);
    }
    let mut s = vec![];
    wt_syms(wn, i, &mut s);
    let mut lv: Vec<String> = s
        .iter()
        .map(|x| names.get(x).cloned().unwrap_or_else(|| "?".into()))
        .collect();
    lv.sort();
    lv.dedup();
    let more = if lv.len() > 3 { ",.." } else { "" };
    lv.truncate(3);
    format!("({}{} {:04x})", lv.join(","), more, (h ^ (h >> 16)) & 0xffff)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct SigKey {
    opn: String,
    names: Vec<String>,
    k: usize,
}

fn sort_sig(m: &Model) -> IndexMap<SigKey, Vec<String>> {
    let names = stable_names(m, false);
    let nm_fn = |o: &Op| -> String {
        if let Some(t) = &o.tree {
            return m.tree_text(t, &|x: usize| {
                names.get(&x).cloned().unwrap_or_else(|| "?".into())
            });
        }
        if let Some(i) = o.wt {
            if matches!(m.f.wn[i].n, WNode::Op { .. }) {
                return wt_name(&m.f.wn, i, &names);
            }
        }
        let s = o.sym.or(o.dsym).or(o.mem.as_ref().and_then(|x| x.sym));
        let mut n = match s {
            Some(s) => names.get(&s).cloned().unwrap_or_else(|| "?".into()),
            None => format!("{}/{}", o.kind, o.w.unwrap_or(0) >> 16),
        };
        if o.kind == 13 && (s.is_none() || n == "?") {
            if let Some(s2) = o.dsym2.or(o.mem2.as_ref().and_then(|x| x.sym)) {
                if let Some(x) = names.get(&s2) {
                    n = format!("(.. {})", x);
                }
            }
        }
        n
    };
    let mut out = IndexMap::new();
    let mut cnt: HashMap<(String, Vec<String>), usize> = HashMap::new();
    for e in &m.f.sorts {
        if e.pass != 2 || e.ops.len() < 2 {
            continue;
        }
        let nms: Vec<String> = e.ops.iter().map(&nm_fn).collect();
        let mut sorted = nms.clone();
        sorted.sort();
        let c = cnt.entry((e.opn.clone(), sorted.clone())).or_insert(0);
        *c += 1;
        let ord = if e.ops.len() > 2 {
            nms
        } else {
            vec![nms[0].clone(), nms[1].clone()]
        };
        out.insert(
            SigKey {
                opn: e.opn.clone(),
                names: sorted,
                k: *c,
            },
            ord,
        );
    }
    out
}

fn sort_keys(m: &Model) -> HashMap<usize, (SigKey, Vec<String>)> {
    let names = stable_names(m, false);
    let nm_fn = |o: &Op| -> String {
        let s = o.sym.or(o.dsym).or(o.mem.as_ref().and_then(|x| x.sym));
        let mut n = match s {
            Some(s) => names.get(&s).cloned().unwrap_or_else(|| "?".into()),
            None => format!("{}/{}", o.kind, o.w.unwrap_or(0) >> 16),
        };
        if o.kind == 13 && (s.is_none() || n == "?") {
            if let Some(s2) = o.dsym2.or(o.mem2.as_ref().and_then(|x| x.sym)) {
                if let Some(x) = names.get(&s2) {
                    n = format!("(.. {})", x);
                }
            }
        }
        n
    };
    let mut out = HashMap::new();
    let mut cnt: HashMap<(String, Vec<String>), usize> = HashMap::new();
    for (si, e) in m.f.sorts.iter().enumerate() {
        if e.pass != 2 || e.ops.len() < 2 {
            continue;
        }
        let nms: Vec<String> = e.ops.iter().map(&nm_fn).collect();
        let mut sorted = nms.clone();
        sorted.sort();
        let c = cnt.entry((e.opn.clone(), sorted.clone())).or_insert(0);
        *c += 1;
        out.insert(
            si,
            (
                SigKey {
                    opn: e.opn.clone(),
                    names: sorted,
                    k: *c,
                },
                nms,
            ),
        );
    }
    out
}

struct Pt {
    anchor: String,
    where_: String,
    at: Option<usize>,
}

fn candidate_points(m: &Model) -> Vec<Pt> {
    let f = m.f;
    let mut pts = Vec::new();
    let mut seen = HashSet::new();
    let mut opi = 0usize;
    let (mut depth, mut prev_line): (i64, Option<i64>) = (0, None);
    for (i, e) in f.events.iter().enumerate() {
        match e {
            Ev::Alloc(si) => {
                let s = &f.syms[*si];
                if s.user
                    && matches!(s.cls, Cls::Frame | Cls::Glob)
                    && !s.name.starts_with('$')
                {
                    let k = format!(
                        "v\0{}\0{}",
                        s.label,
                        if f.label_count[&s.label] > 1 { s.key } else { 0 }
                    );
                    if seen.insert(k) {
                        let w = if s.kind == 5 && s.inl.is_none() {
                            format!(
                                "before parameter {} (parameters take keys last to first: a frame symbol here is one more parameter after it)",
                                s.label
                            )
                        } else if s.cls == Cls::Glob {
                            format!("before global {}", s.label)
                        } else {
                            format!("before the first reference of {}", s.label)
                        };
                        pts.push(Pt {
                            anchor: format!("@{}", m.anchor_of(*si)),
                            where_: w,
                            at: Some(opi),
                        });
                    }
                }
            }
            Ev::InlPlus { name, cnt, line } => {
                let same = depth > 0 || prev_line == Some(*line);
                if !same {
                    pts.push(Pt {
                        anchor: format!("@#{}", i),
                        where_: format!("at the start of inline {}", short(&format!("{}#{}", name, cnt))),
                        at: Some(opi),
                    });
                }
            }
            _ => {}
        }
        if let Ev::Alloc(si) = e {
            let s = &f.syms[*si];
            if s.phase == "opt" && s.cls == Cls::Hash {
                let k = format!("o\0{}\0{:?}", s.line, s.hph);
                if seen.insert(k) {
                    let hdesc = match s.hph.as_deref() {
                        Some("walk") => " (HshBuildTable's walk: the value is numbered at its first occurrence in tuple order)",
                        Some("assign") => " (assignment entries, numbered after the whole walk: one per assignment to a variable)",
                        Some("later") => " (made after HshBuildTable: assertions on branch arms, propagation sweeps, loops)",
                        _ => "",
                    };
                    pts.push(Pt {
                        anchor: format!("@{}", s.label),
                        where_: format!(
                            "in the optimiser, at the first value-numbering temp of line {}{}",
                            s.line, hdesc
                        ),
                        at: Some(opi),
                    });
                }
            }
        }
        match e {
            Ev::Alloc(_) | Ev::Free { .. } => opi += 1,
            Ev::InlPlus { line, .. } => {
                if depth == 0 {
                    prev_line = Some(*line);
                }
                depth += 1;
            }
            Ev::InlMinus => depth -= 1,
            _ => {}
        }
    }
    pts
}

fn used_syms(f: &Func) -> HashSet<usize> {
    let mut u = HashSet::new();
    for so in &f.sorts {
        for o in &so.ops {
            for s in o.syms() {
                u.insert(s);
            }
        }
    }
    u
}

struct Out<'a> {
    m: &'a Model<'a>,
    opidx: Vec<Option<usize>>,
    syms: Vec<usize>,
    symid: HashMap<usize, usize>,
    leaves: Vec<(i64, i64, Vec<(usize, char, i64)>)>,
}

impl<'a> Out<'a> {
    fn new(m: &'a Model<'a>) -> Self {
        let mut opidx = vec![None; m.f.syms.len()];
        for (i, op) in m.ops.iter().enumerate() {
            if op.alloc {
                if let Some(s) = op.sym {
                    opidx[s] = Some(i);
                }
            }
        }
        Self {
            m,
            opidx,
            syms: Vec::new(),
            symid: HashMap::new(),
            leaves: Vec::new(),
        }
    }

    fn sym(&mut self, si: usize) -> usize {
        if let Some(&id) = self.symid.get(&si) {
            return id;
        }
        let id = self.syms.len();
        self.symid.insert(si, id);
        self.syms.push(si);
        id
    }

    fn leaf(&mut self, hi: i64, lo: i64, terms: &[(usize, char, i64)]) -> usize {
        let mut c0 = lo;
        let mut tt = Vec::with_capacity(terms.len());
        for &(si, g, mult) in terms {
            c0 -= mult * gval(g, self.m.f.syms[si].key);
            tt.push((self.sym(si), g, mult));
        }
        self.leaves.push((hi, c0 & 0xffff, tt));
        self.leaves.len() - 1
    }
}

fn op_terms(f: &Func, o: &Op) -> Option<(i64, i64, Vec<(usize, char, i64)>)> {
    let w = o.w?;
    let lo = w & 0xffff;
    let hi = w & !0xffff;
    if o.kind == 1 || o.kind == 2 {
        let Some(si) = o.sym else {
            return Some((hi, lo, Vec::new()));
        };
        let s = &f.syms[si];
        let Some(gs) = g_of(s.cls) else {
            return Some((hi, lo, Vec::new()));
        };
        if !matches!(s.cls, Cls::Frame | Cls::Glob) && lo != gval(gs, s.key) {
            return Some((hi, lo, Vec::new()));
        }
        return Some((hi, lo, vec![(si, gs, 1)]));
    }
    if o.kind == 6 || o.kind == 13 {
        let keyed = |c: Cls| matches!(c, Cls::Frame | Cls::Glob | Cls::Hash);
        let mut t = Vec::new();
        if let Some(m2) = &o.mem2 {
            if let Some(b) = m2.sym {
                if keyed(f.syms[b].cls) {
                    if let Some(gb) = g_of(f.syms[b].cls) {
                        t.push((b, gb, 512));
                    }
                }
            }
        }
        if let Some(m) = &o.mem {
            if let Some(b) = m.sym {
                if keyed(f.syms[b].cls) {
                    if let Some(gb) = g_of(f.syms[b].cls) {
                        t.push((b, gb, 256));
                        return Some((hi, lo, t));
                    }
                }
            }
        }
        if o.kind == 6 {
            return Some((hi, lo, Vec::new()));
        }
        if let Some(si) = o.dsym {
            let s = &f.syms[si];
            if let Some(gs) = g_of(s.cls) {
                let tmp_ok = matches!(s.cls, Cls::Frame | Cls::Glob)
                    || ((lo - gval(gs, s.key)) & 0xffff) < 0x100;
                if (tmp_ok && o.dsym2.is_none()) || matches!(s.cls, Cls::Frame | Cls::Glob) {
                    t.push((si, gs, 1));
                }
            }
        }
        if let Some(s2i) = o.dsym2 {
            let s2 = &f.syms[s2i];
            if matches!(s2.cls, Cls::Frame | Cls::Glob) {
                t.push((s2i, 'n', 2));
            }
        }
        return Some((hi, lo, t));
    }
    Some((hi, lo, Vec::new()))
}

/// The tail of a `N functions match` error: the names to pick from (2+), or the traced ones (0).
pub fn candidates_tail(n: usize, names: &[&str]) -> String {
    match (n, names.is_empty()) {
        (_, true) => String::new(),
        (0, _) => format!("; traced: {} (pass one of these to --func)", names.join(", ")),
        _ => format!(": {}; pass one of these to --func", names.join(", ")),
    }
}

fn find_proj_root(hint: Option<&Path>) -> Option<PathBuf> {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Some(h) = hint {
        starts.push(h.to_path_buf());
    }
    if let Ok(c) = std::env::current_dir() {
        starts.push(c);
    }
    if let Ok(e) = std::env::current_exe() {
        starts.push(e);
    }
    for s in starts {
        let mut cur = s.as_path();
        loop {
            if cur.join("f4check").is_dir() && cur.join("tools").join("vs2012").is_dir() {
                return Some(cur.to_path_buf());
            }
            match cur.parent() {
                Some(p) => cur = p,
                None => break,
            }
        }
    }
    None
}

pub fn abs_no_unc_path(p: &Path) -> PathBuf {
    match std::fs::canonicalize(p) {
        Ok(c) => {
            let s = c.to_string_lossy();
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                PathBuf::from(stripped)
            } else {
                c
            }
        }
        Err(_) => p.to_path_buf(),
    }
}

fn abs_no_unc(p: &str) -> PathBuf {
    abs_no_unc_path(Path::new(p))
}

/// What a cached trace (SRC.keys.json / SRC.ilk.txt) was made from: the source text, the cl command line (flags,
/// include dirs), PARTS (c2 build, trim, func, hooks), and each /I dir's headers (subfolders too) by path, size and
/// mtime. Also the key of regwhy's SRC.ncol.json and order's SRC.order.json.
/// ponytail: headers are seen only as the files under the /I dirs (no system headers, not what the source really
/// includes) and the f4pred exe itself is not part of the key; after an edit elsewhere pass --no-cache.
pub(crate) fn trace_cache_key(src: &Path, cl_args: &[String], parts: &[&str]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::fs::read(src).unwrap_or_default().hash(&mut h);
    cl_args.hash(&mut h);
    parts.hash(&mut h);
    for d in cl_args.iter().filter_map(|a| a.strip_prefix("/I")) {
        let mut hs: Vec<(String, u64, Option<std::time::SystemTime>)> = Vec::new();
        let mut todo = vec![PathBuf::from(d)];
        while let Some(dir) = todo.pop() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let Ok(m) = e.metadata() else { continue };
                if m.is_dir() {
                    todo.push(e.path());
                    continue;
                }
                let n = e.path().to_string_lossy().to_ascii_lowercase();
                if matches!(n.rsplit('.').next().unwrap_or(""), "h" | "hh" | "hpp" | "hxx" | "inl") {
                    hs.push((n, m.len(), m.modified().ok()));
                }
            }
        }
        hs.sort();
        hs.hash(&mut h);
    }
    format!("v1 {:016x}", h.finish())
}

#[allow(clippy::too_many_arguments)]
fn trace_source(
    src_in: &str,
    func: &str,
    flags: &str,
    trace_func: Option<&str>,
    trim: bool,
    extra_inc: &[String],
    c2_build: Option<&str>,
    quiet: bool,
    no_cache: bool,
) -> Result<(String, String), String> {
    let src_abs = abs_no_unc(src_in);
    let proj = find_proj_root(Some(&src_abs));
    let build_sel = c2_build
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("C2_BUILD")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "17.00".to_string());
    let build = Build::try_select(Some(&build_sel))?;
    let tools = std::env::var("C2SCOPE_TOOLS")
        .map(PathBuf::from)
        .ok()
        .or_else(|| c2core::repo_root().map(|r| r.join("tools")))
        .or_else(|| {
            proj.as_ref()
                .map(|p| p.join("tools").join("c2scope").join("c2scope").join("tools"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let tools_cwd = tools.parent().unwrap_or(&tools);

    let stem = src_abs.with_extension("");
    let keys_path = format!("{}.keys.json", stem.display());
    let ilk_path = format!("{}.ilk.txt", stem.display());

    let cl_args = crate::diagnose::cl_args_for(&src_abs, flags, extra_inc.to_vec());

    let vs2012 = proj.as_ref().map(|p| p.join("tools").join("vs2012"));
    let hk = build
        .get("hooks")
        .and_then(|h| h.get("il_spec"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim_start_matches('='))
        .unwrap_or("tdccc>0>0>4$,tdccc>0>8>0>0x1c%");
    // the cache is good only when SRC.trace.key holds the key of these exact inputs (line 1 keys.json, line 2 ilk)
    let key_path = format!("{}.trace.key", stem.display());
    let trim_s = if trim { "trim" } else { "" };
    let keys_key = trace_cache_key(&src_abs, &cl_args, &[&build.name, trim_s, if trim { func } else { "" }]);
    let stored = if no_cache { String::new() } else { std::fs::read_to_string(&key_path).unwrap_or_default() };
    let mut stored = stored.lines();
    let (keys_same, stored_ilk) = (stored.next() == Some(keys_key.as_str()), stored.next().map(str::to_string));
    if !keys_same {
        // a retrace that fails half way must not leave the old key beside a new keys.json
        let _ = std::fs::remove_file(&key_path);
    }
    let is_fresh = |p: &str, same: bool| same && std::fs::metadata(p).map_or(false, |m| m.len() > 1000);

    let mut njobs = 0usize;
    let t0 = std::time::Instant::now();

    if !is_fresh(&keys_path, keys_same) {
        njobs += 1;
        if build.name.starts_with("17.00") {
            if let Some(ref v12) = vs2012 {
                if std::env::var_os("F4_MSVC_ROOT").map_or(true, |v| v.is_empty()) {
                    std::env::set_var("F4_MSVC_ROOT", v12);
                }
            }
        }
        std::env::set_var("C2TRACE_REMOTE", "0");
        let val = crate::sym_export::export_from_src(
            &src_abs,
            func,
            &cl_args,
            trim,
            Some(&build.name),
        )?;
        let txt = serde_json::to_string(&val).map_err(|e| format!("conv: serialize: {}", e))?;
        std::fs::write(&keys_path, txt.as_bytes())
            .map_err(|e| format!("conv: write {}: {}", keys_path, e))?;
    }

    // the IL trace finds the function by its name's start: a plain name (`operator()`, `TES::ForEachReference`) never
    // starts the decorated one, so trace the name the keys export resolved it to
    let t_func: String = match trace_func {
        Some(s) => s.to_string(),
        None => {
            let keys_val: Value = std::fs::read_to_string(&keys_path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
            let names: Vec<&str> = keys_val.as_array().map(|a| a.iter().filter_map(|g| g["name"].as_str()).collect()).unwrap_or_default();
            ilk_trace_name(func, &names).chars().take(60).collect()
        }
    };
    let ilk_key = trace_cache_key(&src_abs, &cl_args, &[&build.name, trim_s, &t_func, hk]);
    let ilk_same = stored_ilk.as_deref() == Some(ilk_key.as_str());
    if !ilk_same {
        let _ = std::fs::remove_file(&key_path);
    }

    let need_ilk = if !is_fresh(&ilk_path, ilk_same) {
        true
    } else {
        read_text_universal(&ilk_path)
            .map(|t| t.lines().filter(|l| l.starts_with("E ")).count() < 4)
            .unwrap_or(true)
    };
    if need_ilk {
        njobs += 1;
        let exe = std::env::current_exe().map_err(|e| format!("conv: current_exe: {}", e))?;
        let ilk_tmp_dir = std::env::temp_dir().join(format!("f4pred_ilk_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ilk_tmp_dir);
        std::fs::create_dir_all(&ilk_tmp_dir)
            .map_err(|e| format!("conv: mkdir {}: {}", ilk_tmp_dir.display(), e))?;
        let mut cmd = Command::new(exe);
        cmd.args([
            "c2scope",
            "trace",
            "run",
            "--c2",
            &build.name,
            "--out-dir",
        ])
        .arg(&ilk_tmp_dir)
        .args(["--func", &t_func]);
        if build.name.starts_with("17.00") {
            cmd.args([
                "--hook",
                &format!("100a74b0={}", hk),
                "--hook",
                &format!("@dop2_Codegen@4={}", hk),
                "--hook",
                &format!("@EncEmitFunc@4={}", hk),
            ]);
        } else {
            cmd.args([
                "--hook",
                &format!("@dop2_Codegen@4={}", hk),
                "--hook",
                &format!("@EncEmitFunc@4={}", hk),
            ]);
        }
        cmd.arg(&src_abs)
            .arg("--")
            .args(&cl_args)
            .current_dir(tools_cwd)
            .env("C2_BUILD", &build.name)
            .env("C2TRACE_REMOTE", "0")
            .env("C2TRACE_ILRAW", "19")
            .env("C2TRACE_ILSYMW", "9")
            .env("MSYS_NO_PATHCONV", "1")
            .env("MSYS2_ARG_CONV_EXCL", "*");
        if build.name.starts_with("17.00") {
            if let Some(ref v12) = vs2012 {
                cmd.env("F4_MSVC_ROOT", v12);
            }
        }
        let out = cmd.output().map_err(|e| format!("conv: trace ilk spawn: {}", e))?;
        let log_file = ilk_tmp_dir.join("c2trace.log");
        if !out.status.success() || !log_file.is_file() {
            let mut msg = String::from_utf8_lossy(&out.stdout).into_owned();
            msg.push_str(&String::from_utf8_lossy(&out.stderr));
            let _ = std::fs::remove_dir_all(&ilk_tmp_dir);
            return Err(format!(
                "conv: trace for {} failed (rc {:?})\n{}",
                ilk_path,
                out.status.code(),
                msg
            ));
        }
        std::fs::copy(&log_file, &ilk_path)
            .map_err(|e| format!("conv: copy {} -> {}: {}", log_file.display(), ilk_path, e))?;
        let _ = std::fs::remove_dir_all(&ilk_tmp_dir);
    }
    if njobs > 0 {
        std::fs::write(&key_path, format!("{}\n{}\n", keys_key, ilk_key))
            .map_err(|e| format!("conv: write {}: {}", key_path, e))?;
    }

    if njobs > 0 && !quiet {
        log(&format!(
            "traced {} ({} compiles, {:.0}s)",
            src_abs.display(),
            njobs,
            t0.elapsed().as_secs_f64()
        ));
    }
    let e_count = read_text_universal(&ilk_path)
        .map(|t| t.lines().filter(|l| l.starts_with("E ")).count())
        .unwrap_or(0);
    if e_count < 3 {
        let cut: String = func.chars().take(60).collect();
        return Err(format!(
            "conv: {} has no IL for {:?} (c2 cuts long names: pass the full decorated name to --func (f4pred conv also takes --trace-func PREFIX))",
            ilk_path, cut
        ));
    }
    Ok((keys_path, ilk_path))
}

/// The name the IL trace looks for: FUNC itself when decorated, else the exported function its name token picks
/// (or the only one exported); FUNC unchanged when that is unclear.
fn ilk_trace_name<'a>(func: &'a str, names: &[&'a str]) -> &'a str {
    if func.starts_with('?') {
        return func;
    }
    match crate::funcname::resolve(func, names, None) {
        Ok(n) => n.trim_matches('"'),
        Err(_) if names.len() == 1 => names[0].trim_matches('"'),
        Err(_) => func,
    }
}

// ---------------------------------------------------------------- conv main

#[derive(Clone)]
pub struct ConvArgs {
    pub keys_or_src: String,
    pub func: String,
    pub il_path: Option<String>,
    pub full_path: Option<String>,
    pub want_ref: Option<String>,
    pub ilk_path: Option<String>,
    pub want_ilk: Option<String>,
    pub game_full: Option<String>,
    pub do_check: bool,
    pub do_trim: bool,
    pub flags: String,
    pub trace_func: Option<String>,
    pub extra_inc: Vec<String>,
    pub c2_build: Option<String>,
    pub quiet: bool,
    /// retrace even when SRC.keys.json / SRC.ilk.txt match SRC.trace.key
    pub no_cache: bool,
}

#[derive(Default)]
pub struct ConvOutput {
    pub pk_text: String,
    pub summary: String,
    /// one line per .pk op (`ops` order): what each key event is, without its key, temp number or line, so the
    /// streams of two nearby sources line up (`ripple`)
    pub op_sigs: Vec<String>,
    /// the exported function's own (decorated) name, the one --func picked
    pub name: String,
}

pub fn run_conv_cmd(argv: &[String]) -> i32 {
    let mut keys_arg: Option<String> = None;
    let mut func = String::new();
    let mut out_path: Option<String> = None;
    let mut il_path: Option<String> = None;
    let mut full_path: Option<String> = None;
    let mut want_ref: Option<String> = None;
    let mut ilk_path: Option<String> = None;
    let mut want_ilk: Option<String> = None;
    let mut game_full: Option<String> = None;
    let mut do_check = false;
    let mut do_trim = false;
    let mut no_cache = false;
    let mut flags = "/O2,/GS-,/MD,/GR".to_string();
    let mut trace_func: Option<String> = None;
    let mut extra_inc: Vec<String> = Vec::new();
    let mut c2_build: Option<String> = None;

    let mut i = 0usize;
    while i < argv.len() {
        match argv[i].as_str() {
            "--func" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --func needs a value");
                    return 2;
                }
                func = argv[i].clone();
            }
            "--out" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --out needs a path");
                    return 2;
                }
                out_path = Some(argv[i].clone());
            }
            "--il" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --il needs a path");
                    return 2;
                }
                il_path = Some(argv[i].clone());
            }
            "--full" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --full needs a path");
                    return 2;
                }
                full_path = Some(argv[i].clone());
            }
            "--want-ref" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --want-ref needs a path");
                    return 2;
                }
                want_ref = Some(argv[i].clone());
            }
            "--ilk" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --ilk needs a path");
                    return 2;
                }
                ilk_path = Some(argv[i].clone());
            }
            "--want-ilk" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --want-ilk needs a path");
                    return 2;
                }
                want_ilk = Some(argv[i].clone());
            }
            "--game-full" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --game-full needs a path");
                    return 2;
                }
                game_full = Some(argv[i].clone());
            }
            "--flags" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --flags needs a value");
                    return 2;
                }
                flags = argv[i].clone();
            }
            "--trace-func" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --trace-func needs a value");
                    return 2;
                }
                trace_func = Some(argv[i].clone());
            }
            "--c2" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --c2 needs a value");
                    return 2;
                }
                c2_build = Some(argv[i].clone());
            }
            "--include" | "-I" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("f4pred conv: --include needs a directory");
                    return 2;
                }
                extra_inc.push(format!("/I{}", argv[i]));
            }
            a if a.starts_with("-I") && a.len() > 2 => {
                extra_inc.push(format!("/I{}", &a[2..]));
            }
            "--check" => do_check = true,
            "--trim" => do_trim = true,
            "--no-cache" => no_cache = true,
            a if a.starts_with('-') => {
                eprintln!("f4pred conv: unknown option {}", a);
                return 2;
            }
            a => keys_arg = Some(a.to_string()),
        }
        i += 1;
    }

    let (Some(keys), Some(out_pk)) = (keys_arg, out_path) else {
        eprintln!("usage: f4pred conv KEYS.json|SRC.cpp --func F --out BASE.pk [--include DIR] [--il ...] [--full ...] [--want-ref ...] [--ilk ...] [--want-ilk ...] [--game-full ...] [--check] [--flags ...] [--trace-func ...] [--c2 17.00] [--trim] [--no-cache]");
        return 2;
    };

    let cargs = ConvArgs {
        keys_or_src: keys,
        func,
        il_path,
        full_path,
        want_ref,
        ilk_path,
        want_ilk,
        game_full,
        do_check,
        do_trim,
        flags,
        trace_func,
        extra_inc,
        c2_build,
        quiet: false,
        no_cache,
    };
    match convert_to_pk(&cargs) {
        Ok(res) => {
            if let Err(e) = std::fs::write(&out_pk, res.pk_text.as_bytes()) {
                eprintln!("conv: write {}: {}", out_pk, e);
                return 1;
            }
            println!("wrote {}: {}", out_pk, res.summary);
            0
        }
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{}", e);
            }
            1
        }
    }
}

pub fn convert_to_pk(args: &ConvArgs) -> Result<ConvOutput, String> {
    let mut keys = args.keys_or_src.clone();
    let func = args.func.as_str();
    let mut ilk_path = args.ilk_path.clone();
    let src_path = if keys.to_ascii_lowercase().ends_with(".cpp")
        || keys.to_ascii_lowercase().ends_with(".c")
    {
        Some(keys.clone())
    } else if let Some(stem) = keys.strip_suffix(".keys.json") {
        let cand_cpp = format!("{}.cpp", stem);
        if Path::new(&cand_cpp).exists() {
            Some(cand_cpp)
        } else {
            let cand_c = format!("{}.c", stem);
            if Path::new(&cand_c).exists() {
                Some(cand_c)
            } else {
                None
            }
        }
    } else {
        None
    };
    let src_label = src_path
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .map(str::to_string);
    let dlog = |msg: &str| {
        if !args.quiet {
            log(msg);
        }
    };

    let build_sel = args
        .c2_build
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("C2_BUILD")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "17.00".to_string());
    if keys.to_ascii_lowercase().ends_with(".cpp") || keys.to_ascii_lowercase().ends_with(".c") {
        let (k, ilk) = trace_source(
            &keys,
            func,
            &args.flags,
            args.trace_func.as_deref(),
            args.do_trim,
            &args.extra_inc,
            Some(&build_sel),
            args.quiet,
            args.no_cache,
        )?;
        keys = k;
        if ilk_path.is_none() {
            ilk_path = Some(ilk);
        }
    }

    let build = Build::try_select(Some(&build_sel))?;
    let params = Params::from_build(&build);

    let json_val = read_json(&keys);
    let loaded = load_funcs(&json_val);
    let matches: Vec<usize> = loaded
        .iter()
        .enumerate()
        .filter(|(_, g)| {
            g.name
                .as_deref()
                .map_or(false, |n| func_match(func, n))
        })
        .map(|(i, _)| i)
        .collect();
    // a name that matches 2+ (template instances, overloads): the exact decorated name wins, else list them
    let exact: Vec<usize> = matches.iter().copied().filter(|&i| loaded[i].name.as_deref() == Some(func)).collect();
    let mut matches = if exact.len() == 1 { exact } else { matches };
    if matches.len() != 1 {
        // r11 item 6: a plain name, operator or template: pick by the decorated name's own name token and scopes
        // (`ForEach` is not the lambda returning a ForEachResult; `QuickCreate` is not AccountQuickCreateFlow's ctor)
        let all: Vec<&str> = loaded.iter().filter_map(|g| g.name.as_deref()).collect();
        if let Ok(n) = crate::funcname::resolve(func, &all, None) {
            if let Some(i) = loaded.iter().position(|g| g.name.as_deref() == Some(n)) {
                if !args.quiet || matches.len() > 1 {
                    eprintln!("note: --func {:?} matched {} functions by text; took `{}` by its name token", func, matches.len(), n);
                }
                matches = vec![i];
            }
        }
    }
    if matches.len() != 1 {
        let names: Vec<&str> = if matches.is_empty() { (0..loaded.len()).collect::<Vec<_>>() } else { matches.clone() }
            .into_iter()
            .filter_map(|i| loaded[i].name.as_deref())
            .take(5)
            .collect();
        return Err(format!("conv: {} functions match {:?}{}", matches.len(), func, candidates_tail(matches.len(), &names)));
    }
    let fidx = matches[0];
    let f = &loaded[fidx];
    let func_base = src_path.as_deref().and_then(|p| {
        if !func.is_empty() {
            find_func_base_line(p, func)
        } else {
            None
        }
        .or_else(|| f.name.as_deref().and_then(|n| find_func_base_line(p, n)))
    });
    let raw_events = json_val[fidx]["events"]
        .as_array()
        .map(|v| v.as_slice())
        .unwrap_or(&[]);

    dlog(&format!("loaded {} events, {} symbols", f.events.len(), f.syms.len()));
    let model = Model::new(f, params.clone());
    let (ok, n) = model.check_replay();
    dlog(&format!("replay {}/{} keys", ok, n));
    if ok != n {
        return Err(format!(
            "conv: replay reproduces {}/{} keys: the export does not replay, stop",
            ok, n
        ));
    }

    let mut out = Out::new(&model);
    let protect = used_syms(f);

    let ev_sort_idxs: Vec<usize> = f
        .sorts
        .iter()
        .enumerate()
        .filter(|(_, so)| {
            so.pass == 2 && so.ops.len() >= 2 && so.ops.iter().all(|o| o.w.is_some())
        })
        .map(|(si, _)| si)
        .collect();
    let evs: Vec<&Sort> = ev_sort_idxs.iter().map(|&si| &f.sorts[si]).collect();

    let ilp = match &ilk_path {
        Some(p) => ilk_parse(p)?,
        None => Vec::new(),
    };
    let ilt = if ilp.len() > 1 {
        int_leaves(&ilp[1], &evs)
    } else {
        HashMap::new()
    };
    let mut alive2 = pass2_alive(f, raw_events);

    let mut sorts: Vec<(i64, &str, i64, Vec<usize>, usize)> = Vec::with_capacity(evs.len());
    let mut modelled: HashSet<usize> = HashSet::new();
    for (ei, &so) in evs.iter().enumerate() {
        let mut ls = Vec::with_capacity(so.ops.len());
        for (j, o) in so.ops.iter().enumerate() {
            let (hi, lo, mut t) = op_terms(f, o).unwrap();
            if let Some(m) = ilt.get(&(ei, j)) {
                if ((o.kind == 6 || o.kind == 13) || t.is_empty())
                    && !m.keys().any(|&(_, g)| g == 'k')
                {
                    t = m
                        .iter()
                        .filter_map(|(&(k, g), &mult)| {
                            if mult == 0 {
                                return None;
                            }
                            let &si = alive2.get(&k)?;
                            out.opidx[si]?;
                            Some((si, g, mult))
                        })
                        .collect();
                    modelled.insert(out.leaves.len());
                }
            }
            ls.push(out.leaf(hi, lo, &t));
        }
        sorts.push((so.pass, so.opn.as_str(), so.line, ls, ev_sort_idxs[ei]));
    }

    dlog(&format!("{} pass-2 sorts, {} leaves", sorts.len(), out.leaves.len()));
    if ilk_path.is_some() {
        let n_ei: HashSet<usize> = ilt.keys().map(|&(ei, _)| ei).collect();
        let with_terms = modelled
            .iter()
            .filter(|&&li| !out.leaves[li].2.is_empty())
            .count();
        dlog(&format!(
            "integer sorts: {} sort events paired with an IL chain by their logged weights, {} operands weighed from the IL ({} with key terms)",
            n_ei.len(),
            modelled.len(),
            with_terms
        ));
    }

    let mut wants = vec!["-".to_string(); sorts.len()];
    if let Some(ref wref) = args.want_ref {
        let rval = read_json(wref);
        let rfuncs = load_funcs(&rval);
        let rsel: Vec<&Func> = rfuncs
            .iter()
            .filter(|g| g.name.as_deref().map_or(false, |nm| func_match(func, nm)))
            .collect();
        if rsel.len() != 1 {
            return Err(format!("conv: --want-ref: {} functions match", rsel.len()));
        }
        let rm = Model::new(rsel[0], params.clone());
        let ref_sig = sort_sig(&rm);
        let skeys = sort_keys(&model);

        for (i, &(_, _, _, _, si)) in sorts.iter().enumerate() {
            let (ref k, ref names_) = skeys[&si];
            let Some(want) = ref_sig.get(k) else { continue };
            let uniq: HashSet<&String> = names_.iter().collect();
            if uniq.len() != names_.len() {
                continue;
            }
            let mut s1 = want.clone();
            let mut s2 = names_.clone();
            s1.sort();
            s2.sort();
            if s1 != s2 {
                continue;
            }
            wants[i] = want
                .iter()
                .map(|x| names_.iter().position(|n| n == x).unwrap().to_string())
                .collect::<Vec<_>>()
                .join(",");
        }

        static STRIP_RE: OnceLock<Regex> = OnceLock::new();
        let strip_re = STRIP_RE.get_or_init(|| Regex::new(r"~\d+$").unwrap());
        let strip = |t: &[String]| -> Vec<String> {
            t.iter()
                .map(|x| strip_re.replace(x, "").into_owned())
                .collect()
        };

        let mut rk: HashMap<(String, Vec<String>), Vec<Vec<String>>> = HashMap::new();
        let rsk = sort_keys(&rm);
        for (rsi, _) in rm.f.sorts.iter().enumerate() {
            if let Some((k2, n2)) = rsk.get(&rsi) {
                let st = strip(n2);
                let mut sorted_st = st.clone();
                sorted_st.sort();
                rk.entry((k2.opn.clone(), sorted_st)).or_default().push(st);
            }
        }
        let mut seen_rk: HashMap<(String, Vec<String>), usize> = HashMap::new();
        let mut loose = 0usize;
        for (i, &(_, _, _, _, si)) in sorts.iter().enumerate() {
            let (ref k, ref names_) = skeys[&si];
            let sn = strip(names_);
            let mut sorted_sn = sn.clone();
            sorted_sn.sort();
            let sk = (k.opn.clone(), sorted_sn);
            let cnt = seen_rk.entry(sk.clone()).or_insert(0);
            *cnt += 1;
            if wants[i] != "-" {
                continue;
            }
            if let Some(rvec) = rk.get(&sk) {
                let uniq: HashSet<&String> = sn.iter().collect();
                if rvec.len() >= *cnt && uniq.len() == sn.len() {
                    wants[i] = rvec[*cnt - 1]
                        .iter()
                        .map(|x| sn.iter().position(|n| n == x).unwrap().to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    loose += 1;
                }
            }
        }
        dlog(&format!(
            "--want-ref: {} more sorts paired by names without copy numbers",
            loose
        ));
        let known: Vec<&String> = wants.iter().filter(|w| w.as_str() != "-").collect();
        let diff_n = known
            .iter()
            .filter(|w| {
                let cnt = w.matches(',').count() + 1;
                let ident = (0..cnt)
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                w.as_str() != ident
            })
            .count();
        dlog(&format!(
            "--want-ref: {} of {} sorts paired, {} want another order than ours",
            known.len(),
            sorts.len(),
            diff_n
        ));
    }

    if let Some(gf) = args.game_full.as_deref().or(args.full_path.as_deref()) {
        if ilp.len() > 2 {
            let (recs, notes) = int_game_orders(&evs, &ilp[2], gf, final_pass(&ilp))?;
            let mut same_c = 0usize;
            let mut swap_c = 0usize;
            let mut fixed_c = 0usize;
            let mut unk_c = 0usize;
            let mut other_c = 0usize;
            let mut shape_c = 0usize;
            let mut mov_all = 0usize;
            let mut mov_read = 0usize;
            let mut mov_swap = 0usize;
            for (i, r) in recs.iter().enumerate() {
                if wants[i] == "-" && (r.status == "same" || r.status == "swap") {
                    wants[i] = r.want.clone();
                }
                match r.status {
                    "same" => same_c += 1,
                    "swap" => swap_c += 1,
                    "fixed" => fixed_c += 1,
                    "unknown" => unk_c += 1,
                    "other" => other_c += 1,
                    "shape" => shape_c += 1,
                    _ => {}
                }
                if r.tie && r.status != "fixed" && r.status != "other" {
                    mov_all += 1;
                    if r.status == "same" || r.status == "swap" {
                        mov_read += 1;
                    }
                    if r.status == "swap" {
                        mov_swap += 1;
                    }
                }
            }
            let shape_note = if shape_c > 0 {
                format!(", {} with another expression shape", shape_c)
            } else {
                String::new()
            };
            dlog(&format!(
                "--game-full: integer sorts: {} read ({} want another order than ours), {} fixed by a constant, {} not read, {} not integer{}; of the {} a symbol key can move: {} read, {} want another order",
                same_c + swap_c,
                swap_c,
                fixed_c,
                unk_c,
                other_c,
                shape_note,
                mov_all,
                mov_read,
                mov_swap
            ));
            for nline in notes {
                dlog(&format!("--game-full: integer sorts: {}", nline));
            }
        }
    }

    if args.do_check {
        let mut bad = 0usize;
        let sym_pool: Vec<usize> = (0..f.syms.len())
            .filter(|&si| g_of(f.syms[si].cls).is_some())
            .collect();
        let mut rng_state: u64 = 1;
        let mut next_u32 = || -> u64 {
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng_state >> 32
        };
        for _ in 0..20 {
            let mut nk_vec: Vec<i64> = f.syms.iter().map(|s| s.key).collect();
            let step = (sym_pool.len() / 3000).max(1);
            for &si in sym_pool.iter().step_by(step) {
                nk_vec[si] = f.syms[si].key + (next_u32() % 4096) as i64;
            }
            let nk = NK(nk_vec);
            for (_, _, _, ls, si) in &sorts {
                let so = &f.sorts[*si];
                for (&li, o) in ls.iter().zip(so.ops.iter()) {
                    if modelled.contains(&li) {
                        continue;
                    }
                    let (hi, c0, ref tt) = out.leaves[li];
                    let sum_m: i64 = tt
                        .iter()
                        .map(|&(sid, g, mult)| {
                            let fsi = out.syms[sid];
                            mult * gval(g, nk.or(fsi, f.syms[fsi].key))
                        })
                        .sum();
                    let lo = (c0 + sum_m) & 0xffff;
                    let w_exp = model.op_weight(o, &nk).unwrap_or(-1);
                    if (hi | lo) != w_exp {
                        bad += 1;
                    }
                }
            }
        }
        if !args.quiet {
            println!(
                "check: linear weights vs symkeys.op_weight: {} mismatches over 20 random key sets x {} sorts",
                bad,
                sorts.len()
            );
        }
        if bad > 0 {
            return Err(format!("conv: linear weights self-check {} mismatches", bad));
        }
    }

    let mut sels: Vec<(i64, i64, i64, i32, &str, &str, &str, &str, i64, String)> = Vec::new();
    if alive2.is_empty() && !f.events.is_empty() {
        alive2 = pass2_alive(f, raw_events);
    }
    let il_sel_passes = if !ilp.is_empty() {
        Some(ilp.as_slice())
    } else {
        None
    };
    let owned_il_passes: Option<Vec<IlPass>> = if il_sel_passes.is_none() {
        if let Some(ref p) = args.il_path {
            Some(ilk_parse(p)?)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(passes_for_sel) = il_sel_passes.or(owned_il_passes.as_deref()) {
        let s_vec = il_selects(passes_for_sel);
        let mut ao_by_il: Vec<Option<AsmSel>> = vec![None; s_vec.len()];
        let mut ag_by_il: Vec<Option<AsmSel>> = vec![None; s_vec.len()];
        if let Some(fp) = args.full_path.as_deref().or(args.game_full.as_deref()) {
            let cols = listing_columns(fp, "go")?;
            let ag = asm_selects(&cols[0]);
            let ao = asm_selects(&cols[1]);
            // Pair `game` selects to `ours` selects by .full diff row (or matching_blocks on op kind).
            let mut ag_by_row: HashMap<usize, &AsmSel> = HashMap::new();
            for x in &ag {
                ag_by_row.insert(x.row, x);
            }
            let mut ao_paired_ag: Vec<Option<AsmSel>> = Vec::with_capacity(ao.len());
            for x in &ao {
                ao_paired_ag.push(ag_by_row.get(&x.row).copied().cloned());
            }
            let il_f: Vec<usize> = (0..s_vec.len()).filter(|&j| s_vec[j].is_float).collect();
            let il_i: Vec<usize> = (0..s_vec.len()).filter(|&j| !s_vec[j].is_float).collect();
            let ao_f: Vec<usize> = (0..ao.len()).filter(|&j| ao[j].is_float).collect();
            let ao_i: Vec<usize> = (0..ao.len()).filter(|&j| !ao[j].is_float).collect();
            if il_f.len() == ao_f.len() && il_i.len() == ao_i.len() {
                for (il_g, ao_g) in [(il_f, ao_f), (il_i, ao_i)] {
                    let mut start = 0;
                    while start < il_g.len() {
                        let line = s_vec[il_g[start]].line;
                        let mut end = start + 1;
                        while end < il_g.len() && s_vec[il_g[end]].line == line {
                            end += 1;
                        }
                        let il_t0: Vec<usize> = il_g[start..end]
                            .iter()
                            .copied()
                            .filter(|&j| s_vec[j].val != SelLeaf::Tree)
                            .collect();
                        let il_t1: Vec<usize> = il_g[start..end]
                            .iter()
                            .copied()
                            .filter(|&j| s_vec[j].val == SelLeaf::Tree)
                            .collect();
                        let ao_t0: Vec<usize> = ao_g[start..end]
                            .iter()
                            .copied()
                            .filter(|&j| !ao[j].is_tree)
                            .collect();
                        let ao_t1: Vec<usize> = ao_g[start..end]
                            .iter()
                            .copied()
                            .filter(|&j| ao[j].is_tree)
                            .collect();
                        if il_t0.len() == ao_t0.len() && il_t1.len() == ao_t1.len() {
                            for (&ij, &aj) in il_t0.iter().zip(ao_t0.iter()).chain(il_t1.iter().zip(ao_t1.iter())) {
                                ao_by_il[ij] = Some(ao[aj].clone());
                                ag_by_il[ij] = ao_paired_ag[aj].clone();
                            }
                        } else {
                            let mut ao_run: Vec<usize> = ao_g[start..end].to_vec();
                            for k in 0..ao_run.len().saturating_sub(1) {
                                let il0_tree = s_vec[il_g[start + k]].val == SelLeaf::Tree;
                                let il1_tree = s_vec[il_g[start + k + 1]].val == SelLeaf::Tree;
                                let ao0_va = ao[ao_run[k]].and_ == "V" && ao[ao_run[k]].or_ == "A";
                                let ao1_va = ao[ao_run[k + 1]].and_ == "V" && ao[ao_run[k + 1]].or_ == "A";
                                if (!il0_tree && il1_tree && ao0_va && !ao1_va)
                                    || (il0_tree && !il1_tree && !ao0_va && ao1_va)
                                {
                                    ao_run.swap(k, k + 1);
                                }
                            }
                            for (&ij, &aj) in il_g[start..end].iter().zip(ao_run.iter()) {
                                ao_by_il[ij] = Some(ao[aj].clone());
                                ag_by_il[ij] = ao_paired_ag[aj].clone();
                            }
                        }
                        start = end;
                    }
                }
            } else {
                // Align by matching_blocks on select kind ("F"/"I" + tree) when counts differ.
                let il_tags: Vec<String> = s_vec
                    .iter()
                    .map(|x| {
                        format!(
                            "{}{}",
                            if x.is_float { 'F' } else { 'I' },
                            if x.val == SelLeaf::Tree { 'T' } else { '0' }
                        )
                    })
                    .collect();
                let ao_tags: Vec<String> = ao
                    .iter()
                    .map(|x| {
                        format!(
                            "{}{}",
                            if x.is_float { 'F' } else { 'I' },
                            if x.is_tree { 'T' } else { '0' }
                        )
                    })
                    .collect();
                for blk in matching_blocks(&il_tags, &ao_tags) {
                    if blk.size >= 2 {
                        for t in 0..blk.size {
                            ao_by_il[blk.a + t] = Some(ao[blk.b + t].clone());
                            ag_by_il[blk.a + t] = ao_paired_ag[blk.b + t].clone();
                        }
                    }
                }
                if !args.quiet {
                    println!(
                        "conv: selects IL {}, game {}, ours {}: paired {} by row/block",
                        s_vec.len(),
                        ag.len(),
                        ao.len(),
                        ag_by_il.iter().filter(|x| x.is_some()).count()
                    );
                }
            }
        }
        // IL lines after inlining are the caller's line (the inline call site). The select's parts keep the helper's
        // own local names (shifted, k1, keys), so say where that local is declared: the line inside the helper.
        // (One symbol is shared by every inline copy, so the trace's inline events cannot tell the copies apart.)
        let src_text = src_path.as_deref().and_then(|p| read_text_universal(p).ok()).unwrap_or_default();
        let mut decl_cache: HashMap<String, String> = HashMap::new();
        let mut decl_of = |si: usize| -> String {
            let name = f.syms[si].name.split('+').next().unwrap_or("").to_string();
            if name.is_empty() || name.starts_with('$') || src_text.is_empty() {
                return String::new();
            }
            decl_cache
                .entry(name.clone())
                .or_insert_with(|| {
                    // every declaration (a helper local and a parameter can share a name): `shifted:326,353`
                    let lines: Vec<String> = decl_lines(&src_text, &name).iter().map(|l| l.to_string()).collect();
                    if lines.is_empty() { String::new() } else { format!("{}:{}", name, lines.join(",")) }
                })
                .clone()
        };
        const ARG: i64 = 0x17;
        for (i, r) in s_vec.iter().enumerate() {
            let is_tree = r.val == SelLeaf::Tree;
            let mut lv = Vec::with_capacity(3);
            let mut sis: [Option<usize>; 3] = [None; 3];
            for (j, sl) in [&r.mask, &r.val, &r.fal].into_iter().enumerate() {
                match sl {
                    SelLeaf::Sym(k) | SelLeaf::Tmp(k) if alive2.contains_key(k) => {
                        let si = alive2[k];
                        sis[j] = Some(si);
                        let gc = if matches!(sl, SelLeaf::Sym(_)) {
                            g_of(f.syms[si].cls).unwrap_or('n')
                        } else {
                            't'
                        };
                        let gc_leaf = if matches!(sl, SelLeaf::Sym(_)) { 'n' } else { 't' };
                        let lid = out.leaf(0, (gval(gc, *k) + ARG) & 0xffff, &[(si, gc_leaf, 1)]);
                        lv.push(lid as i64);
                    }
                    _ => lv.push(-1),
                }
            }
            if lv[0] == -1 || lv[2] == -1 || (lv[1] == -1 && !is_tree) {
                continue;
            }
            let (wg0, wg1) = ag_by_il[i]
                .as_ref()
                .map(|x| (x.and_, x.or_))
                .unwrap_or(("?", "?"));
            let (wo0, wo1) = ao_by_il[i]
                .as_ref()
                .map(|x| (x.and_, x.or_))
                .unwrap_or(("?", "?"));
            let inl = [sis[2], sis[1]].into_iter().flatten().map(&mut decl_of).find(|t| !t.is_empty()).unwrap_or_default();
            sels.push((
                lv[0],
                lv[1],
                lv[2],
                if is_tree { 1 } else { 0 },
                wg0,
                wg1,
                wo0,
                wo1,
                r.line,
                inl,
            ));
        }
    }

    let mut inodes_lines: Vec<String> = Vec::new();
    let mut isites_lines: Vec<String> = Vec::new();
    if ilk_path.is_some() && ilp.len() >= 3 {
        let isorts = intrinsic_sorts(f);
        let snames = stable_names(&model, false);
        let (mut nodes, mut sites, unk) = il_intrinsic_sites(&ilp, &alive2, f, &snames, &isorts)?;
        let measured = measure_unknown_operands(&mut nodes, &mut sites);
        let mut by_intr: BTreeMap<i64, usize> = BTreeMap::new();
        for x in &sites {
            *by_intr.entry(x.intrin).or_insert(0) += 1;
        }
        dlog(&format!(
            "sorted intrinsics (from {} pass-2 OPINTRINSIC sort events, {} paired with an IL tuple): {:?}",
            isorts.len(),
            sites.len(),
            by_intr
        ));
        let (nw, order) = node_weights(&nodes);
        let mut selfc: BTreeMap<(i64, &str), usize> = BTreeMap::new();
        let mut evc: BTreeMap<&str, usize> = BTreeMap::new();
        for x in &sites {
            let Some(nid) = x.node else { continue };
            let p = order[nid].unwrap();
            let status_s = if x.ours == Some(p) {
                "ok"
            } else if x.ours.is_none() {
                "unknown"
            } else {
                "WRONG"
            };
            *selfc.entry((x.intrin, status_s)).or_insert(0) += 1;
            let evo = [
                x.keys.iter().position(|&k| k == Some(x.ev[0].0)).unwrap_or(0),
                x.keys.iter().position(|&k| k == Some(x.ev[1].0)).unwrap_or(1),
            ];
            let Inode::Node { ch, .. } = nodes[nid] else { unreachable!() };
            let evw: HashMap<i64, i64> = x.ev.iter().copied().collect();
            *evc.entry(if evo == p { "order ok" } else { "order WRONG" })
                .or_insert(0) += 1;
            let h_ok = (0..2).all(|j| {
                x.keys[j]
                    .and_then(|kv| evw.get(&kv))
                    .map_or(false, |&ew| (nw[ch[j]] & 0xffff) == (ew & 0xffff))
            });
            *evc.entry(if h_ok { "hash ok" } else { "hash WRONG" })
                .or_insert(0) += 1;
            // the event's weight is SU << 24 | count << 16 | hash16
            let su_ok = (0..2).all(|j| x.keys[j].and_then(|kv| evw.get(&kv)).map_or(false, |&ew| nw[ch[j]] >> 32 == ew >> 24));
            *evc.entry(if su_ok { "su ok" } else { "su WRONG" }).or_insert(0) += 1;
        }
        dlog(&format!(
            "intrinsic sites: {} (weight unknown: {}, operands measured from the sort event: {}); model vs our codegen order: {:?}; vs the sort events: {:?}",
            sites.len(),
            unk,
            measured,
            selfc,
            evc
        ));

        let mut iwants: Vec<Option<[usize; 2]>> = vec![None; sites.len()];
        if let Some(ref wilk) = args.want_ilk {
            let Some(ref wref) = args.want_ref else {
                return Err("conv: --want-ilk needs --want-ref (the reference's export, for symbol names)".to_string());
            };
            let rval = read_json(wref);
            let rraw_ev = rval[0]["events"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
            let rfuncs = load_funcs(&rval);
            let rpos = rfuncs
                .iter()
                .position(|g| g.name.as_deref().map_or(false, |nm| func_match(func, nm)))
                .unwrap_or(0);
            let fr = &rfuncs[rpos];
            let rraw = rval[rpos]["events"]
                .as_array()
                .map(|v| v.as_slice())
                .unwrap_or(rraw_ev);
            let rm = Model::new(fr, params.clone());
            let rpasses = ilk_parse(wilk)?;
            let r_alive = pass2_alive(fr, rraw);
            let r_names = stable_names(&rm, false);
            let r_isorts = intrinsic_sorts(fr);
            let Ok((_, rs, _)) = il_intrinsic_sites(&rpasses, &r_alive, fr, &r_names, &r_isorts)
            else {
                return Err("conv: --want-ilk parse failed".to_string());
            };
            let mut r_ref: HashMap<(i64, [String; 2]), Vec<[String; 2]>> = HashMap::new();
            for x in &rs {
                if let (Some(o), Some(_), Some(sig), Some(csig)) =
                    (x.ours, x.node, &x.sig, &x.csig)
                {
                    r_ref
                        .entry(sig.clone())
                        .or_default()
                        .push([csig[o[0]].clone(), csig[o[1]].clone()]);
                }
            }
            let mut cnt: HashMap<(i64, [String; 2]), usize> = HashMap::new();
            let mut paired_n = 0usize;
            let mut swap_n = 0usize;
            for (i, x) in sites.iter().enumerate() {
                if x.node.is_none() {
                    continue;
                }
                let sig = x.sig.as_ref().unwrap();
                let csig = x.csig.as_ref().unwrap();
                let c = cnt.entry(sig.clone()).or_insert(0);
                *c += 1;
                if let Some(rvec) = r_ref.get(sig) {
                    if rvec.len() >= *c && csig[0] != csig[1] {
                        let want_arr = &rvec[*c - 1];
                        let idx0 = csig.iter().position(|s| s == &want_arr[0]).unwrap_or(0);
                        let idx1 = csig.iter().position(|s| s == &want_arr[1]).unwrap_or(1);
                        let w = [idx0, idx1];
                        iwants[i] = Some(w);
                        paired_n += 1;
                        if Some(w) != x.ours {
                            swap_n += 1;
                        }
                    }
                }
            }
            dlog(&format!(
                "--want-ilk: {} of {} intrinsic sites paired, {} want another order than ours",
                paired_n,
                sites.len(),
                swap_n
            ));
        } else if let Some(gf) = args.game_full.as_deref().or(args.full_path.as_deref()) {
            let wmap = sse_game_wants(&sites, &ilp, gf)?;
            for (idx, w) in wmap {
                iwants[idx] = Some(w);
            }
        }

        for (i, x) in nodes.iter().enumerate() {
            match x {
                Inode::Leaf { key, g, c, mult, su, cnt, .. } => {
                    let lf = match (key, g) {
                        (None, _) => out.leaf(1 << 16, (*c + 0x17) & 0xffff, &[]),
                        (Some(kv), Some(gc)) => {
                            let s_ = alive2[kv];
                            out.leaf(
                                1 << 16,
                                (*c + *mult * gval(*gc, *kv) + 0x17) & 0xffff,
                                &[(s_, *gc, *mult)],
                            )
                        }
                        _ => unreachable!(),
                    };
                    inodes_lines.push(format!("{} L {} {} {}", i, lf, su, cnt));
                }
                Inode::Node { intrin, sorted, ch } => {
                    inodes_lines.push(format!(
                        "{} N {} {} {} {}",
                        i,
                        intrin,
                        if *sorted { 1 } else { 0 },
                        ch[0],
                        ch[1]
                    ));
                }
            }
        }
        let pos_fmt = |v: Option<[usize; 2]>| -> String {
            match v {
                None => "-".to_string(),
                Some([a, b]) => format!("{},{}", a, b),
            }
        };
        // each site's listing offset (`at=+0x..`, read by `ripple`): its tuple's row in our column through the final pass
        let mut site_at: HashMap<usize, u32> = HashMap::new();
        if let (Some(fp), Some(fil)) = (args.game_full.as_deref().or(args.full_path.as_deref()), final_pass(&ilp)) {
            let pairs = listing_pairs_off(fp)?;
            let ocol: Vec<(usize, String)> =
                pairs.iter().enumerate().filter_map(|(r, (_, _, o))| o.clone().map(|t| (r, t))).collect();
            let rows = final_rows(fil, &ocol);
            // the instruction itself, not a move cl left at another of the addresses
            let not_mov: HashSet<&str> =
                fil.iter().filter(|t| !t.op.starts_with("mov")).map(|t| t.addr.as_str()).collect();
            for (i, x) in sites.iter().enumerate() {
                if let Some(r) = x.addrs.iter().filter(|a| not_mov.contains(a.as_str())).find_map(|a| rows.get(a)?.first()) {
                    site_at.insert(i, pairs[*r].0);
                }
            }
        }
        for (i, x) in sites.iter().enumerate() {
            if let Some(nid) = x.node {
                isites_lines.push(format!(
                    "{} {} {} {} {} | {}{}",
                    isites_lines.len(),
                    nid,
                    x.intrin,
                    pos_fmt(iwants[i]),
                    pos_fmt(x.ours),
                    x.line,
                    site_at.get(&i).map_or(String::new(), |o| format!(" at=+0x{:x}", o))
                ));
            }
        }
    }

    let t_cp = std::time::Instant::now();
    let pts = candidate_points(&model);
    dlog(&format!(
        "candidate points {} ({:.1}s)",
        pts.len(),
        t_cp.elapsed().as_secs_f64()
    ));

    let mut bylabel: HashMap<String, usize> = HashMap::new();
    for (si, _) in f.syms.iter().enumerate() {
        bylabel.entry(model.anchor_of(si)).or_insert(si);
    }

    static HELPER_RE: OnceLock<Regex> = OnceLock::new();
    let helper_re = HELPER_RE.get_or_init(|| Regex::new(r"^\?+\$?([^@?]+)@").unwrap());
    let helper_name = |inl: &str| -> String {
        if let Some(c) = helper_re.captures(inl) {
            c[1].to_string()
        } else {
            inl.rsplit_once('#').map_or(inl, |p| p.0).to_string()
        }
    };

    let mut peers: HashMap<(String, String), IndexMap<String, usize>> = HashMap::new();
    for (si, s) in f.syms.iter().enumerate() {
        if let Some(ref inl) = s.inl {
            if !s.name.is_empty() {
                peers
                    .entry((helper_name(inl), s.name.clone()))
                    .or_default()
                    .entry(inl.clone())
                    .or_insert(si);
            }
        }
    }

    let mut groups: Vec<(Vec<usize>, String)> = Vec::new();
    let mut seen_grp: HashSet<Vec<usize>> = HashSet::new();
    for pt in pts {
        let Some(opi) = pt.at else { continue };
        let s_opt = if pt.anchor.starts_with("@#") {
            None
        } else {
            bylabel.get(&pt.anchor[1..]).copied()
        };
        let mut idxs = if let Some(si) = s_opt {
            if let Some(ref inl) = f.syms[si].inl {
                if let Some(pmap) = peers.get(&(helper_name(inl), f.syms[si].name.clone())) {
                    if pmap.len() > 1 {
                        pmap.values()
                            .filter_map(|&x| out.opidx[x])
                            .collect::<Vec<_>>()
                    } else {
                        vec![opi]
                    }
                } else {
                    vec![opi]
                }
            } else {
                vec![opi]
            }
        } else {
            vec![opi]
        };
        idxs.sort_unstable();
        if !seen_grp.insert(idxs.clone()) {
            continue;
        }
        let desc = if idxs.len() > 1 {
            format!("{} (every expansion: {})", pt.where_, idxs.len())
        } else {
            pt.where_
        };
        groups.push((idxs, desc));
    }

    let mut firsts: Vec<(usize, usize)> = Vec::new();
    let mut seen_own: HashSet<&str> = HashSet::new();
    for (i, op) in model.ops.iter().enumerate() {
        if op.alloc {
            if let Some(si) = op.sym {
                let s = &f.syms[si];
                if s.user
                    && s.cls == Cls::Frame
                    && s.inl.is_none()
                    && !s.name.is_empty()
                    && !s.name.starts_with('$')
                    && s.kind != 5
                {
                    if seen_own.insert(s.name.as_str()) {
                        firsts.push((i, si));
                    }
                }
            }
        }
    }
    dlog(&format!("{} anchors", groups.len()));

    let mut swaps = Vec::new();
    for k in 0..firsts.len() {
        for d in [1usize, 2] {
            if k + d < firsts.len() {
                let (ov, sv) = firsts[k + d];
                let (ow, sw) = firsts[k];
                swaps.push((
                    ov,
                    ow,
                    format!(
                        "{} first referenced before {}",
                        f.syms[sv].label, f.syms[sw].label
                    ),
                ));
            }
        }
    }

    let mut buf = String::with_capacity(1 << 16);
    use std::fmt::Write as _;
    let _ = writeln!(buf, "pk 3");
    let _ = writeln!(buf, "func {}", f.name.as_deref().unwrap_or("None"));
    if let Some(ref sl) = src_label {
        let _ = writeln!(buf, "src {}", sl);
    }
    if let Some(fl) = func_base {
        let _ = writeln!(buf, "funcline {}", fl);
    }
    let _ = writeln!(
        buf,
        "init {} {} {} {}",
        params.init_used[Cls::Frame as usize],
        params.init_used[Cls::Glob as usize],
        params.init_used[Cls::Tmp as usize],
        params.init_used[Cls::Other as usize]
    );
    let mut nofree_mask = 0usize;
    for (ci, c) in [Cls::Frame, Cls::Glob, Cls::Tmp, Cls::Other, Cls::Hash]
        .iter()
        .enumerate()
    {
        if params.nofree[*c as usize] {
            nofree_mask |= 1 << ci;
        }
    }
    let _ = writeln!(buf, "nofree {}", nofree_mask);

    let _ = writeln!(buf, "ops {}", model.ops.len());
    for op in &model.ops {
        if op.alloc {
            let p = match op.sym {
                Some(si) => {
                    let s = &f.syms[si];
                    if s.creator == "SymInit"
                        || (protect.contains(&si) && !s.name.is_empty() && !s.name.starts_with('$'))
                    {
                        1
                    } else {
                        0
                    }
                }
                None => 0,
            };
            let tkey = op.sym.map_or(-1, |si| f.syms[si].key);
            let _ = writeln!(buf, "a {} {} {}", cls_id(op.cls.unwrap()), tkey, p);
        } else {
            let c_id = op.cls.map_or(-1isize, |c| cls_id(c) as isize);
            let _ = writeln!(buf, "f {} {}", c_id, op.key);
        }
    }

    let _ = writeln!(buf, "syms {}", out.syms.len());
    for (idx, &si) in out.syms.iter().enumerate() {
        let s = &f.syms[si];
        let _ = writeln!(
            buf,
            "{} {} {} {} {}",
            idx,
            out.opidx[si].unwrap_or(0),
            s.key,
            s.cls.name(),
            model.anchor_of(si).replace(' ', "_")
        );
    }

    let _ = writeln!(buf, "anchors {}", groups.len());
    for (idx, (idxs, desc)) in groups.iter().enumerate() {
        let joined = idxs
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(buf, "{} {} {} | {}", idx, idxs.len(), joined, desc);
    }

    let _ = writeln!(buf, "swaps {}", swaps.len());
    for (ov, ow, desc) in &swaps {
        let _ = writeln!(buf, "{} {} | {}", ov, ow, desc);
    }

    let _ = writeln!(buf, "leaves {}", out.leaves.len());
    for (idx, (hi, c0, tt)) in out.leaves.iter().enumerate() {
        let _ = write!(buf, "{} {} {} {}", idx, hi, c0, tt.len());
        for (sid, g, mult) in tt {
            let _ = write!(buf, " {} {} {}", sid, g, mult);
        }
        buf.push('\n');
    }

    let _ = writeln!(buf, "sorts {}", sorts.len());
    for (idx, (ps, opn, line, ls, _)) in sorts.iter().enumerate() {
        let joined = ls
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            buf,
            "{} {} {} {} {} | {} {}",
            idx,
            ps,
            wants[idx],
            ls.len(),
            joined,
            line,
            opn
        );
    }

    let named: Vec<(usize, usize)> = model
        .ops
        .iter()
        .enumerate()
        .filter_map(|(oi, op)| {
            if !op.alloc {
                return None;
            }
            let si = op.sym?;
            let s = &f.syms[si];
            if s.user && !s.name.is_empty() && !s.name.starts_with('$') {
                Some((oi, si))
            } else {
                None
            }
        })
        .collect();
    let _ = writeln!(buf, "names {}", named.len());
    for (oi, si) in &named {
        let _ = writeln!(buf, "{} {}", oi, model.anchor_of(*si).replace(' ', "_"));
    }

    let _ = writeln!(buf, "inodes {}", inodes_lines.len());
    for ln in &inodes_lines {
        let _ = writeln!(buf, "{}", ln);
    }

    let _ = writeln!(buf, "isites {}", isites_lines.len());
    for ln in &isites_lines {
        let _ = writeln!(buf, "{}", ln);
    }

    let _ = writeln!(buf, "sels {}", sels.len());
    for (idx, (m_id, v_id, f_id, tree, wg0, wg1, wo0, wo1, line, inl)) in sels.iter().enumerate() {
        // `in=` after the line is optional: older readers take only the first word after the bar
        let _ = writeln!(
            buf,
            "{} {} {} {} {} {} {} {} {} | {}{}",
            idx, m_id, v_id, f_id, tree, wg0, wg1, wo0, wo1, line,
            if inl.is_empty() { String::new() } else { format!(" decl={}", inl) }
        );
    }
    let _ = writeln!(buf, "end");

    let wanted_known = sels.iter().filter(|x| x.4 != "?").count();
    let summary = format!(
        "{} ops, {} syms, {} leaves, {} pass-2 sorts, {} selects (wanted known {}), {} anchors, {} swaps",
        model.ops.len(),
        out.syms.len(),
        out.leaves.len(),
        sorts.len(),
        sels.len(),
        wanted_known,
        groups.len(),
        swaps.len()
    );
    let op_sigs = model
        .ops
        .iter()
        .map(|op| match op.sym {
            Some(si) if op.alloc => {
                let s = &f.syms[si];
                let name: String = if s.name.starts_with('$') {
                    s.name.chars().filter(|c| !c.is_ascii_digit()).collect()
                } else {
                    s.name.clone()
                };
                format!("a {} {} {} {}", s.cls.name(), name, s.creator, s.inl.as_deref().unwrap_or(""))
            }
            _ => format!("{} {}", if op.alloc { "a" } else { "f" }, op.cls.map_or("-", |c| c.name())),
        })
        .collect();
    Ok(ConvOutput {
        pk_text: buf,
        summary,
        op_sigs,
        name: f.name.as_deref().unwrap_or("").trim_matches('"').to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ilk_trace_name_takes_the_exported_decorated_name() {
        // round 1 C2/W264 (`operator()`) and W233 (`TES::ForEachReference`): the IL trace looked for the plain name
        let lua = [
            "?lua_gettop@hkbInternal@@YAHPEAUlua_State@1@@Z",
            "\"??$?RVLuaObject@LuaPlus@hkbInternal@@HV012@@?$LuaFunction@X@LuaPlus@hkbInternal@@QEAAXVLuaObject@12@H0@Z\"",
        ];
        assert_eq!(ilk_trace_name("operator()", &lua), lua[1].trim_matches('"'));
        let fe = [
            "??Rlambda_141b22df0@@QEBA?AW4ForEachResult@BSContainer@@AEBV?$BSTSmartPointer@VBSInputEnableLayer@@UBSTSmartPointerIntrusiveRefCount@@@@@Z",
            "??$ForEach@Ulambda_141b22df0@@@?$BSTArray@V?$BSTSmartPointer@VBSInputEnableLayer@@UBSTSmartPointerIntrusiveRefCount@@@@VBSTArrayHeapAllocator@@@@QEAA?AW4ForEachResult@BSContainer@@AEBUlambda_141b22df0@@@Z",
        ];
        assert_eq!(ilk_trace_name("ForEach", &fe), fe[1]);
        assert_eq!(ilk_trace_name("BSTArray::ForEach", &fe), fe[1]);
        // decorated, unknown or unclear names stay as given
        assert_eq!(ilk_trace_name("?F@@YAXXZ", &fe), "?F@@YAXXZ");
        assert_eq!(ilk_trace_name("Nope", &fe), "Nope");
        assert_eq!(ilk_trace_name("Nope", &fe[..1]), fe[0]);
    }

    #[test]
    fn trace_cache_key_follows_flags_and_headers() {
        let dir = std::env::temp_dir().join(format!("f4pred_tkey_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cpp = dir.join("a.cpp");
        std::fs::write(&cpp, "int f() { return 1; }").unwrap();
        let args = |f: &str| vec![f.to_string(), format!("/I{}", dir.display())];
        let k0 = trace_cache_key(&cpp, &args("/O2"), &["17.00"]);
        assert_eq!(k0, trace_cache_key(&cpp, &args("/O2"), &["17.00"]));
        assert_ne!(k0, trace_cache_key(&cpp, &args("/O1"), &["17.00"]));
        assert_ne!(k0, trace_cache_key(&cpp, &args("/O2"), &["17.10"]));
        std::fs::write(dir.join("b.h"), "int g();").unwrap();
        let k1 = trace_cache_key(&cpp, &args("/O2"), &["17.00"]);
        assert_ne!(k0, k1);
        std::fs::write(&cpp, "int f() { return 2; }").unwrap();
        assert_ne!(k1, trace_cache_key(&cpp, &args("/O2"), &["17.00"]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_func_base_line_skips_forward_decl() {
        let dir = std::env::temp_dir().join(format!("f4pred_conv_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cpp = dir.join("sample.cpp");
        let src = [
            "// header",
            "namespace ns {",
            "template <typename T>",
            "void sampleFunc(",
            "    int a,",
            "    int b);",
            "",
            "// sample definition",
            "template <>",
            "void sampleFunc<int>(",
            "    int a,",
            "    int b)",
            "{",
            "    int x = a + b;",
            "}",
            "}",
        ]
        .join("\n");
        std::fs::write(&cpp, src).unwrap();
        let base = find_func_base_line(cpp.to_str().unwrap(), "sampleFunc");
        let _ = std::fs::remove_dir_all(&dir);
        // Line 13 (1-based) is `{`, so base is 13 - 1 = 12.
        assert_eq!(base, Some(12));
    }

    #[test]
    fn intrinsic_weights_compare_su_first_and_measure_unknown_loads() {
        let leaf = |c: i64, known: bool| Inode::Leaf { key: None, g: None, c, sig: String::new(), mult: 1, su: 0, cnt: 1, known };
        let node = |ch: [usize; 2]| Inode::Node { intrin: 456, sorted: true, ch };
        // a = I(l0, l1), b = I(a, l3): b's SU is max(su(a), su(l3) + 1) + 5 with a sorted first
        let nodes = vec![leaf(1, true), leaf(2, true), node([0, 1]), leaf(0x100, true), node([2, 3])];
        let (w, ord) = node_weights(&nodes);
        assert_eq!(w[2] >> 32, 6); // max(0, 0 + 1) + 5
        assert_eq!((w[2] >> 16) & 0xffff, 3);
        // the leaf has the bigger hash but the smaller SU: SU decides, the intrinsic goes first
        assert_eq!(ord[4], Some([0, 1]));
        assert_eq!(w[4] >> 32, 11); // max(6, 0 + 1) + 5
        // a site over two unmodelled loads ([t+0]) takes its operands' weights from its sort event
        let mut nodes = vec![leaf(0, false), leaf(0, false), node([0, 1])];
        let ev_a = (1i64 << 24) | (2 << 16) | 0x20; // SU 1, count 2
        let ev_b = (0i64 << 24) | (1 << 16) | 0x900; // SU 0, bigger hash
        let mut sites = vec![IntrinSite { node: Some(2), intrin: 456, line: 1, ours: None, csig: None, cpos: None, sig: None,
                                          ev: vec![(7, ev_b), (8, ev_a)], keys: vec![Some(7), Some(8)], shape: RawShape::X, wb: false, addrs: Vec::new() }];
        assert_eq!(measure_unknown_operands(&mut nodes, &mut sites), 1);
        let (w, ord) = node_weights(&nodes);
        let nid = sites[0].node.unwrap();
        let Inode::Node { ch, .. } = nodes[nid] else { panic!("site node moved off a node") };
        assert!(ch[0] < nid && ch[1] < nid, "children come first (post-order)");
        assert_eq!([w[ch[0]] >> 32, w[ch[1]] >> 32], [0, 1]);
        assert_eq!(ord[nid], Some([1, 0])); // the SU-1 operand is sorted first despite its smaller hash
        assert_eq!(w[nid] >> 32, 6);
    }
}
