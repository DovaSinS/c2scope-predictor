//! lift: lift machine code back to c2 IL at Lower's entry (tools/lift.py, docs/c2/lift.md).

use crate::feshape;
use c2core::listing::{listing_cs_offsets, listing_proc, opcodes, Opcode};
use c2core::{die, Build};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;

fn is_reg(o: &str, x64: bool) -> bool {
    if matches!(
        o,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp"
            | "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp"
            | "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh"
    ) {
        return true;
    }
    if !x64 {
        return false;
    }
    if matches!(
        o,
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
            | "sil" | "dil" | "bpl" | "spl"
    ) {
        return true;
    }
    if let Some(rest) = o.strip_prefix('r') {
        for k in 8..16 {
            let p = k.to_string();
            if let Some(suf) = rest.strip_prefix(&p) {
                return matches!(suf, "" | "d" | "w" | "b");
            }
        }
    }
    false
}

fn argreg64(r: &str) -> Option<&'static str> {
    match r {
        "ecx" | "cx" | "cl" | "rcx" => Some("rcx"),
        "edx" | "dx" | "dl" | "rdx" => Some("rdx"),
        "r8" | "r8d" | "r8w" | "r8b" => Some("r8"),
        "r9" | "r9d" | "r9w" | "r9b" => Some("r9"),
        _ => None,
    }
}

fn is_comm(mn: &str) -> bool {
    matches!(mn, "add" | "and" | "or" | "xor" | "imul" | "mul" | "cmp")
}

fn is_arith(mn: &str) -> bool {
    matches!(
        mn,
        "add" | "sub" | "and" | "or" | "xor" | "imul" | "mul" | "shl" | "sal" | "shr" | "sar"
            | "neg" | "not" | "inc" | "dec" | "adc" | "sbb" | "idiv" | "div" | "cdq" | "rol"
            | "ror"
    )
}

fn il_op_name(op: &str) -> &str {
    match op {
        "OPADD" => "add",
        "OPSUB" => "sub",
        "OPAND" => "and",
        "OPOR" => "or",
        "OPXOR" => "xor",
        "OPMUL" => "imul",
        "OPSHL" => "shl",
        "OPSHR" => "shr",
        "OPSAR" => "sar",
        "OPNEG" => "neg",
        "OPNOT" => "not",
        "OPDIV" | "OPMOD" => "idiv",
        "OPLEA" => "lea",
        _ => op,
    }
}

fn canon_cc(c: &str) -> &str {
    match c {
        "e" | "z" => "e",
        "ne" | "nz" => "ne",
        "l" | "nge" => "l",
        "ge" | "nl" => "ge",
        "g" | "nle" => "g",
        "le" | "ng" => "le",
        "b" | "c" | "nae" => "b",
        "ae" | "nb" | "nc" => "ae",
        "a" | "nbe" => "a",
        "be" | "na" => "be",
        "s" => "s",
        "ns" => "ns",
        "p" => "p",
        "np" => "np",
        other => other,
    }
}

fn split_ops_asm(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut d = 0i32;
    let mut cur = String::new();
    for ch in s.chars() {
        if ch == '[' {
            d += 1;
        } else if ch == ']' {
            d -= 1;
        }
        if ch == ',' && d == 0 {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn akind(op: &str, x64: bool, ebp_frame: bool) -> &'static str {
    static PTR_RE: OnceLock<Regex> = OnceLock::new();
    static XMM_RE: OnceLock<Regex> = OnceLock::new();
    static SP_RE: OnceLock<Regex> = OnceLock::new();
    static BP_RE: OnceLock<Regex> = OnceLock::new();
    static ABS_RE: OnceLock<Regex> = OnceLock::new();
    static NUM_RE: OnceLock<Regex> = OnceLock::new();

    let ptr_re = PTR_RE
        .get_or_init(|| Regex::new(r"^(?:byte|word|dword|qword|tbyte|xmmword)\s+ptr\s+").unwrap());
    let xmm_re = XMM_RE.get_or_init(|| Regex::new(r"^xmm\d$").unwrap());
    let sp_re = SP_RE.get_or_init(|| Regex::new(r"^\[\s*[er]sp\b").unwrap());
    let bp_re = BP_RE.get_or_init(|| Regex::new(r"^\[\s*[er]bp\b").unwrap());
    let abs_re = ABS_RE.get_or_init(|| Regex::new(r"^\[\s*(?:0x[0-9a-f]+|\d+)\s*\]$").unwrap());
    let num_re = NUM_RE.get_or_init(|| Regex::new(r"^-?(?:0x[0-9a-f]+|\d+)$").unwrap());

    let o = ptr_re.replace(op.trim(), "");
    let o = o.as_ref();
    if is_reg(o, x64) || xmm_re.is_match(o) {
        return "R";
    }
    if o.starts_with('[') {
        if sp_re.is_match(o) || (ebp_frame && bp_re.is_match(o)) {
            return "R";
        }
        if abs_re.is_match(o) {
            return "R";
        }
        return "M";
    }
    if num_re.is_match(o) {
        return "C";
    }
    if o.starts_with("st(") {
        return "S";
    }
    "X"
}

fn canon_float(mn: &str, ops: &[String], k: &[&str]) -> Option<(String, Option<String>)> {
    static F_ARITH_RE: OnceLock<Regex> = OnceLock::new();
    static SSE_ARITH_RE: OnceLock<Regex> = OnceLock::new();
    static F_ST_RE: OnceLock<Regex> = OnceLock::new();
    static F_CMP_RE: OnceLock<Regex> = OnceLock::new();

    let f_arith_re = F_ARITH_RE
        .get_or_init(|| Regex::new(r"^f(?:i?)(add|subr?|mul|divr?)p?$").unwrap());
    let sse_arith_re =
        SSE_ARITH_RE.get_or_init(|| Regex::new(r"^(add|sub|mul|div)(?:ss|sd)$").unwrap());
    let f_st_re =
        F_ST_RE.get_or_init(|| Regex::new(r"^(?:f(?:i?)(?:st|stp)|fist(?:t?)p)$").unwrap());
    let f_cmp_re =
        F_CMP_RE.get_or_init(|| Regex::new(r"^(?:f(?:u?)com(?:i?)(?:p{0,2})|(?:u?)comis[sd]|ftst)$").unwrap());

    if let Some(c) = f_arith_re.captures(mn) {
        let base = match c.get(1).unwrap().as_str() {
            "add" => "add",
            "sub" | "subr" => "sub",
            "mul" => "mul",
            "div" | "divr" => "div",
            other => other,
        };
        return Some((format!("f.{}", base), None));
    }
    if matches!(mn, "xorps" | "xorpd" | "pxor") && ops.len() == 2 && ops[0] == ops[1] {
        return None;
    }
    if let Some(c) = sse_arith_re.captures(mn) {
        return Some((format!("f.{}", c.get(1).unwrap().as_str()), None));
    }
    if f_st_re.is_match(mn) {
        return if k.first().copied() == Some("M") {
            Some(("f.st".to_string(), None))
        } else {
            None
        };
    }
    if matches!(mn, "movss" | "movsd") && k.first().copied() == Some("M") {
        return Some(("f.st".to_string(), None));
    }
    if f_cmp_re.is_match(mn) {
        return Some(("f.cmp".to_string(), None));
    }
    if mn == "fchs" {
        return Some(("f.neg".to_string(), None));
    }
    if matches!(
        mn,
        "fsqrt" | "fabs" | "fsin" | "fcos" | "fpatan" | "fptan" | "frndint" | "fscale" | "f2xm1"
            | "fyl2x"
    ) {
        return Some((format!("f.{}", &mn[1..]), None));
    }
    if mn.starts_with("cvt") {
        return Some(("f.cvt".to_string(), None));
    }
    None
}

fn canon_asm(text: &str, x64: bool, ebp_frame: bool) -> Option<(String, Option<String>)> {
    static LOCK_RE: OnceLock<Regex> = OnceLock::new();
    static LEA_SP_RE: OnceLock<Regex> = OnceLock::new();
    static HEXF_RE: OnceLock<Regex> = OnceLock::new();

    let lock_re = LOCK_RE.get_or_init(|| Regex::new(r"^lock\s*").unwrap());
    let lea_sp_re = LEA_SP_RE.get_or_init(|| Regex::new(r"^\[\s*(?:[er]sp|[er]bp)\b").unwrap());
    let hexf_re = HEXF_RE.get_or_init(|| Regex::new(r"^0xf{4,}").unwrap());

    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let mut sp = t.splitn(2, char::is_whitespace);
    let mn_raw = sp.next().unwrap_or("");
    let rest_raw = sp.next().map(|s| s.trim_start());
    let ops = rest_raw.map(split_ops_asm).unwrap_or_default();
    if matches!(mn_raw, "rep" | "repe" | "repne") && rest_raw.is_some() {
        return Some(("copy".to_string(), None));
    }
    let mn_clean = lock_re.replace(mn_raw, "");
    let mut mn = mn_clean.as_ref();
    let mut k: Vec<&'static str> = ops.iter().map(|o| akind(o, x64, ebp_frame)).collect();
    if matches!(
        mn,
        "nop" | "int3" | "ret" | "leave" | "npad" | "DB" | "db" | "align"
    ) || mn.starts_with("npad")
    {
        return None;
    }
    if mn.starts_with('f')
        || ((mn.ends_with("ss") || mn.ends_with("sd")) && mn != "cmpss")
        || mn.starts_with("cvt")
        || mn.starts_with("ucomis")
        || mn.starts_with("comis")
    {
        return canon_float(mn, &ops, &k);
    }
    if matches!(
        mn,
        "movs" | "movsd" | "movsb" | "movsw" | "stosd" | "stos" | "stosb"
    ) || mn.starts_with("rep")
    {
        return Some(("copy".to_string(), None));
    }
    if matches!(mn, "mov" | "movzx" | "movsx" | "movsxd") {
        if k.first().copied() == Some("M") {
            return Some((format!("st:{}", k.get(1).copied().unwrap_or("")), None));
        }
        if k.get(1).copied() == Some("M") {
            return Some(("ld".to_string(), None));
        }
        if k.get(1).copied() == Some("C") {
            return Some(("movi".to_string(), None));
        }
        return None;
    }
    if mn == "xor" && ops.len() == 2 && ops[0] == ops[1] {
        return Some(("movi".to_string(), None));
    }
    if mn == "test" && ops.len() == 2 && ops[0] == ops[1] {
        return Some(("cmp:C,R".to_string(), None));
    }
    if mn == "cmp" || mn == "test" {
        let mut ks = k.clone();
        ks.sort();
        return Some((format!("cmp:{}", ks.join(",")), None));
    }
    if mn.starts_with('j') && mn != "jmp" {
        return Some(("jcc".to_string(), Some(canon_cc(&mn[1..]).to_string())));
    }
    if mn == "jmp" {
        return None;
    }
    if mn == "call" {
        return Some(("call".to_string(), None));
    }
    if mn == "push" {
        return Some((format!("push:{}", k.first().copied().unwrap_or("")), None));
    }
    if mn == "pop" {
        return None;
    }
    if mn == "lea" {
        if ops.len() == 2 && lea_sp_re.is_match(&ops[1]) {
            return None;
        }
        return Some(("add:R,R".to_string(), None));
    }
    if mn.starts_with("set") {
        return Some((mn[..3].to_string(), None));
    }
    if mn.starts_with("cmov") {
        return Some(("cmov".to_string(), None));
    }
    if mn == "inc" || mn == "dec" {
        mn = if mn == "inc" { "add" } else { "sub" };
        k.push("C");
    }
    if (mn == "add" || mn == "sub")
        && ops.len() == 2
        && k[1] == "C"
        && (ops[1].starts_with('-') || hexf_re.is_match(&ops[1]))
    {
        mn = if mn == "add" { "sub" } else { "add" };
    }
    if is_arith(mn) {
        if k.first().copied() == Some("M") {
            return Some((format!("rmw.{}:{}", mn, k[1..].join(",")), None));
        }
        let mut src = if k.len() > 1 { &k[1..] } else { &[][..] };
        if mn == "imul" && k.len() == 3 {
            src = &k[2..];
        }
        let mut srcs = if !matches!(mn, "neg" | "not" | "cdq") {
            let mut v = vec!["R"];
            v.extend_from_slice(src);
            v
        } else {
            vec!["R"]
        };
        if is_comm(mn) {
            srcs.sort();
        }
        return Some((format!("{}:{}", mn, srcs.join(",")), None));
    }
    if mn.starts_with('f') {
        return Some((format!("x87.{}", mn), None));
    }
    Some((mn.to_string(), None))
}

fn prologue_epilogue64(texts: &[String]) -> HashSet<usize> {
    static SAVE_RE: OnceLock<Regex> = OnceLock::new();
    static PP_RE: OnceLock<Regex> = OnceLock::new();
    static SUB_RE: OnceLock<Regex> = OnceLock::new();
    static ADD_RE: OnceLock<Regex> = OnceLock::new();
    static RESTORE_RE: OnceLock<Regex> = OnceLock::new();
    static END_RE: OnceLock<Regex> = OnceLock::new();

    let save_re = SAVE_RE.get_or_init(|| {
        Regex::new(r"^mov qword ptr \[rsp \+ (?:8|0x10|0x18|0x20)\], (?:rbx|rsi|rdi|rbp|r1[2-5])$")
            .unwrap()
    });
    let pp_re = PP_RE.get_or_init(|| Regex::new(r"^(?:push|pop) (?:rbx|rsi|rdi|rbp|r1[2-5])$").unwrap());
    let sub_re = SUB_RE.get_or_init(|| Regex::new(r"^sub rsp, \S+$").unwrap());
    let add_re = ADD_RE.get_or_init(|| Regex::new(r"^add rsp, \S+$").unwrap());
    let restore_re = RESTORE_RE.get_or_init(|| {
        Regex::new(r"^mov (?:rbx|rsi|rdi|rbp|r1[2-5]), qword ptr \[rsp \+ [^\]]+\]$").unwrap()
    });
    let end_re = END_RE.get_or_init(|| Regex::new(r"^(?:ret|jmp|add rsp|pop)").unwrap());

    let mut drop = HashSet::new();
    let n = texts.len();
    for (j, t) in texts.iter().enumerate() {
        let t = t.trim();
        if j < 8 && save_re.is_match(t) {
            drop.insert(j);
        } else if pp_re.is_match(t) {
            drop.insert(j);
        } else if sub_re.is_match(t) && j < 10 {
            drop.insert(j);
        } else if add_re.is_match(t) {
            drop.insert(j);
        } else if restore_re.is_match(t)
            && ((j + 1)..n.min(j + 4)).any(|k| end_re.is_match(texts[k].trim()))
        {
            drop.insert(j);
        }
    }
    drop
}

fn prologue_epilogue32(texts: &[String]) -> HashSet<usize> {
    static POP_RE: OnceLock<Regex> = OnceLock::new();
    static PUSH_RE: OnceLock<Regex> = OnceLock::new();
    static FRAME_RE: OnceLock<Regex> = OnceLock::new();
    static SUB_RE: OnceLock<Regex> = OnceLock::new();
    static ADD_RE: OnceLock<Regex> = OnceLock::new();

    let pop_re = POP_RE.get_or_init(|| Regex::new(r"^pop (e[bcs]x|esi|edi|ebp)$").unwrap());
    let push_re = PUSH_RE.get_or_init(|| Regex::new(r"^push (e[bcs]x|esi|edi|ebp)$").unwrap());
    let frame_re = FRAME_RE.get_or_init(|| {
        Regex::new(r"^(?:pop (?:e[bcs]x|esi|edi|ebp)|mov ebp, esp|mov esp, ebp|leave|and esp, \S+)$")
            .unwrap()
    });
    let sub_re = SUB_RE.get_or_init(|| Regex::new(r"^sub esp, \S+$").unwrap());
    let add_re = ADD_RE.get_or_init(|| Regex::new(r"^add esp, \S+$").unwrap());

    let mut drop = HashSet::new();
    let mut pops: HashMap<String, usize> = HashMap::new();
    for t in texts {
        if let Some(c) = pop_re.captures(t.trim()) {
            *pops.entry(c.get(1).unwrap().as_str().to_string()).or_insert(0) += 1;
        }
    }
    for (j, t) in texts.iter().enumerate() {
        let t = t.trim();
        if let Some(c) = push_re.captures(t) {
            let r = c.get(1).unwrap().as_str();
            if pops.get(r).copied().unwrap_or(0) > 0 {
                *pops.get_mut(r).unwrap() -= 1;
                drop.insert(j);
                continue;
            }
        }
        if frame_re.is_match(t) || (sub_re.is_match(t) && j < 6) || add_re.is_match(t) {
            drop.insert(j);
        }
    }
    drop
}

fn norm_tok(tok: Option<&str>) -> Option<String> {
    let tok = tok?;
    let (mut op, ks_raw) = if let Some((l, r)) = tok.split_once(':') {
        (l, r)
    } else {
        (tok, "")
    };
    let ks = if ks_raw.is_empty() {
        String::new()
    } else {
        let mut parts: Vec<String> = ks_raw
            .split(',')
            .map(|k| k.replace('C', "R").replace('F', "R"))
            .collect();
        parts.sort();
        parts.join(",")
    };
    if op == "movi" || op == "cdq" {
        return None;
    }
    if matches!(op, "st" | "push" | "f.st") {
        return Some(if op != "push" { "st".to_string() } else { op.to_string() });
    }
    op = match op {
        "sar" => "shr",
        "idiv" => "div",
        "mul" => "imul",
        other => other,
    };
    if op == "div" {
        return Some("div".to_string());
    }
    if let Some(r) = op.strip_prefix("rmw.") {
        let mapped = match r {
            "sar" => "shr",
            "idiv" => "div",
            other => other,
        };
        return Some(format!("rmw.{}", mapped));
    }
    if ks.is_empty() {
        Some(op.to_string())
    } else {
        Some(format!("{}:{}", op, ks))
    }
}

fn expand_tok(tok: Option<&str>) -> Vec<String> {
    let Some(tok) = tok else {
        return Vec::new();
    };
    if tok.is_empty() {
        return Vec::new();
    }
    if tok.starts_with("ld")
        || tok.starts_with("st")
        || tok.starts_with("push")
        || tok.starts_with("copy")
        || tok.starts_with("call")
        || tok.starts_with("jcc")
        || tok.starts_with("f.")
        || !tok.contains(':')
    {
        return vec![tok.to_string()];
    }
    let (op, ks) = tok.split_once(':').unwrap();
    let k: Vec<&str> = ks.split(',').collect();
    let n = k.iter().filter(|&&x| x == "M").count();
    let mut out = vec!["ld".to_string(); n];
    if n > 0 {
        let mut repl: Vec<&str> = k.iter().map(|&x| if x == "M" { "R" } else { x }).collect();
        repl.sort();
        out.push(format!("{}:{}", op, repl.join(",")));
    } else {
        out.push(tok.to_string());
    }
    out
}

fn contract_rmw(texts: &[String], x64: bool, ebp_frame: bool) -> HashMap<usize, Option<String>> {
    static LD_RE: OnceLock<Regex> = OnceLock::new();
    let ld_re = LD_RE.get_or_init(|| {
        Regex::new(r"^mov (e[a-d]x|esi|edi|ebp), (dword ptr \[[^\]]+\])$").unwrap()
    });
    let mut out = HashMap::new();
    for (i, t) in texts.iter().enumerate() {
        let Some(c) = ld_re.captures(t.trim()) else {
            continue;
        };
        let r = c.get(1).unwrap().as_str();
        let mem = c.get(2).unwrap().as_str();
        if akind(mem, x64, ebp_frame) != "M" {
            continue;
        }
        let op_re = Regex::new(&format!(
            r"^(add|sub|and|or|xor|shl|shr|sar|inc|dec|neg|not) {}\b",
            r
        ))
        .unwrap();
        let use_re = Regex::new(&format!(r"\b{}\b", r)).unwrap();
        let store_s = format!("mov {}, {}", mem, r);
        let mut op: Option<(usize, &'static str)> = None;
        let hi = texts.len().min(i + 8);
        for j in (i + 1)..hi {
            let u = texts[j].trim();
            if op.is_none() {
                if let Some(mm) = op_re.captures(u) {
                    let mapped = match mm.get(1).unwrap().as_str() {
                        "inc" => "add",
                        "dec" => "sub",
                        "add" => "add",
                        "sub" => "sub",
                        "and" => "and",
                        "or" => "or",
                        "xor" => "xor",
                        "shl" => "shl",
                        "shr" => "shr",
                        "sar" => "shr",
                        "neg" => "neg",
                        "not" => "not",
                        _ => "add",
                    };
                    op = Some((j, mapped));
                    continue;
                }
                if use_re.is_match(u) {
                    break;
                }
            } else if u == store_s {
                let (op_j, op_name) = op.unwrap();
                out.insert(i, Some(format!("rmw.{}", op_name)));
                out.insert(op_j, None);
                out.insert(j, None);
                break;
            } else if use_re.is_match(u) {
                break;
            }
        }
    }
    out
}

fn lift_code(texts: &[String], x64: bool) -> Vec<(usize, String, Option<String>)> {
    static A64_MOV_RE: OnceLock<Regex> = OnceLock::new();
    static STK_ARG_RE: OnceLock<Regex> = OnceLock::new();
    static ECX32_RE: OnceLock<Regex> = OnceLock::new();
    static SKIP_FLAG_RE: OnceLock<Regex> = OnceLock::new();
    static FLAG_SET_RE: OnceLock<Regex> = OnceLock::new();

    let a64_mov_re = A64_MOV_RE
        .get_or_init(|| Regex::new(r"^(?:mov|lea|xor|movsxd|movzx|movsx|or) (\w+), ").unwrap());
    let stk_arg_re = STK_ARG_RE.get_or_init(|| {
        Regex::new(r"^mov \w+ ptr \[rsp \+ (?:0x2[0-9a-f]|0x[3-9a-f][0-9a-f]|0x[1-9a-f][0-9a-f]{2,})\], ")
            .unwrap()
    });
    let ecx32_re = ECX32_RE.get_or_init(|| Regex::new(r"^(?:mov|lea|xor) ecx, ").unwrap());
    let skip_flag_re = SKIP_FLAG_RE.get_or_init(|| Regex::new(r"^(?:ld|st$|push$|f\.st)").unwrap());
    let flag_set_re = FLAG_SET_RE
        .get_or_init(|| Regex::new(r"^(?:add|sub|and|or|xor|neg|shl|shr|sar|rmw\.)").unwrap());

    let ebp_frame = texts
        .iter()
        .any(|t| matches!(t.trim(), "mov ebp, esp" | "mov rbp, rsp"));
    let drop = if x64 {
        prologue_epilogue64(texts)
    } else {
        prologue_epilogue32(texts)
    };
    let rmw = contract_rmw(texts, x64, ebp_frame);
    let mut args: HashMap<&'static str, usize> = HashMap::new();
    let mut out: Vec<(usize, String, Option<String>)> = Vec::new();
    let mut ecx: Option<usize> = None;

    for (i, t) in texts.iter().enumerate() {
        if drop.contains(&i) {
            continue;
        }
        if let Some(val) = rmw.get(&i) {
            if let Some(ref s) = val {
                out.push((i, s.clone(), None));
            }
            continue;
        }
        let tt = t.trim();
        if x64 {
            if let Some(c) = a64_mov_re.captures(tt) {
                if let Some(ar) = argreg64(c.get(1).unwrap().as_str()) {
                    args.insert(ar, i);
                }
            }
            if tt.starts_with("call") {
                for ar in ["rcx", "rdx", "r8", "r9"] {
                    if let Some(&idx) = args.get(ar) {
                        out.push((idx, "push".to_string(), None));
                    }
                }
                args.clear();
            }
            if stk_arg_re.is_match(tt)
                && ((i + 1)..texts.len().min(i + 12))
                    .any(|k| texts[k].trim().starts_with("call"))
            {
                out.push((i, "push".to_string(), None));
                continue;
            }
        } else {
            if ecx32_re.is_match(tt) {
                ecx = Some(i);
            } else if tt.starts_with("rep") {
                ecx = None;
            }
            if tt.starts_with("call") {
                if let Some(ci) = ecx.take() {
                    out.push((ci, "push".to_string(), None));
                }
            }
        }
        let Some((raw_tok, cc)) = canon_asm(t, x64, ebp_frame) else {
            continue;
        };
        let Some(nt) = norm_tok(Some(&raw_tok)) else {
            continue;
        };
        let mut exp = expand_tok(Some(&nt));
        if exp.is_empty() {
            continue;
        }
        let last_tok = exp.pop().unwrap();
        for x in exp {
            out.push((i, x, None));
        }
        if last_tok == "jcc" {
            let last_non_mem = out
                .iter()
                .rev()
                .find(|x| !skip_flag_re.is_match(&x.1))
                .map(|x| x.1.as_str())
                .unwrap_or("");
            if flag_set_re.is_match(last_non_mem) {
                out.push((i, "cmp:R,R".to_string(), None));
            }
        }
        out.push((i, last_tok, cc));
    }
    out
}

// ------------------------------------------------------------------------------------------------ IL side

fn ikind(tok: &str) -> Option<&'static str> {
    let k = feshape::kind(tok, None)?;
    let base = k.split(':').next().unwrap_or(&k);
    match base {
        "K" => Some("C"),
        "T" | "V" => Some("R"),
        "C" => Some("C"),
        "M" => Some("M"),
        "F" => Some("F"),
        "L" => Some("L"),
        _ => None,
    }
}

fn il_operands(side: &str) -> Vec<&str> {
    static INNER_RE: OnceLock<Regex> = OnceLock::new();
    static NAME_RE: OnceLock<Regex> = OnceLock::new();
    let inner_re = INNER_RE.get_or_init(|| Regex::new(r"([A-Za-z_]\w*):[0-9a-f]+").unwrap());
    let name_re = NAME_RE.get_or_init(|| Regex::new(r"^(?:\w+=)?([^:\[]+)").unwrap());

    let toks: Vec<&str> = side.split_whitespace().collect();
    let mut inner: HashSet<String> = HashSet::new();
    for &t in &toks {
        if t.starts_with('[') || t.contains("=[") {
            let before = t.split(']').next().unwrap_or(t);
            for c in inner_re.captures_iter(before) {
                inner.insert(c.get(1).unwrap().as_str().to_string());
            }
        }
    }
    let mut out = Vec::new();
    for t in toks {
        if !t.starts_with('[') && !t.contains("=[") {
            if let Some(c) = name_re.captures(t) {
                if inner.contains(c.get(1).unwrap().as_str()) {
                    continue;
                }
            }
        }
        out.push(t);
    }
    out
}

fn split_n_ws(s: &str, max_splits: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    let n = b.len();
    while i < n {
        while i < n && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        if out.len() == max_splits {
            out.push(&s[i..]);
            break;
        }
        let st = i;
        while i < n && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        out.push(&s[st..i]);
    }
    out
}

fn canon_il(line: &str) -> Option<(String, Option<String>, Option<i64>)> {
    static CC_RE: OnceLock<Regex> = OnceLock::new();
    static TY_RE: OnceLock<Regex> = OnceLock::new();
    let cc_re = CC_RE.get_or_init(|| Regex::new(r"(?:^| )cc=(\w+)").unwrap());
    let ty_re = TY_RE.get_or_init(|| Regex::new(r":([0-9a-f]{4})\b").unwrap());

    let s = line.trim();
    if !s.starts_with("I ") {
        return None;
    }
    let f = split_n_ws(s, 5);
    if f.len() < 4 {
        return None;
    }
    let op = f[2];
    let src_line = f[3].parse::<i64>().ok();
    let rest_all = f.get(5).copied().unwrap_or("");
    let rest_after = rest_all.split_once('|').map(|(_, r)| r).unwrap_or("");
    let (rest, notes) = rest_after.split_once(" ; ").unwrap_or((rest_after, ""));
    let (d, sr) = rest.split_once("<-").unwrap_or((rest, ""));

    let dk: Vec<&str> = il_operands(d).into_iter().filter_map(ikind).collect();
    let sk: Vec<&str> = il_operands(sr).into_iter().filter_map(ikind).collect();
    let cc = cc_re
        .captures(notes)
        .map(|c| canon_cc(c.get(1).unwrap().as_str()).to_string());
    let ty: Vec<&str> = ty_re
        .captures_iter(rest)
        .map(|c| c.get(1).unwrap().as_str())
        .collect();
    let flt = ty.iter().any(|t| t.starts_with('4') || t.starts_with('5'));

    if op == "OPBRANCH" {
        return Some(("jcc".to_string(), cc, src_line));
    }
    if op == "OPGOTO" {
        return None;
    }
    if op == "OPMBASSIGN" {
        return Some(("copy".to_string(), None, src_line));
    }
    if op == "OPCALL" {
        return Some(("call".to_string(), None, src_line));
    }
    if op == "OPARG" {
        let k0 = sk.first().copied().unwrap_or("R");
        let mapped = if k0 == "F" || k0 == "L" { "C" } else { k0 };
        return Some((format!("push:{}", mapped), None, src_line));
    }
    if op == "OPCMP" || op == "cmp" || op == "test" {
        if flt {
            return Some(("f.cmp".to_string(), None, src_line));
        }
        let mut s2: Vec<&str> = sk.iter().copied().take(2).collect();
        s2.sort();
        return Some((format!("cmp:{}", s2.join(",")), None, src_line));
    }
    if matches!(op, "OPASSIGN" | "mov" | "movzx" | "movsx" | "OPCONVERT") {
        if flt {
            if op == "OPCONVERT" {
                let classes: HashSet<u8> = ty
                    .iter()
                    .filter_map(|t| t.as_bytes().first().copied())
                    .filter(|b| matches!(b, b'1'..=b'5'))
                    .collect();
                if classes.len() > 1 {
                    return if ty
                        .first()
                        .map_or(false, |t| t.starts_with('1') || t.starts_with('2'))
                    {
                        Some(("f.cvt".to_string(), None, src_line))
                    } else {
                        None
                    };
                }
            }
            return if dk.first().copied() == Some("M") {
                Some(("f.st".to_string(), None, src_line))
            } else {
                None
            };
        }
        if dk.first().copied() == Some("M") {
            return Some((
                format!("st:{}", sk.first().copied().unwrap_or("R")),
                None,
                src_line,
            ));
        }
        if sk.contains(&"M") {
            return Some(("ld".to_string(), None, src_line));
        }
        if sk.first().copied() == Some("C") {
            return Some(("movi".to_string(), None, src_line));
        }
        return None;
    }
    if op == "lea" || op == "OPLEA" {
        return Some(("lea".to_string(), None, src_line));
    }
    let mut mn = il_op_name(op);
    let mut sk2 = sk;
    if mn == "inc" || mn == "dec" {
        mn = if mn == "inc" { "add" } else { "sub" };
        sk2.push("C");
    }
    if is_arith(mn) {
        if flt {
            let mapped = match mn {
                "imul" => "mul",
                "idiv" => "div",
                other => other,
            };
            return Some((format!("f.{}", mapped), None, src_line));
        }
        if dk.first().copied() == Some("M") {
            let non_m: Vec<&str> = sk2.iter().copied().filter(|&k| k != "M").collect();
            let s_last = non_m.last().copied().unwrap_or("R");
            return Some((format!("rmw.{}:{}", mn, s_last), None, src_line));
        }
        let mut srcs: Vec<&str> = if mn != "neg" && mn != "not" {
            sk2.iter().copied().take(2).collect()
        } else {
            vec!["R"]
        };
        if srcs.len() == 1 && mn != "neg" && mn != "not" {
            srcs.insert(0, "R");
        }
        if is_comm(mn) {
            srcs.sort();
        }
        return Some((format!("{}:{}", mn, srcs.join(",")), None, src_line));
    }
    if op.starts_with("OP") {
        return None;
    }
    Some((op.to_string(), None, src_line))
}

fn lea_is_value(lines: &[String], i: usize) -> bool {
    static LEA_CAP_RE: OnceLock<Regex> = OnceLock::new();
    static SIMPLE_OFF_RE: OnceLock<Regex> = OnceLock::new();
    let lea_cap_re =
        LEA_CAP_RE.get_or_init(|| Regex::new(r"\|\s*(\w+):[0-9a-f]+\s*<-\s*\[([^\]]*)\]").unwrap());
    let simple_off_re =
        SIMPLE_OFF_RE.get_or_init(|| Regex::new(r"^\w+:[0-9a-f]+\+0$").unwrap());

    let Some(c) = lea_cap_re.captures(&lines[i]) else {
        return false;
    };
    if simple_off_re.is_match(c.get(2).unwrap().as_str().trim()) {
        return false;
    }
    let name = c.get(1).unwrap().as_str();
    let use_re = Regex::new(&format!(r"^(?:\w+=)?{}:", regex::escape(name))).unwrap();
    let hi = lines.len().min(i + 40);
    for l in &lines[(i + 1)..hi] {
        let rest = l.split_once('|').map(|(_, r)| r).unwrap_or("");
        let rest = rest.split(" ; ").next().unwrap_or("");
        let (d, sr) = rest.split_once("<-").unwrap_or((rest, ""));
        for t in il_operands(d).into_iter().chain(il_operands(sr)) {
            if !t.starts_with('[') && use_re.is_match(t) {
                return true;
            }
        }
    }
    false
}

fn lift_il(lines: &[String]) -> Vec<(usize, String, Option<String>, Option<i64>)> {
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let Some(mut c) = canon_il(l) else {
            continue;
        };
        if c.0 == "lea" {
            if lea_is_value(lines, i) {
                c = ("add:R,R".to_string(), None, c.2);
            } else {
                continue;
            }
        }
        let Some(nt) = norm_tok(Some(&c.0)) else {
            continue;
        };
        for x in expand_tok(Some(&nt)) {
            out.push((i, x, c.1.clone(), c.2));
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------ alignment

fn match_tokens(a: &[&str], b: &[&str], window: usize) -> HashMap<usize, usize> {
    let mut pairs: HashMap<usize, usize> = HashMap::new();
    let mut where_: HashMap<usize, usize> = HashMap::new();
    for opc in opcodes(a, b) {
        let (tag_eq, i1, i2, j1, j2) = match opc {
            Opcode::Equal(a1, a2, b1, b2) => (true, a1, a2, b1, b2),
            Opcode::Replace(a1, a2, b1, b2)
            | Opcode::Delete(a1, a2, b1, b2)
            | Opcode::Insert(a1, a2, b1, b2) => (false, a1, a2, b1, b2),
        };
        let span_b = j2.saturating_sub(j1);
        let max_k = if span_b > 0 { span_b - 1 } else { 0 };
        for (k, i) in (i1..i2).enumerate() {
            where_.insert(i, j1 + k.min(max_k));
            if tag_eq {
                pairs.insert(i, j1 + k);
            }
        }
    }
    let mut used: HashSet<usize> = pairs.values().copied().collect();
    for (i, &ai) in a.iter().enumerate() {
        if pairs.contains_key(&i) {
            continue;
        }
        let w = where_.get(&i).copied().unwrap_or(i);
        let mut best: Option<usize> = None;
        let lo = w.saturating_sub(window);
        let hi = b.len().min(w + window + 1);
        for j in lo..hi {
            if !used.contains(&j)
                && b[j] == ai
                && best.map_or(true, |bj| j.abs_diff(w) < bj.abs_diff(w))
            {
                best = Some(j);
            }
        }
        if let Some(j) = best {
            pairs.insert(i, j);
            used.insert(j);
        }
    }
    pairs
}

fn runs(a_len: usize, b_len: usize, pairs: &HashMap<usize, usize>) -> Vec<(Vec<usize>, Vec<usize>)> {
    let mut out = Vec::new();
    let inv: HashMap<usize, usize> = pairs.iter().map(|(&i, &j)| (j, i)).collect();
    let mut i = 0usize;
    let mut jprev: isize = -1;
    while i < a_len {
        if let Some(&pj) = pairs.get(&i) {
            jprev = jprev.max(pj as isize);
            i += 1;
            continue;
        }
        let mut k = i;
        while k < a_len && !pairs.contains_key(&k) {
            k += 1;
        }
        let jnext = (k..a_len)
            .find_map(|q| pairs.get(&q).copied())
            .unwrap_or(b_len);
        let ia: Vec<usize> = (i..k).collect();
        let start_b = (jprev + 1) as usize;
        let ib: Vec<usize> = if start_b < jnext {
            (start_b..jnext).filter(|j| !inv.contains_key(j)).collect()
        } else {
            Vec::new()
        };
        out.push((ia, ib));
        i = k;
    }
    let claimed: HashSet<usize> = out.iter().flat_map(|(_, bs)| bs.iter().copied()).collect();
    let rest: Vec<usize> = (0..b_len)
        .filter(|j| !inv.contains_key(j) && !claimed.contains(j))
        .collect();
    let mut grp: Vec<usize> = Vec::new();
    for j in rest {
        if grp.last().map_or(false, |&last| j == last + 1) {
            grp.push(j);
        } else {
            if !grp.is_empty() {
                out.push((Vec::new(), std::mem::take(&mut grp)));
            }
            grp.push(j);
        }
    }
    if !grp.is_empty() {
        out.push((Vec::new(), grp));
    }
    out
}

fn near(pairs: &HashMap<usize, usize>, j: usize) -> Option<usize> {
    let inv: HashMap<usize, usize> = pairs.iter().map(|(&i, &jj)| (jj, i)).collect();
    let after = inv.keys().filter(|&&jj| jj > j).copied().min();
    if let Some(aj) = after {
        return Some(inv[&aj]);
    }
    let before = inv.keys().filter(|&&jj| jj < j).copied().max();
    before.map(|bj| inv[&bj])
}

pub fn listing_lines(asm_path: &Path, func: &str) -> Result<BTreeMap<i64, i64>, String> {
    static CMT_RE: OnceLock<Regex> = OnceLock::new();
    static OFF_RE: OnceLock<Regex> = OnceLock::new();
    let cmt_re = CMT_RE.get_or_init(|| Regex::new(r"^;\s*(\d+)\s*:").unwrap());
    let off_re = OFF_RE.get_or_init(|| Regex::new(r"^\s+([0-9a-f]{5})\t").unwrap());

    let raw = std::fs::read(asm_path).map_err(|e| format!("{}: {}", asm_path.display(), e))?;
    let text = String::from_utf8_lossy(&raw);
    let (i, j) = listing_proc(&text, func)?;
    let mut out = BTreeMap::new();
    let mut cur: Option<i64> = None;
    for ln in text[i..j].lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(c) = cmt_re.captures(ln) {
            cur = c.get(1).unwrap().as_str().parse::<i64>().ok();
            continue;
        }
        if let Some(m) = off_re.captures(ln) {
            if let Some(cv) = cur {
                if let Ok(off) = i64::from_str_radix(m.get(1).unwrap().as_str(), 16) {
                    out.entry(off).or_insert(cv);
                }
            }
        }
    }
    Ok(out)
}

pub fn read_orig(path: &Path) -> Result<Vec<String>, String> {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]+$").unwrap());

    let bytes = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim_end_matches('\r');
        let trimmed = l.trim_start();
        let mut sp = trimmed.splitn(2, char::is_whitespace);
        let p0 = sp.next().unwrap_or("");
        let p1 = sp.next().map(|s| s.trim_start()).unwrap_or("");
        if !p0.is_empty() && !p1.is_empty() && hex_re.is_match(p0) {
            out.push(p1.trim().to_string());
        }
    }
    Ok(out)
}

pub struct LiftReport {
    pub self_ratio: f64,
    pub orig_ratio: Option<f64>,
    pub text: String,
    pub n: usize,
    pub json_val: Value,
}

pub fn report(
    il: &[String],
    ours: &[String],
    ours_lines: Option<&[Option<i64>]>,
    orig: Option<&[String]>,
    show: bool,
    src_lines: Option<&[String]>,
    x64: bool,
) -> LiftReport {
    let mut buf = String::new();
    let il_toks = lift_il(il);
    let our_toks = lift_code(ours, x64);
    let ti: Vec<&str> = il_toks.iter().map(|x| x.1.as_str()).collect();
    let to: Vec<&str> = our_toks.iter().map(|x| x.1.as_str()).collect();
    let pairs = match_tokens(&ti, &to, 8);
    let ag = pairs.len() as f64 / (ti.len().max(to.len()).max(1) as f64);

    let mut base_cnt: IndexMap<i64, usize> = IndexMap::new();
    if let Some(ols) = ours_lines {
        for (&i, &j) in &pairs {
            if let (Some(il_l), Some(Some(ol))) = (il_toks[i].3, ols.get(our_toks[j].0).copied()) {
                if il_l != 0 && ol != 0 {
                    *base_cnt.entry(ol - il_l).or_insert(0) += 1;
                }
            }
        }
    }
    let mut base = 0i64;
    let mut best_b = 0usize;
    for (k, v) in base_cnt {
        if v > best_b {
            best_b = v;
            base = k;
        }
    }

    let _ = writeln!(
        buf,
        "our IL at Lower's entry: {} tokens; our code lifted: {} tokens; self-check {:.0}% ({} matched)",
        ti.len(),
        to.len(),
        100.0 * ag,
        pairs.len()
    );
    let mut un_i = Vec::new();
    let mut un_o = Vec::new();
    for (ia, jb) in runs(ti.len(), to.len(), &pairs) {
        for &i in &ia {
            un_i.push(ti[i].to_string());
        }
        for &j in &jb {
            un_o.push(to[j].to_string());
        }
        if show && (!ia.is_empty() || !jb.is_empty()) {
            let a_s = if ia.is_empty() {
                "-".to_string()
            } else {
                ia.iter().map(|&i| ti[i]).collect::<Vec<_>>().join(" ")
            };
            let b_s = if jb.is_empty() {
                "-".to_string()
            } else {
                jb.iter()
                    .map(|&j| format!("{}({})", to[j], ours[our_toks[j].0]))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let _ = writeln!(buf, "  self   IL {} | code {}", a_s, b_s);
        }
    }

    if orig.is_none() {
        let jv = json!({
            "self": ag,
            "il_tokens": ti.len(),
            "code_tokens": to.len(),
            "unmatched_il": un_i,
            "unmatched_code": un_o,
        });
        return LiftReport {
            self_ratio: ag,
            orig_ratio: None,
            text: buf,
            n: 0,
            json_val: jv,
        };
    }

    let orig = orig.unwrap();
    let r_toks = lift_code(orig, x64);
    let tr: Vec<&str> = r_toks.iter().map(|x| x.1.as_str()).collect();
    let p3 = match_tokens(&to, &tr, 8);
    let mut p2: HashMap<usize, usize> = HashMap::new();
    for (&i, &j) in &pairs {
        if let Some(&jj) = p3.get(&j) {
            p2.insert(i, jj);
        }
    }
    let direct = match_tokens(&ti, &tr, 8);
    let p2_vals: HashSet<usize> = p2.values().copied().collect();
    for (i, j) in direct {
        if !pairs.contains_key(&i) && !p2.contains_key(&i) && !p2_vals.contains(&j) {
            p2.insert(i, j);
        }
    }
    let ag2 = p2.len() as f64 / (ti.len().max(tr.len()).max(1) as f64);
    let _ = writeln!(
        buf,
        "original's code lifted: {} tokens; against our IL {:.0}% ({} matched)",
        tr.len(),
        100.0 * ag2,
        p2.len()
    );

    let pairs_vals: HashSet<usize> = pairs.values().copied().collect();
    let self_un: HashSet<usize> = (0..to.len()).filter(|j| !pairs_vals.contains(j)).collect();
    let gap: HashSet<usize> = p3
        .iter()
        .filter(|(&j, _)| self_un.contains(&j))
        .map(|(_, &jj)| jj)
        .collect();

    struct DiffEnt {
        lines: Vec<i64>,
        near: bool,
        ours: Vec<String>,
        orig: Vec<String>,
        orig_code: Vec<String>,
    }

    let mut diffs: Vec<DiffEnt> = Vec::new();
    let mut hidden = 0usize;
    for (ia, jb) in runs(ti.len(), tr.len(), &p2) {
        hidden += jb.iter().filter(|j| gap.contains(j)).count()
            + ia.iter().filter(|i| !pairs.contains_key(i)).count();
        let jb: Vec<usize> = jb.into_iter().filter(|j| !gap.contains(j)).collect();
        let ia: Vec<usize> = ia.into_iter().filter(|i| pairs.contains_key(i)).collect();
        if ia.is_empty() && jb.is_empty() {
            continue;
        }
        let mut ln_set = BTreeSet::new();
        for &i in &ia {
            if let Some(l) = il_toks[i].3 {
                if l != 0 {
                    ln_set.insert(l + base);
                }
            }
        }
        let mut ln: Vec<i64> = ln_set.into_iter().collect();
        let mut approx = false;
        if ia.is_empty() && !jb.is_empty() {
            if let Some(k) = near(&p2, jb[0]) {
                if let Some(l) = il_toks[k].3 {
                    if l != 0 {
                        ln = vec![l + base];
                        approx = true;
                    }
                }
            }
        }
        diffs.push(DiffEnt {
            lines: ln,
            near: approx,
            ours: ia.iter().map(|&i| ti[i].to_string()).collect(),
            orig: jb.iter().map(|&j| tr[j].to_string()).collect(),
            orig_code: jb.iter().map(|&j| orig[r_toks[j].0].clone()).collect(),
        });
    }
    diffs.sort_by_key(|d| d.lines.first().copied().unwrap_or(1 << 30));
    for d in &diffs {
        let where_s = if d.lines.is_empty() {
            "-".to_string()
        } else {
            let ls: Vec<String> = d.lines.iter().map(|x| x.to_string()).collect();
            format!("{}line {}", if d.near { "~" } else { "" }, ls.join(","))
        };
        let txt = d
            .lines
            .first()
            .and_then(|&l| {
                if l > 0 {
                    src_lines
                        .and_then(|sl| sl.get((l - 1) as usize))
                        .map(|s| s.trim())
                } else {
                    None
                }
            })
            .unwrap_or("");
        let txt_trunc = if txt.len() > 64 { &txt[..64] } else { txt };
        let ours_j = d.ours.join(" ");
        let orig_j = d.orig.join(" ");
        let ours_col = if ours_j.is_empty() {
            "-"
        } else {
            &ours_j[..ours_j.len().min(26)]
        };
        let orig_col = if orig_j.is_empty() {
            "-"
        } else {
            &orig_j[..orig_j.len().min(26)]
        };
        let src_part = if txt_trunc.is_empty() {
            String::new()
        } else {
            format!("`{}`", txt_trunc)
        };
        let _ = writeln!(
            buf,
            "{:<11} ours {:<26} orig {:<26} {}",
            where_s, ours_col, orig_col, src_part
        );
        if !d.orig_code.is_empty() {
            let oc = d.orig_code.join("; ");
            let _ = writeln!(buf, "            original: {}", &oc[..oc.len().min(140)]);
        }
    }
    if hidden > 0 {
        let _ = writeln!(
            buf,
            "({} tokens left out: our own code shows the same token unlifted, a gap of the rules)",
            hidden
        );
    }

    let diffs_json: Vec<Value> = diffs
        .iter()
        .map(|d| {
            json!({
                "lines": d.lines,
                "near": d.near,
                "ours": d.ours,
                "orig": d.orig,
                "orig_code": d.orig_code,
            })
        })
        .collect();
    let n_diffs = diffs.len();
    let jv = json!({
        "self": ag,
        "il_tokens": ti.len(),
        "code_tokens": to.len(),
        "unmatched_il": un_i,
        "unmatched_code": un_o,
        "orig": ag2,
        "diffs": diffs_json,
        "hidden": hidden,
    });
    LiftReport {
        self_ratio: ag,
        orig_ratio: Some(ag2),
        text: buf,
        n: n_diffs,
        json_val: jv,
    }
}

pub fn lift_view(
    il_lines: &[String],
    asm_path: &Path,
    func: &str,
    orig_path: &Path,
    src_path: Option<&Path>,
    x64: bool,
) -> Result<Value, String> {
    let code = listing_cs_offsets(asm_path, func, x64)?;
    let srcl = listing_lines(asm_path, func)?;
    let ours: Vec<String> = code.iter().map(|(_, s)| s.clone()).collect();
    let ours_lines: Vec<Option<i64>> = code.iter().map(|(o, _)| srcl.get(o).copied()).collect();
    let orig = read_orig(orig_path)?;
    let src_lines: Option<Vec<String>> = src_path.and_then(|p| {
        std::fs::read(p).ok().map(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .map(|l| l.trim_end_matches('\r').to_string())
                .collect()
        })
    });
    let r = report(
        il_lines,
        &ours,
        Some(&ours_lines),
        Some(&orig),
        false,
        src_lines.as_deref(),
        x64,
    );
    Ok(json!({
        "self": r.self_ratio,
        "orig": r.orig_ratio,
        "text": r.text,
        "n": r.n,
    }))
}

fn usage() -> ! {
    eprintln!(
        "usage: c2scope lift --log LOG --asm ASM --func SUBSTR [--orig ORIG.s] [--src SRC] [--c2 BUILD] [--show] [--json OUT]"
    );
    std::process::exit(2)
}

/// `--log LOG ...`: the report on a kept log (run_log); else the compile front end (front.rs).
pub fn run(mut args: Vec<String>) -> i32 {
    if args.first().map(|a| a == "selfcheck").unwrap_or(false) {
        args.remove(0);
        return crate::front::lift_selfcheck(args);
    }
    if args.iter().any(|a| a == "--log" || a.starts_with("--log=") || a == "-h" || a == "--help") {
        return run_log(args);
    }
    crate::front::lift(args)
}

pub fn run_log(args: Vec<String>) -> i32 {
    let mut log_path: Option<String> = None;
    let mut asm_path: Option<String> = None;
    let mut orig_path: Option<String> = None;
    let mut func_pat: Option<String> = None;
    let mut src_path: Option<String> = None;
    let mut c2_sel: Option<String> = None;
    let mut show = false;
    let mut json_out: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => usage(),
            "--log" => { i += 1; if i >= args.len() { usage(); } log_path = Some(args[i].clone()); }
            "--asm" => { i += 1; if i >= args.len() { usage(); } asm_path = Some(args[i].clone()); }
            "--orig" => { i += 1; if i >= args.len() { usage(); } orig_path = Some(args[i].clone()); }
            "--func" => { i += 1; if i >= args.len() { usage(); } func_pat = Some(args[i].clone()); }
            "--src" => { i += 1; if i >= args.len() { usage(); } src_path = Some(args[i].clone()); }
            "--c2" => { i += 1; if i >= args.len() { usage(); } c2_sel = Some(args[i].clone()); }
            "--show" => show = true,
            "--json" => { i += 1; if i >= args.len() { usage(); } json_out = Some(args[i].clone()); }
            _ => {
                eprintln!("c2scope lift: unknown argument {}", args[i]);
                usage();
            }
        }
        i += 1;
    }

    let (Some(lp), Some(ap), Some(func)) = (log_path, asm_path, func_pat) else {
        usage();
    };
    let b = Build::select(c2_sel.as_deref());
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");

    let lbytes = std::fs::read(&lp).unwrap_or_else(|e| die(&format!("{}: {}", lp, e)));
    let ltext = String::from_utf8_lossy(&lbytes);
    let mut il_lines: Vec<String> = Vec::new();
    let mut cur = false;
    for ln in ltext.lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("T ") {
            if cur {
                il_lines.push(rest.to_string());
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        if cur && !il_lines.is_empty() {
            break;
        }
        let name = ln.split('"').nth(1).unwrap_or("?");
        cur = c2core::func_match(&func, name);
    }
    if il_lines.is_empty() {
        die(&format!("lift: function {:?} not seen in log", func));
    }

    let asm = Path::new(&ap);
    let code = listing_cs_offsets(asm, &func, x64).unwrap_or_else(|e| die(&e));
    let srcl = listing_lines(asm, &func).unwrap_or_else(|e| die(&e));
    let ours: Vec<String> = code.iter().map(|(_, s)| s.clone()).collect();
    let ours_lines: Vec<Option<i64>> = code.iter().map(|(o, _)| srcl.get(o).copied()).collect();
    let orig = orig_path.map(|p| read_orig(Path::new(&p)).unwrap_or_else(|e| die(&e)));
    let src_lines: Option<Vec<String>> = src_path.and_then(|p| {
        std::fs::read(&p).ok().map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .lines()
                .map(|l| l.trim_end_matches('\r').to_string())
                .collect()
        })
    });

    let rep = report(
        &il_lines,
        &ours,
        Some(&ours_lines),
        orig.as_deref(),
        show,
        src_lines.as_deref(),
        x64,
    );
    print!("{}", rep.text);
    if let Some(jout) = json_out {
        let formatted = serde_json::to_string_pretty(&rep.json_val)
            .unwrap_or_else(|e| die(&format!("json: {}", e)));
        std::fs::write(&jout, formatted).unwrap_or_else(|e| die(&format!("{}: {}", jout, e)));
    }
    0
}
