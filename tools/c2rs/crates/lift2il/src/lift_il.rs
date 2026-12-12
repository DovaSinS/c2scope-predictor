//! lift.lift_il / lift.match (tools/lift.py), for `lift2il check`. A copy of the private ones in icount::lift (agent
//! C2's crate, lines 54-105, 441-519, 690-997), which lift2il may not edit or reach: kept identical.

use c2core::listing::{opcodes, Opcode};
use icount::feshape;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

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

pub fn lift_il(lines: &[String]) -> Vec<(usize, String, Option<String>, Option<i64>)> {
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

pub fn match_tokens(a: &[&str], b: &[&str], window: usize) -> HashMap<usize, usize> {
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
