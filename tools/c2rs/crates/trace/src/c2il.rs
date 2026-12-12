//! tools/c2il.py: one function's IL at the entry of chosen c2 passes (`c2scope c2trace il ...`; docs/c2/tracer.md).
//! The same options and output; difflib.unified_diff (n=1) and Python's float repr / %g are ported here.

use crate::driver::{self, Args, Ctx};
use c2core::{c2build, die, func_match};
use regex::Regex;
use std::collections::HashMap;

pub const DEFAULT14: &[&str] = &["@dop2_PreLowerGlobalOpts@4", "@dop2_Codegen@4", "@dop2_PostLowerPreRegAllocGlobalOpts@4",
    "@FgEarlyTailDup@4", "@Globregs@4", "@Color@4", "@dop2_CodegenUpdate@4", "@dop2_PostCodegenFlowOpts@4",
    "@dop2_CodegenFinish@4", "@LateGlobalOptimize@16", "@dop2_FinalFlowOpts@4", "@FgCodeMotion@4", "@FgCoalesceLabels@4",
    "@dop2_PreEncode@4", "@MscClean@4", "@MdmSuperHack@4", "@dop2_EncodeAndRelated@4", "@EncEmitFunc@4"];
pub const SPEC14: &str = "=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%+";

const USAGE: &str = "usage: c2trace.py il <src> --func SUBSTR [--at PASS,PASS..] [--grep REGEX] [--count REGEX] [--plain] [-- <cl args>]
       c2trace.py il <src> --func SUBSTR --diff PASS_A,PASS_B[,PASS_C..] [--addr] [-- <cl args>]";

/// (pass name, IL lines, function name)
pub type Pass = (String, Vec<String>, String);

pub fn parse(log: &str, hooks: &[driver::Hook], funcpat: &str) -> Vec<Pass> {
    let mut out: Vec<Pass> = vec![];
    let mut cur = false;
    for ln in driver::py_splitlines(log) {
        if let Some(t) = ln.strip_prefix("T ") {
            if cur {
                out.last_mut().unwrap().1.push(t.to_string());
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        let (head, rest) = ln.split_once('|').unwrap_or((ln, ""));
        let hk: usize = head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).unwrap_or_else(|| die("IndexError"));
        let name = if rest.contains('"') { rest.split('"').nth(1).unwrap().to_string() } else { "?".into() };
        cur = func_match(funcpat, &name);
        if cur {
            out.push((hooks[hk].name.clone(), vec![], name));
        }
    }
    out
}

/// (mantissa digits, decimal exponent of the first digit) of the shortest round-trip form; v finite, != 0
fn shortest(v: f64) -> (String, i32) {
    let s = format!("{:e}", v.abs());
    let (m, e) = s.split_once('e').unwrap();
    (m.replace('.', ""), e.parse().unwrap())
}

/// Python repr(float)
pub fn py_float_repr(v: f64) -> String {
    if v.is_nan() {
        return "nan".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let sign = if v.is_sign_negative() { "-" } else { "" };
    if v == 0.0 {
        return format!("{}0.0", sign);
    }
    let (d, x) = shortest(v);
    let body = if !(-4..16).contains(&x) {
        let m = if d.len() > 1 { format!("{}.{}", &d[..1], &d[1..]) } else { d.clone() };
        format!("{}e{}{:02}", m, if x < 0 { '-' } else { '+' }, x.abs())
    } else if x < 0 {
        format!("0.{}{}", "0".repeat((-x - 1) as usize), d)
    } else if (x as usize) + 1 >= d.len() {
        format!("{}{}.0", d, "0".repeat(x as usize + 1 - d.len()))
    } else {
        format!("{}.{}", &d[..x as usize + 1], &d[x as usize + 1..])
    };
    format!("{}{}", sign, body)
}

/// Python "%.*g" % (p, v) for a finite v
pub fn py_g(p: usize, v: f64) -> String {
    let p = p.max(1);
    if v == 0.0 {
        return if v.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let s = format!("{:.*e}", p - 1, v);
    let (m, e) = s.split_once('e').unwrap();
    let x: i32 = e.parse().unwrap();
    let strip = |t: &str| if t.contains('.') { t.trim_end_matches('0').trim_end_matches('.').to_string() } else { t.to_string() };
    if x < -4 || x >= p as i32 {
        format!("{}e{}{:02}", strip(m), if x < 0 { '-' } else { '+' }, x.abs())
    } else {
        strip(&format!("{:.*}", (p as i32 - 1 - x) as usize, v))
    }
}

fn f32r(v: f64) -> f64 {
    v as f32 as f64
}

/// _fnote on one note token `sN=VALUE` / `dN=VALUE` (already matched)
fn fnote(key: &str, val: &str) -> Option<String> {
    let v: f64 = val.parse().ok()?;
    let mut txt = py_float_repr(v);
    if v == v && v.abs() != f64::INFINITY && f32r(v) == v {
        if let Some(short) = (1..10).map(|n| py_g(n, v)).find(|s| s.parse::<f64>().map(|y| f32r(y) == v).unwrap_or(false)) {
            if short.parse::<f64>().unwrap() != v {
                txt += &format!("({}f)", short);
            }
        }
    }
    Some(format!("{}={}", key, txt))
}

/// pretty(line): FNOTE.sub(_fnote, " " + notes)[1:] (a match is always one whole blank-separated token)
pub fn pretty(line: &str) -> String {
    if !line.contains(" ; ") || !(line.is_empty() || "IA".contains(&line[..1])) {
        return line.to_string();
    }
    let (head, notes) = line.rsplit_once(" ; ").unwrap();
    let tok = Regex::new(r"^([sd]\d+)=(-?(?:\d[\d.]*(?:e[-+]?\d+)?|1\.#\w+|inf|nan))$").unwrap();
    let s = format!(" {}", notes);
    let parts: Vec<String> = s.split(' ').map(|t| match tok.captures(t) {
        Some(c) => fnote(&c[1], &c[2]).unwrap_or_else(|| t.to_string()),
        None => t.to_string(),
    }).collect();
    format!("{} ; {}", head, &parts.join(" ")[1..])
}

fn diffkey(line: &str, addr: bool) -> String {
    if addr {
        return line.to_string();
    }
    let re = Regex::new(r"^((?:A )?I) \S+ (\S+) \d+ \d+ \|(.*)$").unwrap();
    match re.captures(line) {
        Some(m) => format!("{} {} |{}", &m[1], &m[2], &m[3]),
        None => line.to_string(),
    }
}

// ---------------------------------------------------------------- difflib (SequenceMatcher(None, a, b), autojunk)

type Op = (&'static str, usize, usize, usize, usize);

fn matching_blocks(a: &[String], b: &[String]) -> Vec<(usize, usize, usize)> {
    let mut b2j: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, x) in b.iter().enumerate() {
        b2j.entry(x.as_str()).or_default().push(j);
    }
    if b.len() >= 200 {
        let ntest = b.len() / 100 + 1;
        b2j.retain(|_, v| v.len() <= ntest);
    }
    let longest = |alo: usize, ahi: usize, blo: usize, bhi: usize| -> (usize, usize, usize) {
        let (mut bi, mut bj, mut bs) = (alo, blo, 0usize);
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut nj: HashMap<usize, usize> = HashMap::new();
            if let Some(js) = b2j.get(a[i].as_str()) {
                for &j in js {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = if j > 0 { j2len.get(&(j - 1)).copied().unwrap_or(0) } else { 0 } + 1;
                    nj.insert(j, k);
                    if k > bs {
                        bi = i + 1 - k;
                        bj = j + 1 - k;
                        bs = k;
                    }
                }
            }
            j2len = nj;
        }
        while bi > alo && bj > blo && a[bi - 1] == b[bj - 1] {
            bi -= 1;
            bj -= 1;
            bs += 1;
        }
        while bi + bs < ahi && bj + bs < bhi && a[bi + bs] == b[bj + bs] {
            bs += 1;
        }
        (bi, bj, bs)
    };
    let mut q = vec![(0, a.len(), 0, b.len())];
    let mut mb = vec![];
    while let Some((alo, ahi, blo, bhi)) = q.pop() {
        let (i, j, k) = longest(alo, ahi, blo, bhi);
        if k > 0 {
            mb.push((i, j, k));
            if alo < i && blo < j {
                q.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                q.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    mb.sort();
    let (mut i1, mut j1, mut k1) = (0, 0, 0);
    let mut out = vec![];
    for (i2, j2, k2) in mb {
        if i1 + k1 == i2 && j1 + k1 == j2 {
            k1 += k2;
        } else {
            if k1 > 0 {
                out.push((i1, j1, k1));
            }
            (i1, j1, k1) = (i2, j2, k2);
        }
    }
    if k1 > 0 {
        out.push((i1, j1, k1));
    }
    out.push((a.len(), b.len(), 0));
    out
}

fn opcodes(a: &[String], b: &[String]) -> Vec<Op> {
    let (mut i, mut j) = (0, 0);
    let mut ans = vec![];
    for (ai, bj, size) in matching_blocks(a, b) {
        let tag = if i < ai && j < bj { "replace" } else if i < ai { "delete" } else if j < bj { "insert" } else { "" };
        if !tag.is_empty() {
            ans.push((tag, i, ai, j, bj));
        }
        i = ai + size;
        j = bj + size;
        if size > 0 {
            ans.push(("equal", ai, i, bj, j));
        }
    }
    ans
}

fn grouped(a: &[String], b: &[String], n: usize) -> Vec<Vec<Op>> {
    let mut codes = opcodes(a, b);
    if codes.is_empty() {
        codes = vec![("equal", 0, 1, 0, 1)];
    }
    if codes[0].0 == "equal" {
        let (t, i1, i2, j1, j2) = codes[0];
        codes[0] = (t, i1.max(i2.saturating_sub(n)), i2, j1.max(j2.saturating_sub(n)), j2);
    }
    let l = codes.len() - 1;
    if codes[l].0 == "equal" {
        let (t, i1, i2, j1, j2) = codes[l];
        codes[l] = (t, i1, i2.min(i1 + n), j1, j2.min(j1 + n));
    }
    let mut out = vec![];
    let mut g: Vec<Op> = vec![];
    for (t, mut i1, i2, mut j1, j2) in codes {
        if t == "equal" && i2 - i1 > 2 * n {
            g.push((t, i1, i2.min(i1 + n), j1, j2.min(j1 + n)));
            out.push(std::mem::take(&mut g));
            i1 = i1.max(i2.saturating_sub(n));
            j1 = j1.max(j2.saturating_sub(n));
        }
        g.push((t, i1, i2, j1, j2));
    }
    if !g.is_empty() && !(g.len() == 1 && g[0].0 == "equal") {
        out.push(g);
    }
    out
}

fn urange(start: usize, stop: usize) -> String {
    let mut beg = start + 1;
    let len = stop - start;
    if len == 1 {
        return beg.to_string();
    }
    if len == 0 {
        beg -= 1;
    }
    format!("{},{}", beg, len)
}

/// difflib.unified_diff(a, b, lineterm="", n) without the ---/+++ header lines
pub fn unified_diff(a: &[String], b: &[String], n: usize) -> Vec<String> {
    let mut out = vec![];
    for g in grouped(a, b, n) {
        let (f, l) = (g[0], g[g.len() - 1]);
        out.push(format!("@@ -{} +{} @@", urange(f.1, l.2), urange(f.3, l.4)));
        for (t, i1, i2, j1, j2) in g {
            if t == "equal" {
                out.extend(a[i1..i2].iter().map(|x| format!(" {}", x)));
                continue;
            }
            if t == "replace" || t == "delete" {
                out.extend(a[i1..i2].iter().map(|x| format!("-{}", x)));
            }
            if t == "replace" || t == "insert" {
                out.extend(b[j1..j2].iter().map(|x| format!("+{}", x)));
            }
        }
    }
    out
}

pub fn diff(passes: &[Pass], order: &[String], addr: bool) -> i32 {
    let mut seen: Vec<(String, Vec<(String, Vec<Vec<String>>)>)> = vec![];
    for (name, lines, f) in passes {
        let k = match seen.iter().position(|x| &x.0 == f) {
            Some(k) => k,
            None => {
                seen.push((f.clone(), vec![]));
                seen.len() - 1
            }
        };
        let by = &mut seen[k].1;
        let p = match by.iter().position(|x| &x.0 == name) {
            Some(p) => p,
            None => {
                by.push((name.clone(), vec![]));
                by.len() - 1
            }
        };
        by[p].1.push(lines.iter().filter(|l| !l.starts_with("B ") && !l.starts_with("A B ")).map(|l| diffkey(&pretty(l), addr)).collect());
    }
    let mut rc = 0;
    let mut o = String::new();
    for (f, by) in &seen {
        let get = |p: &str| by.iter().find(|x| x.0 == p).map(|x| &x.1);
        for w in order.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            let (ga, gb) = match (get(a), get(b)) {
                (Some(x), Some(y)) => (x, y),
                _ => {
                    let miss: Vec<&str> = [a, b].iter().filter(|p| get(p).is_none()).map(|p| p.as_str()).collect();
                    o += &format!("#### {}: {} -> {}: not seen at {}\n", f, a, b, miss.join(" and "));
                    continue;
                }
            };
            let pairs: Vec<(&Vec<String>, &Vec<String>, String)> = if ga.len() != gb.len() {
                o += &format!("#### {}: compiled {} times at {}, {} times at {}; comparing the last of each\n", f, ga.len(), a, gb.len(), b);
                vec![(ga.last().unwrap(), gb.last().unwrap(), String::new())]
            } else {
                ga.iter().zip(gb.iter()).enumerate()
                    .map(|(k, (x, y))| (x, y, if ga.len() > 1 { format!(" (#{})", k + 1) } else { String::new() })).collect()
            };
            for (x, y, tag) in pairs {
                let d: Vec<String> = unified_diff(x, y, 1).into_iter().filter(|l| !l.starts_with("---") && !l.starts_with("+++")).collect();
                o += &format!("#### {}{}: {} -> {}: {}\n", f, tag, a, b,
                              if d.is_empty() { "identical".to_string() } else { format!("{} -> {} lines", x.len(), y.len()) });
                if !d.is_empty() {
                    o += &d.join("\n");
                    o.push('\n');
                    rc = 1;
                }
            }
        }
    }
    driver::write_out(&o);
    rc
}

fn pyre(p: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| die(&format!("re.error: {}", e)))
}

pub fn main(c: &Ctx, argv: &[String]) -> i32 {
    let (targv, cl) = driver::split_cl(argv);
    let a = Args::parse(&targv, &["--func", "--at", "--grep", "--count", "--diff", "--keep"], &["--addr", "--plain"],
                        "c2trace.py il", USAGE);
    let defaults = c2build::hook_list(&c.b, "il_default", DEFAULT14);
    let spec = c2build::hook_spec(&c.b, "il_spec", SPEC14);
    let func = match a.get("--func") {
        Some(f) => f.to_string(),
        None => {
            eprintln!("{}\nc2trace.py il: error: the following arguments are required: --func{}", USAGE,
                      if a.pos.is_empty() { ", src" } else { "" });
            return 2;
        }
    };
    if a.pos.len() != 1 {
        eprintln!("{}\nc2trace.py il: error: {}", USAGE, if a.pos.is_empty() { "the following arguments are required: src".to_string() }
                  else { format!("unrecognized arguments: {}", a.pos[1..].join(" ")) });
        return 2;
    }
    let atjoin = defaults.join(",");
    let diffo = a.get("--diff").filter(|s| !s.is_empty());
    let at: Vec<String> = diffo.unwrap_or(a.get("--at").unwrap_or(&atjoin)).split(',').filter(|p| !p.is_empty()).map(String::from).collect();
    if diffo.is_some() && at.len() < 2 {
        die("--diff needs at least two passes: --diff PASS_A,PASS_B");
    }
    let spec = if a.flag("--plain") && spec.ends_with("%+") { spec[..spec.len() - 1].to_string() } else { spec };
    let hooks: Vec<String> = at.iter().map(|p| format!("{}{}", p, spec)).collect();
    let t = driver::run_trace(c, &a.pos[0], &hooks, &cl, None, a.get("--keep"), false, false, Some(&func), None);
    if t.rc != 0 {
        driver::write_out(&t.out);
    }
    let passes = parse(&t.text, &t.hooks, &func);
    if passes.is_empty() {
        die(&format!("function {} not seen at any of the passes", crate::cmd::py_repr(&func)));
    }
    if diffo.is_some() {
        // (diff's own rc, 1 when something changed, is not returned: the compile's is)
        diff(&passes, &t.hooks.iter().map(|h| h.name.clone()).collect::<Vec<_>>(), a.flag("--addr"));
        return t.rc;
    }
    let cnt = a.get("--count").map(pyre);
    let grep = a.get("--grep").map(pyre);
    let mut o = String::new();
    for (name, lines, f) in &passes {
        if let Some(cr) = &cnt {
            let n = lines.iter().filter(|l| l.starts_with("I ") && cr.is_match(l)).count();
            o += &format!("{:<44} {:>4}  (of {} instrs)  {}\n", name, n, lines.iter().filter(|l| l.starts_with("I ")).count(), f);
            continue;
        }
        o += &format!("== {}  {}\n", name, f);
        for l in lines {
            let l = pretty(l);
            if let Some(g) = &grep {
                let h2: String = l.chars().take(2).collect();
                if !(["I ", "A ", "C ", "P "].contains(&h2.as_str()) && g.is_match(&l)) {
                    continue;
                }
            }
            o += &format!("  {}\n", l);
        }
    }
    driver::write_out(&o);
    t.rc
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn floats() {
        assert_eq!(py_float_repr(0.1), "0.1");
        assert_eq!(py_float_repr(1.0), "1.0");
        assert_eq!(py_float_repr(1e16), "1e+16");
        assert_eq!(py_float_repr(1.5e-5), "1.5e-05");
        assert_eq!(py_float_repr(0.0001), "0.0001");
        assert_eq!(py_float_repr(123456.75), "123456.75");
        assert_eq!(py_g(1, 0.1), "0.1");
        assert_eq!(py_g(3, 1e-5), "1e-05");
        assert_eq!(py_g(2, 150.0), "1.5e+02");
        assert_eq!(pretty("I 1 2 3 4 | a <- b ; s0=0.10000000149011612 d1=x"), "I 1 2 3 4 | a <- b ; s0=0.10000000149011612(0.1f) d1=x");
    }
    #[test]
    fn udiff() {
        let a: Vec<String> = "a b c d e f".split(' ').map(String::from).collect();
        let b: Vec<String> = "a b x d e f g".split(' ').map(String::from).collect();
        assert_eq!(unified_diff(&a, &b, 1), vec!["@@ -2,3 +2,3 @@", " b", "-c", "+x", " d", "@@ -6 +6,2 @@", " f", "+g"]);
    }
}
