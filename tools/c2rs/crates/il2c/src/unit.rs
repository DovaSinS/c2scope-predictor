//! tools/il2c_lift.py's module functions: the IL rewrites before the emitter, the body rewrites after it, unit()
//! and _unit(), the headers, outline(), and the CLI (`lift`, `unit`, `outline`, `check`); with invert/x87names'
//! members_13 and invert/odframe's place_locals (the lifter's call sites of those modules).

use crate::il2c::{ctype, Emitter};
use crate::lift::{new_emitter, CallInfo};
use crate::{py_repr, py_split, py_strip, re};
use lift2il::image::Image;
use lift2il::py::{catch, raise, unsup};
use lift2il::{Lifter, PyErr};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use trace::pyjson::J;

pub fn rx(p: &str) -> regex::Regex {
    regex::Regex::new(p).unwrap_or_else(|e| panic!("regex {}: {}", p, e))
}
fn sub(p: &str, rep: &str, s: &str) -> String {
    rx(p).replace_all(s, rep).to_string()
}
/// re.sub(p, lambda m: lit, s): a literal replacement
fn subl(p: &str, lit: &str, s: &str) -> String {
    rx(p).replace_all(s, regex::NoExpand(lit)).to_string()
}
fn has(p: &str, s: &str) -> bool {
    rx(p).is_match(s)
}
fn count(p: &str, s: &str) -> usize {
    rx(p).find_iter(s).count()
}
fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}
fn env_is(k: &str, d: &str, v: &str) -> bool {
    env(k).unwrap_or_else(|| d.to_string()) == v
}
fn ct(t: Option<&str>) -> &'static str {
    t.and_then(ctype).unwrap_or("int")
}
fn wordc(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}
/// `(?<![<before>])<v>\b(?!\[)` replaced by `rep` (`bad_before`: a char the lookbehind rejects)
fn sub_guarded(s: &str, v: &str, rep: &str, bad_before: &dyn Fn(char) -> bool, no_bracket: bool) -> String {
    let p = rx(&format!(r"{}\b", regex::escape(v)));
    let mut out = String::new();
    let mut last = 0;
    for m in p.find_iter(s) {
        if s[..m.start()].chars().next_back().is_some_and(bad_before) {
            continue;
        }
        if no_bracket && s[m.end()..].starts_with('[') {
            continue;
        }
        out.push_str(&s[last..m.start()]);
        out.push_str(rep);
        last = m.end();
    }
    out.push_str(&s[last..]);
    out
}
fn err_kind(e: &str) -> ! {
    match e.split_once(": ") {
        Some((k, m)) => raise(Box::leak(k.to_string().into_boxed_str()), m),
        None => raise("Exception", e),
    }
}

// ------------------------------------------------------------------------------------------- IL rewrites (before)

/// alias_this(il): (il, aliases)
pub fn alias_this(il: &[String]) -> (Vec<String>, HashSet<String>) {
    let mut defs: HashMap<String, i64> = HashMap::new();
    for l in il {
        if l.starts_with("I ") && l.contains('|') {
            let rest = l.split_once('|').unwrap().1;
            for d in py_split(rest.split("<-").next().unwrap(), None) {
                *defs.entry(d.split(':').next().unwrap().to_string()).or_insert(0) += 1;
            }
        }
    }
    let p = re!(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- _this:1004\s*$");
    let mut al = HashSet::new();
    for l in il {
        if let Some(m) = p.captures(l) {
            if defs.get(&m[1]).copied().unwrap_or(0) == 1 {
                al.insert(m[1].to_string());
            }
        }
    }
    let mut out = vec![];
    for l in il {
        if p.captures(l).is_some_and(|m| al.contains(&m[1])) {
            continue;
        }
        out.push(re!(r"\b(t\d+):").replace_all(l, |c: &regex::Captures| if al.contains(&c[1]) { "_this:".to_string() } else { c[0].to_string() }).to_string());
    }
    (out, al)
}

/// sub_switch(il, lf)
pub fn sub_switch(il: Vec<String>, lf: &Lifter) -> Vec<String> {
    let mut out = il;
    let mut refs: HashMap<String, i64> = HashMap::new();
    for c in re!(r"s0=(L[0-9a-f]+)").captures_iter(&out.join("\n")) {
        *refs.entry(c[1].to_string()).or_insert(0) += 1;
    }
    let lab_of = |s: &str| format!("L{}", py_split(s, None)[1]);
    let wrap = |v: i128| -> i64 { ((v + (1i128 << 31)).rem_euclid(1i128 << 32) - (1i128 << 31)) as i64 };
    let mut n = 0;
    while n < out.len() {
        let Some(m) = re!(r"^I ([0-9a-f]+) sub \S+ \S+ \| (t\d+):1004 <- (t\d+|_[a-z]\w*|_this):1004 (-?\d+):1004\s*$").captures(&out[n]) else {
            n += 1;
            continue;
        };
        let x = m[3].to_string();
        let mut cur = m[2].to_string();
        let mut cum: i128 = m[4].parse().unwrap();
        let (mut chain, mut keep, mut q, mut end) = (vec![], vec![], n, None::<(usize, String)>);
        let mut uses: HashSet<String> = HashSet::new();
        let mut cases: Vec<(i64, String)> = vec![];
        loop {
            let mut j = q + 1;
            let mut mid = vec![];
            let cw = rx(&format!(r"\b{}:", cur));
            while j < out.len() && out[j].starts_with("I ") && !cw.is_match(&out[j]) && !out[j].contains(" OPBRANCH ") && !out[j].contains(" OPCALL ") {
                mid.push(j);
                j += 1;
            }
            if j + 1 >= out.len() {
                break;
            }
            let mc = rx(&format!(r"^I \S+ OPCMP \S+ \S+ \| (t\d+):9000 <- {}:1004 0:1004\s*$", cur)).captures(&out[j]);
            let mb = re!(r"^I \S+ OPBRANCH \S+ \S+ \|\s+<- s0:0 (t\d+):9000 -> ; cc=(e|ne) s0=(L[0-9a-f]+)\s*$").captures(&out[j + 1]);
            let (Some(mc), Some(mb)) = (mc, mb) else { break };
            if mb[1] != mc[1] {
                break;
            }
            uses.insert(cur.clone());
            keep.extend(mid);
            chain.extend([q, j, j + 1]);
            let lab = if j + 2 < out.len() && out[j + 2].starts_with("L ") { Some(out[j + 2].clone()) } else { None };
            if &mb[2] == "ne" {
                let Some(lab) = lab else { break };
                cases.push((wrap(cum), lab_of(&lab)));
                end = Some((j + 2, mb[3].to_string()));
                break;
            }
            cases.push((wrap(cum), mb[3].to_string()));
            let Some(lab) = lab else { break };
            let nx = if j + 3 < out.len() {
                rx(&format!(r"^I \S+ sub \S+ \S+ \| (t\d+):1004 <- {}:1004 (-?\d+):1004\s*$", cur)).captures(&out[j + 3]).map(|c| (c[1].to_string(), c[2].to_string()))
            } else {
                None
            };
            let ll = lab_of(&lab);
            match nx {
                Some((t, k)) if refs.get(&ll).copied().unwrap_or(0) == 0 => {
                    chain.push(j + 2);
                    uses.insert(cur.clone());
                    cur = t;
                    cum += k.parse::<i128>().unwrap();
                    q = j + 3;
                }
                _ => {
                    end = Some((j + 2, ll));
                    break;
                }
            }
        }
        let lines: Vec<String> = chain.iter().map(|&k| out[k].clone()).collect();
        let Some(end) = end.filter(|_| cases.len() >= 2 && !uses.contains(&x) && sub_chain_dead(lf, &lines)) else {
            n += 1;
            continue;
        };
        let sw = format!("I {} OPSWITCH 0 0 | <- {}:1004 ; sw={} def={}", &m[1], x,
                         cases.iter().map(|(v, t)| format!("{}:{}", v, t)).collect::<Vec<_>>().join(","), end.1);
        let mut new: Vec<String> = keep.iter().map(|&k| out[k].clone()).collect();
        new.push(sw);
        let (lo, hi) = (n, end.0);
        let k = new.len();
        out.splice(lo..hi, new);
        n = lo + k;
    }
    out
}

fn sub_chain_dead(lf: &Lifter, lines: &[String]) -> bool {
    let idx: HashMap<i64, usize> = lf.ins.iter().enumerate().map(|(k, i)| (i.address, k)).collect();
    let mut subs = vec![];
    for l in lines.iter().filter(|l| l.contains(" sub ")) {
        let a = i64::from_str_radix(&py_split(l, None)[1], 16).unwrap_or(-1);
        match idx.get(&a) {
            Some(&k) => subs.push(k),
            None => return false,
        }
    }
    for (n, &ks) in subs.iter().enumerate() {
        let i = &lf.ins[ks];
        if !(i.mnemonic == "sub" || i.mnemonic == "dec") || i.operands.is_empty() || i.operands[0].typ != 1 {
            return false;
        }
        let r = lift2il::full(lf.img.reg_name(i.operands[0].reg));
        let mut uses = BTreeSet::new();
        for ((ku, rr), ds) in &lf.reach_defs {
            if *rr == r && ds.iter().any(|d| d.idx() == Some(ks))
                && !(lf.ins[*ku].mnemonic == "ret" && (!lf.fn_value || (lf.value_rets != 0 && lf.byte_rets == lf.value_rets))) {
                uses.insert(*ku);
            }
        }
        let partial = |ku: usize| -> bool {
            let j = &lf.ins[ku];
            let o: Vec<&str> = j.op_str.split(", ").collect();
            !j.operands.is_empty() && j.operands[0].typ == 1 && j.operands[0].size < 4 && lift2il::full(o[0]) == r
                && (j.mnemonic.starts_with("set") || (j.mnemonic == "mov" && !lift2il::full(o[o.len() - 1]).contains(r))
                    || ((j.mnemonic == "xor" || j.mnemonic == "sub") && o[0] == o[o.len() - 1]))
        };
        let uses: BTreeSet<usize> = uses.into_iter().filter(|&ku| !partial(ku)).collect();
        let allowed: BTreeSet<usize> = if n + 1 < subs.len() { [subs[n + 1]].into_iter().collect() } else { BTreeSet::new() };
        if !uses.is_subset(&allowed) {
            return false;
        }
    }
    true
}

/// member_base(il, lf)
pub fn member_base(il: Vec<String>, lf: &Lifter) -> Vec<String> {
    let mut out = il;
    let byaddr: HashMap<i64, usize> = lf.ins.iter().enumerate().map(|(k, i)| (i.address, k)).collect();
    let mut n = 0;
    while n < out.len() {
        let l = out[n].clone();
        let Some(m) = re!(r"^I ([0-9a-f]+) add \S+ \S+ \| (t\d+):1004 <- (t\d+|_this):1004 (\d+):1004\s*$").captures(&l) else { n += 1; continue };
        let Some(i) = byaddr.get(&i64::from_str_radix(&m[1], 16).unwrap()).map(|&k| &lf.ins[k]) else { n += 1; continue };
        if i.mnemonic != "add" || i.operands.first().map(|o| o.typ) != Some(1) {
            n += 1;
            continue;
        }
        let (tn, tb) = (m[2].to_string(), m[3].to_string());
        let nn: i64 = m[4].parse().unwrap();
        let tbw = rx(&format!(r"\b{}:", tb));
        let tnw = rx(&format!(r"\b{}:", tn));
        if out[n + 1..].iter().any(|x| x.starts_with("I ") && tbw.is_match(x)) {
            n += 1;
            continue;
        }
        let mut loads: Vec<usize> = vec![];
        let mut first = None;
        let kre = rx(&format!(r"\[{}:1004\+(\d+)\]", regex::escape(&tb)));
        let dre = rx(&format!(r"^({}|{}):", tb, tn));
        for q in (0..n).rev() {
            let x = &out[q];
            if !x.starts_with("I ") || re!(r" (OPBRANCH|OPSWITCH|OPCALL|OPARG|OPRET) ").is_match(x) {
                break;
            }
            let dst = if x.contains('|') { py_strip(x.split_once('|').unwrap().1.split("<-").next().unwrap()).to_string() } else { String::new() };
            if dre.is_match(&dst) || tnw.is_match(x) {
                break;
            }
            let src = x.split_once("<-").map(|s| s.1).unwrap_or("");
            let ks: Vec<i64> = kre.captures_iter(src).map(|c| c[1].parse().unwrap()).collect();
            if !ks.is_empty() && ks.iter().all(|&k| nn <= k && k < nn + 64) && tbw.find_iter(x).count() == ks.len() && !tbw.is_match(&dst) {
                loads.push(q);
                first = Some(q);
                continue;
            }
            if tbw.is_match(x) {
                break;
            }
        }
        let Some(first) = first else { n += 1; continue };
        for &q in &loads {
            out[q] = kre.replace_all(&out[q], |c: &regex::Captures| format!("[{}:1004+{}]", tn, c[1].parse::<i64>().unwrap() - nn)).to_string();
        }
        let mv = out.remove(n);
        out.insert(first, mv);
        n += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------- body rewrites

/// nest_calls(body)
pub fn nest_calls(body: &str) -> String {
    let mut lines: Vec<Option<String>> = body.split('\n').map(|s| Some(s.to_string())).collect();
    let load = re!(r"^\s*(t\d+) = (\(int\)\(\*\(int\*\)\(\(char\*\)\((?:t\d+|\(int\)\(self\))\)(?: \+ \d+)?\)\));$");
    for n in 0..lines.len() {
        let Some(l) = lines[n].clone() else { continue };
        let Some(m) = re!(r"^(\s*)(t\d+) = \((?:unsigned )?int\)(.*);/\*nested\*/$").captures(&l) else {
            lines[n] = Some(l.replace("/*nested*/", ""));
            continue;
        };
        let t = m[2].to_string();
        let mut e = m[3].to_string();
        let uses_of = |lines: &[Option<String>], v: &str| -> Vec<usize> {
            let w = rx(&format!(r"\b{}\b", v));
            let d = rx(&format!(r"^\s*(?:int|unsigned int) {};$", v));
            lines.iter().enumerate().filter(|(_, l2)| l2.as_ref().is_some_and(|l2| w.is_match(l2) && !d.is_match(l2))).map(|(q, _)| q).collect()
        };
        let mut nx = n + 1;
        let mut pure_: Vec<(usize, String, String)> = vec![];
        while nx < lines.len() {
            let Some(ln) = &lines[nx] else { break };
            let Some(mp) = load.captures(ln) else { break };
            pure_.push((nx, mp[1].to_string(), mp[2].to_string()));
            nx += 1;
        }
        let cnt = |s: &str, v: &str| count(&format!(r"\b{}\b", v), s);
        let ok = nx < lines.len() && uses_of(&lines, &t) == vec![n, nx] && lines[nx].as_ref().is_some_and(|x| cnt(x, &t) == 1)
            && lines[nx].as_ref().is_some_and(|x| has(&format!(r"\((?:unsigned )?int\)\({}\)", t), x))
            && pure_.iter().all(|(q, v, _)| uses_of(&lines, v) == vec![*q, nx] && cnt(lines[nx].as_ref().unwrap(), v) == 1);
        if ok && n > 0 && lines[n - 1].is_some() {
            if let Some(mp) = load.captures(lines[n - 1].as_ref().unwrap()) {
                if uses_of(&lines, &mp[1]) == vec![n - 1, n] && cnt(&e, &mp[1]) == 1 {
                    e = subl(&format!(r"\b{}\b", &mp[1]), &mp[2], &e);
                    lines[n - 1] = None;
                }
            }
        }
        if ok {
            for (q, v, pe) in &pure_ {
                lines[nx] = Some(subl(&format!(r"\b{}\b", v), pe, lines[nx].as_ref().unwrap()));
                lines[*q] = None;
            }
            lines[nx] = Some(subl(&format!(r"\b{}\b", t), &format!("(int){}", e), lines[nx].as_ref().unwrap()));
            lines[n] = None;
        } else {
            lines[n] = Some(l.replace("/*nested*/", ""));
        }
    }
    lines.into_iter().flatten().collect::<Vec<_>>().join("\n")
}

/// param_args(body)
pub fn param_args(body: &str) -> String {
    if !has(r"&v_l\w", body) {
        return body.to_string();
    }
    let mut body = body.to_string();
    let ms: Vec<(String, String, String)> = re!(r"(?m)^    (t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$").captures_iter(&body.clone())
        .map(|c| (c[0].to_string(), c[1].to_string(), c[2].to_string())).collect();
    for (m0, t, a) in ms {
        if has(&format!(r"(?m)^\s*{a} = |&{a}\b|\b{a}\b\s*(\+\+|--|[-+*/&|^]?=[^=])", a = a), &body)
            || count(&format!(r"(?m)^\s*{} = ", t), &body) != 1 || !has(&format!(r"(?m)^    int {};$", t), &body) {
            continue;
        }
        let tw = rx(&format!(r"\b{}\b", t));
        let td = rx(&format!(r"^\s*(int )?{}( = |;)", t));
        let uses: Vec<&str> = body.split('\n').filter(|l| tw.is_match(l) && !td.is_match(l)).collect();
        let ca = rx(&format!(r"[(,] ?\((?:unsigned )?int\)\({}\)", t));
        let cm = rx(&format!(r"\(\((?:C_[0-9a-f]{{8}}|il2c_vc\d+)\*\)\({}\)\)", t));
        if uses.is_empty() || !uses.iter().all(|l| has(r"(FUN_[0-9a-f]{8}|->s\d+)\(", l) && tw.find_iter(l).count() == ca.find_iter(l).count() && !cm.is_match(l)) {
            continue;
        }
        body = body.replacen(&format!("{}\n", m0), "", 1);
        body = tw.replace_all(&body, regex::NoExpand(&a)).to_string();
        body = sub(&format!(r"(?m)^    int {};\n", a), "", &body);
    }
    body
}

/// pure(rhs): no call in the expression
pub fn pure(rhs: &str) -> bool {
    if rhs.contains("__cdecl") || rhs.contains("__stdcall") || rhs.contains("__thiscall") || rhs.contains("->*") {
        return false;
    }
    let mut r = rhs.to_string();
    for c in ["(int)", "(char*)", "(unsigned short)", "(unsigned char)", "(unsigned int)", "(float)", "(double)", "(short)", "(int*)",
              "(float*)", "(double*)", "(unsigned short*)", "(unsigned char*)", "(short*)", "(char)", "(bool)", "(void*)", "(signed char)",
              "(__int64)", "(unsigned __int64)"] {
        r = r.replace(c, "");
    }
    !re!(r"[A-Za-z_]\w*\(|->").is_match(&r) && !re!(r"\)\s*\(").is_match(&r)
}

/// drop_unused_decls(body)
pub fn drop_unused_decls(body: &str) -> String {
    let mut occ: HashMap<&str, i64> = HashMap::new();
    for m in re!(r"\b(?:t|v_l)\d+\b").find_iter(body) {
        *occ.entry(m.as_str()).or_insert(0) += 1;
    }
    let drop: Vec<String> = re!(r"(?m)^    ([\w ]+?\*? ((?:t|v_l)\d+)(?:\[\d+\])?;\n)").captures_iter(body)
        .filter(|c| !re!(r"^return\b").is_match(&c[1]) && occ.get(&c[2]).copied().unwrap_or(0) == 1)
        .map(|c| c[0].to_string()).collect();
    let mut body = body.to_string();
    for d in drop {
        body = body.replacen(&d, "", 1);
    }
    body
}

fn callee_saved_pushes(lf: &Lifter) -> i64 {
    let pro: Vec<usize> = lf.pro.iter().copied().collect();
    let sub = pro.iter().copied().find(|&x| lf.ins[x].mnemonic == "sub");
    pro.iter().filter(|&&x| lf.ins[x].mnemonic == "push" && lift2il::CALLEE_SAVED.contains(&lf.ins[x].op_str.as_str()) && sub.is_none_or(|s| x < s)).count() as i64
}

/// escaped_objects(body, lf)
pub fn escaped_objects(body: &str, lf: &mut Lifter) -> String {
    let decl: BTreeSet<i64> = re!(r"(?m)^    int v_l(\d+);$").captures_iter(body).map(|c| c[1].parse().unwrap()).collect();
    let mut esc: Vec<i64> = re!(r"&v_l(\d+)\b").captures_iter(body).map(|c| c[1].parse::<i64>().unwrap()).filter(|n| decl.contains(n))
        .collect::<BTreeSet<_>>().into_iter().collect();
    esc.reverse();
    for (q, &nn) in esc.iter().enumerate() {
        let stop = if q + 1 < esc.len() { esc[q + 1] } else { 0 };
        let members: Vec<i64> = decl.iter().copied().filter(|&m| stop < m && m < nn).collect();
        if members.is_empty() || (4..=nn).any(|n| lf.aggregates.contains(&(-nn, n))) {
            continue;
        }
        let mut lo = *members.iter().min().unwrap();
        if stop == 0 {
            let pushes = callee_saved_pushes(lf);
            if lo > 4 + 4 * pushes {
                lo = 4 + 4 * pushes;
            }
        }
        if (lo..nn).step_by(4).any(|m2| nn > m2 && m2 > lo && !decl.contains(&m2)) {
            continue;
        }
        lf.aggregates.insert((-nn, nn - lo + 4));
    }
    body.to_string()
}

/// fold_aggregates(body, lf)
pub fn fold_aggregates(body: &str, lf: &Lifter) -> String {
    let mut body = body.to_string();
    let bad = |c: char| wordc(c) || c == '&';
    for &(off, n) in &lf.aggregates {
        let nn = -off;
        if n % 4 != 0 || n > nn {
            continue;
        }
        let base = format!("v_l{}", nn);
        let decl: HashMap<String, String> = re!(r"(?m)^    ([\w ]+?\*?) (v_l\d+);$").captures_iter(&body).map(|c| (c[2].to_string(), c[1].to_string())).collect();
        if !decl.contains_key(&base) {
            continue;
        }
        let inner: Vec<i64> = (0..).map(|k| nn - 4 * k).take_while(|&m| m > nn - n).filter(|m| decl.contains_key(&format!("v_l{}", m))).collect();
        let inner_names: Vec<String> = inner.iter().map(|m| format!("v_l{}", m)).collect();
        let mut out = vec![];
        for l in body.split('\n') {
            if let Some(m) = re!(r"^    [\w ]+?\*? (v_l\d+);$").captures(l) {
                if inner_names.contains(&m[1].to_string()) {
                    if m[1] == base {
                        out.push(format!("    int {}[{}];", base, n / 4));
                    }
                    continue;
                }
            }
            let mut l = l.to_string();
            for &m in &inner {
                let v = format!("v_l{}", m);
                let k = (nn - m) / 4;
                let ty = &decl[&v];
                let el = format!("{}[{}]", base, k);
                l = rx(&format!(r"\*\(([\w ]+\*?)\*\)&\({}\)", v)).replace_all(&l, |c: &regex::Captures| format!("*({}*)&{}", &c[1], el)).to_string();
                if m != nn {
                    l = subl(&format!(r"&{}\b", v), &format!("&{}", el), &l);
                }
                l = sub_guarded(&l, &v, &format!("(*({}*)&{})", ty, el), &bad, true);
            }
            out.push(l);
        }
        body = out.join("\n");
    }
    body
}

/// size_addressed_locals(body, lf)
pub fn size_addressed_locals(body: &str, lf: &Lifter) -> String {
    let offs: Vec<i64> = lf.frame_offsets().into_iter().collect();
    let top = -4 * callee_saved_pushes(lf);
    let mut out = body.to_string();
    for c in re!(r"(?m)^    int (v_l(\d+));$").captures_iter(body) {
        let name = &c[1];
        let n: i64 = c[2].parse().unwrap();
        let uses: Vec<String> = rx(&format!(r"(&?)\b{}\b", name)).captures_iter(&out).map(|u| u[1].to_string()).collect();
        if uses.len() < 2 || uses[1..].iter().any(|u| u != "&") {
            continue;
        }
        let mut above: Vec<i64> = offs.iter().copied().filter(|&o| o > -n).collect();
        above.push(top);
        let size = above.iter().min().unwrap() + n;
        if size > 4 && size % 4 == 0 {
            out = out.replacen(&format!("    int {};", name), &format!("    int {}[{}];", name, size / 4), 1);
        }
    }
    out
}

/// drop_dead(text)
pub fn drop_dead(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(String::from).collect();
    let mut alive = vec![true; lines.len()];
    let tok = re!(r"\bt\d+\b");
    let def = re!(r"^\s+(t\d+) = ([^;]*);$");
    let calldef = re!(r"^(\s+)(t\d+) = \([\w ]+\*?\)(.*\(.*\));$");
    let dcl = re!(r"^\s+[\w ]+\*? (t\d+);$");
    let mut toks: Vec<Vec<String>> = lines.iter().map(|l| tok.find_iter(l).map(|m| m.as_str().to_string()).collect()).collect();
    let mut occ: HashMap<String, i64> = HashMap::new();
    let mut defs: HashMap<String, i64> = HashMap::new();
    let mut decl: HashMap<String, Vec<usize>> = HashMap::new();
    for (k, l) in lines.iter().enumerate() {
        for t in &toks[k] {
            *occ.entry(t.clone()).or_insert(0) += 1;
        }
        if let Some(m) = re!(r"^\s+(t\d+) = ").captures(l) {
            *defs.entry(m[1].to_string()).or_insert(0) += 1;
        }
        if let Some(m) = dcl.captures(l) {
            decl.entry(m[1].to_string()).or_default().push(k);
        }
    }
    let g = |m: &HashMap<String, i64>, t: &str| m.get(t).copied().unwrap_or(0);
    loop {
        let mut changed = false;
        for k in 0..lines.len() {
            if !alive[k] {
                continue;
            }
            let Some(m) = def.captures(&lines[k]) else { continue };
            let t = m[1].to_string();
            let dead = g(&occ, &t) == g(&defs, &t) + decl.get(&t).map_or(0, |v| v.iter().filter(|&&q| alive[q]).count() as i64);
            if !pure(&m[2]) || !dead {
                continue;
            }
            alive[k] = false;
            for x in &toks[k] {
                *occ.entry(x.clone()).or_insert(0) -= 1;
            }
            *defs.entry(t.clone()).or_insert(0) -= 1;
            if g(&defs, &t) == 0 {
                for &q in decl.get(&t).map(|v| v.as_slice()).unwrap_or(&[]) {
                    if alive[q] {
                        alive[q] = false;
                        *occ.entry(t.clone()).or_insert(0) -= 1;
                    }
                }
            }
            changed = true;
        }
        if changed {
            continue;
        }
        for k in 0..lines.len() {
            if !alive[k] {
                continue;
            }
            let Some(m) = calldef.captures(&lines[k]) else { continue };
            let t = m[2].to_string();
            let dead = g(&occ, &t) == g(&defs, &t) + decl.get(&t).map_or(0, |v| v.iter().filter(|&&q| alive[q]).count() as i64);
            if !pure(&m[3]) && dead {
                let nl = format!("{}{};", &m[1], &m[3]);
                lines[k] = nl;
                *occ.entry(t.clone()).or_insert(0) -= 1;
                *defs.entry(t).or_insert(0) -= 1;
                toks[k] = tok.find_iter(&lines[k]).map(|m| m.as_str().to_string()).collect();
                changed = true;
            }
        }
        if !changed {
            return lines.iter().enumerate().filter(|(k, _)| alive[*k]).map(|(_, l)| l.as_str()).collect::<Vec<_>>().join("\n");
        }
    }
}

/// ret_void_self(text, va)
pub fn ret_void_self(text: &str, va: i64) -> bool {
    has(&format!(r#"(?m)^(?:extern "C" )?void \w+ FUN_{:08x}\("#, va), text) && has(&format!(r"= \(int\)FUN_{:08x}\(", va), text)
}

/// inline_x87(body)
pub fn inline_x87(body: &str) -> String {
    let mut lines: Vec<String> = body.split('\n').map(String::from).collect();
    let mut xs: Vec<String> = re!(r"(?m)^    (?:float|double) (t\d{1,3});$").captures_iter(body).map(|c| c[1].to_string()).collect::<BTreeSet<_>>().into_iter().collect();
    xs.sort_by_key(|t| t[1..].parse::<i64>().unwrap());
    let mut idx: Option<HashMap<String, Vec<usize>>> = None;
    for x in xs {
        if idx.is_none() {
            let mut d: HashMap<String, Vec<usize>> = HashMap::new();
            for (n, l) in lines.iter().enumerate() {
                let set: BTreeSet<&str> = re!(r"\bt\d+\b").find_iter(l).map(|m| m.as_str()).collect();
                for t in set {
                    d.entry(t.to_string()).or_default().push(n);
                }
            }
            idx = Some(d);
        }
        let occ = idx.as_ref().unwrap().get(&x).cloned().unwrap_or_default();
        if occ.len() != 3 && occ.len() != 4 {
            continue;
        }
        let (a, us) = (occ[1], occ[2..].to_vec());
        let Some(m) = rx(&format!(r"^(\s*){} = \((?:float|double)\)(\(.*\));$", x)).captures(&lines[a]) else { continue };
        let g2 = m[2].to_string();
        if re!(r"\b(FUN_|__lift|memcpy|memset|strlen)\w*\(|->").is_match(&g2) {
            continue;
        }
        let mid: Vec<String> = lines[a + 1..*us.last().unwrap()].to_vec();
        if us.len() == 1 {
            if mid.iter().any(|l| !re!(r"^\s*t\d+ = \(\w+\)\([^;]*\);$").is_match(l) || re!(r"FUN_|->|__lift|\bg_\w+\)\(").is_match(l)) {
                continue;
            }
        } else if mid.iter().any(|l| re!(r"FUN_|->|__lift|\bg_\w+\)\(|memcpy|memset|strlen|^\s*L\w+:|\b(while|do|for|goto)\b").is_match(l)) {
            continue;
        }
        let names: BTreeSet<String> = re!(r"\b(t\d+|a\d+|v_l\d+|self)\b").captures_iter(&g2).map(|c| c[1].to_string()).collect();
        if !names.is_empty() {
            let p = rx(&format!(r"^\s*({}) = ", names.iter().cloned().collect::<Vec<_>>().join("|")));
            if mid.iter().any(|l| p.is_match(l)) {
                continue;
            }
        }
        let xw = rx(&format!(r"\b{}\b", x));
        let xd = rx(&format!(r"^\s*{} = ", x));
        if us.iter().any(|&u| xw.find_iter(&lines[u]).count() != 1 || xd.is_match(&lines[u])) {
            continue;
        }
        for &u in &us {
            lines[u] = xw.replace_all(&lines[u], regex::NoExpand(&g2)).to_string();
        }
        lines.remove(a);
        let (f, d) = (format!("float {};", x), format!("double {};", x));
        lines.retain(|l| py_strip(l) != f && py_strip(l) != d);
        idx = None;
    }
    lines.join("\n")
}

/// bool_flags(body)
pub fn bool_flags(body: &str) -> String {
    let mut body = body.to_string();
    let xs: BTreeSet<String> = re!(r"\breturn \(bool\)\((t\d+|v_l\d+)\);").captures_iter(&body).map(|c| c[1].to_string()).collect();
    for x in xs {
        let uses: Vec<String> = rx(&format!(r"[^\n]*\b{}\b[^\n]*", x)).find_iter(&body).map(|m| m.as_str().to_string()).collect();
        let dec = format!("    unsigned char {};", x);
        let sets = rx(&format!(r"^\s*{} = \(unsigned char\)\(\(int\)([01])\);$", x));
        let ret = format!("return (bool)({});", x);
        if uses.iter().all(|u| *u == dec || sets.is_match(u) || py_strip(u) == ret) && uses.contains(&dec) {
            body = body.replace(&dec, &format!("    bool {};", x));
            body = rx(&format!(r"\b{} = \(unsigned char\)\(\(int\)([01])\);", x)).replace_all(&body, |c: &regex::Captures| format!("{} = {};", x, if &c[1] == "1" { "true" } else { "false" })).to_string();
        }
    }
    body
}

/// od_bool_returns(body, ret)
pub fn od_bool_returns(body: &str, ret: &str) -> String {
    let mut body = body.to_string();
    if ret == "bool" {
        body = sub(r"(?m)^(\s*)return \(bool\)\(unsigned char\)\*\(unsigned char\*\)(.+);$", "${1}return *(bool*)${2};", &body);
        body = sub(r"(?m)^(\s*)return \(bool\)\(unsigned char\)([A-Za-z_][\w.]*);$", "${1}return *(bool*)&${2};", &body);
    } else if ret == "int" {
        body = sub(r"(?m)^(\s*)return \(int\)\(unsigned char\)\((.+) == 0\);$", "${1}return !(${2});", &body);
    }
    body
}

/// bool_vars(text)
pub fn bool_vars(text: &str) -> String {
    let Some(sig) = re!(r#"(?m)^extern "C" bool \w+ (FUN_[0-9a-f]{8})\("#).find(text) else { return text.to_string() };
    let (mut head, body) = (text[..sig.start()].to_string(), &text[sig.start()..]);
    let mut grp: BTreeSet<String> = re!(r"\breturn \(bool\)\((t\d+)\);").captures_iter(body).map(|c| c[1].to_string()).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for x in grp.clone() {
            for c in rx(&format!(r"(?m)^\s*{} = \(unsigned char\)\((t\d+)\);$", x)).captures_iter(body) {
                if grp.insert(c[1].to_string()) {
                    changed = true;
                }
            }
        }
    }
    grp.retain(|x| has(&format!(r"(?m)^    unsigned char {};$", x), body));
    if grp.is_empty() {
        return text.to_string();
    }
    let mut edits: Vec<(usize, Option<String>)> = vec![];
    let mut calls: Vec<(String, Option<String>)> = vec![];
    let mut lines: Vec<String> = body.split('\n').map(String::from).collect();
    let bool_cmp = re!(r"^\(unsigned char\)(\((?:\([^;]*\)) (?:==|!=|<|>|<=|>=) (?:\([^;]*\))\))$");
    for n in 0..lines.len() {
        let l = lines[n].clone();
        let Some(m) = re!(r"^(\s*)(t\d+) = (.*);$").captures(&l) else { continue };
        if !grp.contains(&m[2]) {
            continue;
        }
        let (ind, x, e) = (&m[1], &m[2], &m[3]);
        let mk = re!(r"^\(unsigned char\)\(\(int\)([01])\)$").captures(e);
        let mc = re!(r"^\(unsigned char\)\((t\d+)\)$").captures(e);
        let mb = bool_cmp.captures(e);
        let ml = re!(r"^\(unsigned char\)\(\*\(unsigned char\*\)(.*)\)$").captures(e);
        let mr = re!(r"^\(unsigned char\)\(\(unsigned char\)\((t\d+)\)\)$").captures(e);
        let ma = re!(r"^\(unsigned char\)\(\(unsigned char\)\((a\d+)\)\)$").captures(e);
        if let Some(ma) = ma {
            let a = &ma[1];
            if count(&format!(r"\b{}\b", a), body) != 2 || !has(&format!(r"\bint {}\b", a), &lines[0]) {
                return text.to_string();
            }
            lines[0] = subl(&format!(r"\bint {}\b", a), &format!("bool {}", a), &lines[0]);
            edits.push((n, Some(format!("{}{} = {};", ind, x, a))));
        } else if let Some(mk) = mk {
            edits.push((n, Some(format!("{}{} = {};", ind, x, if &mk[1] == "1" { "true" } else { "false" }))));
        } else if let Some(mc) = mc.filter(|c| grp.contains(&c[1])) {
            edits.push((n, Some(format!("{}{} = {};", ind, x, &mc[1]))));
        } else if let Some(mb) = mb {
            edits.push((n, Some(format!("{}{} = {};", ind, x, &mb[1]))));
        } else if let Some(ml) = ml {
            edits.push((n, Some(format!("{}{} = *(bool*){};", ind, x, &ml[1]))));
        } else if let (Some(mr), true) = (mr, n > 0) {
            let c = mr[1].to_string();
            let cdef = rx(&format!(r"^\s*{} = ", c));
            let cx = rx(&format!(r"\b({}|{})\b", c, x));
            let mut q0 = n - 1;
            while q0 + 4 > n && q0 > 0 && !cdef.is_match(&lines[q0]) && re!(r"^\s+[^\s{}]+.*;$").is_match(&lines[q0])
                && !cx.is_match(&lines[q0]) && !re!(r"\b(return|goto)\b|:;$").is_match(&lines[q0]) {
                q0 -= 1;
            }
            let mcall = rx(&format!(r"^(\s*){} = \(int\)(.*\b(FUN_[0-9a-f]{{8}}|s\d+)\(.*\));$", c)).captures(&lines[q0]).map(|m| (m[1].to_string(), m[2].to_string(), m[3].to_string()));
            let cw = rx(&format!(r"\b{}\b", c));
            let cd = rx(&format!(r"^\s*int {};$", c));
            let reads: Vec<usize> = lines.iter().enumerate().filter(|(_, l2)| cw.is_match(l2) && !cdef.is_match(l2) && !cd.is_match(l2)).map(|(q, _)| q).collect();
            let Some((mi, m2, m3)) = mcall else { return text.to_string() };
            if reads != vec![n] || mi != ind {
                return text.to_string();
            }
            let cls = re!(r"^\(\((il2c_vc\d+|C_[0-9a-f]{8})\*\)").captures(&m2).map(|c| c[1].to_string());
            calls.push((m3, cls));
            edits.push((q0, Some(format!("{}{} = {};", ind, x, m2))));
            edits.push((n, None));
        } else {
            return text.to_string();
        }
    }
    for (f, cls) in &calls {
        let uses = if cls.as_ref().is_none_or(|c| c.starts_with("C_")) { count(&format!(r"(?m)^\s*\w+ = .*\b{}\(", f), body) } else { 1 };
        if uses != calls.iter().filter(|(g, _)| g == f).count() {
            return text.to_string();
        }
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0));
    for (n, l) in edits {
        match l {
            None => { lines.remove(n); }
            Some(l) => lines[n] = l,
        }
    }
    let mut body = lines.join("\n");
    for x in &grp {
        body = sub(&format!(r"(?m)^    unsigned char {};$", x), &format!("    bool {};", x), &body);
        body = body.replace(&format!("return (bool)({});", x), &format!("return {};", x));
    }
    let set: BTreeSet<(String, Option<String>)> = calls.into_iter().collect();
    for (f, cls) in set {
        match cls {
            Some(c) if c.starts_with("il2c_vc") => head = sub(&format!(r"(struct {} \{{(?:\n    virtual \w+ s\d+\(\);)*\n    virtual )int ({}\()", c, f), "${1}bool ${2}", &head),
            Some(c) => head = sub(&format!(r"(struct {} \{{ )int ({}\()", c, f), "${1}bool ${2}", &head),
            None => head = sub(&format!(r#"(extern "C" )int( __\w+ {}\()"#, f), "${1}bool${2}", &head),
        }
    }
    head + &body
}

fn intrin(f: &str) -> &'static str {
    match f {
        "_InterlockedExchangeAdd" => "extern \"C\" long __cdecl _InterlockedExchangeAdd(long volatile*, long);\n#pragma intrinsic(_InterlockedExchangeAdd)",
        "_InterlockedExchange" => "extern \"C\" long __cdecl _InterlockedExchange(long volatile*, long);\n#pragma intrinsic(_InterlockedExchange)",
        "__rdtsc" => "extern \"C\" unsigned __int64 __rdtsc(void);\n#pragma intrinsic(__rdtsc)",
        "_InterlockedIncrement" => "extern \"C\" long __cdecl _InterlockedIncrement(long volatile*);\n#pragma intrinsic(_InterlockedIncrement)",
        _ => "extern \"C\" long __cdecl _InterlockedDecrement(long volatile*);\n#pragma intrinsic(_InterlockedDecrement)",
    }
}

/// sse_helpers_text()
pub fn sse_helpers_text() -> String {
    let p = env("L2C_SSE_HELPERS").filter(|s| !s.is_empty()).unwrap_or_else(|| {
        let root = c2core::repo_root().unwrap_or_default();
        let root = std::path::absolute(&root).unwrap_or(root);
        root.parent().unwrap_or(&root).join("spore-decomp").join("match").join("include").join("sse_helpers.h").display().to_string()
    });
    if !std::path::Path::new(&p).is_file() {
        unsup("an SSE helper (sse_helpers.h not found: L2C_SSE_HELPERS)");
    }
    crate::read_text(&p).unwrap_or_default()
}

/// heads(em, lang_c, cxx)
pub fn heads(em: &Emitter, lang_c: bool, cxx: bool) -> Vec<String> {
    let x = &em.lx;
    let mut head: Vec<String> = vec![];
    if x.needs_string {
        head.push("#include <string.h>".into());
    }
    if x.needs_math {
        head.push("#include <math.h>".into());
    }
    if !em.prelude.is_empty() {
        head.push(em.prelude.concat());
    }
    head.extend(x.intrin.iter().map(|f| intrin(f).to_string()));
    if x.sse_helpers {
        head.push(sse_helpers_text());
    }
    head.extend(x.tls.iter().map(|o| format!("extern __declspec(thread) int tls_{:x};", o)));
    head.extend(x.gl.iter().map(|g| format!("extern \"C\" unsigned char g_{:08x}[];", g)));
    let ext = if lang_c || cxx { "" } else { "extern \"C\" " };
    for (&cva, c) in &x.calls {
        if Some(cva) == x.self_va && c.this_sigs.is_empty() {
            continue;
        }
        let r = c.fret.clone().unwrap_or_else(|| if c.ret { "int".into() } else { "void".into() });
        if !c.this_sigs.is_empty() {
            let nr = if c.noreturn { "__declspec(noreturn) " } else { "" };
            let mem = c.this_sigs.iter().map(|sig| format!("{}{} FUN_{:08x}({});", nr, r, cva, sig.join(", "))).collect::<Vec<_>>().join(" ");
            head.push(format!("struct C_{:08x} {{ {} }};", cva, mem));
        }
        if (!c.sigs.is_empty() || c.this_sigs.is_empty()) && Some(cva) != x.self_va {
            let mut sigs: Vec<Vec<String>> = c.sigs.iter().cloned().collect();
            if sigs.len() > 1 && sigs.iter().flatten().any(|t| t != "unsigned int") {
                if !x.partial {
                    unsup(format!("callee FUN_{:08x} called with different float signatures", cva));
                }
                sigs = vec![vec![]];
            }
            let (cc, plist) = if c.std {
                if sigs.len() != 1 {
                    unsup(format!("__stdcall callee FUN_{:08x} with two signatures", cva));
                }
                ("__stdcall", sigs[0].join(", "))
            } else if sigs.len() == 1 && sigs[0].iter().any(|t| t != "unsigned int") {
                ("__cdecl", sigs[0].join(", "))
            } else {
                ("__cdecl", if !lang_c { "...".to_string() } else { String::new() })
            };
            head.push(format!("{}{}{} {} FUN_{:08x}({});", ext, if c.noreturn { "__declspec(noreturn) " } else { "" }, r, cc, cva, plist));
        }
    }
    head.into_iter().map(|h| if lang_c { h.replace("extern \"C\" unsigned char", "extern unsigned char") } else { h }).collect()
}

/// Python repr(x) of a finite float as (mantissa digits text, exponent) normalised as _float_lit does.
fn py_float_lit(v: f64) -> String {
    let e = format!("{:e}", v);
    let (m, x) = e.split_once('e').unwrap();
    let x: i32 = x.parse().unwrap();
    let neg = m.starts_with('-');
    let digits: String = m.trim_start_matches('-').replace('.', "");
    let sign = if neg { "-" } else { "" };
    if !(-4..16).contains(&x) {
        let mant = if digits.len() > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { format!("{}.0", digits) };
        return format!("{}{}e{}", sign, mant, x);
    }
    let t = if x < 0 {
        format!("0.{}{}", "0".repeat((-x - 1) as usize), digits)
    } else if (x as usize) + 1 >= digits.len() {
        format!("{}{}.0", digits, "0".repeat(x as usize + 1 - digits.len()))
    } else {
        format!("{}.{}", &digits[..x as usize + 1], &digits[x as usize + 1..])
    };
    format!("{}{}", sign, t)
}

/// _float_lit(v, single)
pub fn float_lit(v: f64, single: bool) -> Option<String> {
    if !v.is_finite() {
        return None;
    }
    let mut t = 0.0;
    for n in 1..18 {
        t = format!("{:.*e}", n - 1, v).parse::<f64>().unwrap();
        if (if single { t as f32 as f64 } else { t }) == v {
            break;
        }
    }
    Some(py_float_lit(t) + if single { "f" } else { "" })
}

/// rdata_floats(text, img)
pub fn rdata_floats(text: &str, img: &Image) -> String {
    let ro = |va: i64| -> bool {
        for &(a, sz, ch) in &img.sections {
            if a <= va && va < a + sz {
                return ch & 0xA000_0020 == 0;
            }
        }
        false
    };
    let subf = |m: &regex::Captures| -> String {
        let va = i64::from_str_radix(&m[2], 16).unwrap();
        let n = if &m[1] == "float" { 4 } else { 8 };
        if !ro(va) {
            return m[0].to_string();
        }
        let Some(o) = img.off(va) else { return m[0].to_string() };
        let raw = &img.data[o.min(img.data.len())..(o + n).min(img.data.len())];
        if raw.len() != n {
            return m[0].to_string();
        }
        let v = if n == 4 { f32::from_le_bytes(raw.try_into().unwrap()) as f64 } else { f64::from_le_bytes(raw.try_into().unwrap()) };
        match float_lit(v, n == 4) {
            Some(l) => format!("({})", l),
            None => m[0].to_string(),
        }
    };
    let mut text = re!(r"\(\*\((float|double)\*\)g_([0-9a-f]{8})\)").replace_all(text, subf).to_string();
    // (?<![(\w])\*\((float|double)\*\)g_([0-9a-f]{8})\b
    let p = re!(r"\*\((float|double)\*\)g_([0-9a-f]{8})\b");
    let mut out = String::new();
    let mut last = 0;
    for c in p.captures_iter(&text) {
        let m0 = c.get(0).unwrap();
        if text[..m0.start()].chars().next_back().is_some_and(|ch| ch == '(' || wordc(ch)) {
            continue;
        }
        out.push_str(&text[last..m0.start()]);
        out.push_str(&subf(&c));
        last = m0.end();
    }
    out.push_str(&text[last..]);
    text = out;
    let gs: BTreeSet<String> = re!(r#"(?m)^extern "C" unsigned char (g_[0-9a-f]{8})\[\];$"#).captures_iter(&text).map(|c| c[1].to_string()).collect();
    for g in gs {
        if count(&format!(r"\b{}\b", g), &text) == 1 {
            text = sub(&format!(r#"(?m)^extern "C" unsigned char {}\[\];\n"#, g), "", &text);
        }
    }
    text.trim_start_matches('\n').to_string()
}

// ------------------------------------------------------------------------------------------ invert's call sites

/// invert/x87names.members_13(body)
pub fn members_13(body: &str) -> String {
    let mut body = body.to_string();
    let decls: Vec<String> = re!(r"(?m)^    float (v_l\d+);$").captures_iter(&body.clone()).map(|c| c[1].to_string()).collect();
    for v in decls {
        body = body.replacen(&format!("    float {};\n", v), &format!("    struct {{ float f; }} {};\n", v), 1);
        // (?<![\w.])v\b(?!\s*;\n)
        let p = rx(&format!(r"{}\b", v));
        let mut out = String::new();
        let mut last = 0;
        for m in p.find_iter(&body) {
            if body[..m.start()].chars().next_back().is_some_and(|c| wordc(c) || c == '.') || re!(r"^\s*;\n").is_match(&body[m.end()..]) {
                continue;
            }
            out.push_str(&body[last..m.start()]);
            out.push_str(&format!("{}.f", v));
            last = m.end();
        }
        out.push_str(&body[last..]);
        body = out.replace(&format!("struct {{ float f; }} {}.f;", v), &format!("struct {{ float f; }} {};", v));
    }
    body
}

mod odframe {
    use super::*;
    const M32: u64 = 0xffff_ffff;
    const MASK: i64 = 15;

    pub fn idhash(name: &str) -> i64 {
        let b = name.as_bytes();
        let (mut h, mut i) = (0xb170a1bfu64, 0usize);
        while b.len() - i >= 4 {
            let x = ((u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as u64 + h) * 0x401) & M32;
            h = x ^ (x >> 6);
            i += 4;
        }
        while i < b.len() {
            let c: i64 = if b[i] > 127 { b[i] as i64 - 256 } else { b[i] as i64 };
            let x = (((c + h as i64) as u64).wrapping_mul(0x401)) & M32;
            h = x ^ (x >> 6);
            i += 1;
        }
        h = (h * 0x19660d + 0x3c6ef35f) & M32;
        ((h ^ (h >> 16)) & 0xffff) as i64
    }
    pub fn bucket(name: &str) -> i64 {
        idhash(name) & MASK
    }
    fn scope_order(decls: &[String]) -> Vec<String> {
        let mut v: Vec<(i64, i64, String)> = decls.iter().enumerate().map(|(i, n)| (bucket(n), -(i as i64), n.clone())).collect();
        v.sort();
        v.into_iter().map(|x| x.2).collect()
    }
    fn align_of(size: i64, ty: &str) -> i64 {
        if size == 1 {
            return 1;
        }
        if size >= 64 || re!(r"\b(double|__int64)\b").is_match(ty) {
            return 8;
        }
        4
    }
    fn place(cur: i64, size: i64, ty: &str) -> i64 {
        let a = align_of(size, ty);
        let size = (size + a - 1).div_euclid(a) * a;
        -((-(cur - size) + a - 1).div_euclid(a) * a)
    }
    type Fill = (String, i64, String, String);
    fn fill(mut cur: i64, top: i64, mut k: i64, prefix: &str) -> (Vec<Fill>, i64) {
        let mut out = vec![];
        let ch = |k: i64| (format!("{}{}", prefix, k), 1, "char".to_string(), format!("char {}{};", prefix, k));
        while cur > top && cur.rem_euclid(4) != 0 {
            out.push(ch(k));
            cur -= 1;
            k += 1;
        }
        while cur - top >= 4 {
            let n = ((cur - top) / 4).min(15);
            out.push((format!("{}{}", prefix, k), 4 * n, "int".into(),
                      if n > 1 { format!("int {}{}[{}];", prefix, k, n) } else { format!("int {}{};", prefix, k) }));
            cur -= 4 * n;
            k += 1;
        }
        while cur > top {
            out.push(ch(k));
            cur -= 1;
            k += 1;
        }
        (out, k)
    }
    fn suffixes() -> Vec<String> {
        let mut v = vec![String::new()];
        v.extend("abcdefghijklmnopqrstuvwxyz".chars().map(|c| format!("_{}", c)));
        v.extend((2..200).map(|i| format!("_{}", i)));
        v
    }
    fn pick_name(base: &str, lo: i64, hi: i64, taken: &HashSet<String>) -> Option<(i64, String)> {
        let mut best: Option<(i64, String)> = None;
        for s in suffixes() {
            let n = format!("{}{}", base, s);
            if taken.contains(&n) {
                continue;
            }
            let b = bucket(&n);
            if lo <= b && b <= hi && best.as_ref().is_none_or(|x| b < x.0) {
                best = Some((b, n));
                if b == lo || s.is_empty() {
                    break;
                }
            }
        }
        best
    }
    fn keep(bs: &[i64]) -> HashSet<usize> {
        let (mut tails, mut tidx): (Vec<i64>, Vec<usize>) = (vec![], vec![]);
        let mut prev: Vec<Option<usize>> = vec![None; bs.len()];
        for (i, &b) in bs.iter().enumerate() {
            let k = tails.partition_point(|&t| t <= b);
            if k == tails.len() {
                tails.push(b);
                tidx.push(i);
            } else {
                tails[k] = b;
                tidx[k] = i;
            }
            prev[i] = if k > 0 { Some(tidx[k - 1]) } else { None };
        }
        let mut out = HashSet::new();
        let mut i = tidx.last().copied();
        while let Some(x) = i {
            out.insert(x);
            i = prev[x];
        }
        out
    }
    pub fn sizes(t: &str) -> Option<i64> {
        Some(match t {
            "int" | "unsigned int" | "float" | "char*" | "int*" => 4, "unsigned char" | "char" | "bool" => 1, "unsigned short" | "short" => 2,
            "double" | "__int64" => 8, _ => return None,
        })
    }
    /// (decls, rename) of solve(); None: no layout. AssertionError raised as Python does.
    fn solve(slots: Vec<(String, i64, i64, String, String)>, bottom: Option<i64>, filler: &str) -> Option<(Vec<String>, Vec<(String, String)>)> {
        let mut slots = slots;
        slots.sort_by_key(|s| -s.1);
        let mut seq: Vec<(String, i64, String, String, Option<i64>)> = vec![];
        let (mut cur, mut k) = (0i64, 0i64);
        for (name, off, size0, ty, decl0) in &slots {
            let (mut size, mut decl) = (*size0, decl0.clone());
            let top = off + size;
            if top > cur {
                return None;
            }
            if place(cur, size, ty) != *off {
                let (f, k2) = fill(cur, top, k, filler);
                k = k2;
                seq.extend(f.into_iter().map(|(n, s, t, d)| (n, s, t, d, None)));
                cur = top;
                let m = re!(r"^(.*?)\[(\d+)\];$").captures(&decl).map(|c| c[1].to_string());
                if place(cur, size, ty) != *off && m.is_some() && size >= 64 && size % 4 == 0 && off.rem_euclid(4) == 0 && sizes(ty) == Some(4) {
                    let (f, k2) = fill(cur, off + 60, k, filler);
                    k = k2;
                    seq.extend(f.into_iter().map(|(n, s, t, d)| (n, s, t, d, None)));
                    cur = off + 60;
                    size = 60;
                    decl = format!("{}[15];", m.unwrap());
                }
                if place(cur, size, ty) != *off {
                    return None;
                }
            }
            seq.push((name.clone(), size, ty.clone(), decl, Some(*off)));
            cur = *off;
        }
        if let Some(b) = bottom.filter(|&b| b < cur) {
            let (f, _k2) = fill(cur, b, k, filler);
            seq.extend(f.into_iter().map(|(n, s, t, d)| (n, s, t, d, None)));
        }
        let mut taken: HashSet<String> = slots.iter().map(|s| s.0.clone()).chain(seq.iter().map(|s| s.0.clone())).collect();
        let kp = keep(&seq.iter().map(|x| bucket(&x.0)).collect::<Vec<_>>());
        let mut lo = 0;
        let mut names: Vec<(i64, String, String, String)> = vec![];
        let mut rename = vec![];
        for (i, (name, _size, _ty, decl, _off)) in seq.iter().enumerate() {
            let hi = kp.iter().filter(|&&j| j > i).map(|&j| bucket(&seq[j].0)).chain([MASK]).min().unwrap();
            let mut t2 = taken.clone();
            t2.remove(name);
            let Some((b, n)) = pick_name(name, lo, hi, &t2) else { raise("TypeError", "cannot unpack non-iterable NoneType object") };
            taken.insert(n.clone());
            names.push((b, n.clone(), name.clone(), decl.clone()));
            if &n != name {
                rename.push((name.clone(), n));
            }
            lo = b;
        }
        let order: Vec<String> = names.iter().map(|x| x.1.clone()).collect();
        let mut groups: std::collections::BTreeMap<i64, Vec<(String, String, String)>> = Default::default();
        for (b, n, old, decl) in &names {
            groups.entry(*b).or_default().push((n.clone(), old.clone(), decl.clone()));
        }
        let mut decls = vec![];
        for g in groups.values() {
            for (n, old, decl) in g.iter().rev() {
                decls.push(rx(&format!(r"\b{}\b", regex::escape(old))).replacen(decl, 1, regex::NoExpand(n)).to_string());
            }
        }
        let mut cur = 0;
        let mut got: HashMap<String, i64> = HashMap::new();
        for ((_b, n, _o, _d), (_n, s, t, _dd, _off)) in names.iter().zip(&seq) {
            cur = place(cur, *s, t);
            got.insert(n.clone(), cur);
        }
        let declared: Vec<String> = decls.iter().map(|d| re!(r"\b(\w+)\s*(?:\[\d+\])?\s*;\s*$").captures(d).map(|c| c[1].to_string())
            .unwrap_or_else(|| raise("AttributeError", "'NoneType' object has no attribute 'group'"))).collect();
        if scope_order(&declared) != order {
            raise("AssertionError", "");
        }
        for ((_b, n, _o, _d), (_n, _s, _t, _dd, off)) in names.iter().zip(&seq) {
            if let Some(off) = off {
                if got[n] != *off {
                    raise("AssertionError", "");
                }
            }
        }
        Some((decls, rename))
    }

    /// place_locals(body, named)
    pub fn place_locals(body: &str, named: i64) -> Option<String> {
        // first line that is not a declaration
        let first = body.split_inclusive('\n').scan(0usize, |p, l| { let s = *p; *p += l.len(); Some((s, l)) })
            .find(|(_, l)| l.starts_with("    ") && l.len() > 4 && !l[4..].starts_with('\n') && !re!(r"^[\w ]+?\*? \w+(?:\[\d+\])?;$").is_match(l[4..].trim_end_matches('\n')))
            .map(|(s, _)| s);
        let head = match first { Some(s) => &body[..s], None => body };
        for c in re!(r"(?m)^    ([\w ]+?\*? (\w+)(?:\[\d+\])?;)$").captures_iter(head) {
            if !re!(r"^return\b").is_match(&c[1]) && !re!(r"^(?:v_l|t5)\d+$").is_match(&c[2]) {
                return None;
            }
        }
        let mut slots: Vec<(String, i64, i64, String, Option<i64>, String)> = vec![];
        for c in re!(r"(?m)^    (([\w ]+?\*?) ((?:v_l|t5)(\d+))(?:\[(\d+)\])?;\n)").captures_iter(head) {
            if re!(r"^return\b").is_match(&c[1]) {
                continue;
            }
            let (ty, name) = (c[2].to_string(), c[3].to_string());
            let n: i64 = c[4].parse().unwrap();
            let sz = sizes(&ty)?;
            let depth = if name.starts_with("v_l") { n - 4 } else { n - 5000 - 4 };
            slots.push((name, -depth, sz, ty, c.get(5).map(|x| x.as_str().parse().unwrap()), c[0].to_string()));
        }
        if slots.is_empty() {
            return None;
        }
        slots.sort_by_key(|s| -s.1);
        let mut cur = 0;
        for s in slots.iter_mut() {
            let room = cur - s.1;
            if let Some(cnt) = s.4 {
                if cnt != 0 && s.2 * cnt > room && room >= s.2 {
                    s.4 = Some(room.div_euclid(s.2));
                }
            }
            let size = s.2 * s.4.filter(|&c| c != 0).unwrap_or(1);
            if size > room || s.1 < -named {
                return None;
            }
            cur = s.1;
        }
        let plan = solve(slots.iter().map(|(nm, off, sz, ty, cnt, _)| {
            let c = cnt.filter(|&c| c != 0);
            (nm.clone(), *off, sz * c.unwrap_or(1), ty.clone(), format!("{} {}{};", ty, nm, c.map(|c| format!("[{}]", c)).unwrap_or_default()))
        }).collect(), Some(-named), "dead_")?;
        let mut body = body.to_string();
        for s in &slots {
            body = body.replacen(&s.5, "", 1);
        }
        let mut ren = plan.1.clone();
        ren.sort_by_key(|x| std::cmp::Reverse(x.0.len()));
        for (old, new) in ren {
            body = super::sub_guarded(&body, &old, &new, &|c| super::wordc(c) || c == '.', false);
        }
        Some(body.replacen("{\n", &format!("{{\n{}", plan.0.iter().map(|d| format!("    {}\n", d)).collect::<String>()), 1))
    }
}
pub use odframe::place_locals;

// ------------------------------------------------------------------------------------------------- unit / _unit

/// What unit() gives: the text, the lifter, the goto rewrites (lf.goto_shapes / lf.goto_variants in the Python).
pub struct Unit {
    pub text: String,
    pub lf: Lifter,
    pub goto_shapes: Vec<String>,
    pub goto_variants: Vec<(String, String)>,
}

fn lift_err(e: PyErr) -> ! {
    if e.kind == "Unsupported" {
        raise("lift2il.Unsupported", e.msg)
    }
    std::panic::panic_any(e)
}

fn arg_ty(lf: &Lifter, k: i64, d: &str) -> String {
    lf.arg_types.get(&k).cloned().unwrap_or_else(|| d.to_string())
}

/// unit(img, va, size, mask, flags, partial, od)
pub fn unit(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>, flags: Option<&str>, partial: Option<bool>, od: Option<bool>) -> Unit {
    let (mut text, lf, em) = unit_(img.clone(), va, size, mask, flags, partial, od);
    let partial = partial.unwrap_or(false);
    let realigned = || lf.ins.iter().take(12).any(|i| i.mnemonic == "and" && i.op_str.starts_with("esp,"));
    if has(r"\bv_[la]-\d", &text) && !partial && realigned() {
        unsup("a slot above a realigned frame's top (esp-relative after `and esp, -N`: the padding is not modelled)");
    }
    let ns: BTreeSet<i64> = re!(r"\bv_a(\d+)\b").captures_iter(&text).map(|c| c[1].parse().unwrap()).collect();
    for n in ns {
        let (k, r) = (n - n % 4, n % 4);
        if has(&format!(r"(?m)^\s+[\w ]+\*? v_a{};$", n), &text) || !has(&format!(r"\ba{}\b", k), &text) {
            continue;
        }
        let ty = ctype(&arg_ty(&lf, n, "2001")).unwrap_or("unsigned char");
        text = subl(&format!(r"&v_a{}\b", n), &format!("((char*)&a{} + {})", k, r), &text);
        text = subl(&format!(r"\bv_a{}\b", n), &format!("(*({}*)((char*)&a{} + {}))", ty, k, r), &text);
    }
    for c in re!(r"(?m)^struct (FUN_[0-9a-f]{8}) \{").captures_iter(&text.clone()) {
        if has(&format!(r#"(?m)^(?:extern "C" )?[\w ]+\b__\w+ {}\("#, &c[1]), &text) && !partial {
            unsup(format!("{} both a by-value class's copy constructor and a plain function", &c[1]));
        }
    }
    if !env_is("L2C_RDATA_FLOATS", "1", "0") {
        text = rdata_floats(&text, &img);
    }
    if ret_void_self(&text, va) {
        text = sub(&format!(r"(?m)^(\s*)t\d+ = \(int\)(FUN_{:08x}\()", va), "${1}${2}", &text);
    }
    if !partial && lf.eh.is_some() && has(r"\b\w*_u_esp\b", &text) {
        unsup("esp's value stored (an object built in the argument area, kept for EH)");
    }
    if !partial && has(r"\b__EH(?:\(|RESUME\b)", &text) {
        unsup("EH: a state change the writer does not place (set inside a branch)");
    }
    if !partial {
        let mut occ: HashMap<&str, usize> = HashMap::new();
        for m in re!(r"\bt\d+\b").find_iter(&text) {
            *occ.entry(m.as_str()).or_insert(0) += 1;
        }
        let mut set: HashSet<String> = re!(r"(?m)^\s*(t\d+) = ").captures_iter(&text).map(|c| c[1].to_string()).collect();
        set.extend(re!(r"&\(?(t\d+)\b").captures_iter(&text).map(|c| c[1].to_string()));
        let dec: Vec<String> = re!(r"(?m)^    [\w ]+\*? (t\d+);$").captures_iter(&text).map(|c| c[1].to_string()).collect();
        let undef: Vec<&String> = dec.iter().filter(|t| occ.get(t.as_str()).copied().unwrap_or(0) > dec.iter().filter(|d| d == t).count()
            && !set.contains(*t) && lf.entry_webs.contains(*t)).collect();
        if !undef.is_empty() {
            unsup(format!("a register argument outside the standard conventions ({} read at the entry: an LTCG custom convention, or ebp: an EH funclet in its parent's frame)",
                          undef.iter().take(3).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        }
    }
    if has(r"\bv_[la]-\d", &text) && !partial {
        text = sub(r"\bv_([la])-(\d+)", "v_${1}m${2}", &text);
    }
    let fas: BTreeSet<i64> = re!(r"@@FA([0-9a-f]{8})@@").captures_iter(&text).map(|c| i64::from_str_radix(&c[1], 16).unwrap()).collect();
    if !fas.is_empty() {
        let calls = &em.lx.calls;
        let cxx = text.contains("struct") && lf.eh.is_some();
        let lang_c = flags.is_some_and(|f| !f.is_empty() && py_split(f, None).iter().any(|x| x == "/TC"));
        let mut decls: Vec<String> = vec![];
        for f in fas {
            let c: Option<&CallInfo> = calls.get(&f);
            if let Some(c) = c.filter(|c| !c.this_sigs.is_empty() && c.sigs.is_empty()) {
                let sig = c.this_sigs.iter().next().unwrap();
                let r = c.fret.clone().unwrap_or_else(|| if c.ret { "int".into() } else { "void".into() });
                text = text.replace(&format!("@@FA{:08x}@@", f), &format!("il2c_mfa(({} (C_{:08x}::*)({}))&C_{:08x}::FUN_{:08x})", r, f, sig.join(", "), f, f));
                if !decls.iter().any(|d| d.contains("il2c_mfa(T")) {
                    decls.push("template<class T> __forceinline int il2c_mfa(T p) { return *(int*)&p; }".into());
                }
                continue;
            }
            text = text.replace(&format!("@@FA{:08x}@@", f), &format!("&FUN_{:08x}", f));
            if c.is_none() && f != va {
                decls.push(format!("{}void __cdecl FUN_{:08x}({});", if cxx || lang_c { "" } else { "extern \"C\" " }, f, if lang_c { "" } else { "..." }));
            }
        }
        if !decls.is_empty() {
            text = decls.join("\n") + "\n" + &text;
        }
    }
    let (mut shapes, mut variants) = (vec![], vec![]);
    if env("L2C_GOTO").as_deref() != Some("1") && degoto::has_goto(&text) {
        shapes = degoto::shapes(&text);
        variants = degoto::variants(&text, None).unwrap_or_else(|f| unsup(crate::head(&f.0, 300)));
        text = variants[0].1.clone();
    }
    if !od_of(flags, od) && !env_is("L2C_FRAMEPRAGMA", "1", "0") && lf.ins.len() > 1 && lf.ins[0].mnemonic == "push" && lf.ins[0].op_str == "ebp"
        && lf.ins[1].mnemonic == "mov" && lf.ins[1].op_str == "ebp, esp" {
        text = format!("#pragma optimize(\"y\", off)\n{}", text);
    }
    Unit { text, lf, goto_shapes: shapes, goto_variants: variants }
}

/// unit()'s `od` as passed (the frame pragma reads the argument, not _unit's default)
fn od_of(_flags: Option<&str>, od: Option<bool>) -> bool {
    od.unwrap_or(false)
}

fn od_err(r: Result<String, String>) -> String {
    r.unwrap_or_else(|e| err_kind(&e))
}

/// _unit(img, va, size, mask, flags, partial, od): (text, lifter, the emitter)
pub fn unit_(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>, flags: Option<&str>, partial: Option<bool>, od: Option<bool>) -> (String, Lifter, Emitter) {
    let partial = partial.unwrap_or_else(|| env("L2C_PARTIAL").as_deref() == Some("1"));
    let mut lf = Lifter::new(img.clone(), va, size, mask, partial).unwrap_or_else(|e| lift_err(e));
    let fl: Vec<String> = flags.map(|f| py_split(f, None)).unwrap_or_default();
    let has_flags = flags.is_some_and(|f| !f.is_empty());
    let od = od.unwrap_or_else(|| (has_flags && fl.iter().any(|x| x == "/Od")) || env("L2C_OD").as_deref() == Some("1"));
    lf.od_ret = od;
    let inl = !has_flags || fl.iter().any(|f| f == "/Ob1" || f == "/Ob2");
    let mut il = lf.run().unwrap_or_else(|e| lift_err(e));
    // (inline_sites: only with INLINE_DB, which lbench sets; never from this tool)
    if !od && !env_is("L2C_SUBSWITCH", "1", "0") {
        il = sub_switch(il, &lf);
    }
    if !od && !env_is("L2C_MEMBASE", "1", "0") {
        il = member_base(il, &lf);
    }
    let this = il.iter().any(|l| re!(r"\b_this:").is_match(l));
    let nargs = lf.args_read.iter().map(|o| (o - 4).div_euclid(4) + 1).chain([lf.ret_pop.div_euclid(4)]).max().unwrap();
    let params: Vec<String> = (0..nargs.max(0)).map(|k| format!("a{}", 4 + 4 * k)).collect();
    let ret = if lf.float_ret { "float" } else if lf.i64_ret { "__int64" } else if lf.value_rets != 0 && lf.byte_rets == lf.value_rets { "bool" }
              else if lf.value_ret { "int" } else { "void" };
    let lang_c = has_flags && fl.iter().any(|x| x == "/TC");
    let mut this_alias = HashSet::new();
    if lf.eh.is_some() {
        if lang_c {
            unsup("EH frame in a C unit");
        }
        let (a, b) = alias_this(&il);
        il = a;
        this_alias = b;
    }
    let mut em = new_emitter(&il, params.clone(), ret);
    em.lx.img = Some(img.clone());
    em.lx.lang_c = lang_c;
    em.lx.od = od;
    em.lx.inl = inl;
    em.lx.this_alias = this_alias.clone();
    em.lx.partial = partial;
    em.lx.self_va = Some(va);
    em.lx.ptypes = params.iter().map(|p| (p.clone(), ct(Some(&arg_ty(&lf, p[1..].parse().unwrap(), "1004"))).to_string())).collect();
    let typed_of = |lf: &Lifter| -> Vec<String> {
        params.iter().map(|p| {
            let t = arg_ty(lf, p[1..].parse().unwrap(), "1004");
            format!("{} {}", if t.starts_with(['4', '5', 'e']) { ct(Some(&t)) } else { "int" }, p)
        }).collect()
    };
    let typed0 = typed_of(&lf);
    if lf.eh.is_some() {
        match catch(|| crate::eh::eh_unit(&mut lf, &mut em, va, &params, &typed0)) {
            Ok(t) => return (t, lf, em),
            Err(e) if e.kind == "Unsupported" && partial => {
                em = new_emitter(&il, params.clone(), ret);
                em.lx.img = Some(img.clone());
                em.lx.lang_c = lang_c;
                em.lx.this_alias = this_alias;
                em.lx.partial = true;
                lf.eh_unsupported = Some(e.msg);
            }
            Err(e) => std::panic::panic_any(e),
        }
    }
    let mut body = em.body();
    if partial {
        body = sub(r"(?m)^(\s*)__EH\((-?\d+)\);$", "${1}/* EH state ${2} */", &body).replace("__EHRESUME;", "/* catch resumes here */");
        if let Some(u) = &lf.eh_unsupported {
            body = body.replacen('{', &format!("{{\n    /* lift2il: EH frame not reproduced: {} */", u.replace("*/", "* /")), 1);
        }
    }
    body = nest_calls(&body);
    if env_is("L2C_DROP_DEAD", "1", "1") {
        body = drop_dead(&body);
    }
    if !od && env_is("L2C_ESCAPED", "1", "1") {
        body = escaped_objects(&body, &mut lf);
    }
    if !od && !env_is("L2C_PARAMARGS", "1", "0") {
        body = param_args(&body);
    }
    body = drop_unused_decls(&size_addressed_locals(&fold_aggregates(&body, &lf), &lf));
    let b = env("C2_BUILD").unwrap_or_default();
    if !od && (b.starts_with("13.10") || b.starts_with("3052")) && env("INVERT_OFF").as_deref() != Some("1") && env("INVERT_X87").as_deref() != Some("0") {
        body = members_13(&body);
    }
    let mut fr_text: Option<String> = None;
    if od {
        let mut deep: Vec<String> = vec![];
        if let Some(mh) = re!(r"(?m)^    (v_l(\d+)) = \(int\)\(\(int\)\(self\)\);$").captures(&body.clone()) {
            if this && !em.lx.self_assigned {
                let hn: i64 = mh[2].parse().unwrap();
                for mv in re!(r"(?m)^    int (v_l(\d+));$").captures_iter(&body.clone()) {
                    let k: i64 = mv[2].parse().unwrap();
                    if k > hn {
                        deep.push(format!("t{}", 5000 + k));
                        body = subl(&format!(r"\b{}\b", &mv[1]), deep.last().unwrap(), &body);
                    }
                }
            }
        }
        use il2c_od as o;
        let mut b2 = od_err(o::od_fold(&body, &deep));
        b2 = o::od_clean(&o::od_struct_copies(&b2));
        if inl {
            b2 = o::od_inline_calls(&b2);
        }
        body = drop_unused_decls(&o::od_loops(&o::od_goto_else(&o::od_short_circuit(&o::od_return_merge(&o::od_switch(&b2))))));
        body = o::od_parens(&body);
        let mut home = None;
        if this && !em.lx.self_assigned {
            let (b3, h) = o::this_home(&body);
            body = b3;
            home = h;
        }
        lf.caller_cleans(0);
        let mut named = match home.filter(|&h| h != 0) { Some(h) => h - 8, None => lf.frame_alloc.unwrap_or(0) };
        let mut res: HashSet<i64> = HashSet::new();
        for o_ in &lf.inplace_slots {
            res.insert(-o_);
            res.insert(-o_ - 4);
        }
        res.extend(o::SWTEMPS.lock().unwrap().iter().copied());
        o::SWTEMPS.lock().unwrap().clear();
        while named > 0 && res.contains(&(named + 4)) {
            named -= 4;
        }
        let frame = |body: String| -> (Option<String>, String) {
            let mut fr = None;
            let mut body = body;
            if named > 0 {
                let pre = body.clone();
                let (f, b) = o::od_frame(&body, named, va);
                fr = f;
                body = b;
                if env("INVERT_OFF").as_deref() != Some("1") && (fr.is_none() || env("INVERT_OD").as_deref() != Some("struct")) {
                    if let Some(p) = place_locals(&pre, named) {
                        body = p;
                        fr = None;
                    }
                }
            }
            (fr, body)
        };
        if this && env_is("L2C_OD_POSTINC", "1", "1") {
            let pi = drop_unused_decls(&od_err(o::od_postinc(&body)));
            let (f, b2) = frame(pi);
            if f.is_some() && re!(r"\(\(il2c_pi_\w+\*\)\([^;]*\bf[ab]\b").is_match(&b2) {
                o::POSTINC.lock().unwrap().clear();
                let (f, b3) = frame(body);
                fr_text = f;
                body = b3;
            } else {
                fr_text = f;
                body = b2;
            }
        } else {
            let (f, b2) = frame(body);
            fr_text = f;
            body = b2;
        }
    }
    let typed = typed_of(&lf);
    let (conv, plist) = if this {
        let mut p = vec![format!("{} self", if em.lx.self_assigned { "int" } else { "char*" }), "int edx_unused".to_string()];
        p.extend(typed.iter().cloned());
        ("__fastcall", p)
    } else if lf.ret_pop != 0 {
        ("__stdcall", typed.clone())
    } else {
        ("__cdecl", typed.clone())
    };
    let mut head = heads(&em, lang_c, false);
    if od {
        use il2c_od as o;
        if let Some(f) = &fr_text {
            head.push(f.clone());
        }
        for s in o::SDECLS.lock().unwrap().iter() {
            head.push(format!("struct {} {{ {} }};", o::sname(s), s.chars().enumerate().map(|(q, c)| format!("{} m{};", if c == 'f' { "float" } else { "int" }, q)).collect::<Vec<_>>().join(" ")));
        }
        o::SDECLS.lock().unwrap().clear();
        for (cc, u) in &em.lx.cc_helpers {
            let op = match cc.as_str() { "e" => "==", "ne" => "!=", "l" | "b" => "<", "le" | "be" => "<=", "g" | "a" => ">", _ => ">=" };
            let t = if *u { "unsigned int" } else { "int" };
            head.push(format!("__forceinline bool il2c_cc_{}{}({} a, {} b) {{ return a {} b; }}", cc, if *u { "u" } else { "" }, t, t, op));
        }
        for f in o::DELS.lock().unwrap().iter() {
            head.push(format!("__forceinline void il2c_d_{}(int p, int fl) {{ if (fl & 1) {}((unsigned int)(p)); }}", f, f));
        }
        o::DELS.lock().unwrap().clear();
        if em.lx.nz_helper {
            head.push("template<class T> __forceinline bool il2c_nz(T v) { return v != 0; }".into());
        }
        for (sh, n) in o::BITFIELDS.lock().unwrap().iter() {
            head.push(format!("struct il2c_bfs_{}_{} {{ {}unsigned int f : {}; }};", sh, n, if *sh != 0 { format!("unsigned int pad : {}; ", sh) } else { String::new() }, n));
            head.push(format!("__forceinline void il2c_bf_{}_{}(void* p, unsigned int x) {{ ((il2c_bfs_{}_{}*)p)->f = x; }}", sh, n, sh, n));
        }
        o::BITFIELDS.lock().unwrap().clear();
        let pi = std::mem::take(&mut *o::POSTINC.lock().unwrap());
        if !pi.is_empty() {
            head.push("#pragma pack(push, 1)".into());
            head.extend(pi.into_values());
            head.push("#pragma pack(pop)".into());
        }
        let kc = !o::KCONST.lock().unwrap().is_empty();
        if kc {
            head.push("template<class T> __forceinline T il2c_k(T v) { return v; }".into());
        }
        o::KCONST.lock().unwrap().clear();
    }
    let ext = if lang_c { "" } else { "extern \"C\" " };
    if ret != "void" {
        body = sub(r"\breturn;", "return 0;", &body);
    }
    let pl = plist.join(", ");
    let mut sig = format!("{}{} {} FUN_{:08x}({})\n", ext, if lang_c && ret == "bool" { "unsigned char" } else { ret }, conv, va, if pl.is_empty() { "void" } else { &pl });
    if od && this && !lang_c && !em.lx.self_assigned {
        let tj = typed.join(", ");
        sig = format!("struct D_{:08x} {{ {} FUN_{:08x}({}); }};\n{} D_{:08x}::FUN_{:08x}({})\n", va, ret, va, tj, ret, va, va, tj);
        body = sub(r"\bself\b", "this", &body);
        head.push(String::new());
    }
    body = inline_x87(&body);
    if lang_c {
        body = body.replace("(bool)", "(unsigned char)");
    } else if ret == "bool" {
        body = bool_flags(&body);
    }
    if od && !lang_c {
        body = od_bool_returns(&body, ret);
    }
    let mut text = format!("{}{}{}{}\n", head.join("\n"), if head.is_empty() { "" } else { "\n\n" }, sig, body);
    if ret == "bool" && !lang_c && !od && !env_is("L2C_BOOLVARS", "1", "0") {
        text = bool_vars(&text);
    }
    (text, lf, em)
}

// ------------------------------------------------------------------------------------------------------- outline

/// outline(img, va, size, mask)
pub fn outline(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>) -> String {
    use lift2il::image::{OP_IMM, OP_MEM};
    let mut lf = Lifter::new(img.clone(), va, size, mask, true).unwrap_or_else(|e| lift_err(e));
    catch(|| { lf.blocks(); }).unwrap_or_else(|e| lift_err(e));
    let ins = lf.ins.clone();
    let md = &img;
    let mut out = vec![format!("outline of FUN_{:08x}: {} bytes, {} instructions, {} blocks", va, size, ins.len(), lf.bl.len())];
    if let Some(eh) = &lf.eh {
        let kinds: BTreeSet<&str> = eh.states.iter().map(|x| x.kind).collect();
        out.push(format!("EH frame: {} states ({}){}", eh.states.len(), kinds.into_iter().collect::<Vec<_>>().join(", "),
                         if !eh.tries.is_empty() { format!("; {} try blocks", eh.tries.len()) } else { String::new() }));
    }
    let starts: Vec<i64> = lf.bl.iter().map(|b| ins[b[0]].address).collect();
    let mut heads_: HashSet<usize> = HashSet::new();
    for (n, ss) in &lf.succ {
        for &t in ss {
            if starts[t] <= starts[*n] {
                heads_.insert(t);
            }
        }
    }
    for (n, b) in lf.bl.iter().enumerate() {
        let (a0, last) = (ins[b[0]].address, &ins[*b.last().unwrap()]);
        let nbytes = last.address + last.size - a0;
        let (mut rd, mut wr) = (0, 0);
        let mut calls = vec![];
        for &k in b {
            let i = &ins[k];
            for (q, o) in i.operands.iter().enumerate() {
                if o.typ == OP_MEM && i.mnemonic != "lea" && i.mnemonic != "nop"
                    && !(o.mem.base != 0 && md.reg_name(o.mem.base) == "esp" && (i.mnemonic == "push" || i.mnemonic == "pop")) {
                    if q == 0 && ((!["cmp", "test", "push", "call", "jmp"].contains(&i.mnemonic.as_str()) && i.operands.len() > 1)
                                  || i.mnemonic.starts_with("fst") || i.mnemonic.starts_with("fist") || i.mnemonic.starts_with("fbstp")) {
                        wr += 1;
                    } else {
                        rd += 1;
                    }
                }
            }
            if i.mnemonic == "call" {
                let o = &i.operands[0];
                if o.typ == OP_IMM {
                    calls.push(format!("FUN_{:08x}", o.imm & 0xFFFF_FFFF));
                } else if o.typ == OP_MEM && o.mem.base == 0 && o.mem.index == 0 {
                    calls.push(format!("[import {:08x}]", o.mem.disp & 0xFFFF_FFFF));
                } else if o.typ == OP_MEM {
                    calls.push(format!("virtual slot {}", o.mem.disp.div_euclid(4)));
                } else {
                    calls.push(format!("through {}", md.reg_name(o.reg)));
                }
            }
        }
        let m = last.mnemonic.as_str();
        let end = if m == "ret" {
            "return".to_string()
        } else if m == "jmp" {
            if last.operands[0].typ == OP_IMM { format!("goto {:x}", last.operands[0].imm) }
            else if lf.switches.contains_key(&last.address) { "switch".into() } else { format!("jmp {}", last.op_str) }
        } else if m.starts_with('j') {
            let cmp = b[..b.len() - 1].iter().rev().map(|&k| &ins[k]).find(|i| i.mnemonic == "cmp" || i.mnemonic == "test");
            format!("if {}({}) goto {:x} else {:x}", &m[1..], cmp.map(|c| format!("{} {}", c.mnemonic, c.op_str)).unwrap_or_else(|| "flags".into()),
                    last.operands[0].imm, last.address + last.size)
        } else {
            format!("falls into {:x}", last.address + last.size)
        };
        out.push(format!("{}{:x}  {:4} B {:3} ins  rd {:<2} wr {:<2} {}-> {}", if heads_.contains(&n) { "loop " } else { "     " }, a0, nbytes, b.len(), rd, wr,
                         if calls.is_empty() { String::new() } else { format!("calls {} ", calls.join(", ")) }, end));
    }
    out.join("\n")
}

// ----------------------------------------------------------------------------------------------------------- CLI

pub(crate) fn open_image(p: &str) -> Rc<Image> {
    match Image::new(p) {
        Ok(i) => Rc::new(i),
        Err(e) if e.starts_with("[Errno 2]") => raise("FileNotFoundError", format!("[WinError 2] The system cannot find the file specified: {}", py_repr(p))),
        Err(e) => raise("pefile.PEFormatError", e),
    }
}

pub(crate) fn int16(s: &str) -> i64 {
    let t = py_strip(s);
    let t2 = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let (neg, d) = match t2.strip_prefix('-') { Some(r) => (true, r), None => (false, t2.strip_prefix('+').unwrap_or(t2)) };
    match i64::from_str_radix(&d.replace('_', ""), 16) {
        Ok(v) if !d.is_empty() && !d.starts_with('_') && !d.ends_with('_') && !d.contains("__") => if neg { -v } else { v },
        _ => raise("ValueError", format!("invalid literal for int() with base 16: {}", py_repr(s))),
    }
}

fn lift_parser() -> crate::argp::Parser {
    use crate::argp::*;
    Parser {
        prog: "il2c_lift.py lift",
        usage: "usage: il2c_lift.py lift [-h] --size SIZE [--c2 C2] [--partial] [--outline]\n                         binary va\n".into(),
        help: "usage: il2c_lift.py lift [-h] --size SIZE [--c2 C2] [--partial] [--outline]
                         binary va

lift one function of an x86 PE (32-bit MSVC 7.1 / 8 / 9 output) to C++ that cl
should compile back to its bytes

positional arguments:
  binary       the PE (exe or dll)
  va           the function's address, hex

options:
  -h, --help   show this help message and exit
  --size SIZE  the function's size in bytes
  --c2 C2      the c2 build the binary came from: 13.10.3052 / 13.10.3077
               (VS2003), 14.00 (VS2005), 15.00 (VS2008); sets the IL float
               types (or set C2_BUILD)
  --partial    emit what lifts, with a comment at each unsupported construct
               (a structural draft of a big function)
  --outline    one line per basic block instead of C++
".into(),
        args: vec![pos("binary"), pos("va"), opt(&["--size"], "size").req().int0(), opt(&["--c2"], "c2"), flag(&["--partial"], "partial"), flag(&["--outline"], "outline")],
    }
}

fn main_parser() -> crate::argp::Parser {
    use crate::argp::*;
    let usage = "usage: il2c_lift.py [-h] [--sample SAMPLE] [--max-size MAX_SIZE] [--jobs JOBS]\n                    [--json JSON] [--partial] [--od]\n                    {unit,check,outline} corpus [va]\n";
    Parser {
        prog: "il2c_lift.py",
        usage: usage.into(),
        help: format!("{}
positional arguments:
  {{unit,check,outline}}
  corpus
  va

options:
  -h, --help            show this help message and exit
  --sample SAMPLE
  --max-size MAX_SIZE
  --jobs JOBS
  --json JSON
  --partial             unit: emit what lifts, with a comment at each
                        unsupported construct (a structural draft of a big
                        function); never scored as a match
  --od                  unit: the /Od shape (il2c_od.py: temporaries folded
                        into expressions, one frame struct); the default when
                        the corpus row's flags contain /Od
", usage),
        args: vec![pos("cmd").choices(&["unit", "check", "outline"]), pos("corpus"), pos_opt("va"), opt(&["--sample"], "sample").int(Some(100)),
                   opt(&["--max-size"], "max_size").int(Some(256)), opt(&["--jobs"], "jobs").int(Some(3)), opt(&["--json"], "json"),
                   flag(&["--partial"], "partial"), flag(&["--od"], "od")],
    }
}

fn lift_main(argv: &[String]) -> i32 {
    let a = lift_parser().parse(argv);
    if let Some(c2) = a.get("c2") {
        std::env::set_var("C2_BUILD", c2);
    }
    lift2il::lifter::f48();
    let img = open_image(a.get("binary").unwrap());
    let va = int16(a.get("va").unwrap());
    let size = a.int("size");
    if a.flag("outline") {
        println!("{}", outline(img, va, size, None));
        return 0;
    }
    match catch(|| unit(img, va, size, None, None, Some(a.flag("partial")), None).text) {
        Ok(t) => {
            print!("{}", t);
            0
        }
        Err(e) if e.kind == "Unsupported" || e.kind == "lift2il.Unsupported" => {
            raise("SystemExit", format!("not lifted: {} (--partial drafts around it)", e.msg))
        }
        Err(e) => std::panic::panic_any(e),
    }
}

pub(crate) fn jget<'a>(j: &'a J, k: &str) -> &'a J {
    j.get(k).unwrap_or_else(|| raise("KeyError", py_repr(k)))
}
pub(crate) fn jstr(j: &J) -> String {
    j.as_str().map(String::from).unwrap_or_else(|| j.py_str())
}
pub(crate) fn truthy(j: Option<&J>) -> Option<&J> {
    j.filter(|v| !matches!(v, J::Null) && v.as_str() != Some("") && !matches!(v, J::Bool(false)))
}
pub(crate) fn unpack(j: &J) -> HashSet<i64> {
    lift2il::unpack(j).unwrap_or_else(|e| raise("TypeError", e))
}

fn main_(argv: Vec<String>) -> i32 {
    if argv.first().map(String::as_str) == Some("lift") {
        return lift_main(&argv[1..]);
    }
    let a = main_parser().parse(&argv);
    lift2il::lifter::f48();
    let corpus = a.get("corpus").unwrap().to_string();
    let text = crate::read_text(&corpus).unwrap_or_else(|_| crate::no_file(&corpus));
    let mut ls = text.split_inclusive('\n');
    let head = crate::json_loads(ls.next().unwrap_or(""));
    let rows: Vec<J> = ls.map(crate::json_loads).collect();
    let cmd = a.get("cmd").unwrap();
    let image = || open_image(&jstr(jget(&head, "image")));
    let va_arg = a.get("va").map(String::from);
    if cmd == "outline" {
        let r = rows.iter().find(|r| Some(jstr(jget(r, "va"))) == va_arg && va_arg.is_some()).unwrap_or_else(|| raise("StopIteration", ""));
        let img = image();
        let va = int16(va_arg.as_deref().unwrap());
        println!("{}", outline(img, va, jget(r, "size").as_i64().unwrap_or(0), Some(unpack(jget(r, "mask")))));
        return 0;
    }
    if cmd == "unit" {
        let Some(v) = &va_arg else { raise("AttributeError", "'NoneType' object has no attribute 'lower'") };
        let mut want = v.to_lowercase().replace("0x", "");
        while want.chars().count() < 8 {
            want.insert(0, '0');
        }
        let r = rows.iter().find(|x| jstr(jget(x, "va")) == want).unwrap_or_else(|| raise("StopIteration", ""));
        let fl = truthy(r.get("flags")).or_else(|| truthy(head.get("flags"))).map(jstr).unwrap_or_default();
        let img = image();
        let va = int16(&jstr(jget(r, "va")));
        let size = jget(r, "size").as_i64().unwrap_or(0);
        let mask = unpack(jget(r, "mask"));
        let od_fl = py_split(&fl, None).iter().any(|x| x == "/Od");
        let u = unit(img, va, size, Some(mask), if od_fl { Some(&fl) } else { None }, if a.flag("partial") { Some(true) } else { None },
                     if a.flag("od") { Some(true) } else { None });
        print!("{}", u.text);
        return 0;
    }
    check(&a, &corpus, &head, &rows)
}

/// main's `check`: the rows' pick, then each lifted, compiled at the corpus flags and scored by lbench's scorer
/// (crates/il2c/src/w8.rs). One row after another (Python: a process pool per build).
fn check(a: &crate::argp::Ns, corpus: &str, head: &J, rows: &[J]) -> i32 {
    let pool: Vec<&J> = rows.iter().filter(|r| r.get("status").and_then(|s| s.as_str()) == Some("matched")
        && jget(r, "size").as_i64().unwrap_or(0) <= a.int("max_size")).collect();
    let sample = a.int("sample");
    if sample == 0 {
        raise("ZeroDivisionError", "integer division or modulo by zero");
    }
    let step = if pool.is_empty() { 1 } else { (pool.len() as i64).div_euclid(sample).max(1) } as usize;
    let pick: Vec<&J> = pool.iter().step_by(step).take(sample.max(0) as usize).copied().collect();
    let root = c2core::repo_root().unwrap_or_default();
    let outdir = root.join("work").join("scratch").join(format!("l2c_{}", jstr(jget(head, "corpus"))));
    let _ = std::fs::create_dir_all(&outdir);
    let mut res: Vec<J> = vec![J::Null; pick.len()];
    let c2of = |r: &J| truthy(r.get("c2")).map(jstr).unwrap_or_else(|| jstr(jget(head, "c2")));
    let builds: BTreeSet<String> = pick.iter().map(|r| c2of(r)).collect();
    let corp = crate::w8::Corpus::new(corpus);
    for build in builds {
        std::env::set_var("C2_BUILD", &build);
        for (n, r) in pick.iter().enumerate().filter(|(_, r)| c2of(r) == build) {
            res[n] = check_one(&corp, head, r, &outdir);
        }
    }
    let mut st: Vec<(String, i64)> = vec![];
    for r in &res {
        let s = jstr(jget(r, "status"));
        match st.iter_mut().find(|x| x.0 == s) { Some(x) => x.1 += 1, None => st.push((s, 1)) }
    }
    println!("{} functions: {{{}}}", res.len(), st.iter().map(|(k, v)| format!("{}: {}", py_repr(k), v)).collect::<Vec<_>>().join(", "));
    let mut why: Vec<(String, i64)> = vec![];
    for r in &res {
        let s = jstr(jget(r, "status"));
        if ["UNSUPPORTED", "CL-ERROR", "ERROR"].contains(&s.as_str()) {
            let w = crate::head(&r.get("why").map(jstr).unwrap_or_default(), 60);
            match why.iter_mut().find(|x| x.0 == w) { Some(x) => x.1 += 1, None => why.push((w, 1)) }
        }
    }
    let mut order: Vec<usize> = (0..why.len()).collect();
    order.sort_by_key(|&i| -why[i].1);
    for &i in order.iter().take(14) {
        println!("  {:3}  {}", why[i].1, why[i].0);
    }
    let d: Vec<&J> = res.iter().filter(|r| jstr(jget(r, "status")) == "DIFF").collect();
    if !d.is_empty() {
        let mut ins: Vec<f64> = d.iter().map(|r| match jget(r, "ins") { J::Float(f) => *f, x => x.as_i64().unwrap_or(0) as f64 }).collect();
        ins.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let mut cls: Vec<(String, i64)> = vec![];
        for r in &d {
            let k = r.get("cls").map(|c| py_repr(&jstr(c))).unwrap_or_else(|| "None".into());
            match cls.iter_mut().find(|x| x.0 == k) { Some(x) => x.1 += 1, None => cls.push((k, 1)) }
        }
        println!("DIFF: median ins {:.0}%, classes {{{}}}", ins[d.len() / 2],
                 cls.iter().map(|(k, v)| format!("{}: {}", k, v)).collect::<Vec<_>>().join(", "));
    }
    if let Some(j) = a.get("json") {
        let s: String = res.iter().map(|r| format!("{}\n", trace::pyjson::dumps(r, None))).collect();
        crate::write_text(j, &s).unwrap_or_else(|_| crate::no_file(j));
    }
    0
}

fn check_one(corp: &crate::w8::Corpus, head: &J, r: &J, outdir: &std::path::Path) -> J {
    let mut res = J::obj();
    res.set("va", jget(r, "va").clone());
    res.set("size", jget(r, "size").clone());
    let fl = truthy(r.get("flags")).or_else(|| head.get("flags")).map(jstr).unwrap_or_default();
    let got = catch(|| {
        let img = open_image(&jstr(jget(head, "image")));
        unit(img, int16(&jstr(jget(r, "va"))), jget(r, "size").as_i64().unwrap_or(0), Some(unpack(jget(r, "mask"))),
             if fl.is_empty() { None } else { Some(fl.as_str()) }, None, None).text
    });
    let text = match got {
        Err(e) if e.kind == "Unsupported" || e.kind == "lift2il.Unsupported" => {
            res.set("status", J::Str("UNSUPPORTED".into()));
            res.set("why", J::Str(crate::head(&e.msg, 100)));
            return res;
        }
        Err(e) if e.kind == "SystemExit" => std::panic::panic_any(e),
        Err(e) => {
            res.set("status", J::Str("ERROR".into()));
            res.set("why", J::Str(crate::head(&format!("{}: {}", e.kind.rsplit('.').next().unwrap(), e.msg), 120)));
            return res;
        }
        Ok(t) => t,
    };
    let va = jstr(jget(r, "va"));
    let src = outdir.join(format!("{}.cpp", va)).to_string_lossy().into_owned();
    crate::write_text(&src, &text).unwrap_or_else(|_| crate::no_file(&src));
    let (obj, log) = crate::w8::compile_one(&src, &format!("{} /Z7", fl), &format!("l2c_{}_{}", jstr(jget(head, "corpus")), va));
    let Some(obj) = obj else {
        res.set("status", J::Str("CL-ERROR".into()));
        let why = log.lines().find(|l| l.contains(" error ")).map(|l| crate::py_strip(l).to_string()).unwrap_or_else(|| {
            let t: Vec<char> = crate::py_strip(&log).chars().collect();
            t[t.len().saturating_sub(100)..].iter().collect()
        });
        res.set("why", J::Str(crate::head(&why, 140)));
        return res;
    };
    if let J::Obj(m) = crate::w8::lbench_score(&obj, r, corp.image(), None) {
        for (k, v) in m {
            res.set(&k, v);
        }
    }
    res
}

/// `c2scope il2c_lift ..` = tools/il2c_lift.py
pub fn run(argv: Vec<String>) -> i32 {
    match catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "il2c"),
    }
}

/// `c2scope l2c_search ..` = tools/l2c_search.py
pub fn run_search(argv: Vec<String>) -> i32 {
    crate::search::run(argv)
}
