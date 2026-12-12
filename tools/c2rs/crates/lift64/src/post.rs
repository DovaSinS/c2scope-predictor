//! lift2il64's text passes over the emitted unit (layout_dupret .. bit_slots, eh_wrap).
//! Python regexes with backreferences / lookarounds are matched in two steps (a head, then the rest built from the
//! head's groups) or with explicit neighbour checks.

use crate::emit::{find_lb, re};
use crate::lifter::{LErr, LR};
use regex::{Captures, Regex};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};


fn verr<T>() -> LR<T> {
    Err(LErr { kind: "ValueError".into(), msg: "max() arg is an empty sequence".into() })
}

fn rx(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

/// re.sub where each match of `head` is completed by `rest` (given the head's captures and the text after it):
/// Some((consumed, replacement)) or None (no match at this start: try the next position)
fn sub2(text: &str, head: &Regex, rest: impl Fn(&Captures, &str) -> Option<(usize, String)>) -> String {
    let mut out = String::new();
    let mut last = 0;
    let mut pos = 0;
    while pos <= text.len() {
        let Some(c) = head.captures_at(text, pos) else { break };
        let m = c.get(0).unwrap();
        if let Some((n, rep)) = rest(&c, &text[m.end()..]) {
            out.push_str(&text[last..m.start()]);
            out.push_str(&rep);
            last = m.end() + n;
            pos = if last > m.start() { last } else { last + 1 };
        } else {
            pos = m.start() + text[m.start()..].chars().next().map_or(1, |c| c.len_utf8());
        }
    }
    out.push_str(&text[last..]);
    out
}

fn sig_re(va: u64) -> Regex {
    rx(&format!(r"(?m)^\S[^\n]* FUN_{:x}\(", va))
}

fn esc(s: &str) -> String {
    regex::escape(s)
}

pub fn layout_dupret(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut tails: HashMap<String, Vec<String>> = HashMap::new();
    for (n, ln) in lines.iter().enumerate() {
        let Some(m) = re!(r"^(\s*)(L[0-9a-f]+):;$").captures(ln) else { continue };
        let mut tail = vec![];
        for x in lines.iter().skip(n + 1).take(4) {
            if re!(r"^\s*(L[0-9a-f]+:;|.*\bgoto\b|.*[{}]\s*$|\})").is_match(x) {
                break;
            }
            tail.push(x.trim().to_string());
            if x.trim().starts_with("return") {
                tails.insert(m[2].to_string(), tail.clone());
                break;
            }
        }
    }
    if tails.is_empty() {
        return text.to_string();
    }
    let mut out: Vec<String> = vec![];
    for ln in &lines {
        if let Some(m) = re!(r"^(\s*)goto (L[0-9a-f]+);$").captures(ln) {
            if let Some(t) = tails.get(&m[2]) {
                out.extend(t.iter().map(|x| format!("{}{}", &m[1], x)));
                continue;
            }
        }
        if let Some(m) = re!(r"^(\s*)if \((.*)\) goto (L[0-9a-f]+);$").captures(ln) {
            if let Some(t) = tails.get(&m[3]) {
                out.push(format!("{}if ({}) {{", &m[1], &m[2]));
                out.extend(t.iter().map(|x| format!("{}    {}", &m[1], x)));
                out.push(format!("{}}}", &m[1]));
                continue;
            }
        }
        out.push(ln.to_string());
    }
    let text = out.join("\n");
    let used: HashSet<String> = re!(r"\bgoto (L[0-9a-f]+);").captures_iter(&text).map(|c| c[1].to_string()).collect();
    re!(r"(?m)^\s*(L[0-9a-f]+):;\n").replace_all(&text, |c: &Captures| {
        if used.contains(&c[1]) { c[0].to_string() } else { String::new() }
    }).into_owned()
}

pub fn negate(c: &str) -> String {
    let b = c.as_bytes();
    let mut depth = 0i32;
    let mut ops = vec![];
    for n in 0..b.len() {
        depth += (b[n] == b'(') as i32;
        depth -= (b[n] == b')') as i32;
        if depth == 0 && (c.get(n..n + 4) == Some(" == ") || c.get(n..n + 4) == Some(" != ")) {
            ops.push(n);
        }
    }
    if ops.len() == 1 && !re!(r"&&|\|\||\?").is_match(c) {
        let n = ops[0];
        return format!("{}{}{}", &c[..n], if &c[n..n + 4] == " == " { " != " } else { " == " }, &c[n + 4..]);
    }
    format!("!({})", c)
}

pub fn early_returns(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = vec![];
    let mut k = 0;
    while k < lines.len() {
        if let Some(m) = re!(r"^(\s*)if \((.*)\) goto (L[0-9a-f]+);$").captures(lines[k]) {
            let (ind, lab) = (m[1].to_string(), m[3].to_string());
            let mut tail: Vec<&str> = vec![];
            let mut j = k + 1;
            while j < lines.len() && j <= k + 4 && lines[j].starts_with(&ind) && !lines[j].starts_with(&format!("{} ", ind))
                && !re!(r"[{}:]|\bgoto\b").is_match(lines[j]) {
                tail.push(lines[j]);
                if lines[j].trim().starts_with("return") {
                    break;
                }
                j += 1;
            }
            if tail.last().map_or(false, |t| t.trim().starts_with("return")) && j + 1 < lines.len()
                && lines[j + 1] == format!("{}{}:;", ind, lab) {
                out.push(format!("{}if ({}) {{", ind, negate(&m[2])));
                out.extend(tail.iter().map(|t| format!("    {}", t)));
                out.push(format!("{}}}", ind));
                k = j + 1;
                let mut all: Vec<String> = out.clone();
                all.extend(lines[k + 1..].iter().map(|s| s.to_string()));
                if !rx(&format!(r"\bgoto {};", esc(&lab))).is_match(&all.join("\n")) {
                    k += 1;
                }
                continue;
            }
        }
        out.push(lines[k].to_string());
        k += 1;
    }
    out.join("\n")
}

pub fn layout_elseswap(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    fn swap(lines: &[&str], lo: usize, hi: usize) -> Vec<String> {
        let mut out = vec![];
        let mut k = lo;
        while k < hi {
            let ln = lines[k];
            if let Some(m) = re!(r"^(\s*)if \((.*)\) \{$").captures(ln) {
                let ind = m[1].to_string();
                let (mut j, mut e) = (None, None);
                let els = format!("{}}} else {{", ind);
                let close = format!("{}}}", ind);
                for q in k + 1..hi {
                    if lines[q] == els && j.is_none() {
                        j = Some(q);
                    } else if lines[q] == close {
                        e = Some(q);
                        break;
                    } else if lines[q].starts_with(&ind) && !lines[q].starts_with(&format!("{} ", ind)) && lines[q] != els {
                        break;
                    }
                }
                if let (Some(j), Some(e)) = (j, e) {
                    out.push(format!("{}if (!({})) {{", ind, &m[2]));
                    out.extend(swap(lines, j + 1, e));
                    out.push(els.clone());
                    out.extend(swap(lines, k + 1, j));
                    out.push(close);
                    k = e + 1;
                    continue;
                }
            }
            out.push(ln.to_string());
            k += 1;
        }
        out
    }
    swap(&lines, 0, lines.len()).join("\n")
}

pub fn param_copies(text: &str, va: u64) -> String {
    let Some(p) = text.find("\n{\n") else { return text.to_string() };
    let (head, mut body) = (&text[..p], text[p + 3..].to_string());
    if !sig_re(va).is_match(head) {
        return text.to_string();
    }
    for _ in 0..8 {
        let mut hit = None;
        for m in re!(r"(?m)^\s*(v\d+) = \(__int64\)\(\(__int64\)\((a\d+)\)\);$").captures_iter(&body) {
            let (v, a) = (m[1].to_string(), m[2].to_string());
            let defs = rx(&format!(r"(?m)^\s*{} = ", v)).find_iter(&body).count();
            if defs == 1 && !rx(&format!(r"(?m)^\s*{} = ", a)).is_match(&body) && !rx(&format!(r"&{}\b", a)).is_match(&body)
                && !rx(&format!(r"&{}\b", v)).is_match(&body) {
                let g = m.get(0).unwrap();
                hit = Some((g.start(), g.end(), v, a));
                break;
            }
        }
        let Some((s, e, v, a)) = hit else { break };
        body = format!("{}{}", &body[..s], body.get(e + 1..).unwrap_or(""));
        body = rx(&format!(r"(?m)^    [\w ]+ {};\n", v)).replace_all(&body, "").into_owned();
        body = rx(&format!(r"\b{}\b", v)).replace_all(&body, a.as_str()).into_owned();
    }
    format!("{}\n{{\n{}", head, body)
}

pub fn zstore() -> &'static Regex {
    re!(r"^(\s*)\*\(__int64\*\)\(\(char\*\)(.+?)( \+ (\d+))?\) = \(__int64\)\(\(__int64\)0\);$")
}

pub fn dead_loads(text: &str, va: u64) -> String {
    let mut lines: Vec<String> = text.split('\n').map(|s| s.to_string()).collect();
    let mut kinds: BTreeSet<(String, String)> = BTreeSet::new();
    for k in 0..lines.len() {
        let Some(m) = re!(r"^(\s*)\(\*\(([\w ]+)\*\)\(\(char\*\)\((.+?)\)( \+ -?\d+)?\)\);$").captures(&lines[k]) else { continue };
        let nxt: Vec<&str> = lines[k + 1..].iter().filter(|x| !x.trim().is_empty()).take(3).map(|s| s.as_str()).collect();
        if rx(&format!(r"\(\(vc\d+\*\)\({}\)\)->", esc(&m[3]))).is_match(&nxt.join("\n")) {
            continue;
        }
        let name = format!("DeadLoad_{}", m[2].replace(' ', "_"));
        kinds.insert((name.clone(), m[2].to_string()));
        lines[k] = format!("{}(({}*)((char*)({}){}))->v;", &m[1], name, &m[3], m.get(4).map_or("", |x| x.as_str()));
    }
    let mut body = lines.join("\n");
    let snap = body.clone();
    for m in re!(r"(?m)^    ([\w ]+) (v_lh\d+);$").captures_iter(&snap) {
        let (ty, name) = (m[1].to_string(), m[2].to_string());
        let uses: Vec<(String, String)> = rx(&format!(r"(?m)^(.*)\b{}\b(.*)$", name)).captures_iter(&body)
            .map(|c| (c[1].to_string(), c[2].to_string())).collect();
        if uses.len() > 1 && uses[1..].iter().all(|(a, b)| a.trim().is_empty() && a.chars().all(char::is_whitespace)
            && re!(r"^ = .*;$").is_match(b)) {
            let k = format!("Kept_{}", ty.replace(' ', "_"));
            kinds.insert((k.clone(), ty.clone()));
            body = body.replacen(&m[0], &format!("    {} {};", k, name), 1);
            body = rx(&format!(r"(?m)^(\s*){} = ", name)).replace_all(&body, |c: &Captures| format!("{}{}.v = ", &c[1], name)).into_owned();
        }
    }
    if kinds.is_empty() {
        return text.to_string();
    }
    let text = body;
    let decl: String = kinds.iter().map(|(a, b)| format!("struct {} {{ volatile {} v; }};\n", a, b)).collect();
    match sig_re(va).find(&text) {
        Some(m) => format!("{}{}\n{}", &text[..m.start()], decl, &text[m.start()..]),
        None => text,
    }
}

fn vcall() -> &'static Regex {
    re!(r"^(\s*(?:\w+ = \([\w ]+\))?)\(\((vc\d+)\*\)\((\w+)\)\)->s(\d+)\((.*)\);$")
}

pub fn tail_blocks(text: &str, va: u64) -> LR<String> {
    let Some(m) = rx(&format!(r"(?m)^\S[^\n]* FUN_{:x}\([^\n]*\)\n\{{\n", va)).find(text) else { return Ok(text.to_string()) };
    let head = &text[..m.end()];
    let lines: Vec<&str> = text[m.end()..].split('\n').collect();
    let body = lines.join("\n");
    let esc_: Vec<String> = re!(r"&(v_l\w+|lframe)\b").captures_iter(&body).map(|c| c[1].to_string())
        .collect::<BTreeSet<_>>().into_iter().collect();
    let mut decl: HashMap<String, usize> = HashMap::new();
    for (n, ln) in lines.iter().enumerate() {
        if let Some(d) = re!(r"^    [^\s(][^;()]* (\w+);$").captures(ln) {
            if esc_.contains(&d[1].to_string()) {
                decl.insert(d[1].to_string(), n);
            }
        }
    }
    if esc_.is_empty() || esc_.iter().any(|x| !decl.contains_key(x)) {
        return Ok(text.to_string());
    }
    let Some(nd) = lines.iter().enumerate().filter(|(_, ln)| re!(r"^    [^\s(][^;=()]* \w+(\[\d+\])?;$").is_match(ln)
        || ln.starts_with("    struct {")).map(|(n, _)| n).max() else { return verr() };
    let ndecl = nd + 1;
    let mut names: BTreeSet<String> = esc_.iter().cloned().collect();
    loop {
        let mut more: BTreeSet<String> = BTreeSet::new();
        for q in re!(r"(?m)^\s*(v\d+) = \(__int64\)\((\(__int64\)&)?(\w+)\);$").captures_iter(&body) {
            if names.contains(&q[3]) && (q.get(2).is_some() || !esc_.contains(&q[3].to_string())) {
                more.insert(q[1].to_string());
            }
        }
        let more: BTreeSet<String> = more.difference(&names).cloned().collect();
        if more.is_empty() {
            break;
        }
        names.extend(more);
    }
    let pat = rx(&format!(r"\b({})\b", names.iter().cloned().collect::<Vec<_>>().join("|")));
    let uses: Vec<usize> = (ndecl..lines.len()).filter(|&n| pat.is_match(lines[n])).collect();
    if uses.is_empty() {
        return Ok(text.to_string());
    }
    let (mut depth, mut before, mut after) = (1i64, vec![], vec![]);
    for ln in &lines {
        before.push(depth);
        depth += ln.matches('{').count() as i64 - ln.matches('}').count() as i64;
        after.push(depth);
    }
    let Some(first) = (ndecl..=uses[0]).filter(|&j| before[j] == 1).max() else { return verr() };
    let last = (*uses.last().unwrap()..lines.len()).filter(|&j| after[j] == 1).min();
    let Some(last) = last else { return Ok(text.to_string()) };
    if last + 1 >= lines.len() || !lines[last + 1..].iter().any(|l| l.trim().starts_with("return") || vcall().is_match(l)
        || re!(r"^\s*FUN_").is_match(l)) {
        return Ok(text.to_string());
    }
    let dvals: HashSet<usize> = decl.values().copied().collect();
    let mut out: Vec<String> = vec![];
    for (n, ln) in lines.iter().enumerate() {
        if dvals.contains(&n) {
            continue;
        }
        if n == first {
            out.push("    {".into());
            out.extend(esc_.iter().map(|x| format!("    {}", lines[decl[x]])));
        }
        out.push(if first <= n && n <= last && !ln.trim().is_empty() { format!("    {}", ln) } else { ln.to_string() });
        if n == last {
            out.push("    }".into());
        }
    }
    let mut vcs: HashMap<String, String> = HashMap::new();
    for st in re!(r"(?m)^struct (vc\d+) \{\n((?:    virtual [^\n]*\n)+)\};").captures_iter(head) {
        vcs.insert(st[1].to_string(), st[2].trim().split('\n').last().unwrap().trim().to_string());
    }
    for n in 0..out.len().saturating_sub(1) {
        let Some(v) = vcall().captures(&out[n]) else { continue };
        if !out[n + 1].trim().starts_with("return") || !vcs.contains_key(&v[2]) {
            continue;
        }
        let Some(dm) = re!(r"virtual (.+) s(\d+)\((.*)\);$").captures(&vcs[&v[2]]) else { continue };
        if dm[2] != v[4] {
            continue;
        }
        let mut tys = vec!["__int64".to_string()];
        tys.extend(dm[3].split(", ").filter(|t| !t.is_empty()).map(|s| s.to_string()));
        let mut args = vec![format!("(__int64)({})", &v[3])];
        if !v[5].is_empty() {
            args.push(v[5].to_string());
        }
        out[n] = format!("{}(({} (*)({}))(*(__int64*)(*(__int64*)({}) + {})))({});", &v[1], &dm[1], tys.join(", "), &v[3],
                         8 * v[4].parse::<i64>().unwrap(), args.join(", "));
    }
    Ok(format!("{}{}", head, out.join("\n")))
}

pub fn null_join_accessors(text: &str, va: u64) -> String {
    let mut kinds: BTreeSet<(String, i64, String)> = BTreeSet::new();
    let head = re!(r"(?m)^(\s*)if \((v\d+) != \(__int64\)0\) \{\n");
    let text = sub2(text, head, |c, rest| {
        let (i, v) = (esc(&c[1]), esc(&c[2]));
        let r = rx(&format!(r"\A{i}    {v} = \(__int64\)\(\*\(([\w ]+)\*\)\(\(char\*\)\({v}\)( \+ (\d+))?\)\);\n{i}\}}\n"));
        let m = r.captures(rest)?;
        let after = &rest[m.get(0).unwrap().end()..];
        if !rx(&format!(r"\A{i}if \(\(?{v} [!=]= \(__int64\)0\)")).is_match(after) {
            return None;
        }
        let off: i64 = m.get(3).map_or(0, |x| x.as_str().parse().unwrap());
        let name = format!("Acc_{}_{}", off, m[1].replace(' ', "_"));
        kinds_push(&name, off, &m[1]);
        Some((m.get(0).unwrap().end(), format!("{}{} = {} ? (__int64)(({}*)({}))->Get() : 0;\n", &c[1], &c[2], &c[2], name, &c[2])))
    });
    KINDS.with(|k| kinds.extend(k.borrow_mut().drain(..)));
    if kinds.is_empty() {
        return text;
    }
    let decl: String = kinds.iter().map(|(n, off, ty)| format!("struct {} {{ {}{} f; {} Get() const {{ return f; }} }};\n", n,
        if *off != 0 { format!("char pad[{}]; ", off) } else { String::new() }, ty, ty)).collect();
    match sig_re(va).find(&text) {
        Some(m) => format!("{}{}\n{}", &text[..m.start()], decl, &text[m.start()..]),
        None => text,
    }
}

thread_local! {
    static KINDS: std::cell::RefCell<Vec<(String, i64, String)>> = std::cell::RefCell::new(vec![]);
}

fn kinds_push(n: &str, off: i64, ty: &str) {
    KINDS.with(|k| k.borrow_mut().push((n.to_string(), off, ty.to_string())));
}

fn gpcall() -> &'static Regex {
    re!(r"\(\(([\w ]+?) \(\*\)\(([^()]*)\)\)\(\(__int64\)\(\*\(__int64\*\)(g_[0-9a-f]+)\)\)\)\(")
}

pub fn global_fnptrs(text: &str) -> String {
    let mut text = text.to_string();
    let mut sigs: Vec<(String, BTreeSet<(String, String)>)> = vec![];
    for m in gpcall().captures_iter(&text) {
        let k = (m[1].to_string(), m[2].to_string());
        match sigs.iter_mut().find(|x| x.0 == m[3]) {
            Some(x) => {
                x.1.insert(k);
            }
            None => sigs.push((m[3].to_string(), [k].into_iter().collect())),
        }
    }
    for (g, s) in sigs {
        if s.len() != 1 {
            continue;
        }
        let (rt, args) = s.into_iter().next().unwrap();
        let uses = rx(&format!(r"\b{}\b", g)).find_iter(&text).count();
        let calls = gpcall().captures_iter(&text).filter(|m| m[3] == g).count();
        let decl = format!("extern unsigned char {}[];", g);
        if !text.contains(&decl) || uses != calls + 1 {
            continue;
        }
        text = text.replace(&decl, &format!("extern {} (*{})({});", rt, g, args));
        text = gpcall().replace_all(&text, |m: &Captures| if m[3] == g { format!("{}(", &m[3]) } else { m[0].to_string() }).into_owned();
    }
    text
}

fn tsize(t: &str) -> Option<i64> {
    Some(match t {
        "unsigned char" | "char" => 1,
        "unsigned short" | "short" => 2,
        "int" | "unsigned int" | "float" => 4,
        "__int64" | "double" => 8,
        _ => return None,
    })
}

pub fn slot_structs(text: &str) -> String {
    let mut decls: HashMap<String, (String, String)> = HashMap::new();
    for m in re!(r"(?m)^    ([\w ]+) (v_lh\d+(?:_\d+)?);$").captures_iter(text) {
        decls.insert(m[2].to_string(), (m[1].to_string(), m[0].to_string()));
    }
    let bases: BTreeSet<String> = decls.keys().filter(|n| n.matches('_').count() == 2).map(|n| n.split('_').nth(1).unwrap().to_string()).collect();
    let mut text = text.to_string();
    for base in bases {
        let root = format!("v_{}", base);
        if !decls.contains_key(&root) || !rx(&format!(r"&{}\b", root)).is_match(&text) {
            continue;
        }
        let mut parts: Vec<(i64, String)> = vec![(0, root.clone())];
        for n in decls.keys() {
            if n.starts_with(&format!("{}_", root)) {
                parts.push((n.split('_').nth(2).unwrap().parse().unwrap(), n.clone()));
            }
        }
        parts.sort();
        let (mut fields, mut at, mut ok) = (vec![], 0i64, true);
        for (off, n) in &parts {
            let ty = &decls[n].0;
            let Some(sz) = tsize(ty) else { ok = false; break };
            if *off < at || off % sz != 0 {
                ok = false;
                break;
            }
            if *off > at {
                fields.push(format!("char p{}[{}];", at, off - at));
            }
            fields.push(format!("{} f{};", ty, off));
            at = off + sz;
        }
        if !ok {
            continue;
        }
        for (off, n) in &parts[1..] {
            text = text.replace(&format!("{}\n", decls[n].1), "");
            text = rx(&format!(r"\b{}\b", n)).replace_all(&text, format!("{}.f{}", root, off).as_str()).into_owned();
        }
        let fj = fields.join(" ");
        text = text.replace(&decls[&root].1, &format!("    struct {{ {} }} {};", fj, root));
        let r = rx(&format!(r"{}\b", root));
        let t2 = text.clone();
        let mut out = String::new();
        let mut last = 0;
        for c in find_lb(&r, &t2, |ch| ch == '&' || ch.is_alphanumeric() || ch == '_') {
            let m = c.get(0).unwrap();
            if t2[m.end()..].starts_with('.') {
                continue;
            }
            out.push_str(&t2[last..m.start()]);
            out.push_str(&format!("{}.f0", root));
            last = m.end();
        }
        out.push_str(&t2[last..]);
        text = out.replace(&format!("struct {{ {} }} {}.f0;", fj, root), &format!("struct {{ {} }} {};", fj, root));
    }
    text
}

pub fn drop_unused_decls(text: &str, va: u64) -> String {
    let Some(m) = rx(&format!(r"(?m)^\S[^\n]* FUN_{:x}\([^\n]*\)\n\{{\n", va)).find(text) else { return text.to_string() };
    let body = &text[m.end()..];
    let mut out = vec![];
    for ln in body.split('\n') {
        if let Some(d) = re!(r"^    [\w ]+ (\w+);$").captures(ln) {
            if rx(&format!(r"\b{}\b", esc(&d[1]))).find_iter(body).count() == 1 {
                continue;
            }
        }
        out.push(ln);
    }
    format!("{}{}", &text[..m.end()], out.join("\n"))
}

pub fn zero_pairs(text: &str) -> String {
    let mut out = vec![];
    for ln in text.split('\n') {
        let Some(m) = zstore().captures(ln) else {
            out.push(ln.to_string());
            continue;
        };
        let off: i64 = m.get(4).map_or(0, |x| x.as_str().parse().unwrap());
        for o in [off, off + 4] {
            out.push(format!("{}*(int*)((char*){}{}) = (int)0;", &m[1], &m[2], if o != 0 { format!(" + {}", o) } else { String::new() }));
        }
    }
    out.join("\n")
}

pub fn select_arms(text: &str) -> String {
    let head = re!(r"(?m)^(\s*)(v\d+) = \(__int64\)\((v\d+|\(__int64\)\(a\d+\)) \+ \(__int64\)(\d+)\);\n");
    sub2(text, head, |c, rest| {
        let (i, v2, g3, g4) = (esc(&c[1]), esc(&c[2]), esc(&c[3]), esc(&c[4]));
        let r = rx(&format!(r"(?m)\A{i}if \((.+)\) \{{\n{i}    {v2} = \(__int64\)\(\*\(__int64\*\)\(\(char\*\)\({g3}\) \+ {g4}\)\);\n{i}\}}$"));
        let m = r.captures(rest)?;
        Some((m.get(0).unwrap().end(), format!("{}{} = !({}) ? (__int64)({} + (__int64){}) : (__int64)(*(__int64*)((char*)({}) + {}));",
            &c[1], &c[2], &m[1], &c[3], &c[4], &c[3], &c[4])))
    })
}

pub fn float_negs(text: &str) -> String {
    let flt: HashSet<String> = re!(r"(?m)^    (?:float|double) (v\d+);$").captures_iter(text).map(|c| c[1].to_string()).collect();
    re!(r"(?m)!\(((?:v\d+|\((?:float|double)\)[^;]*?)) (<=?) ([^;]*?)\)\) \{$").replace_all(text, |m: &Captures| {
        let a = &m[1];
        if a.starts_with('v') && !flt.contains(a) {
            return m[0].to_string();
        }
        format!("{} {} {}) {{", a, if &m[2] == "<=" { ">" } else { ">=" }, &m[3])
    }).into_owned()
}

pub fn pre_decrements(text: &str) -> String {
    let head = re!(r"(?m)^(\s*)\*\((int|__int64|short|char)\*\)(\(\(char\*\)\(\w+\)(?: \+ \d+)?\)) ([-+])= \(");
    sub2(text, head, |c, rest| {
        let (i, t, g3) = (esc(&c[1]), esc(&c[2]), esc(&c[3]));
        let r = rx(&format!(r"(?m)\A{t}\)1;\n{i}if \(\({t}\)\*\({t}\*\){g3} (==|!=) \({t}\)0\) \{{$"));
        let m = r.captures(rest)?;
        Some((m.get(0).unwrap().end(), format!("{}if ({}*({}*){} {} ({})0) {{", &c[1], if &c[4] == "-" { "--" } else { "++" },
            &c[2], &c[3], &m[1], &c[2])))
    })
}

pub fn bit_slots(text: &str, slot_tys: &BTreeMap<String, BTreeSet<String>>) -> String {
    let mut text = text.to_string();
    for (nm, tys) in slot_tys {
        for sz in [4, 8] {
            let (flt_t, ints_t) = if sz == 4 { ("e004", ["1004", "2004"]) } else { ("e008", ["1008", "2008"]) };
            if !tys.contains(flt_t) || !ints_t.iter().any(|t| tys.contains(*t)) {
                continue;
            }
            let v = format!("v{}", nm);
            let Some(m) = rx(&format!(r"(?m)^    ([\w ]+) {};$", esc(&v))).captures(&text) else { continue };
            let decl = m[1].to_string();
            let flt = if sz == 4 { "float" } else { "double" };
            let ints = if sz == 4 { ["int", "unsigned int"] } else { ["__int64", "unsigned __int64"] };
            let other = if decl == flt {
                ints.iter().map(|t| esc(t)).collect::<Vec<_>>().join("|")
            } else if ints.contains(&decl.as_str()) {
                esc(flt)
            } else {
                continue;
            };
            if decl == flt && !tys.contains("nz") {
                text = rx(&format!(r"(?m)^(\s*){} = (\((?:{})\)[^;]*);$", esc(&v), other))
                    .replace_all(&text, |q: &Captures| format!("{}{} = ({})({});", &q[1], v, flt, &q[2])).into_owned();
            }
            text = rx(&format!(r"(?m)^(\s*){} = \(({})\)", esc(&v), other))
                .replace_all(&text, |q: &Captures| format!("{}*({}*)&{} = ({})", &q[1], &q[2], v, &q[2])).into_owned();
            text = rx(&format!(r"\(({})\)\({}\)", other, esc(&v)))
                .replace_all(&text, |q: &Captures| format!("(*({}*)&{})", &q[1], v)).into_owned();
        }
    }
    text
}

pub fn eh_wrap(body: &str, mode: &str, ret: &str) -> LR<String> {
    let lines: Vec<&str> = body.split('\n').collect();
    if lines[0] != "{" || *lines.last().unwrap() != "}" {
        return Err(LErr { kind: "AssertionError".into(), msg: String::new() });
    }
    let mut k = 1;
    while k < lines.len() - 1 && (re!(r"^    [\w ]+\*? \w+(\[\d+\])?;$").is_match(lines[k]) || lines[k].starts_with("    struct {")) {
        k += 1;
    }
    let inner: Vec<String> = lines[k..lines.len() - 1].iter().map(|l| if l.trim().is_empty() { l.to_string() } else { format!("    {}", l) }).collect();
    let tail: Vec<&str> = if mode == "try" {
        vec!["    } catch (...) {", "        throw;", "    }"]
    } else if ret != "void" {
        vec!["    } catch (...) {", "    }", "    return 0;"]
    } else {
        vec!["    } catch (...) {", "    }"]
    };
    let mut out: Vec<String> = lines[..k].iter().map(|s| s.to_string()).collect();
    out.push("    try {".into());
    out.extend(inner);
    out.extend(tail.iter().map(|s| s.to_string()));
    out.push("}".into());
    Ok(out.join("\n"))
}

/// re.sub(r"(?<![\w.])-2147483648(?![\w.])", "(-2147483647 - 1)", text)
pub fn int_min(text: &str) -> String {
    let r = re!(r"-2147483648");
    let mut out = String::new();
    let mut last = 0;
    let wd = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    for m in r.find_iter(text) {
        let prev = text[..m.start()].chars().next_back();
        let next = text[m.end()..].chars().next();
        if prev.map_or(false, wd) || next.map_or(false, wd) {
            continue;
        }
        out.push_str(&text[last..m.start()]);
        out.push_str("(-2147483647 - 1)");
        last = m.end();
    }
    out.push_str(&text[last..]);
    out
}

