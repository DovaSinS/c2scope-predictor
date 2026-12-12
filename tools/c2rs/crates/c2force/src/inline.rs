//! Inline decisions (docs/c2/c2force.md "Inline decisions"): `inline FUNC PATH yes|no` lines, the sites c2's
//! inliner weighed (`# c2force inline-site`), their report, and the x64 inline derive (derive_inline64).

use crate::{count, die, re, say, Counts, FUNC_MAX};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// inline_line(func, path, yn, where): the directive line, checked as the DLL reads it.
pub fn inline_line(func: &str, path: &str, yn: &str, wh: &str) -> String {
    let segs: Vec<&str> = path.split('/').collect();
    let seg = re!(r"^[^\s/#]+(?:#[1-9]\d*)?$");
    if !(yn == "yes" || yn == "no") || !segs.iter().all(|s| seg.is_match(s)) || segs.len() > 32 || path.chars().count() > 4095 {
        die(&format!("c2force: {}: want `inline FUNC CALLEE[#k] yes|no` (or a PATH A[#i]/B[#j]/CALLEE[#k] of at most 32 \
                      sites, 4095 characters; #k from 1)", wh));
    }
    if func.chars().count() > FUNC_MAX || segs.iter().any(|s| s.split('#').next().unwrap().chars().count() > FUNC_MAX) {
        die(&format!("c2force: {}: a name longer than {} characters (FNMAX)", wh, FUNC_MAX));
    }
    format!("inline {} {} {}", func, path, yn)
}

/// parse_inline: --force inline:[CALLER,]PATH=yes|no / inlinelog:[CALLER] -> the directive line.
pub fn parse_inline(text: &str, fname: &str) -> String {
    if let Some(c) = text.strip_prefix("inlinelog:") {
        return format!("inlinelog {}", if c.is_empty() { fname } else { c });
    }
    let Some(m) = re!(r"^inline:(?:([^,=\s]+),)?([^,=\s]+)=(yes|no)$").captures(text) else {
        die(&format!("c2force: --force {}: want inline:[CALLER,]CALLEE[#k]=yes|no (a nested site: A[#i]/CALLEE[#k])", crate::py_repr(text)))
    };
    inline_line(m.get(1).map(|x| x.as_str()).unwrap_or(fname), &m[2], &m[3], &format!("--force {}", crate::py_repr(text)))
}

pub fn is_inline(line: &str) -> bool {
    matches!(line.split_whitespace().next(), Some("inline") | Some("inlinelog"))
}

#[derive(Clone, Debug)]
pub struct Site {
    pub func: String,
    pub seq: i64,
    pub path: String,
    pub callee: String,
    pub depth: i64,
    pub limit: i64,
    pub line: i64,
    pub cost: Option<bool>,
    pub sict: bool,
    pub inlined: bool,
}

/// inline_sites(log, fname)
pub fn inline_sites(log: &str, fname: Option<&str>) -> Vec<Site> {
    let r = re!(r"^# c2force inline-site (\S+) (\d+) (\S+) depth (\d+) limit (-?\d+) line (\d+) cost (\S+) sict (\d+) -> (inline|call)$");
    let mut out = vec![];
    for ln in trace::driver::py_splitlines(log) {
        let Some(m) = r.captures(ln) else { continue };
        if let Some(f) = fname {
            if !(m[1] == *f || m[1] == format!("_{}", f)) {
                continue;
            }
        }
        out.push(Site {
            func: m[1].into(), seq: m[2].parse().unwrap(), path: m[3].into(),
            callee: m[3].split('/').last().unwrap().split('#').next().unwrap().into(), depth: m[4].parse().unwrap(),
            limit: m[5].parse().unwrap(), line: m[6].parse().unwrap(),
            cost: if &m[7] == "-" { None } else { Some(&m[7] == "yes") }, sict: &m[8] == "1", inlined: &m[9] == "inline",
        });
    }
    out.sort_by(|a, b| (a.func.as_str(), a.seq).cmp(&(b.func.as_str(), b.seq)));
    out
}

pub fn print_sites(sites: &[Site], head: &str) {
    say(&format!("{} ({}; `inline FUNC PATH yes|no`, PATH as listed, a nested site after its enclosing one):", head, sites.len()));
    for s in sites {
        let why = match s.cost {
            Some(c) => format!("the cost model said {}", if c { "yes" } else { "no" }),
            None => "decided before the cost model (__forceinline, the depth limit, or the IL-size path)".into(),
        };
        say(&format!("#   {:<48} depth {} line {:<4} {:<6} ({})", s.path, s.depth, s.line, if s.inlined { "INLINE" } else { "call" }, why));
    }
}

/// report_inline(idirs, log, dead, calls): one line per inline directive; `dead` gets the indices into idirs.
pub fn report_inline(idirs: &[String], log: &str, dead: &mut crate::Dead, calls: &dyn Fn(&str) -> Vec<String>) -> Counts {
    let mut counts = Counts::new();
    let mut num: HashMap<String, i64> = HashMap::new();
    let indire = re!(r"^# c2force (\d+) directive (inline(?:log)? .*)$");
    let inev = re!(r"^# c2force (\d+) (applied|same|refused) (\S+) inline (\S+) (yes|no): (.*)$");
    let lines = trace::driver::py_splitlines(log);
    for ln in &lines {
        if let Some(m) = indire.captures(ln) {
            num.entry(crate::squash(&m[2])).or_insert(m[1].parse().unwrap());
        }
    }
    let mut ev: BTreeMap<i64, Vec<(String, String, String)>> = BTreeMap::new();
    for ln in &lines {
        if let Some(m) = inev.captures(ln) {
            ev.entry(m[1].parse().unwrap()).or_default().push((m[2].into(), m[4].into(), m[6].into()));
        }
    }
    let sites = inline_sites(log, None);
    for (k, line) in idirs.iter().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f[0] == "inlinelog" {
            continue;
        }
        let head = format!("  inline {:<36} {:<3}", f[2], f[3]);
        let Some(n) = num.get(&f.join(" ")) else {
            say(&format!("{} BAD directive (the DLL could not read it)", head));
            count(&mut counts, "bad");
            dead.add(k);
            continue;
        };
        let es = ev.get(n).cloned().unwrap_or_default();
        let ap: Vec<_> = es.iter().filter(|e| e.0 == "applied").collect();
        let rf: Vec<_> = es.iter().filter(|e| e.0 == "refused").collect();
        if !ap.is_empty() {
            say(&format!("{} applied  {} site(s): {}", head, ap.len(),
                         ap.iter().take(4).map(|e| format!("{} ({})", e.1, e.2)).collect::<Vec<_>>().join("; ")));
            count(&mut counts, "applied");
            for e in &es {
                if e.0 != "applied" {
                    say(&format!("      also {} at {}: {}", e.0, e.1, e.2));
                }
            }
        } else if !rf.is_empty() {
            say(&format!("{} REFUSED  {}", head, rf.iter().take(3).map(|e| format!("{}: {}", e.1, e.2)).collect::<Vec<_>>().join("; ")));
            count(&mut counts, "refused");
            dead.add(k);
        } else if !es.is_empty() {
            say(&format!("{} same     (the compiler's own choice: {})", head,
                         es.iter().take(3).map(|e| format!("{}: {}", e.1, e.2)).collect::<Vec<_>>().join("; ")));
            count(&mut counts, "same");
            dead.add(k);
        } else {
            let callee = f[2].split('/').last().unwrap().split('#').next().unwrap();
            let mine: Vec<&Site> = sites.iter().filter(|s| s.func == f[1] || s.func == format!("_{}", f[1])).collect();
            let of: Vec<&str> = mine.iter().filter(|s| s.callee == callee || s.callee == format!("_{}", callee)).map(|s| s.path.as_str()).collect();
            let why = if !of.is_empty() {
                format!("no site {} in {}; the sites of {}: {}", f[2], f[1], callee, of.iter().take(8).cloned().collect::<Vec<_>>().join(", "))
            } else {
                format!("c2 never weighed a call to {} in {}: not an inline candidate (InlCallTupleIsCandidate: a callee with try / \
                         __try, varargs, __declspec(noinline), its address taken, self-recursive, returning a class with a destructor \
                         by value, unwind state into a caller without EH state; or an indirect / virtual call); `--force inlinelog:` \
                         lists the sites it weighs", callee, f[1])
            };
            let ours = calls(f[1]);
            let called = ours.iter().any(|c| c == callee || *c == format!("_{}", callee));
            if f[3] == "yes" && called && of.is_empty() {
                say(&format!("{} REFUSED  not a candidate: {}", head, why));
                count(&mut counts, "refused");
            } else {
                say(&format!("{} not reached: {}", head, why));
                count(&mut counts, "not reached");
            }
            dead.add(k);
        }
    }
    counts
}

type Stretch = (Option<i64>, i64);

/// call_stretches(a, b, srcl, targets, x64): (near, mine, more, less)
pub fn call_stretches(a: &[String], b: &[String], targets: &[String], x64: bool) -> (Vec<Stretch>, Vec<(usize, String)>, Vec<Stretch>, Vec<Stretch>) {
    let sh = |t: &str| -> String {
        if t.starts_with("call") {
            return "call".into();
        }
        let r = if x64 {
            re!(r"\b(?:[re]?[abcd]x|[abcd][lh]|[re]?[sd]i|[sd]il|[re]?[sb]p|[sb]pl|r(?:[89]|1[0-5])[dwb]?|x?mm\d+)\b")
        } else {
            re!(r"\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p)\b")
        };
        let t = r.replace_all(t, "R");
        re!(r"\b(?:0x[0-9a-f]+|\d+)\b").replace_all(&t, "N").into_owned()
    };
    let sa: Vec<String> = a.iter().map(|x| sh(x)).collect();
    let sb: Vec<String> = b.iter().map(|x| sh(x)).collect();
    let (ia, ib) = metrics::intern(&sa, &sb);
    let (mut near, mut mine, mut more, mut less) = (vec![], vec![], vec![], vec![]);
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&ia, &ib) {
        if tag == metrics::Tag::Equal {
            continue;
        }
        let line: Option<i64> = None;      // x64: no source lines
        let nb = b[j1..j2].iter().filter(|x| x.starts_with("call")).count() as i64;
        let na: Vec<usize> = (i1..i2).filter(|&i| a[i].starts_with("call")).collect();
        for _ in 0..(nb - na.len() as i64).max(0) {
            near.push((line, ((i2 - i1) as i64 - (j2 - j1) as i64 + nb).max(1)));
        }
        if na.len() as i64 > nb {
            mine.extend(na[nb as usize..].iter().map(|&i| (i, targets[i].clone())));
        }
        let d = (i2 - i1) as i64 - (j2 - j1) as i64;
        if d >= 2 {
            more.push((line, d));
        } else if d <= -2 {
            less.push((line, -d));
        }
    }
    (near, mine, more, less)
}

/// inline_cands(fname, sites, size, fit, near, mine, more, less, net, seen) -> (lines, names, inlined, kept)
#[allow(clippy::too_many_arguments)]
pub fn inline_cands(fname: &str, sites: &[Site], size: &HashMap<String, Option<i64>>, fit: &dyn Fn(&Site, &[Stretch]) -> (i64, i64),
                    near: &[Stretch], mine: &[(usize, String)], more: &[Stretch], less: &[Stretch], net: i64, seen: &BTreeSet<String>)
                    -> (Vec<(String, Option<Site>)>, BTreeSet<String>, usize, usize) {
    let names: BTreeSet<String> = mine.iter().map(|x| x.1.clone()).collect();
    let inl: Vec<&Site> = sites.iter().filter(|s| s.inlined).collect();
    let kept: Vec<&Site> = sites.iter().filter(|s| !s.inlined && s.cost == Some(false)).collect();
    let sz = |c: &str| size.get(c).cloned().flatten().unwrap_or(0);
    let mut cands: Vec<(Site, &str)> = vec![];
    if !near.is_empty() {
        let mut v = inl.clone();
        v.sort_by_key(|s| (fit(s, near), s.depth, s.seq));
        cands.extend(v.into_iter().map(|s| (s.clone(), "no")));
    }
    if !names.is_empty() {
        cands.extend(kept.iter().filter(|s| names.contains(&s.callee)).map(|s| ((*s).clone(), "yes")));
    }
    let mut plain: indexmap::IndexMap<String, &Site> = indexmap::IndexMap::new();
    let src: Vec<&Site> = if net > 0 || !more.is_empty() { inl.clone() } else if net < 0 || !less.is_empty() { kept.clone() } else { vec![] };
    for s_ in src {
        if sz(&s_.callee) >= 3 {
            plain.entry(s_.callee.clone()).or_insert(s_);
        }
    }
    let yn = if net > 0 || !more.is_empty() { "no" } else { "yes" };
    let mut pk: Vec<&String> = plain.keys().collect();
    pk.sort_by_key(|c| ((sz(c) - net.abs()).abs(), -sz(c), plain[*c].seq));
    for c in pk.into_iter().take(4) {
        let mut s = plain[c].clone();
        s.path = c.clone();
        cands.push((s, yn));
    }
    if yn == "no" {
        let mut top: Vec<&Site> = inl.iter().copied().filter(|s_| s_.depth == 1 && sz(&s_.callee) >= 3).collect();
        top.sort_by_key(|s_| (-sz(&s_.callee), s_.seq));
        cands.extend(top.into_iter().take(4).map(|s| (s.clone(), "no")));
    }
    let mut lines: Vec<(String, Option<Site>)> = vec![];
    let mut dup: BTreeSet<String> = BTreeSet::new();
    for (s, yn) in cands {
        let ln = inline_line(fname, &s.path, yn, "derived");
        if !seen.contains(&ln) && !dup.contains(&ln) {
            dup.insert(ln.clone());
            lines.push((ln, Some(s)));
        }
    }
    let mut per: indexmap::IndexMap<(String, String), usize> = indexmap::IndexMap::new();
    for (ln, s) in &lines {
        *per.entry((s.as_ref().unwrap().callee.clone(), ln.split_whitespace().last().unwrap().to_string())).or_insert(0) += 1;
    }
    for ((c, yn), n) in per {
        let ln = inline_line(fname, &c, &yn, "derived");
        if n > 1 && !seen.contains(&ln) && !dup.contains(&ln) {
            lines.push((ln, None));
        }
    }
    (lines, names, inl.len(), kept.len())
}

/// derive_inline64(src, cl, keep, fname, orig, log0, obj0, given, cap) -> (the derived lines, (log, obj)).
#[allow(clippy::too_many_arguments)]
pub fn derive_inline64(src: &str, cl: &[String], keep: &str, fname: &str, orig: &[(String, String)], log0: String, obj0: String,
                       given: &[String], cap: usize) -> (Vec<String>, (String, String)) {
    let first = |k: &str| k.split_whitespace().next().unwrap_or("").to_string();
    let n_orig = orig.iter().filter(|(_, k)| first(k) == "call").count() as i64;
    let mut cur: Vec<String> = given.to_vec();
    let (mut cur_log, mut cur_obj) = (log0, obj0);
    let mut out = vec![];
    let mut seen: BTreeSet<String> = cur.iter().cloned().collect();
    let score = |obj: &str| -> ((i64, i64, i64), Option<crate::x64::F64>) {
        let Some(f) = crate::x64::obj_func64(obj, fname) else { return ((999999, 999999, 999999), None) };
        let m = metrics::x64::metrics(orig, &f.rows, None);
        let nc = f.rows.iter().filter(|(_, k)| first(k) == "call").count() as i64;
        (((nc - n_orig).abs(), m.edits_noreg as i64, m.edits as i64), Some(f))
    };
    let (mut best, mut f) = score(&cur_obj);
    say(&format!("# inline derive against the original: calls the original {}, ours {} ({} apart); shape {} edits {}", n_orig,
                 f.as_ref().map(|f| f.rows.iter().filter(|(_, k)| first(k) == "call").count() as i64).unwrap_or(-1), best.0, best.1, best.2));
    let (mut compiles, mut rnd) = (0usize, 0);
    while let Some(ff) = f.as_ref() {
        if best.2 == 0 || compiles >= cap {
            break;
        }
        rnd += 1;
        let sites = inline_sites(&cur_log, Some(fname));
        let r = crate::x64::rows_x64(&ff.rows, Some(ff));
        let callee = r.callee.clone().unwrap_or_default();
        let a: Vec<String> = ff.rows.iter().map(|x| x.1.clone()).collect();
        let b: Vec<String> = orig.iter().map(|x| x.1.clone()).collect();
        let tg: Vec<String> = r.r.iter().map(|(ad, _, _)| callee.get(ad).cloned().unwrap_or_default()).collect();
        let (near, mine, more, less) = call_stretches(&a, &b, &tg, true);
        let mut size: HashMap<String, Option<i64>> = HashMap::new();
        for s_ in &sites {
            if !size.contains_key(&s_.callee) {
                let g = crate::x64::obj_func64(&cur_obj, &s_.callee);
                size.insert(s_.callee.clone(), g.map(|g| g.rows.len() as i64));
            }
        }
        let fit = |s_: &Site, blocks: &[Stretch]| -> (i64, i64) {
            let n = size.get(&s_.callee).cloned().flatten().unwrap_or(0);
            blocks.iter().map(|(_x, u)| (if n != 0 { (n - u).abs() } else { 999 }, 0)).min().unwrap_or((999, 0))
        };
        let (mut lines, names, ninl, nkept) = inline_cands(fname, &sites, &size, &fit, &near, &mine, &more, &less,
                                                           ff.rows.len() as i64 - orig.len() as i64, &seen);
        lines.truncate(1.max(8.min(cap - compiles)));
        if lines.is_empty() {
            let nm: Vec<String> = names.iter().cloned().collect();
            let nmj: String = nm.join(", ").chars().take(200).collect();
            say(&format!("#   no candidate site: {} call(s) only the original makes, {} only ours makes ({}), {} stretch(es) \
                          where ours is longer, {} shorter; {} site(s) weighed, {} inlined, {} kept a call by the cost model",
                         near.len(), mine.len(), if nmj.is_empty() { "none direct".into() } else { nmj }, more.len(), less.len(),
                         sites.len(), ninl, nkept));
            break;
        }
        say(&format!("#   round {}, {} trial(s): {}", rnd, lines.len(),
                     lines.iter().map(|(l, _)| l.splitn(3, ' ').nth(2).unwrap_or("").to_string()).collect::<Vec<_>>().join("; ")));
        let res = crate::x64::pmap(&lines, |k, item| {
            let mut more_l = cur.clone();
            more_l.push(item.0.clone());
            more_l.push(format!("inlinelog {}", fname));
            crate::x64::compile64(src, cl, &std::path::Path::new(keep).join(format!("r{}_{}", rnd, k)).to_string_lossy(),
                                  Some(&[]), &[], &[], &more_l)
        });
        compiles += lines.len();
        let mut pick: Option<((i64, i64, i64), String, String, String)> = None;
        for ((ln, _s), (lg, ob)) in lines.iter().zip(res) {
            seen.insert(ln.clone());
            let (sc, _f) = score(&ob);
            let t: String = ln.splitn(3, ' ').nth(2).unwrap_or("").chars().take(70).collect();
            say(&format!("#     {:<70} calls {} apart, shape {} edits {}", t, sc.0, sc.1, sc.2));
            if sc.0 <= best.0 && (sc.1, sc.2) < (best.1, best.2) && pick.as_ref().map(|p| (sc.1, sc.2) < (p.0 .1, p.0 .2)).unwrap_or(true) {
                pick = Some((sc, ln.clone(), lg, ob));
            }
        }
        let Some(p) = pick else {
            say("#   no trial brought the code closer: stopped");
            break;
        };
        best = p.0;
        cur_log = p.2;
        cur_obj = p.3;
        f = score(&cur_obj).1;
        cur.push(p.1.clone());
        out.push(p.1.clone());
        say(&format!("#   kept: {} (calls {} apart, shape {} edits {})", p.1, best.0, best.1, best.2));
    }
    if compiles >= cap && best.2 != 0 {
        say(&format!("#   the inline derive's {} trial compiles are spent (calls {} apart, shape {})", cap, best.0, best.1));
    }
    (out, (cur_log, cur_obj))
}
