//! The symkeys.py commands that read an export without the allocator search: sites (with the 13.00.9044 `orders`),
//! events, tmps, export (--from: the export written again, symkeys.py's to_json(from_json(..))) and keys --imm
//! (print_imms). Output as tools/symkeys.py, byte for byte (tests/symkeys_cmds_rs_diff.py).

use crate::engine::*;
use crate::model::*;
use crate::text;
use regex::Regex;
use std::collections::HashMap;
use trace::pyjson::J;

fn jn() -> J {
    J::Null
}

fn ji(v: Option<&J>) -> Option<i64> {
    v.and_then(|x| match x {
        J::Int(i) => Some(*i),
        J::Bool(b) => Some(*b as i64),
        _ => None,
    })
}

fn js(v: Option<&J>) -> String {
    v.map(|x| x.py_str()).unwrap_or_else(|| "None".into())
}

/// The raw functions of an export (pyjson: Python's key order), index-aligned with model::load's.
pub fn load_raw(path: &str) -> Vec<J> {
    let t = std::fs::read(path).unwrap_or_else(|e| fail(&format!("{}: {}", path, e)));
    match trace::pyjson::parse(&String::from_utf8_lossy(&t)) {
        Ok(J::List(l)) => l,
        Ok(_) => vec![],
        Err(e) => fail(&format!("{}: {}", path, e)),
    }
}

fn fail(m: &str) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("{}", m);
    std::process::exit(1)
}

fn leafkind(k: i64) -> String {
    text::LEAFKIND.iter().find(|(x, _)| *x == k).map(|(_, v)| v.to_string()).unwrap_or_else(|| format!("kind{}", k))
}

// ---------------------------------------------------------------- events, tmps

pub(crate) fn sort_ordinals(f: &Func) -> HashMap<usize, usize> {
    f.sort_ev.iter().enumerate().map(|(k, &i)| (i, k)).collect()
}

fn inl_text(e: &[J]) -> String {
    short(&format!("{}#{}", js(e.get(1)), ji(e.get(2)).unwrap_or(0)))
}

/// event_text: one event as `events` prints it.
fn event_text(f: &Func, raw: &[J], i: usize) -> String {
    let e = raw[i].list();
    let tag = e[0].as_str().unwrap_or("");
    if tag == "alloc" {
        let s = &f.syms[ji(e.get(1)).unwrap_or(0) as usize];
        return format!("alloc {} key {} {} line {}", s.cls.name(), s.key, s.label, s.line);
    }
    if tag == "inl+" || tag == "spl+" {
        return format!("{} {} (call line {})", if tag == "inl+" { "read inlinee" } else { "splice" }, inl_text(e),
                       ji(e.get(3)).unwrap_or(0));
    }
    if tag == "inl-" || tag == "spl-" {
        return format!("{} end", if tag == "inl-" { "read inlinee" } else { "splice" });
    }
    e.iter().take(3).map(|x| x.py_str()).collect::<Vec<_>>().join(" ")
}

pub fn print_events(m: &Model, raw: &J) {
    let f = m.f;
    let evs = raw.get("events").map(|x| x.list().clone()).unwrap_or_default();
    println!("#### {}", f.name.as_deref().unwrap_or("None"));
    println!("# the first column is the event index (add:CLASS@#E); a sort's `K` is its ordinal as `swap FUNC K` takes it");
    let ordk = sort_ordinals(f);
    for (i, ev) in evs.iter().enumerate() {
        let e = ev.list();
        let tag = e[0].as_str().unwrap_or("");
        match tag {
            "alloc" => {
                let s = &f.syms[ji(e.get(1)).unwrap_or(0) as usize];
                println!("{:>6} alloc {:<5} key {:>5}  {:<26} {} line {}", i, s.cls.name(), s.key, s.label, s.creator, s.line);
            }
            "free" => {
                let c = e.get(2).filter(|x| x.truthy()).map(|x| x.py_str()).unwrap_or_else(|| "-".into());
                println!("{:>6} free  {:<5} key {:>5}", i, c, ji(e.get(1)).unwrap_or(0));
            }
            "sort" => {
                let so = &f.sorts[ordk[&i]];
                println!("{:>6} sort  K {} pass {} line {} {}: {}", i, ordk[&i], so.pass, so.line, so.opn,
                         so.ops.iter().map(|o| m.opdesc(o)).collect::<Vec<_>>().join(" | "));
            }
            "pool" => {
                let k = ji(e.get(1)).unwrap_or(0);
                println!("{:>6} block {}..{}", i, k, k + 31);
            }
            "inl+" | "spl+" => println!("{:>6} {} {} (call line {})", i, if tag == "inl+" { "read inlinee" } else { "splice" },
                                        inl_text(e), ji(e.get(3)).unwrap_or(0)),
            "inl-" | "spl-" => println!("{:>6} {} end", i, if tag == "inl-" { "read inlinee" } else { "splice" }),
            _ => println!("{:>6} -- {}", i, js(e.get(1))),
        }
    }
    let syms = &f.syms;
    for e in raw.get("orders").map(|x| x.list().clone()).unwrap_or_default() {
        let ops = e.get("ops").unwrap().list();
        let swap = e.get("swap").map_or(false, |x| x.truthy());
        let (o0, o1) = (&ops[0], &ops[1]);
        println!("order pass {} line {} {}: first {} | then {}", js(e.get("npass")), js(e.get("line")), js(e.get("op")),
                 orddesc(syms, if swap { o1 } else { o0 }).trim(), orddesc(syms, if swap { o0 } else { o1 }).trim());
    }
}

pub fn print_tmps(m: &Model, raw: &J, before: Option<&str>, after: Option<&str>) {
    let f = m.f;
    let evs = raw.get("events").map(|x| x.list().clone()).unwrap_or_default();
    let num = |t: Option<&str>| t.map(|t| t.trim_start_matches('#').trim().parse::<i64>()
        .unwrap_or_else(|_| fail(&format!("ValueError: invalid literal for int() with base 10: '{}'", t.trim_start_matches('#')))));
    let hi = num(before);
    let lo = num(after).filter(|&x| x != 0).unwrap_or(0);
    let n = evs.len() as i64;
    let hi = hi.unwrap_or(n);
    println!("#### {}: tmp allocations in events [{}, {})", f.name.as_deref().unwrap_or("None"), lo, hi);
    if hi < n {
        // Python indexes f.events[hi] (a negative index counts from the end)
        let k = if hi < 0 { n + hi } else { hi };
        println!("# event #{} = {}", hi, event_text(f, &evs, k as usize));
    }
    let mut groups: Vec<((String, i64), Vec<usize>)> = vec![];
    let start = if lo < 0 { (n + lo).max(0) } else { lo };
    let end = hi.min(n);
    let end = if end < 0 { n + end } else { end };
    let mut i = start;
    while i < end {
        let e = evs[i as usize].list();
        if e[0].as_str() == Some("alloc") {
            let s = &f.syms[ji(e.get(1)).unwrap_or(0) as usize];
            if s.cls == Cls::Tmp {
                let k = (s.inl.as_deref().map(short).unwrap_or_else(|| "(the function's own code)".into()), s.line);
                match groups.iter_mut().find(|g| g.0 == k) {
                    Some(g) => g.1.push(i as usize),
                    None => groups.push((k, vec![i as usize])),
                }
            }
        }
        i += 1;
    }
    let total: usize = groups.iter().map(|g| g.1.len()).sum();
    println!("# {} tmp allocations; by construct and line (line = offset from the function's first line):", total);
    groups.sort_by_key(|g| std::cmp::Reverse(g.1.len()));
    for ((con, line), v) in &groups {
        let c40: String = con.chars().take(40).collect();
        println!("  {:>4}  {:<40} line {:>4}   events {}{}", v.len(), c40, line,
                 v.iter().take(6).map(|i| format!("#{}", i)).collect::<Vec<_>>().join(", "), if v.len() > 6 { " ..." } else { "" });
    }
}

// ---------------------------------------------------------------- sites

const CREATOR_DEFAULT: &str = "";

fn first_line(f: &Func, src: Option<&[String]>) -> i64 {
    if f.line0 != 0 {
        return f.line0;
    }
    let name = f.name.as_deref().unwrap_or("");
    let rx = Regex::new(r"^\??(?:\?\?\w)?([^@?]+)@").unwrap();
    let (Some(c), Some(src)) = (rx.captures(name), src) else { return 0 };
    // (?<![\w:])(?:\w+::)?NAME\s*\(   (Rust's regex has no look-behind: anchored at each allowed start)
    let at = Regex::new(&format!(r"^(?:\w+::)?{}\s*\(", regex::escape(&c[1]))).unwrap();
    let wordc = |ch: char| ch.is_alphanumeric() || ch == '_' || ch == ':';
    for (i, ln) in src.iter().enumerate() {
        let mut prev: Option<char> = None;
        for (p, ch) in ln.char_indices() {
            if prev.map_or(true, |c| !wordc(c)) && at.is_match(&ln[p..]) {
                return i as i64 + 1;
            }
            prev = Some(ch);
        }
        // the end of the line: an empty suffix never matches `NAME\s*\(`
    }
    let _ = CREATOR_DEFAULT;
    0
}

fn prov(m: &Model, o: &Op, src: Option<&[String]>) -> Vec<String> {
    let f = m.f;
    let mut seen: Vec<usize> = vec![];
    for x in o.syms() {
        if f.syms[x].phase == "opt" && !seen.contains(&x) {
            seen.push(x);
        }
    }
    let r1 = Regex::new(r"/\w+$").unwrap();
    let r2 = Regex::new(r"^@|@\d+$").unwrap();
    let mut out = vec![];
    for x in seen {
        let s = &f.syms[x];
        let mk = r2.replace_all(&r1.replace(&s.creator, ""), "").into_owned();
        let mut t = format!("{}: made by {} at line {}", s.label, mk, s.line);
        let l0 = first_line(f, src);
        if let Some(src) = src {
            let n = l0 + s.line;
            if l0 != 0 && 0 < n && n <= src.len() as i64 {
                let l: String = src[(n - 1) as usize].trim().chars().take(90).collect();
                t += &format!(" (source {}: {})", n, l);
            }
        }
        if let Some(h) = text::lookup(text::CREATOR_HINT, &mk) {
            t += &format!(", {}", h);
        }
        out.push(t);
    }
    out
}

fn line_note(f: &Func) -> String {
    if f.line0 != 0 {
        format!("# line = offset from the function's first line (source line {}): absolute = {} + line", f.line0, f.line0)
    } else {
        "# line = offset from the function's first line (that line was not traced)".into()
    }
}

pub struct SitesArgs<'a> {
    pub line: Option<&'a str>,
    pub pass: Option<i64>,
    pub leaves: bool,
    pub src: Option<Vec<String>>,
}

fn pyint(s: &str) -> i64 {
    s.trim().parse().unwrap_or_else(|_| fail(&format!("ValueError: invalid literal for int() with base 10: '{}'", s)))
}

pub fn print_sites(m: &Model, raw: &J, a: &SitesArgs) {
    let f = m.f;
    let (mut lo, mut hi) = (0i64, 1i64 << 30);
    if let Some(l) = a.line {
        let p: Vec<&str> = l.split('-').collect();
        lo = pyint(p[0]);
        hi = pyint(p[p.len() - 1]);
    }
    let src = a.src.as_deref();
    println!("#### {}: commutative operand sorts (OptLeftWeightTree), first operand = evaluated first / loaded", f.name.as_deref().unwrap_or("None"));
    println!("{}", line_note(f));
    println!("# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based)");
    let pass = a.pass.filter(|&p| p != 0);
    for (k, e) in f.sorts.iter().enumerate() {
        if !(lo <= e.line && e.line <= hi) || pass.map_or(false, |p| e.pass != p) {
            continue;
        }
        let ops = &e.ops;
        if a.leaves && !ops.iter().all(|o| matches!(o.kind, 1 | 2 | 6)) {
            continue;
        }
        let tie = ops.len() > 1 && ops[0].w == ops[1].w;
        println!("K {:>4} pass {} line {:>4} {:<10} 1st {}", k, e.pass, e.line, e.opn,
                 if ops.is_empty() { "-".into() } else { m.opdesc(&ops[0]) });
        for (j, o) in ops.iter().skip(1).enumerate() {
            println!("{:>38} {} {}{}", "", ["2nd", "3rd", "4th", "5th"][j.min(3)],
                     if o.w.is_some() { m.opdesc(o) } else { format!("{} (5th or later: not logged)", leafkind(o.kind)) },
                     if tie && j == 0 { "   (tie: source order)" } else { "" });
        }
        let mut shown: Vec<String> = vec![];
        for o in ops {
            for t in prov(m, o, src) {
                if !shown.contains(&t) {
                    println!("{:>38} ^ {}", "", t);
                    shown.push(t);
                }
            }
        }
    }
    print_orders(f, raw, lo, hi, pass);
}

/// orddesc: one operand of a 13.00.9044 `order` row.
fn orddesc(syms: &[Sym], o: &J) -> String {
    let w = ji(o.get("w")).unwrap_or(0);
    let sym = ji(o.get("sym")).map(|i| &syms[i as usize]);
    let kind = o.get("kind").cloned().unwrap_or(J::Null);
    let lk = |k: &J| match k {
        J::Int(i) => leafkind(*i),
        x => format!("kind{}", x.py_str()),
    };
    let mut what = match (sym, ji(o.get("key"))) {
        (Some(s), _) if s.cls != Cls::Tmp => format!("{} (key {})", s.label, s.key),
        (_, Some(k)) => format!("t{}", k),
        _ => lk(&kind),
    };
    if o.get("dop").map_or(false, |x| x.truthy()) {
        let mut args = vec![];
        for src in o.get("srcs").map(|x| x.list().clone()).unwrap_or_default() {
            let s = src.list();
            let (sk, key, sy) = (&s[0], ji(s.get(1)), ji(s.get(2)).map(|i| &syms[i as usize]));
            let Some(key) = key else {
                args.push(if matches!(sk, J::Null) { "?".into() } else { lk(sk) });
                continue;
            };
            let t = match sy {
                Some(y) if y.cls != Cls::Tmp => format!("{}(key {})", y.label, key),
                _ => format!("t{}", key),
            };
            let is3 = ji(Some(sk)) == Some(3);
            let hh = if is3 { (key & 0xffff) ^ (key >> 16) } else {
                match sy {
                    Some(y) => shash(y, key),
                    None => h16(key),
                }
            };
            args.push(format!("{}{} h{:04x}", if is3 { "&" } else { "" }, t, hh));
        }
        let dop = js(o.get("dop"));
        what += &if args.is_empty() { format!(" = {}(..)", dop) } else { format!(" = {}({})", dop, args.join(", ")) };
    }
    format!("{:<40} SU{} n{} h{:04x}", what, w >> 24, (w >> 16) & 0xff, w & 0xffff)
}

fn print_orders(f: &Func, raw: &J, lo: i64, hi: i64, pass: Option<i64>) {
    let ords = raw.get("orders").map(|x| x.list().clone()).unwrap_or_default();
    let rows: Vec<&J> = ords.iter().filter(|e| {
        let line = ji(e.get("line")).unwrap_or(0);
        lo <= line && line <= hi && pass.map_or(true, |p| ji(e.get("npass")) == Some(p))
            && e.get("ops").unwrap().list().iter().all(|o| (ji(o.get("w")).unwrap_or(0) >> 16) & 0xff >= 2)
    }).collect();
    if rows.is_empty() {
        return;
    }
    println!("#### {}: evaluation order of binary nodes (OptRebuildTuples: the 2nd operand's subtree first when its weight is larger)",
             f.name.as_deref().unwrap_or("None"));
    for e in rows {
        let ops = e.get("ops").unwrap().list();
        let (o0, o1) = (&ops[0], &ops[1]);
        let swap = e.get("swap").map_or(false, |x| x.truthy());
        let (first, second) = if swap { (o1, o0) } else { (o0, o1) };
        let tie = if o0.get("w") == o1.get("w") { ", tie" } else { "" };
        println!("pass {} line {:>4} {:<10} first  {}{}", js(e.get("npass")), ji(e.get("line")).unwrap_or(0), js(e.get("op")),
                 orddesc(&f.syms, first), if swap { "   (2nd operand, heavier)".to_string() } else { format!("   (1st operand{})", tie) });
        println!("{:>31} then   {}", "", orddesc(&f.syms, second));
    }
}

// ---------------------------------------------------------------- keys --imm

pub fn print_imms(raw: &J) {
    let imms = raw.get("imms").map(|x| x.list().clone()).unwrap_or_default();
    if imms.is_empty() {
        println!("# immediates: none traced (pass --imm; 13.00.9044 only)");
        return;
    }
    let ev = |x: &J| x.get("ev").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let key = |x: &J| (x.get("kind").cloned().unwrap_or(J::Null), x.get("what").cloned().unwrap_or(J::Null));
    let mut seen: Vec<((J, J), Vec<usize>)> = vec![];
    for (i, x) in imms.iter().enumerate() {
        if ev(x) == "imm" {
            let k = key(x);
            match seen.iter_mut().find(|g| g.0 == k) {
                Some(g) => g.1.push(i),
                None => seen.push((k, vec![i])),
            }
        }
    }
    println!("# immediates in first-reference order (GrgRewriteImmedAsReg; integer constants and addresses held in registers are getmem'd SYMs of kind 0xd: no key): c1 number, bucket, references, web number");
    println!("{:<28} {:>6} {:>6} {:>5} {:>6} {}", "immediate", "c1#", "bucket", "refs", "web", "fate");
    let walk: Vec<&J> = imms.iter().filter(|x| matches!(ev(x).as_str(), "walk" | "free")).collect();
    let mut fate: Vec<(J, String)> = vec![];
    let mut last: Option<&J> = None;
    for x in &walk {
        if ev(x) == "walk" {
            last = Some(x);
        } else if let Some(l) = last {
            let g = x.get("gr").cloned().unwrap_or(J::Null);
            let v = format!("freed (refs {})", js(l.get("refs")));
            match fate.iter_mut().find(|f| f.0 == g) {
                Some(f) => f.1 = v,
                None => fate.push((g, v)),
            }
        }
    }
    let order: Vec<String> = walk.iter().filter(|x| ev(x) == "free").map(|x| js(x.get("gr"))).collect();
    for (_, v) in &seen {
        let x = &imms[v[0]];
        let gr = x.get("gr").cloned().unwrap_or(J::Null);
        let nn = |k: &str, d: &str| match x.get(k) {
            None | Some(J::Null) => d.to_string(),
            Some(y) => y.py_str(),
        };
        let fa = fate.iter().find(|f| f.0 == gr).map(|f| f.1.clone())
            .unwrap_or_else(|| if matches!(gr, J::Null) { "not enregistered".into() } else { "kept".into() });
        println!("{:<28} {:>6} {:>6} {:>5} {:>6} {}", js(x.get("what")), nn("fe", ""), nn("bucket", "?"), v.len(), nn("gr", "-"), fa);
    }
    if !order.is_empty() {
        let rev: Vec<String> = order.iter().rev().cloned().collect();
        println!("# freed in bucket order (webs): {}; the free list hands them out last-freed first: {}", order.join(" "), rev.join(" "));
    }
    let later: Vec<&J> = imms.iter().filter(|x| ev(x) == "gr").collect();
    if !later.is_empty() {
        println!("# webs numbered after the walk (variables' webs, Color's split pieces): number (reused = a freed one)");
        for x in later {
            let k = ji(x.get("kind")).unwrap_or(0) & 0xff;
            let what = if k == 0xd {
                let v = ji(x.get("val"));
                match v {
                    Some(v) if ji(x.get("ikind")).unwrap_or(0) & 0xff == 7 => {
                        format!("piece of {}", if v >= 1 << 31 { v - (1i64 << 32) } else { v })
                    }
                    _ => "piece of an address immediate".into(),
                }
            } else {
                match x.get("name").filter(|n| n.truthy()) {
                    Some(n) => n.py_str(),
                    None if k == 3 => "a temporary's web".into(),
                    None => format!("sym {} (kind {})", js(x.get("sym")), k),
                }
            };
            println!("   {:<34} web {:>4}{}", what, js(x.get("gr")), if x.get("reused").map_or(false, |r| r.truthy()) { "  (reused)" } else { "" });
        }
    }
}

// ---------------------------------------------------------------- export (--from)

const SYM_SLOTS: &[&str] = &["idx", "cls", "kind", "key", "ptr", "name", "creator", "line", "inl", "off", "phase", "freed",
                             "user", "ssr", "fe", "hph"];

/// to_json(from_json(d)) for one function's export dict.
pub fn reexport(d: &J) -> J {
    let g = |k: &str| d.get(k).cloned().unwrap_or(J::Null);
    // syms: the slots in order (base last); optimiser symbols of old exports renamed `$o<n>`
    let rx = Regex::new(r"^\$[tfg]\d+$").unwrap();
    let mut syms = vec![];
    let mut nopt = 0;
    for s in g("syms").list() {
        let mut o = J::obj();
        for k in SYM_SLOTS {
            o.set(k, s.get(k).cloned().unwrap_or(J::Null));
        }
        if s.get("phase").and_then(|x| x.as_str()) == Some("opt") {
            nopt += 1;
            let nm = s.get("name").and_then(|x| x.as_str()).unwrap_or("");
            if rx.is_match(nm) {
                o.set("name", J::Str(format!("$o{}", nopt)));
            }
        }
        o.set("base", s.get("base").cloned().unwrap_or(J::Null));
        syms.push(o);
    }
    // weight-tree nodes as from_json loads them, renumbered in the order to_json's wnode reaches them
    let wn_in: Vec<J> = d.get("wn").map(|x| x.list().clone()).unwrap_or_default();
    let mut wn_out: Vec<J> = vec![];
    let mut wix: HashMap<usize, usize> = HashMap::new();
    fn wnode(i: usize, wn_in: &[J], wn_out: &mut Vec<J>, wix: &mut HashMap<usize, usize>) -> usize {
        if let Some(&k) = wix.get(&i) {
            return k;
        }
        let n = &wn_in[i];
        let b = |k: &str| n.get(k).map_or(false, |x| x.truthy());
        let (mut ok, mut kd) = (b("ok"), b("kd"));
        let mut t = n.get("t").cloned().unwrap_or(J::Null);
        if n.has("s") && matches!(n.get("s"), Some(J::Null)) {
            t = J::Str("unk".into());
            ok = false;
            kd = false;
        }
        let w = n.get("w").cloned().unwrap_or(J::Null);
        let mut o = J::obj();
        if !(ok && kd) {
            o.set("t", J::Str(if ok { "fix" } else { "unk" }.into()));
            o.set("w", w);
        } else {
            o.set("t", t.clone());
            o.set("w", w);
            if t.as_str() == Some("sym") {
                o.set("s", n.get("s").cloned().unwrap_or(J::Null));
                o.set("f", n.get("f").cloned().unwrap_or_else(|| fail("KeyError: 'f'")));
            } else {
                o.set("c", n.get("c").cloned().unwrap_or_else(|| fail("KeyError: 'c'")));
                let kids: Vec<usize> = n.get("a").map(|x| x.list().iter().filter_map(|y| ji(Some(y))).map(|y| y as usize).collect()).unwrap_or_default();
                let a: Vec<J> = kids.into_iter().map(|c| J::Int(wnode(c, wn_in, wn_out, wix) as i64)).collect();
                o.set("a", J::List(a));
                if b("srt") {
                    o.set("srt", J::Int(1));
                }
                if t.as_str() == Some("op") {
                    o.set("k", n.get("k").cloned().unwrap_or_else(|| fail("KeyError: 'k'")));
                    o.set("op", n.get("op").cloned().unwrap_or_else(|| fail("KeyError: 'op'")));
                }
            }
        }
        if ok {
            o.set("ok", J::Int(1));
        }
        if kd && ok {
            o.set("kd", J::Int(1));
        }
        let k = wn_out.len();
        wix.insert(i, k);
        wn_out.push(o);
        k
    }
    let mut evs = vec![];
    for e in g("events").list() {
        let l = e.list();
        if l.first().and_then(|x| x.as_str()) == Some("alloc") {
            evs.push(J::List(vec![l[0].clone(), l.get(1).cloned().unwrap_or_else(jn)]));
        } else if l.first().and_then(|x| x.as_str()) == Some("sort") {
            let mut ops = vec![];
            for o in l.get(4).map(|x| x.list().clone()).unwrap_or_default() {
                let mut o = o.clone();
                for k in ["mem", "mem2"] {
                    if let Some(v) = o.get(k).filter(|v| v.truthy()).cloned() {
                        o.set(k, J::List(v.list().iter().take(3).cloned().collect()));
                    }
                }
                if let Some(w) = o.get("wt").and_then(|x| ji(Some(x))) {
                    let k = wnode(w as usize, &wn_in, &mut wn_out, &mut wix);
                    o.set("wt", J::Int(k as i64));
                }
                ops.push(o);
            }
            evs.push(J::List(vec![l[0].clone(), l.get(1).cloned().unwrap_or_else(jn), l.get(2).cloned().unwrap_or_else(jn),
                                  l.get(3).cloned().unwrap_or_else(jn), J::List(ops)]));
        } else {
            evs.push(e.clone());
        }
    }
    let mut ords = vec![];
    for e in d.get("orders").map(|x| x.list().clone()).unwrap_or_default() {
        let mut e = e.clone();
        let ops: Vec<J> = e.get("ops").map(|x| x.list().clone()).unwrap_or_default().into_iter().map(|mut o| {
            let srcs = o.get("srcs").map(|x| x.list().clone()).unwrap_or_default();
            o.set("srcs", J::List(srcs.into_iter().map(|s| J::List(s.list().iter().take(3).cloned().collect())).collect()));
            o
        }).collect();
        e.set("ops", J::List(ops));
        ords.push(e);
    }
    let mut out = J::obj();
    out.set("name", g("name"));
    out.set("optidx", g("optidx"));
    out.set("line0", d.get("line0").cloned().unwrap_or(J::Int(0)));
    out.set("syms", J::List(syms));
    out.set("events", J::List(evs));
    out.set("imms", d.get("imms").cloned().unwrap_or(J::List(vec![])));
    out.set("orders", J::List(ords));
    if !wn_out.is_empty() {
        out.set("wn", J::List(wn_out));
    }
    out
}
