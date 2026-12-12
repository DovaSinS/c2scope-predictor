//! tools/ncolspill.py: an NColor run's splits and spills, side by side with assembly listings' frame accesses.
//!
//!   c2scope ncolspill [EXPORT.json] [--func F] [--asm FILE ..] [--top K]     (the same output as ncolspill.py)

use regex::Regex;
use serde_json::Value as J;
use std::collections::HashMap;

const RMW: [&str; 16] = ["add", "sub", "and", "or", "xor", "inc", "dec", "not", "neg", "shl", "shr", "sar", "rol", "ror", "adc", "sbb"];

fn die(msg: &str) -> ! {
    eprintln!("{}", msg);
    std::process::exit(1)
}

/// Python's str() of a JSON value.
pub fn pys(v: Option<&J>) -> String {
    match v {
        None | Some(J::Null) => "None".into(),
        Some(J::Bool(b)) => if *b { "True".into() } else { "False".into() },
        Some(J::String(s)) => s.clone(),
        Some(J::Number(n)) => n.to_string(),
        Some(o) => o.to_string(),
    }
}

fn truthy(v: Option<&J>) -> bool {
    match v {
        None | Some(J::Null) => false,
        Some(J::Bool(b)) => *b,
        Some(J::Number(n)) => n.as_f64() != Some(0.0),
        Some(J::String(s)) => !s.is_empty(),
        Some(J::Array(a)) => !a.is_empty(),
        Some(J::Object(o)) => !o.is_empty(),
    }
}

fn gp(r: &str) -> Option<&'static str> {
    const GP64: [&str; 8] = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"];
    const GP32: [&str; 8] = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"];
    const GP8: [&str; 12] = ["al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"];
    let rn = |suf: &str| (8..16).any(|k| r == format!("r{}{}", k, suf));
    if GP64.contains(&r) || rn("") {
        Some("gp64")
    } else if GP32.contains(&r) || rn("d") {
        Some("gp32")
    } else if GP8.contains(&r) || rn("b") {
        Some("gp8")
    } else {
        None
    }
}

fn callee(r: &str) -> bool {
    ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15", "ebx", "ebp", "esi", "edi", "r12d", "r13d", "r14d", "r15d",
     "bl", "bh", "bpl", "sil", "dil", "r12b", "r13b", "r14b", "r15b"].contains(&r)
}

/// ncolspill.regclass
fn regclass(r: Option<&J>) -> &'static str {
    let s = match r {
        Some(J::String(s)) => s.clone(),
        None | Some(J::Null) => String::new(),
        Some(o) => pys(Some(o)),
    };
    let x = s.trim().trim_matches('"').to_lowercase();
    if x.is_empty() || x == "-" || x == "?" {
        return "none";
    }
    if x.starts_with("xmm") || x.starts_with("fxmm") || x.starts_with("ymm") {
        return "sse";
    }
    gp(&x).unwrap_or("other")
}

type Slot = (String, i64);

/// ncolspill.slots: (insns, pushes, {slot: [loads, stores, first, last]}).
fn slots(path: &str) -> (i64, i64, HashMap<Slot, [i64; 4]>) {
    let line_rx = Regex::new(r"(?i)^\s*(?:[0-9a-f]{8,16}|\+?0x[0-9a-f]+):?\s+([a-z][a-z0-9]*)\s*(.*)$").unwrap();
    let mem_rx = Regex::new(r"(?i)\[\s*(r?)(bp|sp)\s*(?:([+-])\s*(?:0x([0-9a-f]+)|(\d+)))?\s*\]").unwrap();
    let text = std::fs::read(path).unwrap_or_else(|e| die(&format!("{}: {}", path, e)));
    let text = String::from_utf8_lossy(&text);
    let (mut n, mut push) = (0i64, 0i64);
    let mut out: HashMap<Slot, [i64; 4]> = HashMap::new();
    for line in text.split_inclusive('\n') {
        let line = line.trim_end();
        let Some(m) = line_rx.captures(line) else { continue };
        let mn = m[1].to_lowercase();
        let ops = m.get(2).map(|x| x.as_str()).unwrap_or("");
        n += 1;
        if mn == "push" || mn == "pop" {
            push += 1;
        }
        if mn == "lea" {
            continue;
        }
        let Some(f) = mem_rx.captures(ops) else { continue };
        let base = format!("{}{}", if f[1].is_empty() { "e" } else { "r" }, f[2].to_lowercase());
        let mut off = if let Some(h) = f.get(4) {
            i64::from_str_radix(h.as_str(), 16).unwrap_or(0)
        } else {
            f.get(5).map(|d| d.as_str().parse().unwrap_or(0)).unwrap_or(0)
        };
        if f.get(3).map(|s| s.as_str()) == Some("-") {
            off = -off;
        }
        let store = ops[f.get(0).unwrap().end()..].trim_start().starts_with(',');
        let s = out.entry((base, off)).or_insert([0, 0, -1, -1]);
        if store {
            s[1] += 1;
            if RMW.contains(&mn.as_str()) {
                s[0] += 1;
            }
        } else {
            s[0] += 1;
        }
        if s[2] < 0 {
            s[2] = n - 1;
        }
        s[3] = n - 1;
    }
    (n, push, out)
}

fn fname(f: &J) -> String {
    match f.get("func") {
        Some(J::String(s)) if !s.is_empty() => s.clone(),
        _ => "?".into(),
    }
}

fn pick_function<'a>(doc: &'a J, func: Option<&str>) -> &'a J {
    let fns: Vec<&J> = doc.get("functions").and_then(|x| x.as_array()).map(|a| a.iter().filter(|f| truthy(f.get("cands"))).collect())
        .unwrap_or_default();
    let have = || { let s = fns.iter().map(|f| fname(f)).collect::<Vec<_>>().join(", "); if s.is_empty() { "none".into() } else { s } };
    if let Some(func) = func {
        let fs = |f: &&J| f.get("func").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut hit: Vec<&J> = fns.iter().filter(|f| f.get("func").and_then(|x| x.as_str()) == Some(func)).cloned().collect();
        if hit.is_empty() {
            hit = fns.iter().filter(|f| fs(f).contains(func)).cloned().collect();
        }
        if hit.is_empty() {
            die(&format!("ncolspill: no function {} (have: {})", crate::py::repr_str(func), have()));
        }
        return hit[0];
    }
    if fns.len() != 1 {
        die(&format!("ncolspill: {} functions in the export; pass --func ({})", fns.len(), have()));
    }
    fns[0]
}

fn sprio(p: i64) -> i64 {
    if p >= 1 << 31 { p - (1 << 32) } else { p }
}

fn i(v: Option<&J>) -> i64 {
    v.and_then(|x| x.as_i64()).unwrap_or(0)
}

fn regions(c: &J) -> Vec<&J> {
    c.get("regions").and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default()
}

fn pyhex(v: i64) -> String {
    if v < 0 { format!("-{:x}", -v) } else { format!("{:x}", v) }
}

/// ncolspill.summary
fn summary(f: &J) -> Vec<String> {
    let cs: Vec<&J> = f.get("cands").and_then(|x| x.as_array()).map(|a| a.iter().collect()).unwrap_or_default();
    let whole = cs.iter().filter(|c| regions(c).len() == 1).count();
    let split: Vec<(usize, &J)> = cs.iter().enumerate().filter(|(_, c)| regions(c).len() > 1).map(|(i, c)| (i, *c)).collect();
    let none: Vec<&J> = cs.iter().filter(|c| regions(c).is_empty()).cloned().collect();
    let nreg: usize = cs.iter().map(|c| regions(c).len()).sum();
    let mut banks: HashMap<&str, usize> = HashMap::new();
    for c in &cs {
        for r in regions(c) {
            *banks.entry(regclass(r.get("reg"))).or_default() += 1;
        }
    }
    let mut out = vec![format!("candidates {}: {} whole, {} split, {} unallocated; {} regions", cs.len(), whole, split.len(), none.len(), nreg)];
    if let Some(st) = f.get("state").filter(|s| truthy(Some(s))) {
        let ml = st.get("maxlive");
        out.push(format!("max live {} tuple{}{}", pys(ml), if ml.and_then(|x| x.as_i64()) == Some(1) { "" } else { "s" },
                         if truthy(st.get("speed")) { "; speed mode" } else { "" }));
    }
    if let Some(g) = f.get("given").filter(|g| truthy(Some(g))) {
        let g: Vec<String> = g.as_array().map(|a| a.iter().map(|x| pys(Some(x))).collect()).unwrap_or_default();
        out.push(format!("given back by NColPostspill: {}", g.join(", ")));
    }
    if !banks.is_empty() {
        let b: Vec<String> = ["gp64", "gp32", "gp8", "sse", "none", "other"].iter().filter(|b| banks.get(*b).copied().unwrap_or(0) > 0)
            .map(|b| format!("{} {}", b, banks[b])).collect();
        out.push(format!("regions by bank: {}", b.join(", ")));
    }
    let nm = |c: &J| match c.get("name") {
        Some(J::String(s)) if !s.is_empty() => s.clone(),
        _ => "?".into(),
    };
    if !split.is_empty() {
        let w = split.iter().map(|(_, c)| nm(c).chars().count()).max().unwrap_or(0);
        out.push(String::new());
        out.push("split candidates (processing order: the export's order, NColor's buckets concatenated):".into());
        for (k, (idx, c)) in split.iter().enumerate() {
            let mut rs = regions(c);
            rs.sort_by_key(|r| i(r.get("first")));
            let len = |r: &J| i(r.get("last")) - i(r.get("first"));
            let span = rs.iter().map(|r| len(r)).max().unwrap_or(0);
            // max() keeps the first of equal keys
            let main = if span > 0 {
                let mut best = 0;
                for (j, r) in rs.iter().enumerate() {
                    if len(r) > len(rs[best]) {
                        best = j;
                    }
                }
                Some(best)
            } else {
                None
            };
            let parts: Vec<String> = rs.iter().enumerate().map(|(j, r)| {
                let reg = r.get("reg").and_then(|x| x.as_str()).filter(|s| !s.is_empty());
                let mut mark = if Some(j) == main { "*".to_string() } else { String::new() };
                if Some(j) != main && matches!(regclass(r.get("reg")), "gp64" | "gp32" | "gp8") && callee(&reg.unwrap_or("").to_lowercase()) {
                    mark += " stolen";
                }
                format!("{} {}..{}{}", reg.unwrap_or("-"), pyhex(i(r.get("first"))), pyhex(i(r.get("last"))), mark)
            }).collect();
            let prio = match c.get("prio") {
                None | Some(J::Null) => "?".to_string(),
                Some(p) => sprio(p.as_i64().unwrap_or(0)).to_string(),
            };
            let name = nm(c);
            out.push(format!("  {:2}  #{:<3} {}{}  prio {:<8}  {:>4}..{:<4}  {}", k + 1, idx, name, " ".repeat(w.saturating_sub(name.chars().count())),
                             prio, pyhex(i(c.get("first"))), pyhex(i(c.get("last"))), parts.join(" | ")));
        }
        out.push("  (# = position in the trace; * = the main (longest) region; stolen = a part in a must-save register)".into());
    }
    if !none.is_empty() {
        let names: Vec<String> = none.iter().take(8).map(|c| nm(c)).collect();
        out.push(String::new());
        out.push(format!("unallocated (trace order): {}{}", names.join(", "),
                         if none.len() <= 8 { String::new() } else { format!(", ... ({} more)", none.len() - 8) }));
    }
    out
}

struct Stats([i64; 7]);

fn frame_report(label: &str, path: &str, mut top: i64) -> (Stats, Vec<String>) {
    let (n, push, sl) = slots(path);
    let loads: i64 = sl.values().map(|v| v[0]).sum();
    let stores: i64 = sl.values().map(|v| v[1]).sum();
    let hot_l = sl.values().filter(|v| v[0] >= 3).count() as i64;
    let hot_s = sl.values().filter(|v| v[1] >= 3).count() as i64;
    let mut out = vec![format!("{}: {} insns, {} push/pop, {} frame slots, {} loads / {} stores", label, n, push, sl.len(), loads, stores)];
    out.push(format!("  reloaded (>=3 loads) {} slots; re-stored (>=3 stores) {} slots", hot_l, hot_s));
    out.push(format!("  {:<10} {:>5} {:>6}  {:<13} {}", "slot", "loads", "stores", "insn span", "pattern"));
    let mut items: Vec<(&Slot, &[i64; 4])> = sl.iter().collect();
    items.sort_by(|a, b| (-(a.1[0] + a.1[1]), a.0).cmp(&(-(b.1[0] + b.1[1]), b.0)));
    for (key, v) in items {
        if top <= 0 {
            break;
        }
        top -= 1;
        let [ld, st, first, last] = *v;
        let pat = if ld > st { "reload" } else if st > ld { "spill" } else { "even" };
        out.push(format!("  {:<10} {:>5} {:>6}  {:>6}..{:<6} {}", format!("{}{:+}", key.0, key.1), ld, st, first, last, pat));
    }
    (Stats([n, push, sl.len() as i64, loads, stores, hot_l, hot_s]), out)
}

fn side_by_side(a: &Stats, b: &Stats) -> Vec<String> {
    let rows = ["insns", "push/pop", "frame slots", "loads", "stores", "slots >=3 loads", "slots >=3 stores"];
    let w = rows.iter().map(|r| r.len()).max().unwrap();
    let mut out = vec![format!("  {:<w$}  {:>8}  {:>8}  {:>8}", "", "first", "second", "delta", w = w)];
    for (k, title) in rows.iter().enumerate() {
        let (x, y) = (a.0[k], b.0[k]);
        out.push(format!("  {:<w$}  {:>8}  {:>8}  {:>+8}", title, x, y, y - x, w = w));
    }
    out
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

pub fn run(argv: Vec<String>) -> i32 {
    let (mut export, mut func, mut asm, mut top) = (None, None, vec![], 12i64);
    let mut k = 0;
    let usage = "usage: ncolspill.py [EXPORT.json] [--func F] [--asm FILE ...] [--top K]";
    while k < argv.len() {
        let a = &argv[k];
        let val = |k: usize| argv.get(k + 1).cloned().unwrap_or_else(|| die(&format!("{}\nncolspill.py: error: argument {}: expected one argument", usage, a)));
        match a.as_str() {
            "--func" => { func = Some(val(k)); k += 1; }
            "--asm" => { asm.push(val(k)); k += 1; }
            "--top" => {
                let v = val(k);
                top = v.parse().unwrap_or_else(|_| die(&format!("{}\nncolspill.py: error: argument --top: invalid int value: '{}'", usage, v)));
                k += 1;
            }
            "-h" | "--help" => { println!("{}", usage); return 0; }
            s if s.starts_with("--func=") => func = Some(s[7..].to_string()),
            s if s.starts_with("--asm=") => asm.push(s[6..].to_string()),
            s if !s.starts_with('-') && export.is_none() => export = Some(s.to_string()),
            s => die(&format!("{}\nncolspill.py: error: unrecognized arguments: {}", usage, s)),
        }
        k += 1;
    }
    if export.is_none() && asm.is_empty() {
        die(&format!("{}\nncolspill.py: error: need an export JSON, a listing (--asm), or both", usage));
    }
    let mut out = String::new();
    if let Some(e) = &export {
        let doc = c2core::read_json(e);
        let f = pick_function(&doc, func.as_deref());
        out += &format!("## NColor: {}\n", fname(f));
        for l in summary(f) {
            out += &l;
            out.push('\n');
        }
        out.push('\n');
    }
    let mut stats = vec![];
    for p in &asm {
        if !std::path::Path::new(p).exists() {
            print!("{}", out);
            die(&format!("ncolspill: no such listing {}", p));
        }
        let (s, lines) = frame_report(basename(p), p, top);
        stats.push(s);
        out += &format!("## frame: {}\n", basename(p));
        for l in lines {
            out += &l;
            out.push('\n');
        }
        out.push('\n');
    }
    if stats.len() == 2 {
        out += "## frame side by side (first vs second)\n";
        for l in side_by_side(&stats[0], &stats[1]) {
            out += &l;
            out.push('\n');
        }
    }
    print!("{}", out);
    0
}
