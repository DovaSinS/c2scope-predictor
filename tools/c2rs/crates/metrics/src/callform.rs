//! tools/callform.py: the call census by dispatch form, one listing or two (`c2scope callform FIRST.s [SECOND.s]
//! [--targets] [--syms FILE]`). The usage text is callform.py's docstring, read from the script beside the tools
//! (argparse prints it), so the two never drift.

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

macro_rules! re {
    ($p:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        R.get_or_init(|| Regex::new($p).unwrap())
    }};
}

const REG: &str = r"(?:[re](?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[0-9]|1[0-5])[dwb]?)";

fn memreg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(&format!(r"(?i)^\[\s*({})\s*((?:[+-]\s*0x[0-9a-f]+)?)\s*\]$", REG)).unwrap())
}
fn regonly() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(&format!(r"^{}$", REG)).unwrap())
}
fn placeholder(s: &str) -> Option<i128> {
    re!(r"(?i)^(?:FUN_|sub_|DAT_|off_)([0-9a-f]{6,16})$").captures(s).and_then(|m| i128::from_str_radix(&m[1], 16).ok())
}
fn dtor(s: &str) -> bool {
    s.starts_with("??1")
}

/// A Counter / OrderedDict: insertion-ordered.
type Counter = Vec<(String, i64)>;

fn bump(c: &mut Counter, k: &str) {
    match c.iter_mut().find(|x| x.0 == k) {
        Some(x) => x.1 += 1,
        None => c.push((k.to_string(), 1)),
    }
}
fn cget(c: &Counter, k: &str) -> i64 {
    c.iter().find(|x| x.0 == k).map(|x| x.1).unwrap_or(0)
}
fn chas(c: &Counter, k: &str) -> bool {
    c.iter().any(|x| x.0 == k)
}

/// form_of(ops) -> (form, target)
fn form_of(ops: &str) -> (String, String) {
    let mut o = ops.trim().to_string();
    if ["qword ptr", "dword ptr", "word ptr", "byte ptr"].iter().any(|p| o.starts_with(p)) {
        let k = o.find("ptr").unwrap();
        o = o[k + 3..].trim().to_string();
    }
    if let Some(m) = re!(r"(?i)^\[\s*rip(?:\s*->\s*([^\]]*))?\s*\]$").captures(&o) {
        return ("call [rip] (thunk)".into(), m.get(1).map_or("", |x| x.as_str()).trim().to_string());
    }
    if let Some(m) = memreg().captures(&o) {
        let disp = m[2].replace(' ', "").replace('+', "");
        let d = if disp.is_empty() { 0 } else {
            let (neg, h) = match disp.strip_prefix('-') { Some(h) => (true, h), None => (false, disp.as_str()) };
            let v = i64::from_str_radix(h.trim_start_matches("0x").trim_start_matches("0X"), 16).unwrap_or(0);
            if neg { -v } else { v }
        };
        if d.rem_euclid(8) == 0 {
            return (format!("call [reg] (slot {})", d.div_euclid(8)), m[1].to_string());
        }
        return ("call [reg+d] (other)".into(), format!("+{}", disp));
    }
    if regonly().is_match(&o) {
        return ("call reg".into(), o);
    }
    if ["?", "FUN_", "DAT_", "off_", "0x"].iter().any(|p| o.starts_with(p)) || re!(r"(?i)^0x[0-9a-f]+$").is_match(&o)
        || re!(r"^@\S+@\S+").is_match(&o) || re!(r"^\?\?\S+").is_match(&o) {
        return ("direct".into(), o);
    }
    ("other".into(), o)
}

/// census(path) -> ([(form, Counter of targets)], total)
fn census(path: &str) -> (Vec<(String, Counter)>, i64) {
    let text: String = std::fs::read(path).unwrap_or_default().iter().map(|&c| c as char).collect();
    let mut out: Vec<(String, Counter)> = vec![];
    let mut total = 0;
    for line in text.split_inclusive('\n') {
        let line = line.trim_end();
        let Some(m) = re!(r"(?i)^\s*(?:[0-9a-f]{8,16}|\+?0x[0-9a-f]+):?\s+([a-z][a-z0-9]*)\s*(.*)$").captures(line) else { continue };
        if m[1].to_lowercase() != "call" {
            continue;
        }
        let (f, t) = form_of(&m[2]);
        total += 1;
        match out.iter_mut().find(|x| x.0 == f) {
            Some(x) => bump(&mut x.1, &t),
            None => out.push((f, vec![(t, 1)])),
        }
    }
    (out, total)
}

fn die(msg: String) -> ! {
    eprintln!("Traceback (most recent call last):\n{}", msg);
    std::process::exit(1)
}

/// int(s, 16) as Python parses it (whitespace, one sign, 0x, single underscores between digits)
fn py_hex(s: &str) -> Option<i128> {
    let h = s.trim();
    let (neg, h) = match h.strip_prefix('-') { Some(x) => (true, x), None => (false, h.strip_prefix('+').unwrap_or(h)) };
    let h = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")).map(|x| x.strip_prefix('_').unwrap_or(x)).unwrap_or(h);
    if h.is_empty() || h.starts_with('_') || h.ends_with('_') || h.contains("__") || !h.chars().all(|c| c == '_' || c.is_ascii_hexdigit()) {
        return None;
    }
    let a = i128::from_str_radix(&h.replace('_', ""), 16).ok()?;
    Some(if neg { -a } else { a })
}

/// Registry: address -> names (a pack.json's callee_names/data_names, or a {"name": "0xVA"} map), in Python's
/// dict order (the first name bound at an address is the one shown).
struct Registry(Vec<(i128, Vec<String>)>);

impl Registry {
    fn load(path: &str) -> Registry {
        use trace::pyjson::J;
        let text = std::fs::read(path).unwrap_or_else(|_| {
            die(format!("FileNotFoundError: [Errno 2] No such file or directory: '{}'", path.replace('\\', "\\\\")))
        });
        let d = trace::pyjson::parse(&String::from_utf8_lossy(&text)).unwrap_or_else(|e| die(format!("json.decoder.JSONDecodeError: {}", e)));
        let mut r = Registry(vec![]);
        let mut add = |a: i128, n: String| match r.0.iter_mut().find(|x| x.0 == a) {
            Some(x) => x.1.push(n),
            None => r.0.push((a, vec![n])),
        };
        let base = std::path::Path::new(path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let items = |v: &J, what: &str| -> Vec<(String, J)> {
            match v {
                J::Obj(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                _ => die(format!("AttributeError: '{}' object has no attribute 'items'", what)),
            }
        };
        let tname = |v: &J| match v { J::List(_) => "list", J::Str(_) => "str", J::Int(_) => "int", J::Float(_) => "float", J::Bool(_) => "bool", _ => "NoneType" };
        if path.ends_with("pack.json") || base == "pack.json" {
            if !matches!(d, J::Obj(_)) {
                die(format!("AttributeError: '{}' object has no attribute 'get'", tname(&d)));
            }
            for k in ["callee_names", "data_names"] {
                let Some(v) = d.get(k).filter(|v| v.truthy()) else { continue };
                for (name, what) in items(v, tname(v)) {
                    if let Some(a) = placeholder(&name) {
                        add(a, what.py_str());
                    }
                }
            }
            return r;
        }
        let m = match d.get("symbols") {
            Some(s @ J::Obj(_)) if matches!(d, J::Obj(_)) => items(s, "dict"),
            _ => items(&d, tname(&d)),
        };
        for (name, v) in m {
            if let Some(a) = py_hex(&v.py_str()) {
                add(a, name);
            }
        }
        r
    }

    /// The resolved name, None when unresolved or empty (every use is a truthiness test)
    fn resolve(&self, target: &str) -> Option<String> {
        let a = placeholder(target)?;
        self.0.iter().find(|x| x.0 == a).and_then(|x| x.1.first().cloned()).filter(|s| !s.is_empty())
    }
}

fn basename(p: &str) -> String {
    p.rsplit(['/', '\\']).next().unwrap_or(p).to_string()
}

fn note(rows: &[(String, i64, i64, i64)], names: &[(String, (Counter, Counter))]) -> Vec<String> {
    let mut out = vec![];
    for (f, x, y, d) in rows {
        if *d == 0 {
            continue;
        }
        let hint = if f.starts_with("call [reg] (slot") {
            let slot = f.rsplit(' ').next().unwrap();
            let slot = &slot[..slot.len() - 1];
            let mut h = if *d < 0 { "a block the second side does not emit (teardown/devirtualisation)".to_string() }
                        else { "calls the second side makes that the first does not".to_string() };
            if slot == "0" {
                h = if *d < 0 { "vtable slot 0: a missing virtual-dtor element teardown (look for the destroy loops near the function's end)".into() }
                    else { "extra slot-0 calls on the second side (a dtor the first side devirtualises?)".into() };
            } else if *d < 0 && slot == "3" {
                h += " (slot 3 is often deleteThis/removeReference)";
            }
            h
        } else if f == "direct" {
            let n = &names.iter().find(|x| &x.0 == f).unwrap().1;
            let c = if *d < 0 { &n.0 } else { &n.1 };
            let mut dt: Vec<&String> = c.iter().map(|x| &x.0).filter(|t| dtor(t)).collect();
            dt.sort();
            if !dt.is_empty() {
                format!("devirtualised destructor(s): {}", dt.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
            } else if *d < 0 {
                "a direct-calling block the second side lacks".into()
            } else {
                "direct calls the second side adds (devirtualisation, or an extra block)".into()
            }
        } else if f == "call [rip] (thunk)" {
            "different thunk/global-call set -- see --targets (unresolved [rip] hides the name)".into()
        } else {
            format!("different {} set", f)
        };
        out.push(format!("{:<38} {:5} {:5} {:+5}   {}", f, x, y, d, hint));
    }
    out
}

fn doc() -> String {
    let p = c2core::repo_root().unwrap_or_default().join("tools").join("callform.py");
    let t = std::fs::read_to_string(p).unwrap_or_default();
    let a = t.find("\"\"\"").map(|i| i + 3).unwrap_or(0);
    let b = t[a..].find("\"\"\"").map(|j| a + j).unwrap_or(a);
    t[a..b].to_string()
}

fn usage_error(msg: &str) -> ! {
    eprintln!("usage: {}\ncallform.py: error: {}", doc().trim_end(), msg);
    std::process::exit(2)
}

/// `c2scope callform ..` = tools/callform.py
pub fn run(argv: Vec<String>) -> i32 {
    let (mut listings, mut targets, mut syms) = (vec![], false, None::<String>);
    let mut extras: Vec<String> = vec![];
    // argparse: the positionals are one contiguous run ('--' and all after it included); a later one is an extra
    let (mut i, mut dashdash, mut closed) = (0, false, false);
    while i < argv.len() {
        let a = &argv[i];
        if dashdash || !a.starts_with('-') || a == "-" || a == "--" {
            if a == "--" && !dashdash {
                dashdash = true;
            } else if closed {
                extras.push(a.clone());
            } else {
                listings.push(a.clone());
            }
            i += 1;
            continue;
        }
        if !listings.is_empty() {
            closed = true;
        }
        let (name, val) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v)),
            _ => (a.as_str(), None),
        };
        let is = |full: &str| name == full || (name.len() > 2 && name.starts_with("--") && full.starts_with(name));
        if name == "-h" || is("--help") {
            print!("usage: {}\npositional arguments:\n  listings     listings: FIRST.s SECOND.s (census only with one)\n\noptions:\n  -h, --help   show this help message and exit\n  --targets    diff the callees of every form too\n  --syms FILE  a symbol registry to resolve FUN_<addr> callees in --targets: a\n               pack.json (callee_names/data_names) or a {{'name': '0xVA'}} map\n", doc());
            return 0;
        } else if is("--targets") {
            if let Some(v) = val {
                usage_error(&format!("argument --targets: ignored explicit argument '{}'", v));
            }
            targets = true;
        } else if is("--syms") {
            match val {
                Some(v) => syms = Some(v.to_string()),
                None => match argv.get(i + 1) {
                    Some(v) if !v.starts_with('-') || v == "-" => {
                        syms = Some(v.clone());
                        i += 1;
                    }
                    _ => usage_error("argument --syms: expected one argument"),
                },
            }
        } else {
            extras.push(a.clone());
        }
        i += 1;
    }
    if listings.is_empty() {
        usage_error("the following arguments are required: listings");
    }
    if !extras.is_empty() {
        usage_error(&format!("unrecognized arguments: {}", extras.join(" ")));
    }
    let reg = syms.as_deref().map(Registry::load);
    for p in &listings {
        if !std::path::Path::new(p).exists() {
            eprintln!("callform: no such listing {}", p);
            return 1;
        }
    }
    let mut cs: Vec<(Vec<(String, Counter)>, Counter)> = vec![];
    for p in &listings {
        let (c, total) = census(p);
        let forms: Counter = c.iter().map(|(f, t)| (f.clone(), t.iter().map(|x| x.1).sum())).collect();
        println!("## {}: {} calls, {} forms", basename(p), total, forms.len());
        for (f, n) in &forms {
            println!("  {:<24} {:5}", f, n);
        }
        println!();
        cs.push((c, forms));
    }
    if cs.len() != 2 {
        return 0;
    }
    let ((c1, f1), (c2, f2)) = (&cs[0], &cs[1]);
    let all: BTreeSet<String> = f1.iter().chain(f2.iter()).map(|x| x.0.clone()).collect();
    let mut keys: Vec<String> = all.into_iter().collect();
    keys.sort_by(|a, b| {
        let ka = (-(cget(f1, a) - cget(f2, a)).abs(), -(cget(f1, a) + cget(f2, a)));
        let kb = (-(cget(f1, b) - cget(f2, b)).abs(), -(cget(f1, b) + cget(f2, b)));
        ka.cmp(&kb).then_with(|| a.cmp(b))
    });
    let rows: Vec<(String, i64, i64, i64)> = keys.iter().map(|f| (f.clone(), cget(f1, f), cget(f2, f), cget(f2, f) - cget(f1, f))).collect();
    println!("## form census ({} vs {})", basename(&listings[0]), basename(&listings[1]));
    let tg = |c: &Vec<(String, Counter)>, f: &str| c.iter().find(|x| x.0 == f).map(|x| x.1.clone()).unwrap_or_default();
    let names: Vec<(String, (Counter, Counter))> = rows.iter().map(|r| (r.0.clone(), (tg(c1, &r.0), tg(c2, &r.0)))).collect();
    for line in note(&rows, &names) {
        println!("  {}", line);
    }
    let bad = rows.iter().filter(|r| r.3 != 0).count();
    if bad == 0 {
        println!("  (every form equal)");
        println!("## verdict: the call census is identical in every dispatch form -- the byte gap is NOT a missing block; take it to the allocator (tools/ncolspill.py) and the alignment (icount.py)");
    } else {
        println!("## verdict: {} form(s) differ -> structural lead (missing/extra block, devirtualisation, wrong vtable slot). See the flagged rows above; then the block should be found by address (the first side's calls that have no second-side counterpart).", bad);
    }
    if !targets {
        return 0;
    }
    let reg_truthy = reg.as_ref().is_some_and(|r| !r.0.is_empty());
    for (f, _, _, _) in &rows {
        let (t1, t2) = (tg(c1, f), tg(c2, f));
        if t1.is_empty() && t2.is_empty() {
            continue;
        }
        let tot1: i64 = t1.iter().map(|x| x.1).sum();
        let tot2: i64 = t2.iter().map(|x| x.1).sum();
        let spelling = f.starts_with("call [reg") || f == "call reg";
        if tot1 == tot2 {
            let s1: BTreeSet<&String> = t1.iter().map(|x| &x.0).collect();
            let s2: BTreeSet<&String> = t2.iter().map(|x| &x.0).collect();
            if spelling && s1 != s2 {
                println!("\n## targets of {} ({} vs {}): the same calls through different registers (allocator spelling, not a finding)", f, tot1, tot2);
            }
            continue;
        }
        println!("\n## targets of {} ({} vs {})", f, tot1, tot2);
        let mut all_t: Vec<String> = t1.iter().chain(t2.iter()).map(|x| x.0.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        all_t.sort_by(|a, b| {
            let k = |t: &str| (-(cget(&t1, t) - cget(&t2, t)).abs(), -(cget(&t1, t) + cget(&t2, t)));
            k(a).cmp(&k(b)).then_with(|| a.cmp(b))
        });
        let only1: Vec<String> = t1.iter().map(|x| x.0.clone()).filter(|s| !chas(&t2, s)).collect();
        let only2: Vec<String> = t2.iter().map(|x| x.0.clone()).filter(|s| !chas(&t1, s)).collect();
        let mut partner: Vec<(String, String)> = vec![];
        let mut kind: Vec<(String, &str)> = vec![];
        let mut used: BTreeSet<String> = BTreeSet::new();
        let has = |p: &Vec<(String, String)>, s: &str| p.iter().any(|x| x.0 == s);
        let pairable = |s: &str| (placeholder(s).is_some() || s.is_empty()) && !dtor(s);
        if let Some(r) = &reg {
            for s in &only1 {
                if let Some(rs) = r.resolve(s) {
                    if chas(&t2, &rs) && !chas(&t1, &rs) && !has(&partner, s) && cget(&t1, s) == cget(&t2, &rs) {
                        partner.retain(|x| x.0 != *s && x.0 != rs);
                        partner.push((s.clone(), rs.clone()));
                        partner.push((rs.clone(), s.clone()));
                        kind.retain(|x| x.0 != *s && x.0 != rs);
                        kind.push((s.clone(), "resolved"));
                        kind.push((rs, "resolved"));
                    }
                }
            }
        }
        let mut o1: Vec<String> = only1.iter().filter(|s| !has(&partner, s)).cloned().collect();
        o1.sort_by(|a, b| (-cget(&t1, a), a).cmp(&(-cget(&t1, b), b)));
        for s in o1 {
            let mut o2: Vec<String> = only2.iter().filter(|u| !has(&partner, u)).cloned().collect();
            o2.sort_by(|a, b| (-cget(&t2, a), a).cmp(&(-cget(&t2, b), b)));
            for u in o2 {
                if !used.contains(&u) && cget(&t2, &u) == cget(&t1, &s) && (pairable(&s) || pairable(&u)) && !dtor(&s) && !dtor(&u) {
                    partner.retain(|x| x.0 != s && x.0 != u);
                    partner.push((s.clone(), u.clone()));
                    partner.push((u.clone(), s.clone()));
                    kind.retain(|x| x.0 != s && x.0 != u);
                    kind.push((s.clone(), "count"));
                    kind.push((u.clone(), "count"));
                    used.insert(u);
                    break;
                }
            }
        }
        for t in &all_t {
            let (x, y) = (cget(&t1, t), cget(&t2, t));
            if x == y {
                continue;
            }
            let pt = partner.iter().find(|p| &p.0 == t).map(|p| p.1.clone());
            let kd = kind.iter().find(|k| &k.0 == t).map(|k| k.1);
            let pair = if spelling {
                "   (registers are allocator spelling; the delta is the call count)".to_string()
            } else if pt.is_some() && kd == Some("resolved") {
                format!("   (resolves to {}: the same callee)", pt.unwrap())
            } else if let Some(p) = pt {
                format!("   (pairs with {} by count: symbol-resolution artifact, not a finding)", p)
            } else {
                String::new()
            };
            let r1 = if reg_truthy && chas(&t1, t) { reg.as_ref().unwrap().resolve(t) } else { None };
            let r2 = if reg_truthy && chas(&t2, t) { reg.as_ref().unwrap().resolve(t) } else { None };
            let shown0 = if t.is_empty() { "(unresolved)".to_string() } else { t.clone() };
            if let (Some(a), Some(b)) = (&r1, &r2) {
                if a == b && t != a {
                    println!("  {:<64} {:5} {:5} {:+5}   (both sides resolve to {})", shown0, x, y, y - x, a);
                    continue;
                }
            }
            let shown = match r1.as_ref().or(r2.as_ref()) {
                Some(r) => format!("{} ({})", shown0, r),
                None => shown0,
            };
            println!("  {:<64} {:5} {:5} {:+5}{}", shown, x, y, y - x, pair);
        }
    }
    0
}
