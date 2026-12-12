//! feshape: front-end IL shapes (tools/feshape.py, docs/c2/effectmine.md §7).

use indexmap::IndexMap;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

fn rx_phys_eq() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(r"^(e?[a-d]x|e?[sd]i|e?bp|[a-d][lh]|GF\d|ST\(\d\)|xmm\d\w?|mm\d)=").unwrap()
    })
}

fn rx_implicit() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| {
        Regex::new(r"^(cc|fcc|esp|ebp|regset|fcw|cc_\w+|st|mem)\b").unwrap()
    })
}

fn rx_typed() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^(.*):([0-9a-f]+)$").unwrap())
}

fn rx_pas() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^pas\d+$").unwrap())
}

fn rx_snum() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^s\d+$").unwrap())
}

fn rx_snum_colon() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^s\d+:").unwrap())
}

fn rx_label_note() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^L[0-9a-f]+$").unwrap())
}

fn rx_tnum() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^t\d+$").unwrap())
}

fn rx_knum() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^k\d+$").unwrap())
}

fn rx_cnum() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^-?\d[\d.]*(e[-+]?\d+)?$").unwrap())
}

fn rx_notes_sd() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"(?:^| )([sd]\d+)=(\S+)").unwrap())
}

fn rx_notes_cc() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"(?:^| )cc=(\w+)").unwrap())
}

fn rx_base_name() -> &'static Regex {
    static RX: OnceLock<Regex> = OnceLock::new();
    RX.get_or_init(|| Regex::new(r"^[@_?]*(\w+)").unwrap())
}

fn split_n_ws(s: &str, max_splits: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    let n = bytes.len();
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        if out.len() == max_splits {
            out.push(&s[i..]);
            break;
        }
        let start = i;
        while i < n && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        out.push(&s[start..i]);
    }
    out
}

pub fn kind(tok: &str, notes: Option<&HashMap<String, String>>) -> Option<String> {
    let tok = if rx_phys_eq().is_match(tok) {
        tok.split_once('=').map(|(_, r)| r).unwrap_or(tok)
    } else {
        tok
    };
    if tok == "->" {
        return None;
    }
    let (body, ty) = if let Some(c) = rx_typed().captures(tok) {
        (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str())
    } else {
        (tok, "")
    };
    if rx_pas().is_match(body) {
        return None;
    }
    if rx_snum().is_match(body) {
        if let Some(note) = notes.and_then(|m| m.get(body)) {
            let k = if rx_label_note().is_match(note) {
                "L"
            } else if note.starts_with(['?', '@', '_']) || note.contains("@@") {
                "F"
            } else {
                "S"
            };
            return Some(k.to_string());
        }
    }
    let k = if body.starts_with('[') {
        "M"
    } else if rx_tnum().is_match(body) {
        "T"
    } else if rx_knum().is_match(body) {
        "K"
    } else if body == "fconst" || rx_cnum().is_match(body) {
        "C"
    } else if rx_implicit().is_match(body) {
        body.split(':').next().unwrap_or(body)
    } else if body.starts_with('?') || body.starts_with('@') || body.contains("@@") {
        "F"
    } else {
        "V"
    };
    if ty.is_empty() {
        Some(k.to_string())
    } else {
        Some(format!("{}:{}", k, ty))
    }
}

pub fn shape(line: &str, x64: bool) -> Option<String> {
    let s = line.trim();
    if s.is_empty()
        || s.starts_with("B ")
        || s.starts_with("L ")
        || s.starts_with("C ")
        || s.starts_with("A ")
    {
        return None;
    }
    if s.starts_with("P ") {
        return s.split_whitespace().nth(2).map(|x| x.to_string());
    }
    let (op, mut rest) = if s.starts_with("I ") {
        let f = split_n_ws(s, 5);
        if f.len() < 3 {
            return None;
        }
        let op = f[2];
        let r = f.get(5).copied().unwrap_or("");
        let r = r.split_once('|').map(|(_, rhs)| rhs).unwrap_or("");
        (op, r)
    } else {
        let (o, r) = s.split_once('|').unwrap_or((s, ""));
        (o.trim(), r)
    };
    let nt = if let Some((lhs, rhs)) = rest.split_once(" ; ") {
        rest = lhs;
        rhs
    } else {
        ""
    };
    let mut notes: HashMap<String, String> = HashMap::new();
    for c in rx_notes_sd().captures_iter(nt) {
        notes.insert(
            c.get(1).unwrap().as_str().to_string(),
            c.get(2).unwrap().as_str().to_string(),
        );
    }
    let cc = rx_notes_cc()
        .captures(nt)
        .map(|c| format!("[{}]", c.get(1).unwrap().as_str()))
        .unwrap_or_default();
    let (d, sr) = rest.split_once("<-").unwrap_or((rest, ""));

    let map_side = |t: &str, side: &str| -> String {
        let mut ks = Vec::new();
        for (i, x) in t.split_whitespace().enumerate() {
            let k = if x64 && rx_snum_colon().is_match(x) {
                let sym = x.split(':').next().unwrap_or(x);
                let mut single = HashMap::new();
                if let Some(nv) = notes.get(&format!("{}{}", side, i)) {
                    single.insert(sym.to_string(), nv.clone());
                }
                kind(x, Some(&single))
            } else {
                kind(x, Some(&notes))
            };
            if let Some(kv) = k {
                ks.push(kv);
            }
        }
        ks.join(",")
    };

    Some(format!("{}{}({}<-{})", op, cc, map_side(d, "d"), map_side(sr, "s")))
}

pub fn shapes(lines: &[String], x64: bool) -> IndexMap<String, usize> {
    let mut out = IndexMap::new();
    for l in lines {
        if let Some(s) = shape(l, x64) {
            *out.entry(s).or_insert(0) += 1;
        }
    }
    out
}

pub fn opcode(shp: &str) -> &str {
    shp.split('(').next().unwrap_or(shp)
}

pub fn hit<'a>(eff: &'a [String], effect: &str) -> Option<&'a str> {
    let (st, rest) = effect.split_once(':').unwrap_or((effect, ""));
    let (shp, n_str) = rest.rsplit_once(':').unwrap_or((rest, "0"));
    let n: i64 = n_str.parse().unwrap_or(0);
    let mut got: Option<&'a str> = None;
    let mut net: i64 = 0;
    for s in eff {
        let (a, b) = s.split_once(':').unwrap_or((s.as_str(), ""));
        let (sh, c_str) = b.rsplit_once(':').unwrap_or((b, "0"));
        let c: i64 = c_str.parse().unwrap_or(0);
        if a != st && !(st == "fi" && a == "fe") {
            continue;
        }
        if opcode(sh) == opcode(shp) {
            net += c;
        }
        if a == st && sh == shp && (c > 0) == (n > 0) && c.abs() >= n.abs() {
            got = Some(s.as_str());
        }
    }
    if got.is_some() && (net > 0) == (n > 0) && net.abs() >= n.abs() {
        got
    } else {
        None
    }
}

pub fn default_db_path() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("EFFECTMINE_DIR") {
        if !d.is_empty() {
            return Some(PathBuf::from(d).join("effects.jsonl"));
        }
    }
    c2core::repo_root().map(|r| r.join("work").join("effectmine").join("effects.jsonl"))
}

pub fn lookup(effect: &str, top: usize) -> Vec<(String, usize, usize)> {
    let Some(db) = default_db_path() else {
        return Vec::new();
    };
    if !db.exists() {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(&db) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut hits: IndexMap<String, usize> = IndexMap::new();
    let mut seen: IndexMap<String, usize> = IndexMap::new();
    for ln in text.lines() {
        let Ok(r) = serde_json::from_str::<Value>(ln) else {
            continue;
        };
        if !r.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let traced = r
            .get("traced")
            .and_then(|v| v.as_array())
            .map_or(false, |arr| arr.iter().any(|x| x.as_str() == Some("frontend")));
        if !traced {
            continue;
        }
        let cls = r
            .get("cls")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let eff: Vec<String> = r
            .get("eff")
            .and_then(|e| e.get("F"))
            .and_then(|f| f.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        *seen.entry(cls.clone()).or_insert(0) += 1;
        if hit(&eff, effect).is_some() {
            *hits.entry(cls).or_insert(0) += 1;
        }
    }
    let mut rows: Vec<(String, usize, usize)> = hits
        .into_iter()
        .map(|(c, h)| {
            let s = seen.get(&c).copied().unwrap_or(0);
            (c, h, s)
        })
        .collect();
    // Python Counter.most_common preserves insertion order on ties
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    rows.truncate(top);
    rows
}

#[derive(Deserialize)]
pub struct FeHook {
    pub name: String,
    pub stage: String,
}

fn base_ident(n: &str) -> &str {
    rx_base_name()
        .captures(n)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or(n)
}

fn usage() -> ! {
    eprintln!(
        "usage: c2scope feshape --log LOG --hooks HOOKS.json --func SUBSTR [--stage reader|inlined] [--c2 BUILD]"
    );
    std::process::exit(2)
}

/// `--log LOG ...`: the report on a kept log (run_log); else the compile front end (front.rs).
pub fn run(args: Vec<String>) -> i32 {
    if args.iter().any(|a| a == "--log" || a.starts_with("--log=") || a == "-h" || a == "--help") {
        return run_log(args);
    }
    crate::front::feshape(args)
}

pub fn run_log(args: Vec<String>) -> i32 {
    let mut log_path: Option<String> = None;
    let mut hooks_path: Option<String> = None;
    let mut func_pat: Option<String> = None;
    let mut stage = "reader".to_string();
    let mut c2_sel: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => usage(),
            "--log" => {
                i += 1;
                if i >= args.len() { usage(); }
                log_path = Some(args[i].clone());
            }
            "--hooks" => {
                i += 1;
                if i >= args.len() { usage(); }
                hooks_path = Some(args[i].clone());
            }
            "--func" => {
                i += 1;
                if i >= args.len() { usage(); }
                func_pat = Some(args[i].clone());
            }
            "--stage" => {
                i += 1;
                if i >= args.len() { usage(); }
                stage = args[i].clone();
            }
            "--c2" => {
                i += 1;
                if i >= args.len() { usage(); }
                c2_sel = Some(args[i].clone());
            }
            _ => {
                eprintln!("c2scope feshape: unknown argument {}", args[i]);
                usage();
            }
        }
        i += 1;
    }

    let (Some(lp), Some(hp), Some(func)) = (log_path, hooks_path, func_pat) else {
        usage();
    };
    let b = c2core::Build::select(c2_sel.as_deref());
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");

    let h_bytes = std::fs::read(&hp).unwrap_or_else(|e| c2core::die(&format!("{}: {}", hp, e)));
    let hooks: Vec<FeHook> = serde_json::from_slice(&h_bytes)
        .unwrap_or_else(|e| c2core::die(&format!("{}: {}", hp, e)));

    let mut by_name: HashMap<String, String> = HashMap::new();
    for h in &hooks {
        by_name.insert(base_ident(&h.name).to_string(), h.stage.clone());
    }

    let log_bytes = std::fs::read(&lp).unwrap_or_else(|e| c2core::die(&format!("{}: {}", lp, e)));
    let log_text = String::from_utf8_lossy(&log_bytes);

    let mut events: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur: Option<(String, Vec<String>)> = None;
    for ln in log_text.lines() {
        let ln = ln.trim_end_matches('\r');
        if let Some(rest) = ln.strip_prefix("T ") {
            if let Some(ref mut c) = cur {
                c.1.push(rest.to_string());
            }
            continue;
        }
        if !ln.starts_with("E ") {
            continue;
        }
        if let Some(prev) = cur.take() {
            events.push(prev);
        }
        let Some((head, rest)) = ln.split_once('|') else {
            continue;
        };
        let hid = head
            .split_whitespace()
            .nth(3)
            .and_then(|s| s.parse::<usize>().ok());
        let name = rest.split('"').nth(1).unwrap_or("?");
        if let Some(h) = hid.and_then(|id| hooks.get(id)) {
            if c2core::func_match(&func, name) {
                cur = Some((h.name.clone(), Vec::new()));
            }
        }
    }
    if let Some(prev) = cur.take() {
        events.push(prev);
    }

    let mut out_d: HashMap<String, IndexMap<String, usize>> = HashMap::new();
    for (pname, lines) in events {
        if let Some(st) = by_name.get(base_ident(&pname)) {
            if !out_d.contains_key(st) {
                out_d.insert(st.clone(), shapes(&lines, x64));
            }
        }
    }
    if out_d.is_empty() {
        c2core::die(&format!("function {:?} not seen at the front-end passes", func));
    }

    if let Some(counts) = out_d.get(&stage) {
        let mut items: Vec<(&String, usize)> = counts.iter().map(|(k, &v)| (k, v)).collect();
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        for (s, n) in items {
            println!("{:4}  {}", n, s);
        }
    }
    0
}
