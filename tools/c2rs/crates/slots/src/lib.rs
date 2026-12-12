//! slots: the stack-slot packer of tools/c2slots.py in Rust (docs/c2/slots.md; tools/c2rs/README.md).
//!
//!   c2scope slots what SNAP.json EDIT..                        = c2slots.py what (the same output)
//!   c2scope slots search SNAP.json --target T.json [--top K] [--limit N]
//!                                                              the `## search` section of c2slots.py search / --search
//!                                                              (T.json: {element: the original's offset}, orig_map's)
//!   c2scope slots wantsearch REQ.json|-                        slotwant.search's replay loop (JSON in, JSON out)
//!   c2scope slots trace SRC|--log LOG --func F ..               c2trace.py slots (slotlog.rs: the traced report)
//!
//! c2slots.py and slotwant.py run these when tools/c2rs/target/release/c2scope exists (C2SCOPE_PY=1 keeps their
//! Python code); tests/slots_rs_diff.py diffs the two.

pub mod framefields;
pub mod model;
pub mod odslots;
pub mod slotlog;
pub mod slotwant;
pub mod want;

use model::*;
use regex::Regex;
use std::collections::BTreeSet;
use std::io::Write;

/// What Python's open(path, "w") writes: "\n" as "\r\n" on Windows.
pub fn text_mode(s: &str) -> String {
    if cfg!(windows) { s.replace('\n', "\r\n") } else { s.to_string() }
}

/// Python's str.splitlines()
pub fn pylines(text: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut start = 0;
    let b: Vec<(usize, char)> = text.char_indices().collect();
    let mut k = 0;
    while k < b.len() {
        let (i, c) = b[k];
        if matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            out.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' && k + 1 < b.len() && b[k + 1].1 == '\n' {
                end += 1;
                k += 1;
            }
            start = end;
        }
        k += 1;
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// Run `c2scope c2trace ARGS` (the trace crate's port of tools/c2trace.py, as the Python tools run c2trace.py in a
/// subprocess): (stdout, stderr).
pub fn c2trace_tool(args: &[String], env: &[(&str, &str)]) -> (String, String) {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("c2scope"));
    let mut c = std::process::Command::new(exe);
    c.arg("c2trace").args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    match c.output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned()),
        Err(e) => (String::new(), e.to_string()),
    }
}

pub(crate) fn fail(e: Err) -> i32 {
    match e {
        Err::Exit(m) => eprintln!("{}", m),
        Err::Crash(m) => eprintln!("c2scope slots: error (the Python code raises here): {}", m),
    }
    1
}

/// c2slots.what
pub fn what(s: &Snap, edits: &[String], out: &mut dyn Write) -> Result<(), Err> {
    let base = base_run(s)?;
    let (res, ed) = run_edits(s, edits)?;
    let mut s2 = s.clone();
    for (i, nm) in &ed.added {
        s2.listing.insert(*i, ListEntry { lname: Some(nm.clone()), loff: None, line: serde_json::Value::Null, nonempty: true });
    }
    let keys: BTreeSet<i64> = base.offs.keys().chain(res.offs.keys()).cloned().collect();
    let moved: Vec<(i64, Option<i64>, Option<i64>)> = keys.into_iter().map(|i| (i, base.off(i), res.off(i)))
        .filter(|(_, a, b)| a != b).collect();
    let py_bool = |b: bool| if b { "True" } else { "False" };
    let _ = writeln!(out, "# what-if {}: T {} -> {}, {} colours -> {}{}; {} elements moved", edits.join(" "), base.t, res.t,
                     base.ncols(), res.ncols(),
                     if base.sort == res.sort { format!(" (sorted {})", py_bool(base.sort)) } else { format!(" (sorted {} -> {})", py_bool(base.sort), py_bool(res.sort)) },
                     moved.len());
    let rx = Regex::new(r"#\d+").unwrap();
    let named: BTreeSet<i64> = edits.iter().flat_map(|e| rx.find_iter(e).map(|m| m.as_str()[1..].parse::<i64>().unwrap_or(-1))
        .collect::<Vec<_>>()).collect();
    for i in named {
        match s.elems.get(&i) {
            None => {
                let _ = writeln!(out, "  #{:<3} (no such element)", i);
            }
            Some(e) => {
                let ln = s2.eline(i);
                let _ = writeln!(out, "  #{:<3} = {}  (size {}, uses {}{}{})", i, s2.ename(i), e.size, e.uses,
                                 if e.param { ", param" } else { "" }, if ln.is_empty() { String::new() } else { format!(", {}", ln) });
            }
        }
    }
    for (i, a, b) in moved {
        let nm = if s2.elems.contains_key(&i) || s2.listing.contains_key(&i) { s2.ename(i) } else { format!("#{}", i) };
        let _ = writeln!(out, "  {:<28} {:>6} -> {}", nm, opt(a), opt(b));
    }
    Ok(())
}

/// The `## search` section of c2slots.search: single edits ranked by how many elements end at the original's offset.
pub fn search(s: &Snap, target: &[(i64, Option<i64>)], top: usize, limit: usize, out: &mut dyn Write) -> Result<(), Err> {
    let base = base_run(s)?;
    let score = |r: &Res| target.iter().filter(|(i, o)| r.off(*i) == *o).count() as i64;
    let b0 = score(&base);
    let e = &s.elems;
    let wrong: BTreeSet<i64> = target.iter().filter(|(i, o)| base.off(*i) != *o).map(|(i, _)| *i).collect();
    let mut mates = BTreeSet::new();
    for &k in &base.perm {
        let c = &base.arena[k];
        if c.members.iter().any(|m| wrong.contains(m)) {
            mates.extend(c.members.iter().cloned());
        }
    }
    let nonp: BTreeSet<i64> = e.iter().filter(|(_, x)| !x.param).map(|(i, _)| *i).collect();
    let mut focus: Vec<i64> = wrong.intersection(&nonp).cloned().collect();
    focus.extend(mates.difference(&wrong).cloned().filter(|i| nonp.contains(i)));
    let order = s.base_order();
    let mut cands: Vec<Vec<String>> = vec![];
    for &i in &focus {
        let nm = format!("#{}", i);
        let x = &e[&i];
        for d in [-3i64, -2, -1, 1, 2, 3] {
            let u = x.uses + d;
            if u >= 1 {
                cands.push(vec![format!("uses:{}={}", nm, u)]);
                cands.push(vec![format!("uses:{}={}^", nm, u)]);
            }
        }
        let run: Vec<usize> = order.iter().enumerate().filter(|(_, j)| e[j].size == x.size).map(|(k, _)| k).collect();
        let step = (run.len() / 24).max(1);
        for k in run.iter().step_by(step) {
            cands.push(vec![format!("pos:{}={}", nm, k)]);
        }
        if let Some(lg) = base.log.get(&i) {
            for (_, why) in &lg.tries {
                if let Why::Conf(m) = why {
                    cands.push(vec![format!("conf-:{},#{}", nm, m)]);
                }
            }
            if !lg.new {
                for &m in base.arena[lg.res].members.iter().take(4) {
                    if m != i {
                        cands.push(vec![format!("conf+:{},#{}", nm, m)]);
                    }
                }
            }
        }
    }
    cands.truncate(limit);
    let _ = write!(out, "\n## search: {} single edits over {} elements (base: {} of {} at the original's offset)\n",
                   cands.len(), focus.len(), b0, target.len());
    let mut rows: Vec<(i64, &Vec<String>)> = vec![];
    for ed in &cands {
        let r = match run_edits(s, ed) {
            Ok((r, _)) => r,
            Err(_) => continue,
        };
        let sc = score(&r);
        if sc > b0 {
            rows.push((sc, ed));
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    let rx = Regex::new(r"#\d+").unwrap();
    for (sc, ed) in rows.iter().take(top) {
        let j = ed.join(" ");
        let names: Vec<String> = rx.find_iter(&j).map(|m| s.ename(m.as_str()[1..].parse().unwrap_or(-1))).collect();
        let _ = writeln!(out, "  {:+4}  {:>4}  {}   ({})", sc - b0, sc, j, names.join(", "));
    }
    if rows.is_empty() {
        let _ = writeln!(out, "  no single edit improves the match");
    }
    Ok(())
}

fn usage() -> i32 {
    eprintln!("usage: c2scope slots what SNAP.json EDIT..\n       c2scope slots search SNAP.json --target T.json [--top K] [--limit N]\n       c2scope slots wantsearch REQ.json|-");
    2
}

pub fn run(args: Vec<String>) -> i32 {
    if args.is_empty() {
        return usage();
    }
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let rc = match args[0].as_str() {
        "what" if args.len() >= 2 => {
            let s = Snap::load(&args[1]);
            match what(&s, &args[2..], &mut out) {
                Ok(()) => 0,
                Err(e) => fail(e),
            }
        }
        "search" if args.len() >= 2 => {
            let s = Snap::load(&args[1]);
            let (mut top, mut limit, mut tpath) = (15usize, 800usize, None);
            let mut k = 2;
            while k < args.len() {
                let v = args.get(k + 1).cloned().unwrap_or_default();
                match args[k].as_str() {
                    "--top" => top = v.parse().unwrap_or(15),
                    "--limit" => limit = v.parse().unwrap_or(800),
                    "--target" => tpath = Some(v),
                    a => {
                        eprintln!("c2scope slots search: unknown argument {:?}", a);
                        return 2;
                    }
                }
                k += 2;
            }
            let t = c2core::read_json(&tpath.unwrap_or_else(|| c2core::die("c2scope slots search: --target T.json")));
            // [[element, offset], ...] in om's order (the order only fixes nothing printed; kept anyway)
            let target: Vec<(i64, Option<i64>)> = t.as_array().map(|a| a.iter().map(|p| (int(p.get(0)).unwrap_or(-1), int(p.get(1))))
                .collect()).unwrap_or_default();
            match search(&s, &target, top, limit, &mut out) {
                Ok(()) => 0,
                Err(e) => fail(e),
            }
        }
        "wantsearch" if args.len() >= 2 => {
            let req: serde_json::Value = if args[1] == "-" {
                let mut t = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut t).ok();
                serde_json::from_str(&t).unwrap_or_else(|e| c2core::die(&format!("wantsearch: {}", e)))
            } else {
                c2core::read_json(&args[1])
            };
            match want::search_json(&req) {
                Ok(v) => {
                    let _ = writeln!(out, "{}", v);
                    0
                }
                Err(e) => fail(e),
            }
        }
        "trace" => slotlog::run(&args[1..], &mut out),
        "orig" if args.len() >= 2 => match framefields::run_orig_cmd(&args[1..], &mut out) {
            Ok(()) => 0,
            Err(e) => fail(e),
        },
        "origmap" if args.len() >= 2 => match framefields::run_origmap_cmd(&args[1..], &mut out) {
            Ok(()) => 0,
            Err(e) => fail(e),
        },
        "framefields" if args.len() >= 2 => match framefields::run_framefields_cmd(&args[1..], &mut out) {
            Ok(()) => 0,
            Err(e) => fail(e),
        },
        _ => usage(),
    };
    let _ = out.flush();
    rc
}
