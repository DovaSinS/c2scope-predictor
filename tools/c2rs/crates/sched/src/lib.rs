//! sched: the list-scheduler replays of tools/c2sched17.py and tools/schedwant.py in Rust (docs/c2/sched.md,
//! sched17.md; tools/c2rs/README.md).
//!
//!   c2scope sched17 check EXPORT.json     = c2sched17.py EXPORT.json (the replay model against the traced order);
//!                                           exit 3 when the export lacks the decoder / Atom classes (they come
//!                                           from the 17.00 c2.dll: c2sched17.py then runs its own code)
//!   c2scope sched want REQ.json|-         schedwant.analyse on one region (x86 Region or x64 Region17), the
//!                                           request written by schedwant.analyse_rust
//!   c2scope sched log LOG --params P.json [--func F] [--verify [-v]] [--all]
//!                                         c2sched.py on a traced compile's log: the report or --verify (P.json:
//!                                           the build's OpSchedInfo rows, _SchmdHWT, sched_* keys; c2sched.py writes it)
//!
//! c2sched17.py and schedwant.py run these when tools/c2rs/target/release/c2scope exists (C2SCOPE_PY=1 keeps their
//! Python code); tests/sched_rs_diff.py diffs the two.

pub mod c2sched;
pub mod export17;
pub mod front;
pub mod sched17_dag;
pub mod sim17;
pub mod want;
pub mod want17;
pub mod x86;

use serde_json::Value;
use sim17::Sel;
use std::io::Write;

fn pylist(v: &[i64]) -> String {
    format!("[{}]", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "))
}

/// c2sched17.check(load_export(path)) -> its text, or None when a region needs the c2.dll tables
pub fn check17(fns: &Value, show: usize) -> Option<String> {
    let (mut n, mut ok) = (0, 0);
    let mut bad = vec![];
    for f in fns.as_array().cloned().unwrap_or_default() {
        let model = f.get("model").and_then(|v| v.as_str()).unwrap_or("k8").to_string();
        for (k, r) in f["regions"].as_array().cloned().unwrap_or_default().iter().enumerate() {
            let sel: Vec<Sel> = r["sel"].as_array().map(|a| a.iter().map(Sel::from_value).collect()).unwrap_or_default();
            if sel.len() < 2 {
                continue;
            }
            if sel.iter().all(|s| s.node.is_some()) && !sim17::have_tables(&sel, model == "atom") {
                return None;
            }
            let sim = match sim17::simulate(&sel, 3, false, false, &model) {
                Some(s) => s,
                None => continue,
            };
            let tr: Vec<i64> = sel.iter().map(|s| s.lex).collect();
            n += 1;
            if sim == tr {
                ok += 1;
            } else {
                bad.push((f["func"].as_str().unwrap_or("").to_string(), k, tr, sim));
            }
        }
    }
    let mut out = format!("sched: {} of {} regions issued in the model's order\n", ok, n);
    for (f, k, tr, sim) in bad.iter().take(show) {
        out += &format!("  {} region {}\n    traced {}\n    model  {}\n", f, k, pylist(tr), pylist(sim));
    }
    Some(out)
}

fn read_req(p: &str) -> Value {
    if p == "-" {
        let mut t = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t).ok();
        serde_json::from_str(&t).unwrap_or_else(|e| c2core::die(&format!("c2scope sched: {}", e)))
    } else {
        c2core::read_json(p)
    }
}

fn usage() -> i32 {
    eprintln!("usage: c2scope sched17 check EXPORT.json\n       c2scope sched want REQ.json|-\n       c2scope sched log LOG --params P.json [--func F] [--verify [-v]] [--all]");
    2
}

/// `c2scope sched17 ...`
pub fn run17(args: Vec<String>) -> i32 {
    if args.len() < 2 {
        return usage();
    }
    let cmd = args[0].as_str();
    let src = &args[1];
    let mut func = String::new();
    let mut show_ready = false;
    let mut k = 2usize;
    while k < args.len() {
        match args[k].as_str() {
            "--func" => {
                func = args.get(k + 1).cloned().unwrap_or_default();
                k += 1;
            }
            "--ready" => show_ready = true,
            _ => {}
        }
        k += 1;
    }

    let load_fns = |path: &str| -> Result<Vec<sched17_dag::Fn17>, String> {
        let mut fns = if path.ends_with(".json") {
            let v = c2core::read_json(path);
            sched17_dag::from_export_json(&v)
        } else {
            let raw = if path == "-" {
                let mut buf = Vec::new();
                let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf);
                buf
            } else {
                std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?
            };
            let txt = String::from_utf8_lossy(&raw);
            sched17_dag::parse(&txt)
        };
        if !func.is_empty() {
            fns.retain(|f| c2core::func_match(&func, &f.func));
        }
        Ok(fns)
    };

    match cmd {
        "check" => {
            if src.ends_with(".json") {
                let v = c2core::read_json(src);
                if let Some(t) = check17(&v["functions"], 10) {
                    print!("{}", t);
                    return 0;
                }
            }
            let mut fns = match load_fns(src) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("c2scope sched17: {}", e);
                    return 1;
                }
            };
            if sched17_dag::fill_tables(&mut fns).is_err() {
                return 3;
            }
            print!("{}", check_fns(&fns));
            0
        }
        "predict" => {
            let fns = match load_fns(src) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("c2scope sched17: {}", e);
                    return 1;
                }
            };
            match sched17_dag::predict_report(&fns, 8) {
                Ok(s) => {
                    print!("{}", s);
                    0
                }
                Err(e) => {
                    eprintln!("c2scope sched17 predict: {}", e);
                    1
                }
            }
        }
        "report" => {
            let fns = match load_fns(src) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("c2scope sched17: {}", e);
                    return 1;
                }
            };
            print!("{}", sched17_dag::report(&fns, show_ready));
            0
        }
        _ => usage(),
    }
}

/// c2sched17.check(fns): the replay model against the traced issue order (the decoder / Atom tables filled).
pub fn check_fns(fns: &[sched17_dag::Fn17]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    {
            let mut n = 0usize;
            let mut ok = 0usize;
            let mut bad = Vec::new();
            for f in fns {
                for (k, r) in f.regions.iter().enumerate() {
                    let sel: Vec<Sel> = r.sel.iter().map(|s| s.to_sim_sel()).collect();
                    if sel.len() < 2 {
                        continue;
                    }
                    let Some(sim) = sim17::simulate(&sel, 3, false, false, &f.model) else {
                        continue;
                    };
                    let tr: Vec<i64> = sel.iter().map(|s| s.lex).collect();
                    n += 1;
                    if sim == tr {
                        ok += 1;
                    } else {
                        bad.push((f.func.clone(), k, tr, sim));
                    }
                }
            }
            let _ = writeln!(out, "sched: {} of {} regions issued in the model's order", ok, n);
            for (f, k, tr, sim) in bad.iter().take(10) {
                let _ = writeln!(out, "  {} region {}\n    traced {}\n    model  {}", f, k, pylist(tr), pylist(sim));
            }
    }
    out
}

fn run_log(args: &[String]) -> i32 {
    let (mut func, mut params, mut verify, mut verbose, mut all) = (String::new(), None, false, false, false);
    let mut k = 1;
    while k < args.len() {
        match args[k].as_str() {
            "--func" => {
                func = args.get(k + 1).cloned().unwrap_or_default();
                k += 1;
            }
            "--params" => {
                params = args.get(k + 1).cloned();
                k += 1;
            }
            "--verify" => verify = true,
            "-v" => verbose = true,
            "--all" => all = true,
            a => {
                eprintln!("c2scope sched log: unknown argument {:?}", a);
                return 2;
            }
        }
        k += 1;
    }
    let p = c2sched::Params::from_value(&c2core::read_json(&params.unwrap_or_else(|| c2core::die("c2scope sched log: --params P.json"))));
    let raw = std::fs::read(&args[0]).unwrap_or_else(|e| c2core::die(&format!("{}: {}", args[0], e)));
    let log = String::from_utf8_lossy(&raw);
    let funcs = match c2sched::parse(&log, &func, &p) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("c2scope sched log: error (the Python code raises here): {}", e.0);
            return 1;
        }
    };
    if funcs.is_empty() {
        // round 2 X14: name the functions the log has (parse keeps a matched function even with no region)
        let all = c2sched::parse(&log, "", &p).unwrap_or_default();
        let names: Vec<&str> = all.iter().map(|f| f.name.as_str()).collect();
        eprintln!("{} (not optimised, SEH, or C++ EH without -EHs?)", want17::not_scheduled(&func, None, &names));
        return 1;
    }
    let mut out = String::new();
    let r = if verify { c2sched::verify(&funcs, verbose, &p, &mut out) } else {
        c2sched::report(&funcs, all, &mut out);
        Ok(())
    };
    let so = std::io::stdout();
    let mut so = so.lock();
    let _ = so.write_all(out.as_bytes());
    let _ = so.flush();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("c2scope sched log: error (the Python code raises here): {}", e.0);
            1
        }
    }
}

/// Python's repr() of a str
fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            '\r' => o.push_str("\\r"),
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

fn run_want17_cli(args: &[String]) -> i32 {
    let mut wargs = want17::Want17Args {
        log_path: String::new(),
        asm_path: None,
        func: String::new(),
        asm_func: None,
        orig_path: None,
        want_asm_path: None,
        region: None,
        want_lex: None,
        depth: 2,
        top: 12,
        edges: false,
        encode_hk: 9,
        offsets: true,
    };
    let mut k = 0usize;
    while k < args.len() {
        match args[k].as_str() {
            "--log" => { wargs.log_path = args.get(k + 1).cloned().unwrap_or_default(); k += 1; }
            "--asm" => { wargs.asm_path = args.get(k + 1).cloned(); k += 1; }
            "--func" => { wargs.func = args.get(k + 1).cloned().unwrap_or_default(); k += 1; }
            "--asm-func" => { wargs.asm_func = args.get(k + 1).cloned(); k += 1; }
            "--orig" => { wargs.orig_path = args.get(k + 1).cloned(); k += 1; }
            "--want-asm" => { wargs.want_asm_path = args.get(k + 1).cloned(); k += 1; }
            "--region" => { wargs.region = args.get(k + 1).and_then(|s| s.parse().ok()); k += 1; }
            "--want-lex" => { wargs.want_lex = args.get(k + 1).cloned(); k += 1; }
            "--depth" => { wargs.depth = args.get(k + 1).and_then(|s| s.parse().ok()).unwrap_or(2); k += 1; }
            "--top" => { wargs.top = args.get(k + 1).and_then(|s| s.parse().ok()).unwrap_or(12); k += 1; }
            "--encode-hk" => { wargs.encode_hk = args.get(k + 1).and_then(|s| s.parse().ok()).unwrap_or(9); k += 1; }
            "--edges" => wargs.edges = true,
            a => {
                eprintln!("c2scope sched want17: unknown arg {:?}", a);
                return 2;
            }
        }
        k += 1;
    }
    let mut out = String::new();
    match want17::run_want17(&wargs, &mut out) {
        Ok(rc) => {
            let so = std::io::stdout();
            let mut so = so.lock();
            let _ = so.write_all(out.as_bytes());
            let _ = so.flush();
            rc
        }
        Err(msg) => {
            let _ = std::io::stdout().flush();
            eprintln!("{}", msg);
            1
        }
    }
}

/// `c2scope sched ...`
pub fn run(args: Vec<String>) -> i32 {
    if args.len() >= 2 && args[0] == "log" {
        return run_log(&args[1..]);
    }
    if args.len() >= 2 && args[0] == "want17" {
        return run_want17_cli(&args[1..]);
    }
    if args.len() < 2 || args[0] != "want" {
        return usage();
    }
    let req = read_req(&args[1]);
    let mut out = String::new();
    let r = want::analyse(&req, &mut out);
    let so = std::io::stdout();
    let mut so = so.lock();
    let _ = so.write_all(out.as_bytes());
    let _ = so.flush();
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("c2scope sched want: error (the Python code raises here): {}", e.0);
            1
        }
    }
}
