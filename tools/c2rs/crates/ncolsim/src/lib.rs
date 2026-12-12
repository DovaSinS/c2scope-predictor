//! ncolsim: tools/ncolsim.py's model of NColor, the x64 register allocator of cl 17.00 (docs/c2/ncolor.md), in Rust.
//!
//! `c2scope ncolsim prio|replay|sim|ilin|ilprio|ilprio+live|ilsim|ilmodel*|ilfull*|whatif|why EXPORT.json.. [--show N] [--walk K1,K2]`: the same arguments and output as
//! ncolsim.py (tests/ncolsim_rs_diff.py diffs them); ncolsim.py runs this binary for those commands when it is
//! built (C2SCOPE_PY=1 keeps the Python code).

pub mod c2ncol;
pub mod constregs;
pub mod data;
pub mod il;
pub mod ilcmd;
pub mod ilmodel;
pub mod model;
pub mod py;
pub mod spill;
pub mod why;

use std::io::Write;

pub fn die(msg: &str) -> ! {
    let _ = std::io::stdout().flush();
    // through c2core::die: a caller that catches SystemExit (c2core::die_raises, realize's variant measures) gets a panic
    c2core::die(&format!("c2scope ncolsim: {}", msg))
}

const USAGE: &str = "usage: c2scope ncolsim prio|replay|sim|ilin|ilprio|ilprio+live|ilsim|ilmodel[-fold|-read|-fit]|ilfull[-fold|-read|-sub|-fit]|whatif|why|score EXPORT.json [EXPORT.json ..] [--func F] [--show N] [--walk K1,K2]
(tools/ncolsim.py's commands of those names)";

pub fn run(argv: Vec<String>) -> i32 {
    let mut argv = argv;
    if argv.len() < 2 {
        eprintln!("{}", USAGE);
        return 1;
    }
    let mut show = 10usize;
    if let Some(i) = argv.iter().position(|a| a == "--show") {
        let v = argv.get(i + 1).cloned().unwrap_or_else(|| die("IndexError: --show needs a value"));
        show = v.trim().parse::<i64>().unwrap_or_else(|_| die(&format!("ValueError: invalid literal for int() with base 10: '{}'", v))).max(0) as usize;
        argv.drain(i..i + 2);
    }
    let mut walk: Vec<String> = model::WALK_FULL.iter().map(|s| s.to_string()).collect();
    if let Some(i) = argv.iter().position(|a| a == "--walk") {
        let v = argv.get(i + 1).cloned().unwrap_or_else(|| die("IndexError: --walk needs a value"));
        walk = v.split(',').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect();
        argv.drain(i..i + 2);
    }
    model::set_walk(walk);
    let cmd = argv[0].clone();
    if cmd == "why" {
        let Some(i) = argv.iter().position(|a| a == "--func") else {
            die("ValueError: '--func' is not in list");
        };
        let func = argv.get(i + 1).cloned().unwrap_or_else(|| die("IndexError: --func needs a value"));
        let mut rest: Vec<String> = Vec::new();
        rest.extend_from_slice(&argv[1..i]);
        if i + 2 < argv.len() {
            rest.extend_from_slice(&argv[i + 2..]);
        }
        let paths: Vec<String> = rest.iter().filter(|x| x.ends_with(".json")).cloned().collect();
        let args: Vec<String> = rest.iter().filter(|x| !x.ends_with(".json")).cloned().collect();
        if args.is_empty() {
            die("IndexError: list index out of range");
        }
        let name = args[0].clone();
        let want_reg = if args.len() > 1 && !args[1].contains(':') {
            Some(model::alias(&args[1]).unwrap_or(&args[1]).to_string())
        } else {
            None
        };
        let edits: Vec<String> = args[1..].iter().filter(|x| x.contains(':')).cloned().collect();
        let fns = data::load(&paths);
        let mut out = String::new();
        let rc = why::cmd_why(&fns, &func, &name, want_reg.as_deref(), &edits, &mut out);
        print!("{}", out);
        let _ = std::io::stdout().flush();
        return rc;
    }
    if cmd == "whatif" {
        let Some(i) = argv.iter().position(|a| a == "--func") else {
            die("ValueError: '--func' is not in list");
        };
        let func = argv.get(i + 1).cloned().unwrap_or_else(|| die("IndexError: --func needs a value"));
        let mut rest: Vec<String> = Vec::new();
        rest.extend_from_slice(&argv[1..i]);
        if i + 2 < argv.len() {
            rest.extend_from_slice(&argv[i + 2..]);
        }
        let paths: Vec<String> = rest.iter().filter(|x| x.ends_with(".json")).cloned().collect();
        let edits: Vec<String> = rest.iter().filter(|x| !x.ends_with(".json")).cloned().collect();
        let fns = data::load(&paths);
        let mut out = String::new();
        let rc = why::cmd_whatif(&fns, &func, &edits, &mut out);
        print!("{}", out);
        let _ = std::io::stdout().flush();
        return rc;
    }
    if cmd == "score" {
        let mut out = String::new();
        let rc = ilmodel::cmd_score(&argv[1..], if show == 10 { 0 } else { show }, &mut out);
        print!("{}", out);
        let _ = std::io::stdout().flush();
        return rc;
    }
    if matches!(cmd.as_str(), "ilprio" | "ilprio+live" | "ilsim") {
        let fns = data::load(&argv[1..]);
        let mut out = String::new();
        let rc = match cmd.as_str() {
            "ilsim" => ilcmd::cmd_ilsim(&fns, show, &mut out),
            c => ilcmd::cmd_ilprio(&fns, c == "ilprio+live", &mut out),
        };
        print!("{}", out);
        let _ = std::io::stdout().flush();
        return rc;
    }
    if let Some((model, use_)) = ilmodel::use_of(&cmd) {
        let (fns, xs) = data::load_x(&argv[1..]);
        let mut out = String::new();
        let rc = if model {
            ilmodel::cmd_ilmodel(&fns, &xs, show, &use_, &mut out)
        } else {
            ilmodel::cmd_ilfull(&fns, &xs, show, &use_, &mut out)
        };
        print!("{}", out);
        let _ = std::io::stdout().flush();
        if rc != 0 {
            eprintln!("Counter()");
        }
        return rc;
    }
    if !matches!(cmd.as_str(), "prio" | "replay" | "sim" | "ilin") {
        eprintln!("c2scope ncolsim: {:?} is not ported (ncolsim.py runs it)\n{}", cmd, USAGE);
        return 2;
    }
    let mut fns = data::load(&argv[1..]);
    let mut out = String::new();
    let rc = match cmd.as_str() {
        "prio" => model::cmd_prio(&mut fns, &mut out),
        "replay" => model::cmd_replay(&mut fns, show, &mut out),
        "sim" => model::cmd_sim(&mut fns, show, &mut out),
        _ => match model::cmd_ilin(&mut fns, show, &mut out) {
            Ok(()) => 0,
            Err(()) => {
                print!("{}", out);
                let _ = std::io::stdout().flush();
                eprintln!("Counter()");
                return 1;
            }
        },
    };
    print!("{}", out);
    let _ = std::io::stdout().flush();
    rc
}
