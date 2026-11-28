//! ncolsim: tools/ncolsim.py's model of NColor, the x64 register allocator of cl 17.00 (docs/c2/ncolor.md), in Rust.
//!
//! `c2scope ncolsim prio|replay|sim|ilin EXPORT.json.. [--show N] [--walk K1,K2]`: the same arguments and output as
//! ncolsim.py (tests/ncolsim_rs_diff.py diffs them); ncolsim.py runs this binary for those four commands when it is
//! built (C2SCOPE_PY=1 keeps the Python code). The other commands (whatif and the il* family) are Python only.

pub mod data;
pub mod il;
pub mod model;
pub mod py;

use std::io::Write;

pub fn die(msg: &str) -> ! {
    let _ = std::io::stdout().flush();
    eprintln!("c2scope ncolsim: {}", msg);
    std::process::exit(1)
}

const USAGE: &str = "usage: c2scope ncolsim prio|replay|sim|ilin EXPORT.json [EXPORT.json ..] [--show N] [--walk K1,K2]
(tools/ncolsim.py's commands of those names; the others are Python only)";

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
