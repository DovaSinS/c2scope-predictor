//! c2scope: one binary for the c2 models.
//!
//!   c2scope rasim ARGS..      the register-allocation simulator (also built as `rasim`; tools/c2rs/crates/rasim)
//!   c2scope symkeys ARGS..    symbol keys from a `symkeys.py export` file: keys, whatif [--batch], levers, compare
//!                             (the same arguments and output as tools/symkeys.py with --from; docs/c2/symkeys.md 12)
//!   c2scope slots what|search|wantsearch ..   the stack-slot packer of tools/c2slots.py (what-if, the search loops of
//!                             c2slots.py search and slotwant.py; tools/c2rs/crates/slots)
//!   c2scope trace regs LOG --export PATH   a regs trace's log -> the rasim snapshot (c2regs.py --log; crates/trace)
//!   c2scope ncolsim prio|replay|sim|ilin EXPORT.json..   the NColor model of tools/ncolsim.py (crates/ncolsim)
//!   c2scope sched want|log ..  schedwant.py's perturbation replays of one region (x86 / x64), c2sched.py on a kept
//!                             log (--log: the report, --verify); tools/c2rs/crates/sched
//!   c2scope sched17 check EXPORT.json   c2sched17.py EXPORT.json: the x64 replay model against the traced order
//!   c2scope merges [--from] LOG --func SUBSTR [--pairs] [--off HEX,..] [--all]   c2merges.py on a kept log (crates/merges)
//!   c2scope loadcse [--from] LOG --func SUBSTR [--c2 BUILD] [--all] [--loc RE] [--json OUT]   loadcse.py on a kept log (crates/loadcse)
//!   c2scope icount --log LOG --hooks HOOKS.json --asm ASM --orig ORIG --func SUBSTR ..   icount.py analysis & report (crates/icount)
//!   c2scope feshape --log LOG --hooks HOOKS.json --func SUBSTR [--stage reader|inlined]   feshape.py shapes (crates/icount)
//!   c2scope metrics lev A B   Levenshtein distance of two files' lines (x64metrics.lev; mostly used from Python)

fn usage() -> ! {
    eprintln!("{}", include_str!("main.rs").lines().take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!").trim_start_matches(' ')).collect::<Vec<_>>().join("\n"));
    std::process::exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let cmd = args.remove(0);
    match cmd.as_str() {
        "rasim" => rasim::run(args),
        "symkeys" => std::process::exit(symkeys::run(args)),
        "metrics" => std::process::exit(metrics::run(args)),
        "trace" => std::process::exit(trace::run(args)),
        "ncolsim" => std::process::exit(ncolsim::run(args)),
        "slots" => std::process::exit(slots::run(args)),
        "sched" => std::process::exit(sched::run(args)),
        "sched17" => std::process::exit(sched::run17(args)),
        "merges" => std::process::exit(merges::run(args)),
        "loadcse" => std::process::exit(loadcse::run(args)),
        "icount" => std::process::exit(icount::run(args)),
        "feshape" => std::process::exit(icount::feshape::run(args)),
        "lift" => std::process::exit(icount::lift::run(args)),
        "-h" | "--help" | "help" => usage(),
        _ => {
            eprintln!("c2scope: unknown command {:?}", cmd);
            usage()
        }
    }
}
