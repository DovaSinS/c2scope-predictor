//! c2scope: one binary for the c2 models.
//!
//!   c2scope rasim ARGS..      the register-allocation simulator (also built as `rasim`; tools/c2rs/crates/rasim)
//!   c2scope symkeys ARGS..    symbol keys from a `symkeys.py export` file: keys, whatif [--batch], levers, compare
//!                             (the same arguments and output as tools/symkeys.py with --from; docs/c2/symkeys.md 12)
//!   c2scope slots what|search|wantsearch ..   the stack-slot packer of tools/c2slots.py (what-if, the search loops of
//!                             c2slots.py search and slotwant.py; tools/c2rs/crates/slots)
//!   c2scope odslots --parse LOG [--orig FILE] | SRC --func F ..   odslots.py (crates/slots)
//!   c2scope framefields SRC --func F (--orig ORIG.s | --orig-src V.cpp) [--all] [-- <cl args>]   framefields.py, x64 (crates/slots)
//!   c2scope slotwant SRC --func F (--asm-vs ORIG.s | --image EXE --va VA | --want W ..) [--diag] [--no-verify] ..   slotwant.py, x64 (crates/slots)
//!   c2scope trace regs LOG --export PATH   a regs trace's log -> the rasim snapshot (c2regs.py --log; crates/trace)
//!   c2scope ncolsim prio|replay|sim|ilin EXPORT.json..   the NColor model of tools/ncolsim.py (crates/ncolsim)
//!   c2scope ncolspill [EXPORT.json] [--func F] [--asm FILE ..] [--top K]   ncolspill.py (crates/ncolsim)
//!   c2scope c2ncol SRC --func F [--why] [--absent] [--raw] | --export OUT [--il [--cov] [--dpa]]   c2ncol.py (crates/ncolsim)
//!   c2scope constregs SRC [--func S] [--keep DIR] --c2 17.00 [-- <cl args>]   constregs.py, x64 (crates/ncolsim)
//!   c2scope ehinfo64 VA..   |  frameinfo64 VA.. [--binary EXE] [--index F]   ehinfo64.py / frameinfo64.py (crates/eh64)
//!   c2scope sched want|log ..  schedwant.py's perturbation replays of one region (x86 / x64), c2sched.py on a kept
//!                             log (--log: the report, --verify); tools/c2rs/crates/sched
//!   c2scope sched17 check EXPORT.json   c2sched17.py EXPORT.json: the x64 replay model against the traced order
//!   c2scope schedwant SRC --func F ..  schedwant.py (x64 builds: compile or --from-keep, then sched want17)
//!   c2scope c2sched17 SRC|EXPORT.json ..  c2sched17.py (x64: compile, --raw, --export, --check, --predict)
//!   c2scope x64check BINARY VA SIZE SRC.cpp [--flags ..] [--warn-clean] [--full-diff F]   x64check.py (C2_CL64)
//!   c2scope diffclass --batch FILE.jsonl                                   diffclass.classify per line (parity driver)
//!   c2scope opsites orig SRC --func F --out ORIG.s [-- cl]                   opsites.py orig (crates/symkeys/src/opsites.rs)
//!   c2scope metrics full ORIG.json OURS.json [--extent N]   x64metrics.metrics() of two [offset, text] listings
//!   c2scope merges [--from] LOG --func SUBSTR [--pairs] [--off HEX,..] [--all]   c2merges.py on a kept log (crates/merges)
//!   c2scope loadcse [--from] LOG --func SUBSTR [--c2 BUILD] [--all] [--loc RE] [--json OUT]   loadcse.py on a kept log (crates/loadcse)
//!   c2scope icount --log LOG --hooks HOOKS.json --asm ASM --orig ORIG --func SUBSTR ..   icount.py analysis & report (crates/icount)
//!   c2scope feshape --log LOG --hooks HOOKS.json --func SUBSTR [--stage reader|inlined]   feshape.py shapes (crates/icount)
//!   c2scope lift --log LOG --asm ASM --func SUBSTR [--orig ORIG.s] [--src SRC] [--json OUT]   lift.py: machine code back to IL (crates/icount)
//!   c2scope c2trace install | il .. | regs .. | [-H HOOK ..] SRC [-- <cl args>]   c2trace.py + c2il.py (crates/trace driver)
//!   c2scope c2ltcg regs|scratch|il|raw|tsweep|..|asm MAIN.c --with B.c [--export S] .. [-- <cl args>]   c2ltcg.py (crates/trace ltcg, agent P)
//!   c2scope c2inline SRC [--func F] ..   c2inline.py: argument and build checks only (the 13.10 x86 trace is not ported)
//!   c2scope lift2il64 il|unit|check|bench [VA] [--binary EXE] ..   lift2il64.py (crates/lift64)
//!   c2scope regfix64 VA [--src F] [--flags A,B] [--work D] ..   regfix64.py (crates/lift64)
//!   c2scope ehlocal64 VA [--size N] [--laptop]   ehlocal64.py (crates/lift64)
//!   c2scope ehobj64 VA [VA ..]   ehobj64.py (crates/lift64)
//!   c2scope tidy64 FILE   tidy64.py (crates/lift64)
//!   c2scope tidycheck64 one FILE PACK | bench BENCH.json ROOT OUT ..   tidycheck64.py (crates/lift64)
//!   c2scope c2build [setup|names] | msvc TOOL ARGS | ccache stats|clear|prune | unitcompose compose|line|extract ..
//!   c2scope disasm | xdata | pdbindex ..   the same arguments as tools/<name>.py (crates/core, crates/trace)
//!   c2scope il2c emit|test|one ..   il2c.py: C++ from c2's IL at Lower's entry (crates/il2c)
//!   c2scope il2c_lift lift|unit|check|outline ..   il2c_lift.py: C++ from lifted x86 IL (crates/il2c)
//!   c2scope l2c_search CORPUS VA.. ..   l2c_search.py (crates/il2c)
//!   c2scope lift2il il|check CORPUS [VA] ..   lift2il.py: x86 code -> c2 IL (crates/lift2il)
//!   c2scope degoto FILE.cpp [--all]   degoto.py (crates/degoto)
//!   c2scope w8_emit VA.. | w8_score | w8_diff VA | lbench run|show|compare .. | lbench64 make|run|show|compare ..
//!                                 w8_*.py, lbench.py, lbench64.py (crates/il2c, agent J)
//!   c2scope corpus spore|mb|fnv|f3|stats|export|maskcheck ..   corpus.py (crates/il2c, agent Q)
//!   c2scope c2port names|match|table ..   c2port.py: c2.dll names carried between builds (crates/il2c, agent Q)
//!   c2scope callform FIRST.s [SECOND.s] [--targets] [--syms FILE]   (tools/callform.py)
//!   c2scope calleesum EXE VA [--proto P] .. | EXE --caller VA ..   calleesum.py (crates/sweep, agent L)
//!   c2scope tsweep TEMPLATE.cpp --func F [--metric EXPR] [--show EXPR].. [--asm-vs ORIG.s] [-- <cl args>]   tsweep.py (crates/sweep)
//!   c2scope helpersweep TU.cpp --func DECORATED --want A>B [--pass K] [--asm-vs ORIG.s] ..   helpersweep.py, x86 (crates/sweep)
//!   c2scope sulever SRC --func F --site LINE:A>B [--pass 2] [--spell TEXT ..] | --from EXPORT.json ..   sulever.py (crates/sweep)
//!   c2scope loopheads SRC --func F ..   c2loops.py (`c2trace.py loopheads`): command line and the non-x86 stop only (x86 trace not ported; crates/sweep, agent P)
//!   c2scope ltcgstub facts|callees|stub|stubs|cmp EXE ..   ltcgstub.py (crates/sweep, agent P)
//!   c2scope realize [edit|measure|pairs] SRC [EDIT..] --func F [--from-ncol --want-regs v=reg,..] ..   realize.py, x64 path (crates/realize, agent M)
//!   c2scope judge [SRC|--listing OURS.asm] --func F --asm-vs ORIG.s | export | mutants | hints | run | one   judge.py (crates/judge, agent O; x86 compile path not ported)
//!   c2scope rwsweep TU --func F [--list] [--want A>B] [--want-regs v=r] [--asm-vs ORIG.s] [-- CL..]   rwsweep.py (crates/judge, agent O; x64 / cl 17.00 only, x86 path and --ci not ported)
//!   c2scope effectmine mine|query|table|stats ..   effectmine.py (crates/judge, agents R, S; x64 / cl 17.00, every x64 feature; x86 path not ported)
//!   c2scope modelscore | regroles   not ported (x86 traced only): says so and exits 1 (agent O)
//!   c2scope il2c_od FUNC [FILE]   il2c_od.py's passes on a body (parity driver; crates/il2c_od)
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
    let _ = sweep::helpersweep::X64.set(judge::rwsweep::helpersweep_x64); // helpersweep x64 path (crates/judge, agent O)
    match cmd.as_str() {
        "rasim" => rasim::run(args),
        "symkeys" => std::process::exit(symkeys::run(args)),
        "metrics" => std::process::exit(metrics::run(args)),
        "trace" => std::process::exit(trace::run(args)),
        "ncolsim" => std::process::exit(ncolsim::run(args)),
        "ncolspill" => std::process::exit(ncolsim::spill::run(args)),
        "c2ncol" => std::process::exit(ncolsim::c2ncol::run(args)),
        "constregs" => std::process::exit(ncolsim::constregs::run(args)),
        "ehinfo64" => std::process::exit(eh64::run_ehinfo(args)),
        "frameinfo64" => std::process::exit(eh64::run_frameinfo(args)),
        "slots" => std::process::exit(slots::run(args)),
        "odslots" => std::process::exit(slots::odslots::run(args)),
        "framefields" => std::process::exit(slots::slotlog::run_framefields(&args, &mut std::io::stdout())),
        "slotwant" => std::process::exit(slots::slotwant::run(&args, &mut std::io::stdout())),
        "sched" => std::process::exit(sched::run(args)),
        "sched17" => std::process::exit(sched::run17(args)),
        "schedwant" => std::process::exit(sched::front::run_schedwant(args)),
        "c2sched17" => std::process::exit(sched::front::run_c2sched17(args)),
        "x64check" => std::process::exit(metrics::x64check::run(args)),
        "diffclass" => std::process::exit(metrics::diffclass::run(args)),
        "opsites" => std::process::exit(symkeys::opsites::run(args)),
        "merges" => std::process::exit(merges::run(args)),
        "loadcse" => std::process::exit(loadcse::run(args)),
        "icount" => std::process::exit(icount::run(args)),
        "feshape" => std::process::exit(icount::feshape::run(args)),
        "lift" => std::process::exit(icount::lift::run(args)),
        "c2trace" => std::process::exit(trace::driver::main(args)),
        "c2ltcg" => std::process::exit(trace::ltcg::main(args)),
        "c2inline" => std::process::exit(trace::c2inline::main(args)),
        "c2build" => std::process::exit(trace::driver::c2build_main(args)),
        "msvc" => std::process::exit(c2core::msvc::run(args)),
        "ccache" => std::process::exit(trace::ccache::run(args)),
        "unitcompose" => std::process::exit(trace::unitcompose::run(args)),
        "disasm" => std::process::exit(c2core::bincmd::run_disasm(args)),
        "xdata" => std::process::exit(c2core::bincmd::run_xdata(args)),
        "pdbindex" => std::process::exit(c2core::bincmd::run_pdbindex(args)),
        "il2c" => std::process::exit(il2c::run(args)),
        "il2c_lift" => std::process::exit(il2c::run_lift(args)),
        "l2c_search" => std::process::exit(il2c::run_search(args)),
        "lift2il" => std::process::exit(lift2il::run(args)),
        "degoto" => std::process::exit(degoto::run(args)),
        "il2c_od" => std::process::exit(il2c_od::run(args)),
        "w8_emit" => std::process::exit(il2c::w8_emit::run(args)),
        "w8_score" => std::process::exit(il2c::w8::run_score(args)),
        "w8_diff" => std::process::exit(il2c::w8::run_diff(args)),
        "lbench" => std::process::exit(il2c::lbench::run(args)),
        "lbench64" => std::process::exit(il2c::lbench64::run_cli(args)),
        "corpus" => std::process::exit(il2c::corpus::run(args)),
        "c2port" => std::process::exit(il2c::c2port::run(args)),
        "callform" => std::process::exit(metrics::callform::run(args)),
        "calleesum" => std::process::exit(sweep::calleesum::run(args)),
        "tsweep" => std::process::exit(sweep::tsweep::run(args)),
        "helpersweep" => std::process::exit(sweep::helpersweep::run(args)),
        "sulever" => std::process::exit(sweep::sulever::run(args)),
        "loopheads" => std::process::exit(sweep::c2loops::main(args)),
        "ltcgstub" => std::process::exit(sweep::ltcgstub::run(args)),
        "realize" => std::process::exit(realize::run(args)),
        "c2force" => std::process::exit(c2force::run(args)),
        "judge" => std::process::exit(judge::judge_cli::run(args)),
        "rwsweep" => std::process::exit(judge::rwsweep::run(args)),
        "effectmine" => std::process::exit(judge::effectmine::run(args)), // agent R
        "modelscore" | "regroles" => {
            // agent O: x86 traced compiles only (13.00 - 15.00), no traced x86 toolchain here to test a port
            eprintln!("{}: not ported: x86 path (traced x86 compiles only); use tools/{}.py", cmd, cmd);
            std::process::exit(1)
        }
        "lift2il64" => std::process::exit(lift64::run(args)),
        "regfix64" => std::process::exit(lift64::regfix::run(args)),
        "ehlocal64" => std::process::exit(lift64::ehlocal::run(args)),
        "ehobj64" => std::process::exit(lift64::ehobj::run(args)),
        "tidy64" => std::process::exit(lift64::tidy::run(args)),
        "tidycheck64" => std::process::exit(lift64::tidycheck::run(args)),
        "-h" | "--help" | "help" => usage(),
        _ => {
            eprintln!("c2scope: unknown command {:?}", cmd);
            usage()
        }
    }
}
