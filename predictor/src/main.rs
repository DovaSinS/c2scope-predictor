mod c2route;
mod conv;
mod diagnose;
mod doctor;
mod predict;
mod sym_export;
mod trim;
mod blockprio;
mod funcname;
mod bucket;
mod autotry;
mod sweep;
mod r11tests;

fn usage() -> i32 {
    eprintln!("usage: f4pred <subcommand> [args...]");
    eprintln!("  doctor SRC.cpp --func F --full DIFF.full [--flags /O2,/GS-,/MD,/GR] [--include DIR] [--c2 17.00] [--offset +0x02ff] [--trim] [--no-cache] [--out BASE.pk] [--vs BEFORE.full] [--pack PACK.json|DIR] [--claims DIR] [--symptoms TABLE.md] [--seen FILE|DIR]... [--whatif-max N] [--order-cap SECS] [--order-max-ops N] [--reuse] [--sweep] [--try [--check \"CMD {{cpp}} {{full}}\"] [--jobs 4]]");
    eprintln!("  predict check BASE.pk [--verbose]");
    eprintln!("  export SRC.cpp --func F --out KEYS.json [--trim] [--c2 17.00] [-- CL_ARGS...]");
    eprintln!("  conv KEYS.json|SRC.cpp --func F --out BASE.pk [--c2 17.00] [--include DIR] [--il ...] [--ilk ...] [--full ...] [--game-full ...] [--want-ref ...] [--want-ilk ...] [--flags ...] [--trace-func ...] [--trim] [--no-cache]");
    eprintln!("  ripple BASE.cpp VARIANT.cpp --func F --full BASE.full [--vs-full VARIANT.full] [--include DIR]");
    eprintln!("  route --full DIFF.full [--vs OTHER.full [--try [--pack DIR] [--flags F] [--check \"CMD {{cpp}} {{full}}\"] [--jobs 4]]] [--verbose] [--json]");
    eprintln!("  order SRC.cpp --func F --full DIFF.full|ORIG.s [--flags /O2,/GS-,/MD,/GR] [--c2 17.00] [--include DIR] [--depth 2] [--top 12] [--no-cache]");
    eprintln!("  regwhy SRC.cpp --func F (--full DIFF.full [--offset +0x02ff] | --swap MINE:ORIG) [--export SRC.ncol.json] [--flags ...] [--c2 17.00] [--include DIR] [--trim] [--no-cache] [--whatif-max N] [--json]");
    eprintln!("  tries BASE.cpp[.full] VARIANT.cpp[.full]... [--check \"CMD with {{cpp}} {{full}}\"] [--jobs 4]");
    eprintln!("  fulldiff SRC.cpp --pack DIR|pack.json --out X.full [--func F] [--image EXE] [--flags /O2,/GS-] [--include DIR] [--c2 17.00]");
    eprintln!("  sweep SRC.cpp --pack DIR|pack.json [--claims DIR] [--check \"CMD {{cpp}} {{full}} --flags {{flags}}\"] [--jobs 4]   (r11: build every accepted flag set, name the one with the fewest rows)");
    eprintln!("  c2scope <subcmd> [args...]   (in-process c2rs router: symkeys, rasim, ncolsim, ...)");
    2
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        std::process::exit(usage());
    }
    let code = match args[0].as_str() {
        "predict" => predict::run_cmd(&args[1..]),
        "export" => sym_export::run_export_cmd(&args[1..]),
        "conv" => conv::run_conv_cmd(&args[1..]),
        "route" => c2route::run_route_cmd(&args[1..]),
        "regwhy" => diagnose::run_regwhy_cmd(&args[1..]),
        "order" => diagnose::run_order_cmd(&args[1..]),
        "doctor" => doctor::run_doctor_cmd(&args[1..]),
        "ripple" => predict::run_ripple_cmd(&args[1..]),
        "tries" => c2route::run_tries_cmd(&args[1..]),
        "fulldiff" => c2route::run_fulldiff_cmd(&args[1..]),
        "sweep" => sweep::run_sweep_cmd(&args[1..]),
        "c2scope" => c2route::run_c2scope(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("f4pred: unknown subcommand {}", other);
            usage()
        }
    };
    std::process::exit(code);
}
