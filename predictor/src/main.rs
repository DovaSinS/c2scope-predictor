mod c2route;
mod conv;
mod diagnose;
mod doctor;
mod predict;
mod sym_export;
mod trim;

fn usage() -> i32 {
    eprintln!("usage: f4pred <subcommand> [args...]");
    eprintln!("  doctor SRC.cpp --func F --full DIFF.full [--flags ...] [--include DIR] [--offset +0x02ff] [--depth 1]");
    eprintln!("  predict check|eval|search|serve BASE.pk ...");
    eprintln!("  export SRC.cpp --func F --out KEYS.json [--trim] [--c2 17.00] [-- CL_ARGS...]");
    eprintln!("  conv KEYS.json|SRC.cpp --func F --out BASE.pk [--c2 17.00] [--include DIR] [--il ...] [--ilk ...] [--full ...] [--game-full ...] [--want-ref ...] [--want-ilk ...] [--trim]");
    eprintln!("  route --full DIFF.full [--verbose] [--json]");
    eprintln!("  regwhy SRC.cpp --func F (--full DIFF.full [--offset +0x02ff] | --swap MINE:ORIG) [--flags ...] [--c2 17.00] [--include DIR] [--trim] [--json]");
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
        "doctor" => doctor::run_doctor_cmd(&args[1..]),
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
