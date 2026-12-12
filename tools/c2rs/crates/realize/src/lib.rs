//! `c2scope realize ..`: tools/realize.py (agent M). The x64 path (cl 17.00, NColor: edit, --from-ncol / --from-rasim
//! with --want-regs, measure, pairs) is ported; the x86 path (Ctx, cmd_edit, cmd_pipeline, keep: passes) is not.

pub mod nrun;
pub mod rw;
pub mod x64;

pub const PRELUDE_RZ: &str = "template<class RzT> struct rz_g { static RzT v; };\n\
template<class RzT> __forceinline void rz_keep(RzT x) { rz_g<RzT>::v = x; }\n\
template<class RzT> RzT rz_ret();\nextern int rz_ext(int);\n\
template<class RzT> struct rz_sub { RzT v; __forceinline RzT& get() { return v; } };\n";

const USAGE: &str = include_str!("usage.txt");

/// realize.py's argparse namespace (the options the x64 path reads; the rest are accepted and ignored)
#[derive(Clone, Default)]
pub struct A {
    pub cmd: String,
    pub src: String,
    pub edits: Vec<String>,
    pub func: String,
    pub from_rasim: Option<String>,
    pub want_regs: Option<String>,
    pub asm_vs: Option<String>,
    pub only: Option<String>,
    pub diff: bool,
    pub limit: Option<i64>,
    pub max_answers: i64,
    pub list: bool,
    pub keep: Option<String>,
    pub with_store: bool,
    pub max_compiles: i64,
    pub pairs: i64,
    pub pair_code: i64,
    pub pair_slack: i64,
    pub pair_compiles: i64,
    pub pair_top: i64,
    pub constructs: Option<String>,
    pub from_ncol: bool,
    pub all_variants: bool,
}

fn error(msg: &str) -> ! {
    eprint!("{}realize.py: error: {}\n", USAGE, msg);
    std::process::exit(2)
}

/// (option, takes a value, int)
const OPTS: &[(&str, bool, bool)] = &[
    ("--func", true, false), ("--from-rasim", true, false), ("--want-regs", true, false), ("--regmap", true, false),
    ("--asm-vs", true, false), ("--asm-func", true, false), ("--keys", false, false), ("--slots", false, false),
    ("--scratch", false, false), ("--keys-from", true, false), ("--only", true, false), ("--diff", false, false),
    ("--top", true, true), ("--jobs", true, true), ("--limit", true, true), ("--max-answers", true, true), ("--list", false, false),
    ("--keep", true, false), ("--no-partial", false, false), ("--hoist-mem", false, false), ("--with-store", false, false),
    ("--max-compiles", true, true), ("--pairs", true, true), ("--pair-code", true, true), ("--pair-slack", true, true),
    ("--pair-compiles", true, true), ("--pair-top", true, true), ("--from", true, false), ("--no-callee", false, false),
    ("--constructs", true, false), ("--from-ncol", false, false), ("--all-variants", false, false),
];

fn negnum(s: &str) -> bool {
    regex::Regex::new(r"^-\d+$|^-\d*\.\d+$").unwrap().is_match(s)
}

/// parse_intermixed_args of realize.py's parser
fn parse(argv: &[String]) -> A {
    let mut vals: std::collections::HashMap<&str, String> = Default::default();
    let mut pos: Vec<String> = vec![];
    let mut extras: Vec<String> = vec![];
    let mut i = 0;
    while i < argv.len() {
        let s = &argv[i];
        if !s.starts_with('-') || s == "-" || negnum(s) {
            pos.push(s.clone());
            i += 1;
            continue;
        }
        if s == "-h" || s == "--help" {
            print!("{}", USAGE);
            std::process::exit(0);
        }
        let (name, attached) = match s.split_once('=') {
            Some((k, v)) if s.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (s.clone(), None),
        };
        let opt = match OPTS.iter().find(|o| o.0 == name) {
            Some(o) => Some(*o),
            None if name.starts_with("--") => {
                let c: Vec<&(&str, bool, bool)> = OPTS.iter().filter(|o| o.0.starts_with(name.as_str())).collect();
                let helpc = "--help".starts_with(name.as_str());
                if c.len() + helpc as usize > 1 {
                    let mut ns: Vec<&str> = vec![];
                    if helpc {
                        ns.push("--help");
                    }
                    ns.extend(c.iter().map(|o| o.0));
                    error(&format!("ambiguous option: {} could match {}", name, ns.join(", ")));
                }
                if helpc {
                    print!("{}", USAGE);
                    std::process::exit(0);
                }
                c.first().map(|o| **o)
            }
            None => None,
        };
        let Some((oname, takes, int)) = opt else {
            extras.push(s.clone());
            i += 1;
            continue;
        };
        if !takes {
            if let Some(v) = attached {
                error(&format!("argument {}: ignored explicit argument {}", oname, il2c::py_repr(&v)));
            }
            vals.insert(oname, String::new());
            i += 1;
            continue;
        }
        let v = match attached {
            Some(v) => v,
            None => match argv.get(i + 1) {
                Some(n) if !n.starts_with('-') || n == "-" || negnum(n) => {
                    i += 1;
                    n.clone()
                }
                _ => error(&format!("argument {}: expected one argument", oname)),
            },
        };
        if int && il2c::argp::py_int(&v, false).is_none() {
            error(&format!("argument {}: invalid int value: {}", oname, il2c::py_repr(&v)));
        }
        if oname == "--from" && v != "slots" && v != "scratch" {
            error(&format!("argument --from: invalid choice: {} (choose from slots, scratch)", il2c::py_repr(&v)));
        }
        vals.insert(oname, v);
        i += 1;
    }
    let mut a = A { cmd: "edit".into(), ..Default::default() };
    match pos.len() {
        0 => error("the following arguments are required: src"),
        1 => a.src = pos[0].clone(),
        _ => {
            if !["edit", "measure", "pairs"].contains(&pos[0].as_str()) {
                error(&format!("argument cmd: invalid choice: {} (choose from edit, measure, pairs)", il2c::py_repr(&pos[0])));
            }
            a.cmd = pos[0].clone();
            a.src = pos[1].clone();
            a.edits = pos[2..].to_vec();
        }
    }
    if !extras.is_empty() {
        error(&format!("unrecognized arguments: {}", extras.join(" ")));
    }
    let s = |k: &str| vals.get(k).cloned();
    let n = |k: &str, d: i64| vals.get(k).map(|v| il2c::argp::py_int(v, false).unwrap()).unwrap_or(d);
    let f = |k: &str| vals.contains_key(k);
    a.func = s("--func").unwrap_or_default();
    a.from_rasim = s("--from-rasim");
    a.want_regs = s("--want-regs");
    a.asm_vs = s("--asm-vs");
    a.only = s("--only");
    a.diff = f("--diff");
    a.limit = vals.get("--limit").map(|v| il2c::argp::py_int(v, false).unwrap());
    a.max_answers = n("--max-answers", 12);
    a.list = f("--list");
    a.keep = s("--keep");
    a.with_store = f("--with-store");
    a.max_compiles = n("--max-compiles", 60);
    a.pairs = n("--pairs", 1);
    a.pair_code = n("--pair-code", 4);
    a.pair_slack = n("--pair-slack", 0);
    a.pair_compiles = n("--pair-compiles", 8);
    a.pair_top = n("--pair-top", 10);
    a.constructs = s("--constructs");
    a.from_ncol = f("--from-ncol");
    a.all_variants = f("--all-variants");
    a
}

fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let b = c2core::Build::select(None);
    let _ = c2core::c2build::hooks(&b, "regs", true);      // c2regs' and c2scratch's import-time notes
    let _ = c2core::c2build::hooks(&b, "scratch", true);
    let (argv, cl) = match argv.iter().position(|x| x == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let a = parse(&argv);
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64") && b.get("hooks").is_some_and(|h| h.get("ncol").is_some());
    if !x64 {
        eprintln!("c2scope realize: only the x64 path (cl 17.00, NColor) is ported; run tools/realize.py for this build");
        return 2;
    }
    ncolsim::model::set_walk(vec![]);
    if a.cmd == "measure" {
        if a.edits.len() != 1 {
            c2core::die("usage: realize.py measure BASE.cpp VARIANT.cpp --func F");
        }
        x64::x64_cmd_measure(&a, &cl);
    } else if a.cmd == "pairs" {
        x64::x64_cmd_pairs(&a, &cl);
    } else {
        let mut c = x64::X64Ctx::new(&a, &cl, &b);
        if a.from_ncol || a.from_rasim.as_deref().is_some_and(|s| !s.is_empty()) {
            x64::x64_pipeline(&mut c, &a);
        } else {
            x64::x64_cmd_edit(&mut c, &a);
        }
    }
    0
}

/// `c2scope realize ARGS..`: an uncaught exception prints as Python's (the traceback's last line), exit 1
pub fn run(argv: Vec<String>) -> i32 {
    c2core::die_raises(true);
    let r = lift2il::py::catch(|| main(argv));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    match r {
        Ok(rc) => rc,
        Err(e) if e.kind == "SystemExit" => {
            eprintln!("{}", e.msg);
            1
        }
        Err(e) => {
            eprintln!("Traceback (most recent call last):");
            eprintln!("{}: {}", e.kind, e.msg);
            1
        }
    }
}
