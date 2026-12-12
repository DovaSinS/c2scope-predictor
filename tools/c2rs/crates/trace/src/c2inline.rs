//! tools/c2inline.py's command line only: the tool traces cl 13.10 (x86) compiles, which this machine cannot run, so
//! the trace and its report are not ported (user's choice 2026-12-05: x86-only paths stay in Python). What is ported:
//! the argument errors and the build check, with the same text and exit codes; a 13.10 build stops with
//! "not ported: x86 path".

const USAGE: &str = "usage: c2inline.py [-h] [--func FUNC] [--callee CALLEE] [--order]
                   [--with MORE] [--export EXPORT] [--keep KEEP]
                   src";

const HELP: &str = r#"usage: c2inline.py [-h] [--func FUNC] [--callee CALLEE] [--order]
                   [--with MORE] [--export EXPORT] [--keep KEEP]
                   src

positional arguments:
  src

options:
  -h, --help       show this help message and exit
  --func FUNC      only sites in functions whose decorated name contains this
  --callee CALLEE  only sites whose callee's name contains this
  --order          print the compile order of the TU's functions first
  --with MORE      LTCG: compile SRC and these (comma list) with /GL, link
                   /LTCG under the trace (c2ltcg.py's build) and report every
                   function of the whole program; the order is then the
                   linker's
  --export EXPORT  with --with: names exported from the linked DLL (comma
                   list; the roots, /OPT:REF); default none: /OPT:NOREF, every
                   function internal
  --keep KEEP
"#;

/// `c2scope c2inline SRC [--func F] [--callee C] [--order] [--with ..] [--export ..] [--keep D] [-- <cl args>]`
pub fn main(argv: Vec<String>) -> i32 {
    // c2inline.py: argv is taken before c2build is imported, so `--c2` is an unknown argument (C2_BUILD selects)
    let (targv, _cl) = crate::driver::split_cl(&argv);
    if targv.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", HELP);
        return 0;
    }
    // argparse: unknown options and surplus positionals are collected (in order) into one error
    let (mut src, mut extra) = (None, vec![]);
    let mut k = 0;
    while k < targv.len() {
        let x = &targv[k];
        let key = x.split('=').next().unwrap_or("");
        if ["--func", "--callee", "--with", "--export", "--keep"].contains(&key) {
            if !x.contains('=') {
                if k + 1 >= targv.len() {
                    eprintln!("{}\nc2inline.py: error: argument {}: expected one argument", USAGE, key);
                    return 2;
                }
                k += 1;
            }
        } else if x == "--order" {
        } else if x.starts_with('-') && x.len() > 1 {
            extra.push(x.clone());
        } else if src.is_none() {
            src = Some(x.clone());
        } else {
            extra.push(x.clone());
        }
        k += 1;
    }
    if src.is_none() {
        eprintln!("{}\nc2inline.py: error: the following arguments are required: src", USAGE);
        return 2;
    }
    if !extra.is_empty() {
        eprintln!("{}\nc2inline.py: error: unrecognized arguments: {}", USAGE, extra.join(" "));
        return 2;
    }
    let b = c2core::Build::select(None);
    if !b.name.starts_with("13.10") {
        eprintln!("c2inline: 13.10 builds only (C2_BUILD=13.10.3052 / 13.10.3077); 14.00: work/scratch/inline/hooks.sh");
        return 1;
    }
    eprintln!("c2inline: not ported: x86 path (cl 13.10 traced compile): use tools/c2inline.py");
    1
}
