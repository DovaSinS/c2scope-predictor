//! tools/c2loops.py (`c2trace.py loopheads`): the loop-head flag's history and AlignmentWins, per label. Its trace
//! sites exist for cl 13.10, 14.00 and 15.00 only (x86); this machine has no traced x86 toolchain, so the trace, the
//! report, --orig and --search are not ported (user's choice 2026-12-05: x86-only paths stay in Python). Ported: the
//! command line (argparse errors, -h) and what every other build does: the "no loop-head sites" stop (with --search
//! the variants directory is made first, as c2loops.py's cmd_search does).

use c2core::{die, Build};

const HELP: &str = r##"usage: Why a loop head is (or is not) padded: the loop-head flag's history and AlignmentWins.  Doc: docs/c2/layout.md 6a

usage: c2trace.py loopheads <src> --func F [--orig ORIG.s] [--asm-func DEC] [--keep DIR] [-- <cl args>]
       c2trace.py loopheads <src> --func F --search [--line N | --label NAME] [--orig ORIG.s] [--jobs N] [-- <cl args>]

A label is padded only when its symbol carries the loop-head flag (14.00 / 15.00: +0x43 & 4, the listing's
$LL / $LC labels; 13.10: +0x3f & 4) and AlignmentWins (layout.md 6a) says yes for its offset. This traces, for
every label of F:

  set      LgFindLoops (loop recognition: the head block's label; the caller and the pass are named),
           LurUnrollModuloDoLoop (14.00 / 15.00: the unrolled copy's head)
  moved    FgInsertAirlockBlock (14.00 / 15.00: an edge into the head is split by a new block, and the flag goes
           to the new block's label: an x87 stack fix-up or a landing pad)
  copied   FgCoalesceLabel / FgCoalesceLabelGroup / FgCoalesceLabelGroupBlks (two labels at one place become one;
           the kept label gets the removed one's flag)
  cleared  LoptRemoveEmptyLoop (14.00 / 15.00)
  removed  TupRemoveLabel of a flagged label that was not coalesced into another: the flag is lost
  align    AlignmentWins(o, label) and its answer (the last call is the one that counts)

and prints per label of the listing: offset, back-edge target or not, flag (from the trace), the history, and the
pad with the 6a model's numbers (o, need, F, A).

--orig ORIG.s (the original's instructions, `VA mnemonic operands`, as c2force --asm-vs): for each pad one side has
and the other not (c2force's pad_diffs), says whether it is the offset (the original's head lies where the rule
does not pad) or the flag (the rule would pad the original's head there, so the original's label had no flag: a
different loop shape in the source), with the original's o, F and A.

--search: the loop at source line N (or at our label NAME; default: the label of the first pad difference against
--orig, else the first padded loop head) is respelled (for / while / guarded do-while / for(;;) with the break at
the top or the bottom / goto forms; an inline helper called on that line is respelled in its body and inlined at
the call with each spelling), each variant compiled and traced, and the pad and flag of the loop's head reported,
with bdiff and the pad differences against --orig. Variants keep the line count (each replacement is one line) and
go to work/loopheads/<tu>-<hash>[@build]/.

positional arguments:
  src

options:
  -h, --help           show this help message and exit
  --func FUNC          the function (default: every function with a loop
                       event)
  --orig ORIG          the original's instructions (VA mnemonic operands), as
                       c2force --asm-vs
  --asm-func ASM_FUNC  the function of our listing compared with --orig
                       (default: --func's)
  --keep KEEP
  --all                every label, not only loop heads and flagged ones
  --search
  --line LINE
  --label LABEL
  --jobs JOBS
"##;
const USAGE: &str = r##"usage: Why a loop head is (or is not) padded: the loop-head flag's history and AlignmentWins.  Doc: docs/c2/layout.md 6a

usage: c2trace.py loopheads <src> --func F [--orig ORIG.s] [--asm-func DEC] [--keep DIR] [-- <cl args>]
       c2trace.py loopheads <src> --func F --search [--line N | --label NAME] [--orig ORIG.s] [--jobs N] [-- <cl args>]

A label is padded only when its symbol carries the loop-head flag (14.00 / 15.00: +0x43 & 4, the listing's
$LL / $LC labels; 13.10: +0x3f & 4) and AlignmentWins (layout.md 6a) says yes for its offset. This traces, for
every label of F:

  set      LgFindLoops (loop recognition: the head block's label; the caller and the pass are named),
           LurUnrollModuloDoLoop (14.00 / 15.00: the unrolled copy's head)
  moved    FgInsertAirlockBlock (14.00 / 15.00: an edge into the head is split by a new block, and the flag goes
           to the new block's label: an x87 stack fix-up or a landing pad)
  copied   FgCoalesceLabel / FgCoalesceLabelGroup / FgCoalesceLabelGroupBlks (two labels at one place become one;
           the kept label gets the removed one's flag)
  cleared  LoptRemoveEmptyLoop (14.00 / 15.00)
  removed  TupRemoveLabel of a flagged label that was not coalesced into another: the flag is lost
  align    AlignmentWins(o, label) and its answer (the last call is the one that counts)

and prints per label of the listing: offset, back-edge target or not, flag (from the trace), the history, and the
pad with the 6a model's numbers (o, need, F, A).

--orig ORIG.s (the original's instructions, `VA mnemonic operands`, as c2force --asm-vs): for each pad one side has
and the other not (c2force's pad_diffs), says whether it is the offset (the original's head lies where the rule
does not pad) or the flag (the rule would pad the original's head there, so the original's label had no flag: a
different loop shape in the source), with the original's o, F and A.

--search: the loop at source line N (or at our label NAME; default: the label of the first pad difference against
--orig, else the first padded loop head) is respelled (for / while / guarded do-while / for(;;) with the break at
the top or the bottom / goto forms; an inline helper called on that line is respelled in its body and inlined at
the call with each spelling), each variant compiled and traced, and the pad and flag of the loop's head reported,
with bdiff and the pad differences against --orig. Variants keep the line count (each replacement is one line) and
go to work/loopheads/<tu>-<hash>[@build]/."##;
const BUILDS: &[&str] = &["14.00", "15.00.30729.1", "13.10.3052", "13.10.3077"];

fn err(msg: &str) -> ! {
    eprintln!("{}
c2trace.py loopheads: error: {}", USAGE, msg);
    std::process::exit(2)
}

/// `c2scope loopheads SRC [--func F] [--orig ORIG.s] [--asm-func D] [--keep DIR] [--all] [--search [--line N |
/// --label L] [--jobs N]] [-- <cl args>]`
pub fn main(mut argv: Vec<String>) -> i32 {
    c2core::take_c2(&mut argv);
    let (targv, _cl) = trace::driver::split_cl(&argv);
    const VALUED: &[&str] = &["--func", "--orig", "--asm-vs", "--asm-func", "--keep", "--line", "--label", "--jobs"];
    let (mut src, mut extra, mut vals, mut search): (Option<String>, Vec<String>, Vec<(String, String)>, bool) = (None, vec![], vec![], false);
    let mut k = 0;
    while k < targv.len() {
        let x = &targv[k];
        if x == "-h" || x == "--help" {
            print!("{}", HELP);
            return 0;
        }
        let key = x.split('=').next().unwrap_or("").to_string();
        if VALUED.contains(&key.as_str()) {
            let v = match x.split_once('=') {
                Some((_, v)) => v.to_string(),
                None => {
                    k += 1;
                    targv.get(k).cloned().unwrap_or_else(|| err(&format!("argument {}: expected one argument", key)))
                }
            };
            if (key == "--line" || key == "--jobs") && v.trim().parse::<i64>().is_err() {
                err(&format!("argument {}: invalid int value: '{}'", key, v));
            }
            vals.push((key, v));
        } else if x == "--all" {
        } else if x == "--search" {
            search = true;
        } else if x.starts_with('-') && x.len() > 1 {
            extra.push(x.clone());
        } else if src.is_none() {
            src = Some(x.clone());
        } else {
            extra.push(x.clone());
        }
        k += 1;
    }
    let src = src.unwrap_or_else(|| err("the following arguments are required: src"));
    if !extra.is_empty() {
        err(&format!("unrecognized arguments: {}", extra.join(" ")));
    }
    let get = |k: &str| vals.iter().rev().find(|(a, _)| a == k).map(|(_, v)| v.clone());
    let b = Build::select(None);
    if BUILDS.contains(&b.name.as_str()) {
        die(&format!("loopheads: not ported: x86 path (c2 {}): use tools/c2trace.py loopheads", b.name));
    }
    if search {
        // cmd_search: the variants directory, emptied and made, before the base compile's hooks() stops
        let keep0 = get("--keep").unwrap_or_else(|| {
            let root = c2core::c2build::root();
            let mut p = root.join("work").join("loopheads").join(crate::tsweep::out_name(&src, get("--func").as_deref(), &b))
                .to_string_lossy().into_owned();
            if b.table.is_some() {
                p += &format!("@{}", b.name);
            }
            p
        });
        let _ = std::fs::remove_dir_all(&keep0);
        if let Err(e) = std::fs::create_dir_all(&keep0) {
            die(&format!("{}: {}", keep0, e));
        }
    }
    die(&format!("loopheads: no loop-head sites for c2 {} (ported: {})", b.name, BUILDS.join(", ")))
}
