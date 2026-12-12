//! Text constants of tools/symkeys.py (generated from it: CONSTRUCT, UNCONSTRUCT, SWAP_CONSTRUCT, HPH_WHERE,
//! CREATOR_HINT, LEAFKIND, OPS). Keep them equal to the Python ones: the output is diffed (tests/symkeys_rs_diff.py).

pub const CONSTRUCT: &[(&str, &str)] = &[
    ("frame", "one more frame symbol: a referenced local (even a dead `int u = 0;`), a reference or pointer local, a struct field touched for the first time, or (in an inline helper) one more local / by-value parameter"),
    ("tmp", "one more reader temporary: one more operation or value (call result, address, conversion) in this statement or before it"),
    ("glob", "one more global (or string literal, static local) referenced for the first time"),
    ("other", "one more label / call target referenced for the first time"),
    ("hash", "one more optimiser value-numbering temporary at that point: one more distinct value in that statement (code-neutral, all builds, symkeys.md 8.2: one more pair of parentheses around a float subexpression that is not a bare variable or load, `((e))` +2; a `(float)` cast of a float expression; a float sum through a `double` local (+1, 13.10 +3); a `bool` flag for a float compare: +1 here, +2 assignment entries after the walk, +1 later); repeated spellings of one value add nothing"),
];

pub const UNCONSTRUCT: &[(&str, &str)] = &[
    ("frame", "one frame symbol fewer: reuse an existing local instead of a new one, drop a dead initialised local or a reference local"),
    ("tmp", "one reader temporary fewer: one operation / value fewer (fold a computation, pass a variable instead of an expression)"),
    ("glob", "one global fewer referenced before here"),
    ("other", "one label / call target fewer before here"),
    ("hash", "one optimiser value-numbering temporary fewer before here: one distinct value fewer (code-neutral: drop a redundant pair of parentheses around a product in a sum, `(a * b) + c` -> `a * b + c`; spell an abs as `(float)fabs(x)` instead of an inline `float(fabs(x))` helper: -2 on 14.00/15.00, -1 on 13.10; or make it the same expression as an earlier one)"),
];

pub const SWAP_CONSTRUCT: &str = "declare it with an initialiser, or give it a dead store (`x = 0;`, removed by the optimiser), before that local's first use: a local takes its key at its first reference";

pub const HPH_WHERE: &[(&str, &str)] = &[
    ("walk", " (HshBuildTable's walk: the value is numbered at its first occurrence in tuple order)"),
    ("assign", " (assignment entries, numbered after the whole walk: one per assignment to a variable)"),
    ("later", " (made after HshBuildTable: assertions on branch arms, propagation sweeps, loops)"),
];

pub const CREATOR_HINT: &[(&str, &str)] = &[
    ("HshInsertEntry", "value-numbering temp: a value the line computes (a repeated one is numbered once)"),
    ("TupMakeTmpBinary", "result temp of a binary operation of that line"),
    ("TupMakeTmpUnary", "result temp of a unary operation / conversion of that line"),
    ("OptRebuildTuples", "temp made rebuilding the tuples of that line (a subtree evaluated first)"),
];

pub const LEAFKIND: &[(i64, &str)] = &[
    (1, "reg"),
    (2, "sym"),
    (3, "&"),
    (4, "code"),
    (5, "ea"),
    (6, "mem"),
    (7, "iconst"),
    (8, "iconst"),
    (9, "fconst"),
];

pub const OPS: &[(&str, &str)] = &[
    ("1", "~"),
    ("2", "operator new"),
    ("3", "operator delete"),
    ("4", "operator="),
    ("G", "operator-"),
    ("H", "operator+"),
    ("D", "operator*"),
    ("K", "operator/"),
    ("A", "operator[]"),
    ("R", "operator()"),
    ("Y", "operator+="),
    ("Z", "operator-="),
    ("X", "operator*="),
    ("8", "operator=="),
    ("9", "operator!="),
    ("M", "operator<"),
    ("O", "operator>"),
];

pub fn lookup(t: &[(&'static str, &'static str)], k: &str) -> Option<&'static str> {
    t.iter().find(|(a, _)| *a == k).map(|(_, b)| *b)
}
