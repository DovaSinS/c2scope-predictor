//! tools/sulever.py: which weight component (SU / count / hash) decides a commutative operand sort, regrouping,
//! the catalogue of constructs that move SU or count, and --spell (catalogue spellings traced again; with --asm-vs
//! ranked by `c2scope tsweep`). The symbol-key model is crates/symkeys (from_json = model::load, trace = traced::trace).
//!
//!   c2scope sulever SRC --func F --site LINE:A>B [--pass 2] [--spell TEXT [--src-line N] [--asm-vs ORIG.s]] [-- <cl>]
//!   c2scope sulever --from EXPORT.json --func F --site LINE:A>B

use crate::tsweep::py_repr;
use std::path::Path;
use symkeys::cmd::{decide, need_lines, parse_site, site_events, wstr, Site};
use symkeys::engine::{Model, Params};
use symkeys::model::{Func, Op};

const HELP: &str = r##"usage: Levers for the weight components of a commutative operand sort that key edits cannot move (SU and count).

usage: sulever.py <src> --func F --site LINE:A>B [--pass 2] [-- <cl args>]                 (diagnosis, 1 traced compile)
       sulever.py <src> --func F --site LINE:A>B --spell TEXT [--src-line N] [--asm-vs ORIG.s [--asm-func F]]
                  [--jobs 8] [-- <cl args>]                                        (+ catalogue spellings, compiled)
       sulever.py --from EXPORT.json --func F --site LINE:A>B                       (symkeys.py export; no compile)

OptLeftWeightTree sorts the operands of OPADD/OPMUL/OPAND/OPOR/OPXOR/OPEQ/OPNE by the weight
`SU << 24 | count << 16 | hash`, descending (docs/c2/x87.md rule 2, symkeys.md section 3). `symkeys.py levers` searches
only edits that move symbol keys, i.e. the hash. When the wanted order loses on SU or count, no key edit can give it.
This tool says which component decides and by how much, and what would satisfy the order:

  1. the decision: for --site LINE:A>B (as `symkeys.py sites` prints the operands; LINE an offset, LO-HI or *), the
     weights of A and B split into SU / count / hash, which component decides, and the smallest change of A (raise)
     or of B (lower) that gives A>B;
  2. regrouping (sorts of 3 or more operands, i.e. a flattened chain): for every operand C, the weight the pair
     (A, C) would have as one subtree (SU by OptNodeComplexity: the first operand's SU, then +1 for each later one
     with an equal SU, its SU + 1 for a larger one; count 1 + both counts), and whether the outer sort then puts it
     before B. The pair becomes one operand only under another opcode (the chain flattens through equal opcodes);
  3. the catalogue of source constructs that change an operand's SU or count, with what they do to the code and on
     which builds (CATALOGUE below; [C] = seen in a compile, tests/data/sulever_fam.cpp has the measured families;
     on 13.10 no code-neutral rewrite that raises or lowers SU / count was found);
  4. --spell TEXT: TEXT is the source text of operand A (or B), e.g. `(uint32)lo`, on --src-line N (default: the one
     line of <src> that holds it). Every catalogue spelling that applies is written into a tsweep template
     (`work/sulever/<stem>-<hash>/sweep.cpp`); each is traced again to read the site's new order, and with --asm-vs
     tsweep ranks them by bdiff. A spelling that satisfies the site with bdiff 0 is a candidate (tsweep's
     instruction compare; the CI rule, rwsweep --ci / lbench, decides a match).

Example (Spore 0x0068c6d0, cl 15.00; the 3-operand OR `(hi<<8) | lo | (mGroup & 0xffff0000)`; lo, a zero-extended
byte parameter, is SU0 and the mask term SU1, so lo sorts last whatever its key):
  sulever.py --c2 15.00 f.cpp --func SetKeyKind --site '*:_lo>$o' --spell '(uint32)lo' --asm-vs orig.s -- /O2 ...
gives `(*(uint32*)&lo & 0xff)` (SU1: an AND of a 32-bit view and a constant; instruction selection turns
`and m32, 0xff` back into `movzx r32, byte ptr`), bdiff 0.

positional arguments:
  src

options:
  -h, --help           show this help message and exit
  --from FROM_
  --func FUNC
  --site SITE
  --pass PASS_
  --spell SPELL
  --src-line SRC_LINE
  --asm-vs ASM_VS
  --asm-func ASM_FUNC
  --jobs JOBS
"##;

fn parts(w: i64) -> (i64, i64, i64) {
    (w >> 24, (w >> 16) & 0xff, w & 0xffff)
}

fn node_su(sus: &[i64]) -> i64 {
    let mut run = sus[0];
    for &s in &sus[1..] {
        if s == run {
            run += 1;
        } else if s > run {
            run = s + 1;
        }
    }
    run
}

struct Cat {
    id: &'static str,
    effect: &'static str,
    applies: &'static str,
    neutral: &'static str,
    spell: Option<fn(&str, &str) -> Vec<String>>,
}

const CATALOGUE: [Cat; 8] = [
    Cat { id: "view-mask", effect: "SU0 -> SU1 (count 2): AND(32-bit view of X, MASK)", applies: "narrow",
          neutral: "14.00 / 15.00: yes when X lives in memory (a parameter, an address-taken local): instruction selection folds `and m32, 0xff` back into `movzx r32, byte ptr` [C: Spore 0x0068c6d0 (15.00), bdiff 2 -> 0; tests/data/sulever_fam.cpp n04 on 14.00 and 15.00: same code]. 13.10.3077 / 3052: NO, the dword load and `and eax, 255` stay (6 instructions against 4) [C: sulever_fam.cpp n04]",
          spell: Some(|x, m| vec![format!("(*(unsigned int*)&{} & {})", x, m)]) },
    Cat { id: "wide-mask", effect: "SU0 -> SU1: AND(zero-extension of X, a mask wider than X's type)", applies: "narrow",
          neutral: "no: the `and` stays (0xffff on a byte: +1 instruction) [C: 0x0068c6d0, bdiff 2; sulever_fam.cpp n05, all four builds]",
          spell: Some(|x, m| vec![format!("((unsigned int){} & {})", x, if m == "0xff" { "0xffff" } else { "0xffffff" })]) },
    Cat { id: "same-width-mask", effect: "none: `(T)X & 0xff` on a byte X is folded before pass 1", applies: "narrow",
          neutral: "(listed so that it is not tried again) [C: 0x0068c6d0 r2_t1; sulever_fam.cpp n10 on all four builds]", spell: None },
    Cat { id: "identity", effect: "none: `x + 0`, `x | 0`, `x ^ 0`, `x * 1`, `x << 0`, `x & -1`, `~~x`, `-(-x)`, `(x, x)`, `(0 ? 1 : x)`, `+x`, redundant parentheses, `(unsigned)x` / `(int)(unsigned char)x` of a value that already has that type, `p[0]` / `*(p + 0)` / `*(int*)p` for `*p`, `(&q->a)[1]` / `*(int*)((char*)q + 4)` / `q[0].b` for `q->b`: the same tree before pass 1 (all weights equal)",
          applies: "any", neutral: "(listed so that they are not tried again) [C: sulever_fam.cpp n02..n19 and the p / q groups; 13.10.3077, 13.10.3052, 14.00, 15.00]", spell: None },
    Cat { id: "regroup-op", effect: "the pair (A, C) becomes one operand (SU/count as `regrouping` prints)", applies: "nary",
          neutral: "no: the inner operator is another opcode (`+` or `^` for disjoint bits: `add` against `or`) [C: 0x0068c6d0 r2, bdiff 8 -> 2]", spell: None },
    Cat { id: "local-copy", effect: "none: a single-use local (`uint32 v = ..; x = v | ..`, also `v |= ..` chains, `g = m & k; g |= ..`), a pointer local (`int* r = &q->b; *r`) or a reference local (`int& r = q->b`) is substituted before the sort; used twice it weighs as the expression written twice (and costs the same code as that)",
          applies: "any", neutral: "(listed so that it is not tried again) [C: 0x0068c6d0 r3_t1, 8 spellings; sulever_fam.cpp group m, all four builds]", spell: None },
    Cat { id: "member-offset", effect: "a member at offset 0 is a memory leaf (SU0 n1); at offset d != 0 it is reached through an address temporary and weighs as OPADD(p, d) (SU1 n2); a byte / short member is a conversion of it (SU1 n3)",
          applies: "mem", neutral: "only through the layout (which member is at 0), x87.md rule 2; no rewrite of the access changes it [C: sulever_fam.cpp q groups: every spelling of the same access has the same weights]", spell: None },
    Cat { id: "call", effect: "a call adds 7 to SU", applies: "any", neutral: "no", spell: None },
];

fn applies(o: &Op, what: &str) -> bool {
    match what {
        "any" => true,
        "narrow" => o.kind == 13 && o.mem.is_none() && o.w.map(|w| parts(w).0 == 0).unwrap_or(false),
        "mem" => (o.kind == 6 || o.kind == 13) && o.mem.is_some(),
        _ => false,
    }
}

fn die(msg: &str) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("{}", msg);
    std::process::exit(1)
}

fn tb(msg: &str) -> ! {
    die(&format!("Traceback (most recent call last):\n{}", msg))
}

/// diagnose: the decision per matching sort; the (sort, ia, ib) it explained
fn diagnose(m: &Model, site: &Site, pass: i64) -> Vec<(usize, usize, usize)> {
    let evs = site_events(m, site, pass);
    if evs.is_empty() {
        println!("no pass-{} sort on lines {} with operands matching {} and {} (`symkeys.py sites` prints them)", pass,
                 site.text.split(':').next().unwrap_or(""), py_repr(&site.a), py_repr(&site.b));
        return vec![];
    }
    let mut out = vec![];
    for (si, ia, ib) in evs {
        let e = &m.f.sorts[si];
        let ops = &e.ops;
        let (a, b) = (&ops[ia], &ops[ib]);
        println!("pass {} line {} {}, {} operands, sorted: {}", e.pass, e.line, e.opn, ops.len(),
                 ops.iter().map(|o| format!("{} {}", m.opname(o), wstr(o.w))).collect::<Vec<_>>().join(" | "));
        let (Some(wa), Some(wb)) = (a.w, b.w) else {
            println!("  an operand's weight is not logged (5th or later); nothing to say");
            continue;
        };
        let ((sa, na, ha), (sb, nb, hb)) = (parts(wa), parts(wb));
        let comp = if sa != sb { "SU" } else if na != nb { "count" } else if ha != hb { "hash" } else { "nothing (equal: input order)" };
        println!("  A {:<28} {}", m.opname(a), wstr(a.w));
        println!("  B {:<28} {}", m.opname(b), wstr(b.w));
        println!("  A>B is {}; decided by {}", if ia < ib { "satisfied" } else { "not satisfied" }, comp);
        if ia > ib {
            if comp == "hash" && decide(m, ops, ia, ib).2 {
                println!("  -> a key edit can do it: symkeys.py levers --site '{}'", site.text);
            } else if comp == "hash" {
                println!("  -> decided by the hash, but neither operand's hash follows a symbol key (a constant, an unnamed subtree, a temporary that hashes by its definition): no key edit, and no catalogue rewrite changes it; the operand's own leaves would have to change");
            } else {
                println!("  -> no key edit can do it (symkeys levers searches keys, i.e. hash); needed, one of:");
                for x in need_lines(a, b, comp) {
                    println!("       {}", x);
                }
            }
        }
        if ops.len() > 2 {
            println!("  regrouping (A with one neighbour C as one subtree, under another opcode):");
            for (ic, c) in ops.iter().enumerate() {
                let Some(wc) = c.w else { continue };
                if ic == ia || ic == ib {
                    continue;
                }
                let mut pair = [(a, wa), (c, wc)];
                pair.sort_by_key(|p| -p.1);
                let su = node_su(&pair.iter().map(|p| parts(p.1).0).collect::<Vec<_>>());
                let n = 1 + parts(wa).1 + parts(wc).1;
                let rest: Vec<&Op> = ops.iter().enumerate().filter(|(k, _)| *k != ia && *k != ic).map(|x| x.1).collect();
                let gw = (su << 24) | (n << 16);
                let w_of = |o: &Op, op: &str| o.w.unwrap_or_else(|| tb(&format!("TypeError: '{}' not supported between instances of 'NoneType' and 'int'", op)));
                let before: Vec<&&Op> = rest.iter().filter(|o| w_of(o, ">") > gw + 0xffff).collect();
                let ties: Vec<&&Op> = rest.iter().filter(|o| gw <= w_of(o, ">=") && w_of(o, "<=") <= gw + 0xffff).collect();
                let names = |v: &[&&Op]| v.iter().map(|o| m.opname(o)).collect::<Vec<_>>().join(", ");
                let pos = if before.is_empty() && ties.is_empty() {
                    "first".to_string()
                } else if !before.is_empty() {
                    format!("after {}", names(&before))
                } else {
                    format!("tied with {} on SU/count (hash decides)", names(&ties))
                };
                let okb = wb < gw;
                println!("    (A, {}): SU{} n{} -> sorts {}; before B: {}", m.opname(c), su, n, pos,
                         if okb { "yes" } else if gw <= wb && wb <= gw + 0xffff { "on hash" } else { "no" });
            }
        }
        println!("  catalogue (constructs that move SU or count):");
        for c in &CATALOGUE {
            let mut tgt: Vec<&str> = [("A", a), ("B", b)].iter().filter(|(_, o)| applies(o, c.applies)).map(|x| x.0).collect();
            if c.applies == "nary" {
                tgt = if ops.len() > 2 { vec!["A"] } else { vec![] };
            }
            if !tgt.is_empty() {
                println!("    {:<15} on {:<3} {}\n{:>20} code: {}", c.id, tgt.join("/"), c.effect, "", c.neutral);
            }
        }
        out.push((si, ia, ib));
    }
    out
}

/// var_of: the variable in `(uint32)lo`, `lo`, `(unsigned)(x)`
fn var_of(t: &str) -> Option<String> {
    regex::Regex::new(r"^\s*\(*\s*(?:\(\s*[A-Za-z_][\w ]*\)\s*)?\(?\s*([A-Za-z_]\w*)\s*\)*\s*$").unwrap().captures(t).map(|m| m[1].to_string())
}

fn narrow_mask(src: &str, x: &str) -> &'static str {
    // `([A-Za-z_][\w ]*?)\s+X\s*[,);=]`: the lazy type text, then the variable
    let r = regex::Regex::new(&format!(r"([A-Za-z_][\w ]*?)\s+{}\s*[,);=]", regex::escape(x))).unwrap();
    for m in r.captures_iter(src) {
        let w: Vec<&str> = m[1].split_whitespace().collect();
        let t = w[w.len().saturating_sub(2)..].join(" ");
        if regex::Regex::new(r"short|16|word|WORD").unwrap().is_match(&t) {
            return "0xffff";
        }
        if regex::Regex::new(r"char|8|byte|BYTE|bool").unwrap().is_match(&t) {
            return "0xff";
        }
    }
    "0xff"
}

struct SpellArgs<'a> {
    src: &'a str,
    spell: &'a str,
    src_line: Option<i64>,
    func: &'a str,
    pass: i64,
    asm_vs: Option<&'a str>,
    asm_func: Option<&'a str>,
    jobs: i64,
}

fn trace_funcs(b: &c2core::Build, src: &str, cl: &[String]) -> Vec<Func> {
    let tp = symkeys::traced::P::new(b);
    let t = symkeys::traced::trace(&tp, src, cl, false, "", true, false, &[], None, None);
    let text = trace::pyjson::dumps(&symkeys::traced::to_json(&t.funcs), None);
    symkeys::model::load(&serde_json::from_str(&text).unwrap_or_else(|e| die(&e.to_string())))
}

fn spell(a: &SpellArgs, b: &c2core::Build, m: &Model, site: &Site, evs: &[(usize, usize, usize)], cl: &[String]) {
    let srcb = std::fs::read(a.src).unwrap_or_else(|_| tb(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", py_repr(a.src))));
    let src = crate::tsweep::cp1252_decode(&srcb);
    let lines: Vec<&str> = src.split('\n').collect();
    let ln = match a.src_line {
        Some(n) if n != 0 => {
            let k = n - 1;
            let k2 = if k < 0 { k + lines.len() as i64 } else { k };
            if k2 < 0 || k2 >= lines.len() as i64 {
                tb("IndexError: list index out of range");
            }
            if !lines[k2 as usize].contains(a.spell) {
                die(&format!("{} is not on line {}", py_repr(a.spell), n));
            }
            k2 as usize
        }
        _ => {
            let hit: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].contains(a.spell)).collect();
            if hit.len() != 1 {
                die(&format!("{} is on {} lines of {}; give --src-line", py_repr(a.spell), hit.len(), a.src));
            }
            hit[0]
        }
    };
    let Some(x) = var_of(a.spell) else { die(&format!("--spell {}: not a variable or a conversion of one", py_repr(a.spell))) };
    let mask = narrow_mask(&src, &x);
    let mut alts: Vec<(&str, String)> = vec![];
    for c in &CATALOGUE {
        let Some(sp) = c.spell else { continue };
        if !evs.iter().any(|&(si, ia, ib)| [ia, ib].iter().any(|&i| applies(&m.f.sorts[si].ops[i], c.applies))) {
            continue;
        }
        for s in sp(&x, mask) {
            alts.push((c.id, s));
        }
    }
    if alts.is_empty() {
        println!("no catalogue spelling applies to these operands");
        return;
    }
    let abs = std::path::absolute(a.src).map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let h = &c2core::hash::sha1_hex(format!("{}{}", abs, a.spell).as_bytes())[..6];
    let stem = Path::new(a.src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let d = c2core::c2build::root().join("work").join("sulever").join(format!("{}-{}", stem, h));
    let _ = std::fs::create_dir_all(&d);
    let mut all = vec![a.spell.to_string()];
    all.extend(alts.iter().map(|x| x.1.clone()));
    let tl = lines[ln].replacen(a.spell, &format!("{{{{{}}}}}", all.join("<|>")), 1);
    let tmpl = d.join("sweep.cpp");
    let with = |l: &str| [&lines[..ln], &[l], &lines[ln + 1..]].concat().join("\n");
    let _ = std::fs::write(&tmpl, crate::tsweep::cp1252_encode(&with(&tl)));
    println!("\n#### spellings of {} on line {} (template {})", py_repr(a.spell), ln + 1, tmpl.to_string_lossy());
    let mut rows: Vec<(&str, String, String)> = vec![];
    for (k, (cid, s)) in [("draft", a.spell.to_string())].into_iter().chain(alts.iter().cloned()).enumerate() {
        let v = d.join(format!("s{:02}.cpp", k));
        let _ = std::fs::write(&v, crate::tsweep::cp1252_encode(&with(&lines[ln].replacen(a.spell, &s, 1))));
        rows.push((cid, s, v.to_string_lossy().to_string()));
    }
    // ponytail: the spellings are traced one after another (Python: a pool of --jobs); a failed compile ends the run
    let p = Params::from_build(b);
    let e0 = &m.f.sorts[evs[0].0];
    let mut states = vec![];
    for r in &rows {
        let fs = trace_funcs(b, &r.2, cl);
        let Some(f) = fs.iter().find(|g| g.name.as_deref().map_or(false, |n| !n.is_empty() && c2core::func_match(a.func, n))) else {
            states.push("function not found".to_string());
            continue;
        };
        let mv = Model::new(f, p.clone());
        let ev = site_events(&mv, site, a.pass);
        if !ev.is_empty() {
            states.push(ev.iter().map(|&(si, ia, ib)| if ia < ib { "A>B satisfied".to_string() } else {
                format!("not satisfied ({} vs {})", wstr(f.sorts[si].ops[ia].w), wstr(f.sorts[si].ops[ib].w))
            }).collect::<Vec<_>>().join("; "));
            continue;
        }
        let same: Vec<_> = f.sorts.iter().filter(|e| e.pass == a.pass && e.opn == e0.opn && e.ops.len() == e0.ops.len()
                                                && site.lo <= e.line && e.line <= site.hi).collect();
        states.push(match same.first() {
            None => format!("no {}-operand {} sort left", e0.ops.len(), e0.opn),
            Some(s) => format!("order: {}", s.ops.iter().map(|o| format!("{} {}", mv.opname(o), wstr(o.w))).collect::<Vec<_>>().join(" | ")),
        });
    }
    let mut bd: std::collections::HashMap<usize, String> = std::collections::HashMap::new();
    if let Some(av) = a.asm_vs {
        let exe = std::env::current_exe().unwrap_or_default();
        let mut cmd = vec!["tsweep".to_string(), tmpl.to_string_lossy().to_string(), "--func".into(), a.func.into(), "--asm-vs".into(),
                           av.into(), "--asm-func".into(), a.asm_func.filter(|s| !s.is_empty()).unwrap_or(a.func).into(), "--jobs".into(),
                           a.jobs.to_string(), "--top".into(), "99".into(), "--".into()];
        cmd.extend(cl.iter().cloned());
        let r = std::process::Command::new(exe).args(&cmd).current_dir(c2core::c2build::root()).output().unwrap_or_else(|e| tb(&format!("OSError: {}", e)));
        let so = String::from_utf8_lossy(&r.stdout).replace("\r\n", "\n");
        for c in regex::Regex::new(r"(?m)^\s*(\S+)\s+v(\d+)\.cpp").unwrap().captures_iter(&so) {
            bd.insert(c[2].parse().unwrap_or(0), c[1].to_string());
        }
        if bd.is_empty() {
            let se = String::from_utf8_lossy(&r.stderr).replace("\r\n", "\n");
            let tail = |s: &str| { let c: Vec<char> = s.chars().collect(); c[c.len().saturating_sub(2000)..].iter().collect::<String>() };
            print!("{}{}", tail(&so), tail(&se));
        }
    }
    println!("{:<16} {:<44} {:<8} {}", "construct", "spelling", if a.asm_vs.is_some() { "bdiff" } else { "" }, "site order");
    for (k, ((cid, s, _), st)) in rows.iter().zip(&states).enumerate() {
        println!("{:<16} {:<44} {:<8} {}", cid, s, bd.get(&k).map(|x| x.as_str()).unwrap_or(""), st);
    }
    println!("(variants: {}/s*.cpp; s00 is the draft)", d.to_string_lossy());
}

pub fn run(mut argv: Vec<String>) -> i32 {
    use il2c::argp::{opt, pos_opt, Parser};
    c2core::take_c2(&mut argv);
    let b = c2core::Build::select(None);
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let ap = Parser {
        prog: "sulever.py",
        usage: HELP[..HELP.find("\n\npositional arguments").unwrap_or(HELP.len())].to_string() + "\n",
        help: HELP.to_string(),
        args: vec![
            pos_opt("src"),
            opt(&["--from"], "from_"),
            opt(&["--func"], "func").req(),
            opt(&["--site"], "site").req(),
            opt(&["--pass"], "pass_").int(Some(2)),
            opt(&["--spell"], "spell"),
            opt(&["--src-line"], "src_line").int(None),
            opt(&["--asm-vs"], "asm_vs"),
            opt(&["--asm-func"], "asm_func"),
            opt(&["--jobs"], "jobs").int(Some(8)),
        ],
    };
    let a = ap.parse(&argv);
    let src = a.get("src").map(String::from);
    let func = a.get("func").unwrap_or("").to_string();
    let funcs = if let Some(f) = a.get("from_").filter(|s| !s.is_empty()) {
        let t = std::fs::read(f).unwrap_or_else(|_| tb(&format!("FileNotFoundError: [Errno 2] No such file or directory: {}", py_repr(f))));
        let v: serde_json::Value = serde_json::from_slice(&t).unwrap_or_else(|e| tb(&format!("json.decoder.JSONDecodeError: {}", e)));
        symkeys::model::load(&v)
    } else if let Some(s) = src.as_deref().filter(|s| !s.is_empty()) {
        trace_funcs(&b, s, &cl)
    } else {
        eprintln!("{}\nsulever.py: error: need <src> or --from", ap.usage.trim_end());
        return 2;
    };
    let sel: Vec<&Func> = funcs.iter().filter(|f| f.name.as_deref().map_or(false, |n| !n.is_empty() && c2core::func_match(&func, n))).collect();
    if sel.is_empty() {
        die(&format!("no function matching {}", func));
    }
    let st = a.get("site").unwrap_or("");
    if let Some(m) = regex::Regex::new(r"^([^:]+):(.+?)>(.+)$").unwrap().captures(st) {
        let ln: Vec<&str> = m.get(1).unwrap().as_str().split('-').collect();
        for x in [ln[0], ln[ln.len() - 1]] {
            if m[1] != *"*" && il2c::argp::py_int(x, false).is_none() {
                tb(&format!("ValueError: invalid literal for int() with base 10: {}", py_repr(x)));   // parse_site's int()
            }
        }
    }
    let site = parse_site(st);
    let pass = a.int("pass_");
    let p = Params::from_build(&b);
    for f in sel {
        println!("#### {}", f.name.as_deref().unwrap_or(""));
        let m = Model::new(f, p.clone());
        let evs = diagnose(&m, &site, pass);
        if let Some(sp) = a.get("spell").filter(|s| !s.is_empty()) {
            if !evs.is_empty() {
                let Some(s) = src.as_deref().filter(|s| !s.is_empty()) else { die("--spell needs <src>") };
                let sa = SpellArgs { src: s, spell: sp, src_line: a.get("src_line").and_then(|x| x.parse().ok()), func: &func, pass,
                                     asm_vs: a.get("asm_vs"), asm_func: a.get("asm_func"), jobs: a.int("jobs") };
                spell(&sa, &b, &m, &site, &evs, &cl);
            }
        }
    }
    0
}
