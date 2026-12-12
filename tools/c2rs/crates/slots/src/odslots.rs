//! tools/odslots.py: the /Od frame (cl 15.00's StkAllocateLocals walk, the allotemp hook), and a retail frame map
//! against it.
//!
//!   c2scope odslots --parse LOG [--orig FILE]
//!   c2scope odslots SRC --func F [--orig FILE] [-- <cl args>]   (the traced compile still runs tools/c2trace.py)

use regex::Regex;

struct Alloc {
    seq: i64,
    size: i64,
    align: i64,
    offset: Option<i64>,
}

fn parse_log(text: &str) -> Vec<Alloc> {
    let entry = Regex::new(r"^E (\d+) (\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) \|( (.*))?$").unwrap();
    let xline = Regex::new(r"^X (\d+) (\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) \|( (.*))?$").unwrap();
    let hex = |s: &str| i64::from_str_radix(s, 16).unwrap_or(0);
    let (mut out, mut pending): (Vec<Alloc>, Option<Alloc>) = (vec![], None);
    for ln in crate::pylines(text) {
        if let Some(m) = entry.captures(ln) {
            pending = Some(Alloc { seq: m[1].parse().unwrap_or(0), size: hex(&m[5]), align: hex(&m[4]), offset: None });
            continue;
        }
        if let Some(m) = xline.captures(ln) {
            if let Some(mut p) = pending.take() {
                let v = hex(&m[4]);
                p.offset = Some(if v >= 0x80000000 { v - 0x100000000 } else { v });
                out.push(p);
            }
        }
    }
    if let Some(p) = pending {
        out.push(p);
    }
    out
}

/// Python int(s, 0) for "-0x1c" / "-28" / "0x10" / "16"
fn int0(s: &str) -> Option<i64> {
    let (neg, t) = match s.strip_prefix('-') {
        Some(t) => (true, t),
        None => (false, s),
    };
    let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(h, 16).ok()?
    } else {
        if t.len() > 1 && t.starts_with('0') {
            return None; // int("010", 0) raises
        }
        t.parse().ok()?
    };
    Some(if neg { -v } else { v })
}

fn parse_orig(path: &str) -> Result<Vec<(i64, Option<i64>)>, String> {
    let r1 = Regex::new(r"(?i)^\s*(-(0x)?[0-9a-f]+)\s+(\d+)\s*refs?").unwrap();
    let r2 = Regex::new(r"(?i)^\s*\[ebp\s*-\s*(0x[0-9a-f]+|\d+)\]").unwrap();
    let text = String::from_utf8_lossy(&std::fs::read(path).map_err(|e| format!("FileNotFoundError: {}: {}", path, e))?).into_owned();
    let mut out = vec![];
    for ln in text.split_inclusive('\n') {
        if let Some(m) = r1.captures(ln) {
            let off = int0(&m[1]).ok_or_else(|| format!("ValueError: invalid literal for int() with base 0: '{}'", &m[1]))?;
            out.push((off, Some(m[3].parse().unwrap_or(0))));
            continue;
        }
        if let Some(m) = r2.captures(ln) {
            let off = int0(&m[1]).ok_or_else(|| format!("ValueError: invalid literal for int() with base 0: '{}'", &m[1]))?;
            out.push((-off, None));
        }
    }
    Ok(out)
}

fn pyhex(v: i64) -> String {
    if v < 0 { format!("-0x{:x}", -v) } else { format!("0x{:x}", v) }
}

pub fn run(argv: Vec<String>) -> i32 {
    let usage = "usage: c2trace.py odslots SRC --func F [--orig FILE] [-- <cl args>]\n       odslots.py --parse LOG [--orig FILE]";
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(i) => (argv[..i].to_vec(), argv[i + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let (mut src, mut func, mut orig, mut parse) = (None, None, None, None);
    let mut k = 0;
    while k < argv.len() {
        let v = argv.get(k + 1).cloned();
        match argv[k].as_str() {
            "--func" => { func = v; k += 1; }
            "--orig" => { orig = v; k += 1; }
            "--parse" => { parse = v; k += 1; }
            a if !a.starts_with('-') && src.is_none() => src = Some(a.to_string()),
            a => {
                eprintln!("{}\nodslots.py: error: unrecognized arguments: {}", usage, a);
                return 2;
            }
        }
        k += 1;
    }
    let text = if let Some(p) = parse {
        match std::fs::read(&p) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                eprintln!("c2scope odslots: error (the Python code raises here): FileNotFoundError: {}: {}", p, e);
                return 1;
            }
        }
    } else if let Some(src) = src {
        let Some(func) = func else {
            eprintln!("odslots: --func is required when compiling");
            return 1;
        };
        let flags = if cl.is_empty() { ["/c", "/Od", "/Ob1", "/MD", "/Gy", "/TP", "/GS-"].iter().map(|s| s.to_string()).collect() } else { cl };
        let mut args = vec!["--raw".to_string(), "-H".into(), "0x51228020=eax,edx/xeax".into(), src, "--".into()];
        args.extend(flags);
        let (out, err) = crate::c2trace_tool(&args, &[("C2TRACE_FUNC", &func)]);
        if out.trim().is_empty() {
            let tail: String = err.chars().rev().take(400).collect::<Vec<_>>().into_iter().rev().collect();
            eprintln!("odslots: no trace output; {}", tail);
            return 1;
        }
        out
    } else {
        eprintln!("{}\nodslots.py: error: need SRC or --parse LOG", usage);
        return 2;
    };
    let allocs = parse_log(&text);
    if allocs.is_empty() {
        eprintln!("odslots: no allotemp events found (the hook fires only under /Od; check the flags)");
        return 1;
    }
    let mut out = String::new();
    out += &format!("# {} automatics, walk order (first-reference; frame.md /Od rules):\n", allocs.len());
    out += "#  seq  size x align   offset\n";
    for x in &allocs {
        out += &format!("  {:3}  {:5} x {:<5}  {}\n", x.seq, x.size, x.align, x.offset.map(pyhex).unwrap_or_else(|| "?".into()));
    }
    if let Some(o) = orig {
        let og = match parse_orig(&o) {
            Ok(v) => v,
            Err(e) => {
                print!("{}", out);
                eprintln!("c2scope odslots: error (the Python code raises here): {}", e);
                return 1;
            }
        };
        let ours: std::collections::HashSet<i64> = allocs.iter().filter_map(|x| x.offset).collect();
        let hits = og.iter().filter(|o| ours.contains(&o.0)).count();
        out += &format!("\n# --orig {}: {} retail slots, {} matched, {} ours-only; first retail miss:\n",
                        o.rsplit(['/', '\\']).next().unwrap_or(&o), og.len(), hits, ours.len() as i64 - hits as i64);
        for (off, refs) in &og {
            let hit = if ours.contains(off) {
                match refs {
                    Some(r) => format!("= refs {}", r),
                    None => {
                        // "= refs %d" % None: a TypeError in the Python (bug kept)
                        print!("{}", out);
                        eprintln!("c2scope odslots: error (the Python code raises here): TypeError: %d format: a real number is required, not NoneType");
                        return 1;
                    }
                }
            } else {
                "<  (no ours)".into()
            };
            out += &format!("  {:8}  {}\n", off, hit);
        }
    }
    print!("{}", out);
    0
}
