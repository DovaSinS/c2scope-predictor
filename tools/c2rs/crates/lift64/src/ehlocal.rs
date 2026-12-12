//! ehlocal64.py: lift an x64 function whose C++ EH states destroy a local object in its own frame (the frame region
//! becomes `LFrame lframe;`, a class whose inline destructor is the cleanup funclet's destructor lifted).

use crate::img::{Image, Ins};
use crate::lifter::LErr;
use crate::opts::{Opts, OV};
use crate::regfix::{imported_exc, pjoin, tb};
use crate::{guard, open_image, repo_root, unit, variants as lvariants, MARKS};
use regex::Regex;

fn rx(s: &str) -> Regex {
    Regex::new(s).unwrap()
}

fn verr(m: &str) -> LErr {
    LErr { kind: "ValueError".into(), msg: m.into() }
}

/// what frame_local needs of ehinfo64.eh_info
pub struct Fl {
    pub off: i64,
    pub d: u64,
    pub total: i64,
    pub alloc: i64,
    pub states: Vec<i64>,
    pub ip2state: Vec<(u64, i64)>,
}

/// frame_local: the one parent-frame local the states destroy, and its destructor
pub fn frame_local(img: &Image, va: u64) -> Result<Option<Fl>, String> {
    img.with_eh(|e| -> Result<Option<Fl>, String> {
        let Some(info) = eh64::eh_info(e, va, None)? else { return Ok(None) };
        if !info.tries.is_empty() {
            return Ok(None);
        }
        let mut locs: Vec<(i64, u64)> = vec![];
        for st in &info.states {
            for c in st.cleanup.as_ref().map(|c| &c.calls[..]).unwrap_or(&[]) {
                let Some(eh64::Rcx::Frame(o)) = c.rcx else { return Ok(None) };
                if !locs.contains(&(o, c.target)) {
                    locs.push((o, c.target));
                }
            }
        }
        if locs.len() != 1 {
            return Ok(None);
        }
        let states = info.states.iter().filter(|s| s.cleanup.as_ref().map_or(false, |c| !c.calls.is_empty()))
            .map(|s| s.state).collect();
        Ok(Some(Fl { off: locs[0].0, d: locs[0].1, total: info.frame.total, alloc: info.frame.alloc as i64, states,
                     ip2state: info.ip2state.clone() }))
    })?
}

fn is_ret(m: &str) -> bool {
    m == "ret" || m == "repz ret"
}

/// dtor_core: D's instructions without its prologue / epilogue
pub fn dtor_core(img: &Image, d: u64) -> Vec<Ins> {
    let mut body = vec![];
    for i in img.insns(d, 0x100) {
        let stop = (i.mnemonic == "ret" || i.mnemonic == "jmp")
            && !(i.mnemonic == "jmp" && i.ops[0].typ == 2 && d as i64 <= i.ops[0].imm && i.ops[0].imm < d as i64 + 0x100);
        body.push(i);
        if stop {
            break;
        }
    }
    let mv = rx(r"^r\w+, rcx$");
    let mut k = 0;
    while k < body.len() && (body[k].mnemonic == "push" || body[k].mnemonic == "sub" && body[k].op_str.starts_with("rsp")
        || body[k].mnemonic == "mov" && mv.is_match(&body[k].op_str))
    {
        k += 1;
    }
    let mut core = body.split_off(k);
    while core.last().map_or(false, |c| c.mnemonic == "ret" || c.mnemonic == "pop" || c.mnemonic == "add" && c.op_str.starts_with("rsp")) {
        core.pop();
    }
    core
}

fn key(i: &Ins) -> Option<&str> {
    if matches!(i.mnemonic.as_str(), "mov" | "lea" | "movzx" | "movsxd" | "movsx" | "nop") && !(i.ops.first().map_or(false, |o| o.typ == 3)) {
        return None;
    }
    Some(if i.mnemonic.starts_with('j') { "j" } else { &i.mnemonic })
}

fn inline_range(img: &Image, va: u64, size: u64, at: u64, core: &[Ins]) -> Option<(u64, u64)> {
    let ck: Vec<&str> = core.iter().filter_map(key).collect();
    let (mut j, mut end) = (0, at);
    for i in img.insns(va, size as usize).iter().filter(|i| i.address >= at) {
        if j >= ck.len() {
            break;
        }
        let Some(k) = key(i) else { continue };
        if k == ck[j] {
            j += 1;
            end = i.address + i.size;
        } else {
            break;
        }
    }
    if j > 0 { Some((at, end)) } else { None }
}

/// where the line holding byte i starts: 0 on the first line. A unit with no header lines starts with the signature
/// (Python's `text.rindex("\n", 0, i) + 1` raised "substring not found" there: no variants for 15 of 30 frame-local
/// functions, whose destructor unit has no header)
fn line_start(text: &str, i: usize) -> usize {
    text[..i].rfind('\n').map_or(0, |k| k + 1)
}

/// dtor_helper: D lifted, renamed ehdtor_D and inline: (header lines, definition)
fn dtor_helper(img: &Image, d: u64) -> Result<(Vec<String>, String), LErr> {
    let end = img.pdata().get(&d).map(|x| x.0);
    let dsize = match end {
        Some(e) => e - d,
        None => {
            let ins = img.insns(d, 0x80);
            let k = ins.iter().position(|i| is_ret(&i.mnemonic)).unwrap_or(ins.len().wrapping_sub(1));
            let i = ins.get(k).ok_or_else(|| LErr { kind: "IndexError".into(), msg: "list index out of range".into() })?;
            i.address + i.size - d
        }
    };
    let (text, _) = unit(img, d, dsize, &Opts::new())?;
    let f = format!("FUN_{:x}(", d);
    let i = text.find(&f).ok_or_else(|| verr("substring not found"))?;
    let i = line_start(&text, i);
    let head = text[..i].split('\n').filter(|x| !x.trim().is_empty()).map(|x| x.to_string()).collect();
    let body = text[i..].replacen(&f, &format!("ehdtor_{:x}(", d), 1);
    Ok((head, format!("inline {}", body)))
}

fn exits(fl: &Fl, state: i64) -> Vec<u64> {
    fl.ip2state.windows(2).filter(|w| w[0].1 == state && w[1].1 != state).map(|w| w[1].0).collect()
}

/// re.sub(r"^(\s*)if \([^\n]*\) \{\n\1\}\n", "", body, flags=re.M): an if with an empty body
fn drop_empty_ifs(body: &str) -> String {
    let r = rx(r"^(\s*)if \(.*\) \{$");
    let lines: Vec<&str> = body.split('\n').collect();
    let mut out = vec![];
    let mut k = 0;
    while k < lines.len() {
        if k + 2 < lines.len() {
            if let Some(c) = r.captures(lines[k]) {
                if lines[k + 1] == format!("{}}}", &c[1]) {
                    k += 2;
                    continue;
                }
            }
        }
        out.push(lines[k]);
        k += 1;
    }
    out.join("\n")
}

fn mark_of(ln: &str) -> Option<u64> {
    static R: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| rx(r"//@([0-9a-f]+)\s*$")).captures(ln).and_then(|c| u64::from_str_radix(&c[1], 16).ok())
}

/// ehlocal64.variants: [(opts, text)]
pub fn variants(img: &Image, va: u64, size: u64, opts: &Opts) -> Result<Vec<(Opts, String)>, LErr> {
    let fl = frame_local(img, va).map_err(|e| LErr { kind: "RuntimeError".into(), msg: e })?;
    let Some(fl) = fl else { return Ok(vec![]) };
    let fo = fl.off - fl.total;
    let (head_d, def_d) = dtor_helper(img, fl.d)?;
    let core = dtor_core(img, fl.d);
    let ends: Vec<u64> = fl.states.iter().flat_map(|&s| exits(&fl, s)).collect();
    let ranges: Vec<(u64, u64)> = ends.iter().filter_map(|&a| inline_range(img, va, size, a, &core)).collect();
    let old = MARKS.with(|m| m.replace(true));
    let r = (|| -> Result<Vec<(Opts, String)>, LErr> {
        let mut out = vec![];
        let mut os = vec![opts.clone()];
        os.extend(guard(|| lvariants(img, va, size))?.into_iter().skip(1).take(1).map(|x| x.0));
        let lfr = rx(r"(?m)^    struct \{ __int64 q\[(\d+)\]; \} lframe;$");
        let unmark = rx(r"\s*//@[0-9a-f]+");
        for o in os {
            let o = o.without("eh");
            let Ok((text, lf)) = guard(|| unit(img, va, size, &o).map(|(t, l)| (t, l.frame_region))) else { continue };
            if lf.map(|r| r.0) != Some(fo) {
                continue;
            }
            let Some(m) = lfr.captures(&text) else { continue };
            let n: i64 = m[1].parse().unwrap();
            let keep: Vec<&str> = text.split('\n')
                .filter(|ln| !mark_of(ln).map_or(false, |a| ranges.iter().any(|&(lo, hi)| lo <= a && a < hi))).collect();
            let body = drop_empty_ifs(&keep.join("\n")).replace(&m[0], "    LFrame lframe;");
            let f = format!("FUN_{:x}(", va);
            let i = body.find(&f).ok_or_else(|| verr("substring not found"))?;
            let i = line_start(&body, i);
            let mut hl: Vec<String> = body[..i].split('\n').filter(|x| !x.trim().is_empty()).map(|x| x.to_string()).collect();
            for x in &head_d {
                if !hl.contains(x) {
                    hl.push(x.clone());
                }
            }
            for q in object_sizes(img, va, size, &fl, n) {
                let cls = format!("struct LFrame {{ __int64 q[{}]; ~LFrame() {{ ehdtor_{:x}((__int64)this); }} }};", q, fl.d);
                let full = format!("{}\n\n{}\n{}\n\n{}", hl.join("\n"), def_d.trim(), cls, &body[i..]);
                let full = unmark.replace_all(&full, "").into_owned();
                if let Some(blk) = block_scope(&full, va, &body, &ends) {
                    out.push((o.with_s("ehlocal", "block").with("qwords", OV::Int(q)), blk));
                }
                out.push((o.with_s("ehlocal", "function").with("qwords", OV::Int(q)), full));
            }
        }
        Ok(out)
    })();
    MARKS.with(|m| m.set(old));
    r
}

fn object_sizes(img: &Image, va: u64, size: u64, fl: &Fl, n: i64) -> Vec<i64> {
    let mut used = std::collections::BTreeSet::new();
    for i in img.insns(va, size as usize) {
        for o in &i.ops {
            if o.typ == 3 && o.base == Some("rsp") && o.index.is_none() {
                let x = o.disp;
                if fl.off + 8 * n <= x && x < fl.alloc {
                    used.insert(x);
                }
            }
        }
    }
    let nxt = used.iter().next().copied().unwrap_or(fl.alloc);
    let gap = (nxt - fl.off).div_euclid(8);
    let mut qs: Vec<i64> = [n, gap, gap - 1, gap - 2].into_iter().filter(|&q| q >= n).collect();
    qs.sort();
    qs.dedup();
    qs.reverse();
    qs.truncate(3);
    if qs.is_empty() { vec![n] } else { qs }
}

fn top(x: &str) -> bool {
    x.starts_with("    ") && !x.starts_with("     ")
}

fn braces(x: &str) -> i64 {
    x.matches('{').count() as i64 - x.matches('}').count() as i64
}

/// block_scope: the object in a block from its first use to the last top-level statement before its state ends
fn block_scope(full: &str, va: u64, marked: &str, ends: &[u64]) -> Option<String> {
    let end = *ends.iter().min()?;
    let lines: Vec<&str> = full.split('\n').collect();
    let f = format!("FUN_{:x}(", va);
    let f0 = lines.iter().position(|x| x.contains(&f) && !x.ends_with(';'))?;
    let decl = (f0..lines.len()).find(|&n| lines[n] == "    LFrame lframe;")?;
    let used = (decl + 1..lines.len()).find(|&n| lines[n].contains("lframe"))?;
    if !top(lines[used]) {
        return None;
    }
    let strip = rx(r"\s*//@[0-9a-f]+\s*$");
    let mut addr = std::collections::HashMap::new();
    for x in marked.split('\n') {
        if let Some(a) = mark_of(x) {
            addr.insert(strip.replace(x, "").into_owned(), a);
        }
    }
    let (mut last, mut depth) = (None, 0i64);
    for n in used..lines.len() {
        let x = lines[n];
        if depth == 0 && top(x) {
            match addr.get(x) {
                Some(&a) if a < end => last = Some(n),
                Some(_) => break,
                None => {}
            }
        }
        depth += braces(x);
        if depth < 0 {
            break;
        }
    }
    let last = last.filter(|&l| l >= used)?;
    if lines[used..=last].iter().map(|x| braces(x)).sum::<i64>() != 0 {
        return None;
    }
    let mut out: Vec<String> = lines[..decl].iter().chain(&lines[decl + 1..used]).map(|x| x.to_string()).collect();
    out.push("    {".into());
    out.push("        LFrame lframe;".into());
    out.extend(lines[used..=last].iter().map(|x| format!("    {}", x)));
    out.push("    }".into());
    out.extend(lines[last + 1..].iter().map(|x| x.to_string()));
    Some(out.join("\n"))
}

/// `c2scope ehlocal64 VA [--size N] [--laptop]`: writes the variants to <repo>/work/ehlocal/<va>/v*.cpp
pub fn run(argv: Vec<String>) -> i32 {
    let (mut pos, mut size, mut laptop) = (vec![], None, false);
    let usage = |m: &str| {
        eprintln!("usage: ehlocal64.py [-h] [--size SIZE] [--laptop] va\nehlocal64.py: error: {}", m);
        2
    };
    let mut k = 0;
    while k < argv.len() {
        let s = argv[k].as_str();
        k += 1;
        let (key, inline) = s.split_once('=').map_or((s, None), |(a, b)| (a, Some(b.to_string())));
        match key {
            "--laptop" => laptop = true,
            "--size" => {
                let v = match inline.or_else(|| { k += 1; argv.get(k - 1).cloned() }) {
                    Some(v) => v,
                    None => return usage("argument --size: expected one argument"),
                };
                match v.parse::<i64>() {
                    Ok(n) => size = Some(n),
                    Err(_) => return usage(&format!("argument --size: invalid int value: '{}'", v)),
                }
            }
            _ if s.starts_with("--") => return usage(&format!("unrecognized arguments: {}", s)),
            _ => pos.push(s.to_string()),
        }
    }
    if pos.is_empty() {
        return usage("the following arguments are required: va");
    }
    if pos.len() > 1 {
        return usage(&format!("unrecognized arguments: {}", pos[1..].join(" ")));
    }
    let Ok(va) = u64::from_str_radix(pos[0].trim().trim_start_matches("0x").trim_start_matches("0X"), 16) else {
        return tb(&format!("ValueError: invalid literal for int() with base 16: '{}'", pos[0]));
    };
    let img = match open_image(crate::binary_default().as_deref()) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let size = match size.filter(|&s| s != 0) {
        Some(s) => s as u64,
        None => match img.pdata().get(&va) {
            Some(x) => x.0 - va,
            None => return tb(&format!("KeyError: {}", va)),
        },
    };
    let vs = match variants(&img, va, size, &Opts::new()) {
        Ok(v) => v,
        Err(e) => return tb(&imported_exc(&e)),
    };
    let d = pjoin(&pjoin(&pjoin(&repo_root().to_string_lossy(), "work"), "ehlocal"), &format!("{:x}", va));
    let _ = std::fs::create_dir_all(&d);
    for (n, (o, t)) in vs.iter().enumerate() {
        let _ = crate::bench::write_text(std::path::Path::new(&pjoin(&d, &format!("v{}.cpp", n))), t);
        println!("v{} {}", n, o.repr());
    }
    if laptop && !vs.is_empty() {
        return tb("ModuleNotFoundError: No module named 'laptop64'");
    }
    if vs.is_empty() { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// item 4c: a destructor whose lifted unit has no header line before its signature
    #[test]
    fn dtor_without_header() {
        assert_eq!(line_start("void FUN_1(__int64 a0)\n{", 5), 0);
        assert_eq!(line_start("struct S;\nvoid FUN_1()", 15), 10);
        let Some(img) = crate::test_image() else { return };
        let fl = frame_local(&img, 0x142653090).unwrap().expect("0x142653090 destroys one frame local");
        let (head, def) = dtor_helper(&img, fl.d).unwrap();
        assert!(head.is_empty() && def.starts_with("inline ") && def.contains(&format!(" ehdtor_{:x}(", fl.d)), "{:?} {}", head, def);
    }
}
