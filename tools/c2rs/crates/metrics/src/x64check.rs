//! tools/x64check.py: compile one C++ function with an x64 cl (C2_CL64) and compare it with the same function in a
//! PE32+ executable, byte for byte and relocation by relocation. `c2scope x64check BINARY VA SIZE SOURCE.cpp
//! [--flags /O2,/GS-] [--warn-clean] [--full-diff FILE]`; exit 0 match, 1 no match / does not build, 2 usage.
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

const BASE_FLAGS: [&str; 3] = ["/c", "/nologo", "/Gy"];

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}
fn placeholder() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?:^|[?@_])(?:FUN|DAT|PTR|LAB|g|thunk_FUN)_([0-9a-fA-F]{5,16})(?:[^0-9a-fA-F]|$)")
}
fn literal() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^(\$SG\d+$|\?\?_C@|__real@[0-9a-f]+$|__xmm@[0-9a-f]+$)")
}
fn funclet() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\?(?:dtor|catch|fin|filt|unwind)\$\d+@|__(?:catch|unwindfunclet|tryblocklevelfunclet)\$")
}

fn u16_(d: &[u8], o: usize) -> u16 { u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) }
fn u32_(d: &[u8], o: usize) -> u32 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) }
fn u64_(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
fn latin1(b: &[u8]) -> String { b.iter().map(|&c| c as char).collect() }

pub struct Section { pub name: String, pub data: Vec<u8>, pub relocs: Vec<(u32, u32, u16)>, pub flags: u32, pub comdat: Option<u8> }

#[derive(Clone)]
pub struct Sym { pub name: String, pub value: u32, pub section: i16, pub typ: u16, pub storage: u8, pub idx: u32 }

/// An AMD64 COFF object: sections (data, relocations, COMDAT selection) and symbols by index.
pub struct Coff { pub sections: Vec<Section>, pub symbols: Vec<Sym> }

impl Coff {
    pub fn parse(d: &[u8]) -> Result<Coff, String> {
        let machine = u16_(d, 0);
        if machine != 0x8664 {
            return Err(format!("not an AMD64 object (machine 0x{:x}; /GL and /bigobj objects are not supported)", machine));
        }
        let (nsec, symoff, nsym, opt) = (u16_(d, 2) as usize, u32_(d, 8) as usize, u32_(d, 12) as usize, u16_(d, 16) as usize);
        let strtab = symoff + 18 * nsym;
        let name8 = |raw: &[u8]| -> String {
            if raw[..4] == [0, 0, 0, 0] {
                let o = strtab + u32_(raw, 4) as usize;
                let e = d[o..].iter().position(|&c| c == 0).map_or(d.len(), |p| o + p);
                return latin1(&d[o..e]);
            }
            let e = raw.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
            latin1(&raw[..e])
        };
        let mut sections = vec![Section { name: String::new(), data: vec![], relocs: vec![], flags: 0, comdat: None }];
        for k in 0..nsec {
            let h = 20 + opt + 40 * k;
            let (rawsize, rawptr, relptr) = (u32_(d, h + 16) as usize, u32_(d, h + 20) as usize, u32_(d, h + 24) as usize);
            let (nrel, flags) = (u16_(d, h + 32) as usize, u32_(d, h + 36));
            let relocs = (0..nrel).map(|j| { let r = relptr + 10 * j; (u32_(d, r), u32_(d, r + 4), u16_(d, r + 8)) }).collect();
            let data = if rawptr != 0 { d[rawptr.min(d.len())..(rawptr + rawsize).min(d.len())].to_vec() } else { vec![0; rawsize] };
            sections.push(Section { name: name8(&d[h..h + 8]), data, relocs, flags, comdat: None });
        }
        let mut symbols = vec![];
        let mut k = 0;
        while k < nsym {
            let h = symoff + 18 * k;
            let value = u32_(d, h + 8);
            let sec = u16_(d, h + 12) as i16;
            let (typ, storage, naux) = (u16_(d, h + 14), d[h + 16], d[h + 17] as usize);
            symbols.push(Sym { name: name8(&d[h..h + 8]), value, section: sec, typ, storage, idx: k as u32 });
            if storage == 3 && naux > 0 && value == 0 && sec > 0 && (sec as usize) < sections.len() {
                let sel = d[symoff + 18 * (k + 1) + 14];
                if sections[sec as usize].flags & 0x1000 != 0 {
                    sections[sec as usize].comdat = Some(sel);
                }
            }
            k += 1 + naux;
        }
        Ok(Coff { sections, symbols })
    }

    pub fn functions(&self) -> Vec<&Sym> {
        self.symbols.iter().filter(|s| s.section > 0 && s.typ & 0x20 != 0 && !funclet().is_match(&s.name)).collect()
    }

    pub fn sym(&self, ix: u32) -> Option<&Sym> {
        self.symbols.iter().find(|s| s.idx == ix)
    }

    fn sec(&self, s: &Sym) -> &Section {
        &self.sections[s.section as usize]
    }
}

/// The original PE32+: read by virtual address.
pub struct Pe { pub base: u64, data: Vec<u8>, secs: Vec<(String, u64, u64, usize, usize)>, pub tls_index: Option<u64> }

impl Pe {
    pub fn load(path: &str) -> Result<Pe, String> {
        let d = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        let pe = u32_(&d, 0x3c) as usize;
        if d.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err(format!("{} is not a PE executable", path));
        }
        let (machine, nsec, opt) = (u16_(&d, pe + 4), u16_(&d, pe + 6) as usize, u16_(&d, pe + 20) as usize);
        if machine != 0x8664 || u16_(&d, pe + 24) != 0x20b {
            return Err(format!("{} is not an x64 (PE32+) executable", path));
        }
        let base = u64_(&d, pe + 48);
        let mut secs = vec![];
        for k in 0..nsec {
            let h = pe + 24 + opt + 40 * k;
            let nm = &d[h..h + 8];
            let e = nm.iter().rposition(|&c| c != 0).map_or(0, |p| p + 1);
            secs.push((latin1(&nm[..e]), base + u32_(&d, h + 12) as u64, u32_(&d, h + 8) as u64, u32_(&d, h + 20) as usize,
                       u32_(&d, h + 16) as usize));
        }
        let (tls_rva, tls_size) = (u32_(&d, pe + 24 + 112 + 72), u32_(&d, pe + 24 + 112 + 76));
        let mut p = Pe { base, data: d, secs, tls_index: None };
        if tls_size != 0 {
            p.tls_index = Some(u64_(&p.read(base + tls_rva as u64, 24)?, 16));
        }
        Ok(p)
    }

    pub fn read(&self, va: u64, n: usize) -> Result<Vec<u8>, String> {
        for (_, v, vs, p, ps) in &self.secs {
            if *v <= va && va + n as u64 <= v + (*vs).max(*ps as u64) {
                let a = p + (va - v) as usize;
                let b = p + ((va - v) as usize + n).min(*ps);
                let mut out = if a < b { self.data[a.min(self.data.len())..b.min(self.data.len())].to_vec() } else { vec![] };
                out.resize(n, 0);
                return Ok(out);
            }
        }
        Err(format!("0x{:x} (+{}) is outside the image", va, n))
    }

    fn secrel(&self, va: i128) -> Result<i128, String> {
        let tls = self.secs.iter().find(|s| s.0.starts_with(".tls"));
        match tls {
            Some(t) if (t.1 as i128) <= va && va < t.1 as i128 + t.2.max(1) as i128 => Ok(va - t.1 as i128),
            _ => Err(format!("SECREL target 0x{:x} is not in .tls", va)),
        }
    }
}

fn find_target<'c>(coff: &'c Coff, va: u64, size: usize) -> Result<&'c Sym, String> {
    let fns = coff.functions();
    let pat = Regex::new(&format!(r"(?i)(?:^|[?@_])FUN_{:x}(?:@|$)", va)).unwrap();
    let sorted = |it: &mut dyn Iterator<Item = &'c Sym>| -> Vec<String> {
        let mut v: Vec<String> = it.map(|s| s.name.clone()).collect::<HashSet<_>>().into_iter().collect();
        v.sort();
        v
    };
    let mut hits = sorted(&mut fns.iter().copied().filter(|s| pat.is_match(&s.name)));
    if hits.is_empty() {
        hits = sorted(&mut fns.iter().copied().filter(|s| matches!(s.storage, 2 | 3) && coff.sec(s).comdat != Some(2)));
    }
    if hits.len() != 1 {
        let same = sorted(&mut fns.iter().copied().filter(|s| {
            s.value == 0 && coff.sec(s).data.len() == size && fns.iter().filter(|x| x.section == s.section).count() == 1
        }));
        if same.len() == 1 {
            hits = same;
        }
    }
    if hits.len() != 1 {
        return Err(if hits.is_empty() {
            format!("FUN_{:x} is not defined in the source", va)
        } else {
            format!("the source defines {} functions that are not inline ({}): define only the target", hits.len(),
                    hits.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
        });
    }
    Ok(fns.into_iter().find(|s| s.name == hits[0]).unwrap())
}

fn literal_bytes(coff: &Coff, sym: &Sym) -> Vec<u8> {
    let name = &sym.name;
    if name.starts_with("__real@") || name.starts_with("__xmm@") {
        let h = name.split_once('@').unwrap().1;
        let mut b: Vec<u8> = (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect();
        b.reverse();
        return b;
    }
    if sym.section > 0 {
        let sec = &coff.sec(sym).data;
        let start = sym.value as usize;
        let nxt = coff.symbols.iter().filter(|x| x.section == sym.section && x.value > sym.value).map(|x| x.value as usize).min();
        let end = match nxt { Some(n) if !name.starts_with("??_C@") => n, _ => sec.len() };
        return sec.get(start.min(sec.len())..end.min(sec.len()).max(start.min(sec.len()))).unwrap_or(&[]).to_vec();
    }
    vec![]
}

const M64: i128 = (1i128 << 64) - 1;

/// -> list of errors (empty: the same function).
pub fn compare(coff: &Coff, pe: &Pe, target: &Sym, va: u64, size: usize) -> Result<Vec<String>, String> {
    let sec = coff.sec(target);
    let start = target.value as usize;
    let mine = &sec.data[start.min(sec.data.len())..(start + size).min(sec.data.len())];
    let orig = pe.read(va, size)?;
    let mut errors = vec![];
    let mut masked = HashSet::new();
    let fns = coff.functions();
    let end = fns.iter().filter(|s| s.section == target.section && s.value as usize > start).map(|s| s.value as usize).min()
        .unwrap_or(sec.data.len());
    if end - start < size || sec.data.get(start + size..end).unwrap_or(&[]).iter().any(|b| !matches!(b, 0xcc | 0x90)) {
        errors.push(format!("compiled function is {} bytes, the original {}", end - start, size));
    }
    let resolve = |sym: &Sym, addend: i128| -> Result<i128, String> {
        if sym.name == "__ImageBase" {
            return Ok(pe.base as i128 + addend);
        }
        if sym.name == "_tls_index" {
            if let Some(t) = pe.tls_index {
                return Ok(t as i128 + addend);
            }
        }
        if let Some(m) = placeholder().captures(&sym.name) {
            if sym.section <= 0 {
                return Ok(i128::from_str_radix(&m[1], 16).unwrap() + addend);
            }
        }
        let v = sym.value as i128 + addend;
        if sym.section == target.section && start as i128 <= v && v < (start + size) as i128 {
            return Ok(va as i128 + v - start as i128);
        }
        if sym.section == -1 {
            return Ok(v);
        }
        Err(format!("cannot resolve {}: name globals g_<hex> and functions FUN_<hex>", sym.name))
    };
    let unknown = Sym { name: "?".into(), value: 0, section: 0, typ: 0, storage: 0, idx: u32::MAX };
    for &(off, ix, kind) in &sec.relocs {
        let off = off as usize;
        if !(start <= off && off < start + size) {
            continue;
        }
        let rel = off - start;
        let width = if kind == 1 { 8 } else { 4 };
        masked.extend(rel..rel + width);
        let sym = coff.sym(ix).unwrap_or(&unknown);
        let r: Result<(), String> = (|| {
            if rel + width > size {
                return Err("relocation crosses the function end".into());
            }
            let i32_at = |b: &[u8]| i32::from_le_bytes(b[rel..rel + 4].try_into().unwrap()) as i128;
            let u32_at = |b: &[u8]| u32::from_le_bytes(b[rel..rel + 4].try_into().unwrap()) as i128;
            let (expected, observed);
            if (4..=9).contains(&kind) {
                let addend = i32_at(mine);
                observed = (va as i128 + rel as i128 + 4 + (kind as i128 - 4) + i32_at(&orig)) & M64;
                if literal().is_match(&sym.name) {
                    let data = literal_bytes(coff, sym);
                    if !data.is_empty() && pe.read(((observed - addend) & M64) as u64, data.len())? == data {
                        return Ok(());
                    }
                    return Err(format!("literal {}: the original reads other bytes", sym.name));
                }
                expected = resolve(sym, addend)? & M64;
            } else if kind == 1 {
                expected = resolve(sym, i64::from_le_bytes(mine[rel..rel + 8].try_into().unwrap()) as i128)? & M64;
                observed = u64::from_le_bytes(orig[rel..rel + 8].try_into().unwrap()) as i128;
            } else if kind == 2 {
                expected = resolve(sym, u32_at(mine))? & 0xffff_ffff;
                observed = u32_at(&orig);
            } else if kind == 3 {
                expected = resolve(sym, u32_at(mine))? & M64;
                observed = (u32_at(&orig) + pe.base as i128) & M64;
            } else if kind == 0x0b {
                expected = pe.secrel(resolve(sym, u32_at(mine))?)?;
                observed = u32_at(&orig);
            } else {
                return Err(format!("relocation kind {}", kind));
            }
            if expected != observed {
                return Err(format!("{} resolves to 0x{:x}, the original uses 0x{:x}", sym.name, expected, observed));
            }
            Ok(())
        })();
        if let Err(e) = r {
            errors.push(format!("+0x{:x}: {}", rel, e));
        }
    }
    let bad: Vec<usize> = (0..mine.len().min(size)).filter(|k| !masked.contains(k) && mine[*k] != orig[*k]).collect();
    if !bad.is_empty() || mine.len() < size {
        errors.insert(0, format!("{} bytes differ (first at +0x{:x})", bad.len(), bad.first().copied().unwrap_or(mine.len())));
    }
    Ok(errors)
}

/// x64check.listing: capstone text per instruction, [rip +- d] as [rip], jumps / calls inside as +0x.., else <target>.
pub fn listing(code: &[u8], base: u64) -> Vec<(String, String)> {
    static RIP: OnceLock<Regex> = OnceLock::new();
    static HEX: OnceLock<Regex> = OnceLock::new();
    let (rip, hex) = (re(&RIP, r"\[rip [+-] 0x[0-9a-f]+\]"), re(&HEX, r"^0x[0-9a-f]+$"));
    let cs = c2core::capstone::Disassembler::new(true).unwrap_or_else(|e| c2core::die(&e));
    cs.disasm_all(code, base).into_iter().map(|i| {
        let mut o = rip.replace_all(&i.op_str, "[rip]").into_owned();
        if (i.mnemonic == "call" || i.mnemonic.starts_with('j')) && hex.is_match(&o) {
            let t = u64::from_str_radix(&o[2..], 16).unwrap_or(0);
            o = if base <= t && t < base + code.len() as u64 { format!("+0x{:x}", t - base) } else { "<target>".into() };
        }
        (format!("+0x{:04x}", i.address - base), format!("{} {}", i.mnemonic, o))
    }).collect()
}

/// shlex.split(cmd, posix=False) and the surrounding double quotes taken off each token (x64check.cl_argv on Windows).
fn cl_argv(cmd: &str) -> Vec<String> {
    let t = cmd.trim().trim_matches('"');
    if std::path::Path::new(t).is_file() {
        return vec![t.to_string()];
    }
    let c: Vec<char> = cmd.chars().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
            continue;
        }
        let s = i;
        if c[i] == '"' || c[i] == '\'' {
            let q = c[i];
            i += 1;
            while i < c.len() && c[i] != q {
                i += 1;
            }
            i = (i + 1).min(c.len());
        } else {
            while i < c.len() && !c[i].is_whitespace() {
                i += 1;
            }
        }
        let tok: String = c[s..i].iter().collect();
        let b = tok.as_bytes();
        out.push(if b.len() > 1 && b[0] == b'"' && b[b.len() - 1] == b'"' { tok[1..tok.len() - 1].to_string() } else { tok });
    }
    out
}

/// run C2_CL64 with args in cwd: (exit code, stdout and stderr in one stream)
fn run_cl(args: &[String], cwd: &std::path::Path) -> (i32, String) {
    let Ok(cmd) = std::env::var("C2_CL64") else {
        eprintln!("x64check: set C2_CL64 to the x64 compiler command (see x64check.py's usage)");
        std::process::exit(1)
    };
    let cmd = if cmd.is_empty() { eprintln!("x64check: set C2_CL64 to the x64 compiler command (see x64check.py's usage)"); std::process::exit(1) } else { cmd };
    let argv = cl_argv(&cmd);
    let outp = cwd.join(".cl_output");
    let f = std::fs::File::create(&outp).unwrap_or_else(|e| c2core::die(&e.to_string()));
    let rc = std::process::Command::new(&argv[0]).args(&argv[1..]).args(args).current_dir(cwd)
        .stdin(std::process::Stdio::null()).stdout(f.try_clone().unwrap()).stderr(f).status()
        .map(|s| s.code().unwrap_or(1)).unwrap_or_else(|e| c2core::die(&format!("{}: {}", argv[0], e)));
    let out = String::from_utf8_lossy(&std::fs::read(&outp).unwrap_or_default()).into_owned();
    let _ = std::fs::remove_file(&outp);
    (rc, out)
}

#[derive(Default)]
pub struct CheckResult {
    pub status: String,
    pub flags: Vec<String>,
    pub errors: Vec<String>,
    pub differing: Option<usize>,
    pub diff: Option<String>,
    pub target: Option<String>,
    pub rows: Option<(Vec<(String, String)>, Vec<(String, String)>)>,
    pub extent: Option<usize>,
}

fn last_lines(out: &str, n: usize) -> Vec<String> {
    let l: Vec<&str> = out.lines().collect();
    l[l.len().saturating_sub(n)..].iter().map(|s| s.to_string()).collect()
}

/// Compile src under flags and compare with the function at va.
pub fn check(pe: &Pe, va: u64, size: usize, src: &str, flags: &[String], warn_clean: bool, full_diff: Option<&str>)
             -> Result<CheckResult, String> {
    static ERR: OnceLock<Regex> = OnceLock::new();
    static WARN: OnceLock<Regex> = OnceLock::new();
    let mut res = CheckResult { flags: flags.to_vec(), ..Default::default() };
    let t = std::env::temp_dir().join(format!("x64check{}_{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())));
    std::fs::create_dir_all(&t).map_err(|e| e.to_string())?;
    struct Rm(std::path::PathBuf);
    impl Drop for Rm { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _rm = Rm(t.clone());
    let (cpp, obj) = (t.join("candidate.cpp"), t.join("candidate.obj"));
    std::fs::copy(src, &cpp).map_err(|e| format!("{}: {}", src, e))?;
    let mut args: Vec<String> = BASE_FLAGS.iter().map(|s| s.to_string()).collect();
    args.extend(flags.iter().cloned());
    args.push(if warn_clean { "/W3" } else { "/W0" }.into());
    args.push(format!("/Fo{}", obj.display()));
    args.push("candidate.cpp".into());
    let (rc, out) = run_cl(&args, &t);
    let errors: Vec<String> = out.lines().filter(|l| re(&ERR, r"\b(error|fatal error) C\d+").is_match(l))
        .map(|l| l.trim().to_string()).collect();
    if rc != 0 || !obj.exists() {
        res.status = "does not build".into();
        res.errors = if errors.is_empty() { last_lines(&out, 10) } else { errors };
        return Ok(res);
    }
    let warnings: Vec<String> = out.lines().filter(|l| re(&WARN, r"candidate\.cpp\(\d+\) ?: warning C\d+").is_match(l))
        .map(|l| l.trim().to_string()).collect();
    if warn_clean && !warnings.is_empty() {
        res.status = "does not build".into();
        res.errors = warnings.iter().map(|w| format!("warning: {}", w)).collect();
        return Ok(res);
    }
    let data = std::fs::read(&obj).map_err(|e| e.to_string())?;
    let coff = match Coff::parse(&data) {
        Ok(c) => c,
        Err(e) => {
            res.status = "no match".into();
            res.errors = vec![e];
            return Ok(res);
        }
    };
    let target = match find_target(&coff, va, size) {
        Ok(t) => t,
        Err(why) => {
            res.status = "no match".into();
            res.errors = vec![why];
            return Ok(res);
        }
    };
    res.target = Some(target.name.clone());
    let errs = compare(&coff, pe, target, va, size)?;
    if errs.is_empty() {
        res.status = "match".into();
        return Ok(res);
    }
    let sec = &coff.sec(target).data;
    let st = target.value as usize;
    let a = listing(&pe.read(va, size)?, va);
    let b = listing(&sec[st.min(sec.len())..(st + size.max(1)).min(sec.len())], 0);
    let ka: Vec<&str> = a.iter().map(|x| x.1.as_str()).collect();
    let kb: Vec<&str> = b.iter().map(|x| x.1.as_str()).collect();
    let (ia, ib) = crate::intern(&ka, &kb);
    let empty = (String::new(), String::new());
    let mut lines = vec![];
    for (op, i1, i2, j1, j2) in crate::opcodes(&ia, &ib) {
        for k in 0..(i2 - i1).max(j2 - j1) {
            let o = if i1 + k < i2 { &a[i1 + k] } else { &empty };
            let y = if j1 + k < j2 { &b[j1 + k] } else { &empty };
            lines.push(format!("{} {:<8} {:<40} | {}", if op == crate::Tag::Equal { " " } else { "!" }, o.0, o.1, y.1));
        }
    }
    let fns = coff.functions();
    let nxt = fns.iter().filter(|s| s.section == target.section && s.value > target.value).map(|s| s.value as usize).min();
    res.extent = Some(nxt.unwrap_or(sec.len()) - st);
    res.rows = Some((a, b));
    res.status = "no match".into();
    res.errors = errs;
    res.differing = Some(lines.iter().filter(|l| l.starts_with('!')).count());
    let mut diff = lines.iter().take(120).cloned().collect::<Vec<_>>().join("\n");
    if lines.len() > 120 {
        diff.push_str(&format!("\n... {} more lines", lines.len() - 120));
    }
    res.diff = Some(diff);
    if let Some(p) = full_diff {
        std::fs::write(p, lines.join("\n") + "\n").map_err(|e| format!("{}: {}", p, e))?;
    }
    Ok(res)
}

const USAGE: &str = "usage: x64check [-h] [--flags FLAGS] [--warn-clean] [--full-diff FULL_DIFF] binary va size source";

/// `c2scope x64check BINARY VA SIZE SOURCE.cpp [--flags /O2,/GS-] [--warn-clean] [--full-diff FILE]`
pub fn run(args: Vec<String>) -> i32 {
    let (mut pos, mut flags, mut warn_clean, mut full_diff) = (vec![], "/O2,/GS-".to_string(), false, None);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let val = |i: &mut usize| -> String {
            *i += 1;
            args.get(*i).cloned().unwrap_or_else(|| { eprintln!("{}\nx64check: error: argument {}: expected one argument", USAGE, a); std::process::exit(2) })
        };
        match a.as_str() {
            "-h" | "--help" => { println!("{}", USAGE); return 0; }
            "--warn-clean" => warn_clean = true,
            "--flags" => flags = val(&mut i),
            "--full-diff" => full_diff = Some(val(&mut i)),
            s if s.starts_with("--flags=") => flags = s[8..].to_string(),
            s if s.starts_with("--full-diff=") => full_diff = Some(s[12..].to_string()),
            _ => pos.push(a.clone()),
        }
        i += 1;
    }
    if pos.len() != 4 {
        eprintln!("{}\nx64check: error: wrong number of arguments", USAGE);
        return 2;
    }
    let va = u64::from_str_radix(pos[1].trim_start_matches("0x").trim_start_matches("0X"), 16);
    let size = pos[2].parse::<usize>();
    let (Ok(va), Ok(size)) = (va, size) else {
        eprintln!("{}\nx64check: error: invalid va / size", USAGE);
        return 2;
    };
    let pe = Pe::load(&pos[0]).unwrap_or_else(|e| c2core::die(&e));
    let flags: Vec<String> = flags.split(',').map(|s| s.to_string()).collect();
    let r = check(&pe, va, size, &pos[3], &flags, warn_clean, full_diff.as_deref()).unwrap_or_else(|e| c2core::die(&e));
    println!("{} {} {}", r.status.to_uppercase(), r.differing.map_or(String::new(), |n| n.to_string()), r.flags.join(" "));
    for e in &r.errors {
        println!("  {}", e);
    }
    if let Some(d) = &r.diff {
        if !d.is_empty() {
            println!("{}", d);
        }
    }
    if r.status == "match" { 0 } else { 1 }
}
