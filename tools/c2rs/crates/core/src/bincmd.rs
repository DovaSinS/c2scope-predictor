//! Small binary tools: tools/disasm.py, tools/xdata.py, tools/pdbindex.py.
//!
//!   c2scope disasm <bin> <va-hex | mangled-symbol> [len]
//!   c2scope xdata --image EXE [--va VA] [--icf [N]] [--sample N] [--band VA]
//!   c2scope pdbindex <binary> [--pdb P] [--out CSV]      (runs llvm-pdbutil: LLVM_PDBUTIL or on PATH)

use crate::capstone::Disassembler;
use crate::image::Image;
use crate::pe::{u32_le, PeImage};
use crate::{c2build, die, Build};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Python int(s, 0)
pub fn py_int0(s: &str) -> Option<i64> {
    let t = s.trim().replace('_', "");
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r.to_string()),
        None => (false, t.trim_start_matches('+').to_string()),
    };
    let l = t.to_lowercase();
    let v = if let Some(h) = l.strip_prefix("0x") {
        i64::from_str_radix(h, 16).ok()
    } else if let Some(o) = l.strip_prefix("0o") {
        i64::from_str_radix(o, 8).ok()
    } else if let Some(b) = l.strip_prefix("0b") {
        i64::from_str_radix(b, 2).ok()
    } else if l.len() > 1 && l.starts_with('0') && l.chars().all(|c| c == '0') {
        Some(0)
    } else if l.len() > 1 && l.starts_with('0') {
        None
    } else {
        l.parse().ok()
    };
    v.map(|x| if neg { -x } else { x })
}

pub fn run_disasm(argv: Vec<String>) -> i32 {
    if argv.len() < 2 {
        die("usage: disasm.py <bin> <va-hex | mangled-symbol> [len]");
    }
    let b = Build::select(None);
    let img = Image::open(&argv[0], &b);
    let key = &argv[1];
    let va = match u64::from_str_radix(key.trim_start_matches("0x"), 16) {
        Ok(v) if !key.is_empty() => v,
        _ => match img.func(key) {
            Some(r) => r.va,
            None => die(&format!("no symbol {} in {}", key, img.name)),
        },
    };
    let row = img.func_va(va).cloned();
    let n = if argv.len() > 2 {
        py_int0(&argv[2]).unwrap_or_else(|| die("bad len")) as usize
    } else {
        row.as_ref().map(|r| r.size as usize).unwrap_or(256)
    };
    if let Some(r) = &row {
        let obj = r.get("obj").unwrap_or("").replace('\\', "/");
        println!("; {}  {:08x}  size {}  {}", r.symbol, va, r.size, obj.rsplit('/').next().unwrap_or(""));
    }
    let md = Disassembler::new(false).unwrap_or_else(|e| die(&e));
    for i in md.disasm_all(&img.read(va, n), va) {
        let mut note = String::new();
        for &(t, v) in &i.ops {
            if t == 2 || t == 3 {
                if let Some(nm) = img.name_at((v as u64) & 0xffff_ffff).filter(|s| !s.is_empty()) {
                    note = format!("  ; {}", nm);
                }
            }
        }
        let hex: String = i.bytes.iter().map(|b| format!("{:02x}", b)).collect();
        println!("{:08x}  {:<22} {} {}{}", i.address, hex, i.mnemonic, i.op_str, note);
    }
    0
}

// ---------------------------------------------------------------- xdata.py

/// Python's random module (MT19937, seed(int), getrandbits, _randbelow, sample over range(n)).
pub struct PyRandom {
    mt: [u32; 624],
    idx: usize,
}

impl PyRandom {
    pub fn seed(n: u64) -> Self {
        let mut key: Vec<u32> = vec![];
        let mut x = n;
        while x > 0 {
            key.push(x as u32);
            x >>= 32;
        }
        Self::seed_words(key)
    }

    /// seed(a) for a big int a given as 32-bit words, least significant first (random.seed of a str: the words of
    /// int.from_bytes(s + sha512(s))).
    pub fn seed_words(mut key: Vec<u32>) -> Self {
        while key.len() > 1 && key.last() == Some(&0) {
            key.pop();
        }
        if key.is_empty() {
            key.push(0);
        }
        let mut r = PyRandom { mt: [0; 624], idx: 624 };
        r.mt[0] = 19650218;
        for i in 1..624 {
            r.mt[i] = 1812433253u32.wrapping_mul(r.mt[i - 1] ^ (r.mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        let (mut i, mut j) = (1usize, 0usize);
        let kl = key.len();
        for _ in 0..624.max(kl) {
            r.mt[i] = (r.mt[i] ^ (r.mt[i - 1] ^ (r.mt[i - 1] >> 30)).wrapping_mul(1664525)).wrapping_add(key[j]).wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= 624 {
                r.mt[0] = r.mt[623];
                i = 1;
            }
            if j >= kl {
                j = 0;
            }
        }
        for _ in 0..623 {
            r.mt[i] = (r.mt[i] ^ (r.mt[i - 1] ^ (r.mt[i - 1] >> 30)).wrapping_mul(1566083941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                r.mt[0] = r.mt[623];
                i = 1;
            }
        }
        r.mt[0] = 0x8000_0000;
        r
    }

    fn genrand(&mut self) -> u32 {
        if self.idx >= 624 {
            for k in 0..624 {
                let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % 624] & 0x7fff_ffff);
                self.mt[k] = self.mt[(k + 397) % 624] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_b0df } else { 0 };
            }
            self.idx = 0;
        }
        let mut y = self.mt[self.idx];
        self.idx += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }

    /// getrandbits(k) for k <= 32
    pub fn getrandbits(&mut self, k: u32) -> u64 {
        (self.genrand() >> (32 - k)) as u64
    }

    pub fn randbelow(&mut self, n: u64) -> u64 {
        let k = 64 - n.leading_zeros();
        let mut r = self.getrandbits(k);
        while r >= n {
            r = self.getrandbits(k);
        }
        r
    }

    /// random.sample(range(n), k)
    pub fn sample(&mut self, n: usize, k: usize) -> Vec<usize> {
        let mut setsize = 21usize;
        if k > 5 {
            setsize += 4usize.pow(((k as f64 * 3.0).ln() / 4f64.ln()).ceil() as u32);
        }
        let mut out = Vec::with_capacity(k);
        if n <= setsize {
            let mut pool: Vec<usize> = (0..n).collect();
            for i in 0..k {
                let j = self.randbelow((n - i) as u64) as usize;
                out.push(pool[j]);
                pool[j] = pool[n - i - 1];
            }
        } else {
            let mut sel = HashSet::new();
            for _ in 0..k {
                let mut j = self.randbelow(n as u64) as usize;
                while sel.contains(&j) {
                    j = self.randbelow(n as u64) as usize;
                }
                sel.insert(j);
                out.push(j);
            }
        }
        out
    }
}

fn chain_target(mm: &[u8], u: usize) -> Option<u32> {
    let b = *mm.get(u)?;
    let flags = b >> 3;
    if flags & 0x4 == 0 {
        return None;
    }
    let mut off = 4 + 2 * *mm.get(u + 2)? as usize;
    if flags & 0x3 != 0 {
        off += 4;
    }
    off = (off + 3) & !3;
    if u + off + 4 > mm.len() {
        return None;
    }
    Some(u32_le(mm, u + off))
}

pub fn run_xdata(argv: Vec<String>) -> i32 {
    let usage = "usage: xdata.py --image EXE [--va VA] [--icf [N]] [--sample N] [--band VA]";
    let (mut image, mut va, mut icf, mut band) = (None::<String>, None::<i64>, None::<usize>, None::<i64>);
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (a, None),
        };
        let mut val = |opt: bool| -> Option<String> {
            if inline.is_some() {
                return inline.clone();
            }
            if i + 1 < argv.len() && (!opt || !argv[i + 1].starts_with('-') || py_int0(&argv[i + 1]).is_some()) {
                i += 1;
                return Some(argv[i].clone());
            }
            if opt { None } else { die(&format!("{}\nxdata.py: error: argument {}: expected one argument", usage, key)) }
        };
        let num = |s: String| py_int0(&s).unwrap_or_else(|| die(&format!("{}\nxdata.py: error: invalid value: '{}'", usage, s)));
        match key {
            "--image" => image = val(false),
            "--va" => va = Some(num(val(false).unwrap())),
            "--icf" => icf = Some(val(true).map(|s| num(s) as usize).unwrap_or(17377)),
            "--sample" => { val(false); }
            "--band" => band = Some(num(val(false).unwrap())),
            "-h" | "--help" => { println!("{}", usage); return 0; }
            _ => die(&format!("{}\nxdata.py: error: unrecognized arguments: {}", usage, a)),
        }
        i += 1;
    }
    let image = image.unwrap_or_else(|| die(&format!("{}\nxdata.py: error: the following arguments are required: --image", usage)));
    if !Path::new(&image).exists() {
        die(&format!("xdata: no such image {}", image));
    }
    let pe = PeImage::load(Path::new(&image)).unwrap_or_else(|e| die(&e));
    let base = pe.image_base as i64;
    let sec = pe.sections.iter().find(|s| s.name == ".pdata").unwrap_or_else(|| die(&format!("xdata: {} has no .pdata section", image)));
    let (prd, srd) = ((sec.raw_ptr as usize / 0x200) * 0x200, sec.raw_size as usize);
    let pd = &pe.data[prd.min(pe.data.len())..(prd + srd).min(sec.raw_ptr as usize + srd).min(pe.data.len())];
    let mut ents: Vec<(u32, u32, u32)> = (0..pd.len() / 12).map(|k| (u32_le(pd, k * 12), u32_le(pd, k * 12 + 4), u32_le(pd, k * 12 + 8))).collect();
    if let Some(bd) = band.filter(|&b| b != 0) {
        let lo = bd - base;
        ents.retain(|e| lo <= e.0 as i64 && (e.0 as i64) < lo + 0x100000);
    }
    let tiny = ents.iter().filter(|(b, e, _)| *e > *b && e - b < 0x20).count();
    let fname = Path::new(&image).file_name().unwrap().to_string_lossy().into_owned();
    println!("{}: {} .pdata entries{}, {} bodies smaller than 0x20 bytes", fname, ents.len(),
             band.filter(|&b| b != 0).map(|b| format!(" in the band at 0x{:x}", b)).unwrap_or_default(), tiny);
    let mm = crate::image::mapped(&pe);
    if let Some(v) = va.filter(|&v| v != 0) {
        let rva = v - base;
        let mut by_begin: HashMap<u32, (u32, u32, u32)> = HashMap::new();
        for e in &ents {
            by_begin.entry(e.0).or_insert(*e);
        }
        let mut frags = vec![];
        let mut cur = rva as u32;
        while let Some(&e) = by_begin.get(&cur) {
            frags.push(e);
            cur = e.1;
        }
        if frags.is_empty() {
            die(&format!("xdata: no .pdata entry begins at 0x{:x}", v));
        }
        println!("body 0x{:x}: {} .pdata fragment(s), main unwind 0x{:x}:", v, frags.len(), frags[0].2 as i64 + base);
        for &(b, e, u) in &frags {
            let mark = if b as i64 == rva { String::new() } else {
                chain_target(&mm, u as usize).map(|t| format!("  CHAININFO -> 0x{:x}", t as i64 + base)).unwrap_or_default()
            };
            println!("  begin 0x{:<9x} size 0x{:<5x} unwind 0x{:<10x}{}", b as i64 + base, e.wrapping_sub(b), u as i64 + base, mark);
        }
        if frags.len() > 1 {
            println!("  ({} fragments for one logical body: a link-time-codegen layout; plain cl /O2 emits one, and the \
                      byte compare never sees any of it)", frags.len());
        } else {
            println!("  (one fragment: the plain cl /O2 layout)");
        }
    }
    if let Some(n) = icf.filter(|&n| n != 0) {
        let mut r = PyRandom::seed(7);
        let pick = r.sample(ents.len(), n.min(ents.len()));
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut twins = 0;
        for i in &pick {
            let (b, e) = (ents[*i].0 as usize, ents[*i].1 as usize);
            let end = (b + 0x40).min(e).min(mm.len());
            let k = mm[b.min(end)..end].to_vec();
            if !seen.insert(k) {
                twins += 1;
            }
        }
        println!("ICF twins: {} of {} sampled bodies share an identical 64-byte prefix with an earlier one ({:.1}%)",
                 twins, pick.len(), 100.0 * twins as f64 / pick.len() as f64);
    }
    0
}

// ---------------------------------------------------------------- pdbindex.py

fn pdbutil() -> String {
    if let Ok(p) = std::env::var("LLVM_PDBUTIL") {
        if Path::new(&p).exists() {
            return p;
        }
    }
    for n in ["llvm-pdbutil", "llvm-pdbutil-18", "llvm-pdbutil-17"] {
        if let Some(p) = which(n) {
            return p;
        }
    }
    "llvm-pdbutil".into()
}

fn which(n: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for d in std::env::split_paths(&path) {
        for ext in ["", ".exe"] {
            let p = d.join(format!("{}{}", n, ext));
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn dump(pdb: &str, what: &[&str]) -> String {
    let out = std::process::Command::new(pdbutil()).arg("dump").args(what).arg(pdb).output()
        .unwrap_or_else(|e| die(&format!("llvm-pdbutil: {}", e)));
    if !out.status.success() {
        die(&format!("llvm-pdbutil dump {} {} failed", what.join(" "), pdb));
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn run_pdbindex(argv: Vec<String>) -> i32 {
    let (mut binary, mut pdb_arg, mut out_arg) = (None::<String>, None::<String>, None::<String>);
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--pdb" => { i += 1; pdb_arg = argv.get(i).cloned(); }
            "--out" => { i += 1; out_arg = argv.get(i).cloned(); }
            a => binary = Some(a.to_string()),
        }
        i += 1;
    }
    let binary = binary.unwrap_or_else(|| die("usage: pdbindex.py <binary> [--pdb P] [--out CSV]"));
    let root = c2build::root();
    let pe = PeImage::load(Path::new(&binary)).unwrap_or_else(|e| die(&e));
    // debug directory: CodeView RSDS record -> PDB file name and GUID
    let (mut pdbname, mut guid) = (None::<String>, None::<String>);
    let lfanew = u32_le(&pe.data, 0x3c) as usize;
    let opt = lfanew + 24;
    let dd = opt + if pe.is_pe64 { 112 } else { 96 } + 8 * 6;
    let (dva, dsz) = (u32_le(&pe.data, dd), u32_le(&pe.data, dd + 4));
    if dsz > 0 {
        if let Some(o) = pe.rva_to_off(dva) {
            for k in 0..(dsz as usize / 28) {
                let e = o + k * 28;
                if e + 28 > pe.data.len() || u32_le(&pe.data, e + 12) != 2 {
                    continue;
                }
                let p = u32_le(&pe.data, e + 24) as usize;
                if p + 24 <= pe.data.len() && &pe.data[p..p + 4] == b"RSDS" {
                    let g = &pe.data[p + 4..p + 20];
                    let d1 = u32_le(g, 0);
                    let d2 = u16::from_le_bytes([g[4], g[5]]);
                    let d3 = u16::from_le_bytes([g[6], g[7]]);
                    guid = Some(format!("{:08X}{:04X}{:04X}{}", d1, d2, d3, g[8..].iter().map(|b| format!("{:02X}", b)).collect::<String>()));
                    let s = &pe.data[p + 24..];
                    let nm = String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]).replace('\\', "/");
                    pdbname = Some(nm.rsplit('/').next().unwrap_or("").to_string());
                }
            }
        }
    }
    let pdb = pdb_arg.unwrap_or_else(|| root.join("work").join("pdb").join(pdbname.clone().unwrap_or_default()).to_string_lossy().into_owned());
    if !Path::new(&pdb).is_file() {
        die(&format!("no PDB at {}", pdb));
    }
    let summ = dump(&pdb, &["-summary"]);
    let m = regex::Regex::new(r"GUID: \{([0-9A-F-]+)\}").unwrap().captures(&summ).map(|c| c[1].to_string());
    if let Some(g) = &guid {
        if m.as_ref().map(|x| x.replace('-', "") != *g).unwrap_or(true) {
            die(&format!("{}: {} is another binary's PDB (GUID {}, binary wants {})", binary, pdb,
                         m.clone().unwrap_or_else(|| "None".into()), g));
        }
    }
    let base = pe.image_base;
    let secs: Vec<(u32, u32)> = {
        let nsec = crate::pe::u16_le(&pe.data, lfanew + 6) as usize;
        let sh = opt + crate::pe::u16_le(&pe.data, lfanew + 20) as usize;
        (0..nsec).map(|k| (u32_le(&pe.data, sh + k * 40 + 12), u32_le(&pe.data, sh + k * 40 + 36))).collect()
    };
    let mut mods: HashMap<i64, (String, String)> = HashMap::new();
    for c in regex::Regex::new(r"Mod (\d+) \| `([^`]*)`:\s*\n\s*Obj: `([^`]*)`").unwrap().captures_iter(&dump(&pdb, &["-modules"])) {
        mods.insert(c[1].parse().unwrap(), (c[2].to_string(), c[3].to_string()));
    }
    let mut contribs: Vec<((i64, i64), (i64, i64))> = Vec::new();
    let mut cmap: HashMap<(i64, i64), usize> = HashMap::new();
    let mut code_contribs = BTreeSet::new();
    for c in regex::Regex::new(r"SC\[[^\]]*\]\s*\| mod = (\d+), (\d+):(\d+), size = (\d+)[^\n]*\n\s*([^\n]*)").unwrap()
        .captures_iter(&dump(&pdb, &["-section-contribs"])) {
        let k = (c[2].parse::<i64>().unwrap(), c[3].parse::<i64>().unwrap());
        let v = (c[4].parse::<i64>().unwrap(), c[1].parse::<i64>().unwrap());
        match cmap.get(&k) {
            Some(&ix) => contribs[ix].1 = v,
            None => {
                cmap.insert(k, contribs.len());
                contribs.push((k, v));
            }
        }
        if c[5].contains("IMAGE_SCN_CNT_CODE") {
            code_contribs.insert(k);
        }
    }
    let mut pubs: Vec<(i64, i64, String, String)> = vec![];
    for c in regex::Regex::new(r"S_PUB32 \[size = \d+\] `([^`]*)`\s*\n\s*flags = ([^,]*), addr = (\d+):(\d+)").unwrap()
        .captures_iter(&dump(&pdb, &["-publics"])) {
        pubs.push((c[3].parse().unwrap(), c[4].parse().unwrap(), c[2].trim().to_string(), c[1].to_string()));
    }
    let mut by_sec: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for (s, o, _, _) in &pubs {
        by_sec.entry(*s).or_default().push(*o);
    }
    for v in by_sec.values_mut() {
        v.sort();
        v.dedup();
    }
    let code = |s: i64| s >= 1 && (s as usize) <= secs.len() && secs[s as usize - 1].1 & 0x20 != 0;
    let mut rows: Vec<(u64, i64, String, String, String, String, String)> = vec![];
    for (s, o, flags, name) in &pubs {
        if !code(*s) {
            continue;
        }
        let (size, md, src) = if let Some(&ix) = cmap.get(&(*s, *o)) {
            (contribs[ix].1 .0, contribs[ix].1 .1, "contrib")
        } else {
            let lst = &by_sec[s];
            let i = lst.partition_point(|&x| x <= *o);
            let size = if i < lst.len() { lst[i] - o } else { 0 };
            let md = contribs.iter().find(|((cs, co), (csz, _))| cs == s && *co <= *o && *o < co + csz).map(|c| c.1 .1).unwrap_or(-1);
            (size, md, "next")
        };
        let va = base + secs[*s as usize - 1].0 as u64 + *o as u64;
        let (mn, on) = mods.get(&md).cloned().unwrap_or_default();
        rows.push((va, size, src.into(), mn, on, flags.clone(), name.clone()));
    }
    let named: HashSet<(i64, i64)> = pubs.iter().map(|(s, o, _, _)| (*s, *o)).collect();
    for k in &code_contribs {
        if named.contains(k) || !code(k.0) {
            continue;
        }
        let (size, md) = contribs[cmap[k]].1;
        if size == 0 {
            continue;
        }
        let (mn, on) = mods.get(&md).cloned().unwrap_or_default();
        rows.push((base + secs[k.0 as usize - 1].0 as u64 + k.1 as u64, size, "contrib".into(), mn, on, "static".into(), String::new()));
    }
    rows.sort();
    let out: PathBuf = match &out_arg {
        Some(o) => std::path::absolute(o).unwrap_or_else(|_| PathBuf::from(o)),
        None => root.join("work").join("index").join(format!("{}.csv",
                    Path::new(&binary).file_name().unwrap().to_string_lossy().to_lowercase())),
    };
    if let Some(p) = out.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let mut text = String::from("va,size,size_src,module,obj,flags,symbol\r\n");
    for (va, size, src, mn, on, fl, nm) in &rows {
        text.push_str(&[format!("{:08x}", va), size.to_string(), src.clone(), mn.clone(), on.clone(), fl.clone(), nm.clone()]
            .iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","));
        text.push_str("\r\n");
    }
    std::fs::write(&out, text).unwrap_or_else(|e| die(&format!("{}: {}", out.display(), e)));
    let funcs = rows.iter().filter(|r| r.5.contains("function")).count();
    let statics: Vec<_> = rows.iter().filter(|r| r.5 == "static").collect();
    let rel = out.strip_prefix(&root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| out.to_string_lossy().into_owned());
    println!("{}: {} named functions, {} unnamed code contributions ({} bytes), {} modules -> {}",
             Path::new(&binary).file_name().unwrap().to_string_lossy(), funcs, statics.len(),
             statics.iter().map(|r| r.1).sum::<i64>(), mods.len(), rel);
    0
}
