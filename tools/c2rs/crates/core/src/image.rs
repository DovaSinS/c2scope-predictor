//! tools/image.py: an original binary (Bin/<name>, or a non-default build's pristine c2.dll) with its function
//! index: read(va, n) on the memory-mapped image (pefile's get_memory_mapped_image), func(VA | symbol), name_at,
//! relocs, reloc_mask, paired_mask; also c2trace.containing.

use crate::c2build::{self, Row};
use crate::capstone::Disassembler;
use crate::pe::{u16_le, u32_le, u64_le, PeImage};
use crate::{die, Build};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct Image {
    pub path: PathBuf,
    pub name: String,
    pub pe: PeImage,
    pub base: u64,
    pub size: u64,
    pub data: Vec<u8>,
    pub rows: Vec<Row>,
    pub by_va: BTreeMap<u64, usize>,
    pub by_sym: HashMap<String, usize>,
    pub starts: Vec<u64>,
    pub relocs: HashSet<u64>,
    pub imports: HashMap<u64, String>,
    pub x64: bool,
}

/// image.find_binary: Bin/ file by full name or by unique stem (.exe / .dll).
pub fn find_binary(name: &str) -> PathBuf {
    let bin = c2build::root().join("Bin");
    let files: Vec<PathBuf> = std::fs::read_dir(&bin).map(|r| r.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
        .unwrap_or_default();
    let fname = |p: &PathBuf| p.file_name().unwrap().to_string_lossy().to_lowercase();
    let mut hit: Vec<&PathBuf> = files.iter().filter(|p| fname(p) == name.to_lowercase()).collect();
    if hit.is_empty() {
        hit = files.iter().filter(|p| {
            let f = fname(p);
            f.rsplitn(2, '.').last().unwrap_or("") == name.to_lowercase() && (f.ends_with(".exe") || f.ends_with(".dll"))
        }).collect();
    }
    if hit.len() != 1 {
        die(&format!("Bin/{}: {}", name, if hit.is_empty() { "not found" } else { "ambiguous, give the extension" }));
    }
    hit[0].clone()
}

/// pefile's get_memory_mapped_image: the headers (SizeOfHeaders), then each section's raw data at its RVA.
pub fn mapped(pe: &PeImage) -> Vec<u8> {
    let d = &pe.data;
    let lfanew = u32_le(d, 0x3c) as usize;
    let hdrs = (u32_le(d, lfanew + 24 + 60) as usize).min(d.len());
    let mut m = d[..hdrs].to_vec();
    for s in &pe.sections {
        if s.vsize == 0 && s.raw_size == 0 {
            continue;
        }
        let (srd, prd) = (s.raw_size as usize, (s.raw_ptr as usize / 0x200) * 0x200);
        if srd > d.len() || prd > d.len() || srd + prd > d.len() {
            continue;
        }
        let va = s.vaddr as usize;
        if m.len() < va {
            m.resize(va, 0);
        } else {
            m.truncate(va);
        }
        let end = (prd + srd).min(s.raw_ptr as usize + srd).min(d.len());
        if prd < end {
            m.extend_from_slice(&d[prd..end]);
        }
    }
    m
}

impl Image {
    /// Image(name): "c2" on a non-default build is that build's pristine c2.dll with the table's rows.
    pub fn open(name: &str, b: &Build) -> Image {
        let tbl = b.table.is_some() && ["c2", "c2.dll"].contains(&name.to_lowercase().as_str());
        let path = if tbl { c2build::orig_c2(&b.name) } else { find_binary(name) };
        Self::load(&path, if tbl { Some(b) } else { None })
    }

    /// An image from a path; rows from the build table (`tbl`) or work/index/<file name>.csv.
    pub fn load(path: &Path, tbl: Option<&Build>) -> Image {
        let pe = PeImage::load(path).unwrap_or_else(|e| die(&e));
        let fname = path.file_name().unwrap().to_string_lossy().to_lowercase();
        let lfanew = u32_le(&pe.data, 0x3c) as usize;
        let opt = lfanew + 24;
        let size = u32_le(&pe.data, opt + 56) as u64;
        let data = mapped(&pe);
        let mut img = Image { path: path.to_path_buf(), name: fname.clone(), base: pe.image_base, size, data,
                              rows: vec![], by_va: BTreeMap::new(), by_sym: HashMap::new(), starts: vec![],
                              relocs: HashSet::new(), imports: HashMap::new(), x64: pe.is_pe64, pe };
        if let Some(b) = tbl {
            img.rows = c2build::index_rows(b, true);
            for (i, r) in img.rows.iter().enumerate() {
                img.by_va.entry(r.va).or_insert(i);
            }
            img.by_sym = c2build::by_symbol(&img.rows);
        } else {
            let idx = c2build::root().join("work").join("index").join(format!("{}.csv", fname));
            if idx.exists() {
                for r in c2build::read_csv(&idx) {
                    img.rows.push(c2build::csv_row(r));
                    let i = img.rows.len() - 1;
                    img.by_va.entry(img.rows[i].va).or_insert(i);
                    img.by_sym.entry(img.rows[i].symbol.clone()).or_insert(i);
                }
            }
        }
        img.starts = img.by_va.keys().copied().collect();
        img.relocs = img.read_relocs();
        img.imports = img.read_imports();
        img
    }

    fn dir(&self, k: usize) -> (u32, u32) {
        let lfanew = u32_le(&self.pe.data, 0x3c) as usize;
        let opt = lfanew + 24;
        let dd = opt + if self.x64 { 112 } else { 96 } + 8 * k;
        if dd + 8 > self.pe.data.len() {
            return (0, 0);
        }
        (u32_le(&self.pe.data, dd), u32_le(&self.pe.data, dd + 4))
    }

    fn read_relocs(&self) -> HashSet<u64> {
        let (va, sz) = self.dir(5);
        let mut out = HashSet::new();
        if sz == 0 {
            return out;
        }
        let raw = self.slice(va as usize, sz as usize);
        let mut o = 0;
        while o + 8 <= raw.len() {
            let page = u32_le(&raw, o) as u64;
            let size = u32_le(&raw, o + 4) as usize;
            if size < 8 {
                break;
            }
            let n = (size - 8) / 2;
            for k in 0..n {
                if o + 8 + 2 * k + 2 > raw.len() {
                    break;
                }
                let e = u16_le(&raw, o + 8 + 2 * k);
                if e >> 12 == 3 {
                    out.insert(self.base + page + (e & 0xfff) as u64);
                }
            }
            o += size;
        }
        out
    }

    fn slice(&self, o: usize, n: usize) -> Vec<u8> {
        let s = o.min(self.data.len());
        let e = (o + n).min(self.data.len());
        self.data[s..e].to_vec()
    }

    fn cstr(&self, o: usize) -> String {
        let s = &self.data[o.min(self.data.len())..];
        let e = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..e]).into_owned()
    }

    fn read_imports(&self) -> HashMap<u64, String> {
        let (va, sz) = self.dir(1);
        let mut out = HashMap::new();
        if sz == 0 {
            return out;
        }
        let w = if self.x64 { 8 } else { 4 };
        let mut d = va as usize;
        loop {
            if d + 20 > self.data.len() {
                break;
            }
            let olt = u32_le(&self.data, d) as usize;
            let name = u32_le(&self.data, d + 12) as usize;
            let iat = u32_le(&self.data, d + 16) as usize;
            if olt == 0 && name == 0 && iat == 0 {
                break;
            }
            let dll = self.cstr(name).to_lowercase();
            let dll = dll.rsplitn(2, '.').last().unwrap_or("").to_string();
            let table = if olt != 0 { olt } else { iat };
            let mut k = 0;
            loop {
                let o = table + k * w;
                if o + w > self.data.len() {
                    break;
                }
                let v = if self.x64 { u64_le(&self.data, o) } else { u32_le(&self.data, o) as u64 };
                if v == 0 {
                    break;
                }
                let ordf = if self.x64 { 1u64 << 63 } else { 1u64 << 31 };
                let nm = if v & ordf != 0 {
                    format!("ord{}", v & 0xffff)
                } else {
                    self.cstr((v & 0x7fff_ffff) as usize + 2)
                };
                out.insert(self.base + (iat + k * w) as u64, format!("{}!{}", dll, nm));
                k += 1;
            }
            d += 20;
        }
        out
    }

    /// Symbol or import name at a VA.
    pub fn name_at(&self, va: u64) -> Option<String> {
        self.by_va.get(&va).map(|&i| self.rows[i].symbol.clone()).or_else(|| self.imports.get(&va).cloned())
    }

    pub fn read(&self, va: u64, n: usize) -> Vec<u8> {
        match va.checked_sub(self.base) {
            Some(o) => self.slice(o as usize, n),
            None => vec![],
        }
    }

    pub fn func_va(&self, va: u64) -> Option<&Row> {
        self.by_va.get(&va).map(|&i| &self.rows[i])
    }

    pub fn func(&self, key: &str) -> Option<&Row> {
        c2build::lookup(&self.by_sym, &self.rows, key).map(|i| &self.rows[i])
    }

    pub fn in_image(&self, v: u64) -> bool {
        self.base <= v && v < self.base + self.size
    }

    /// c2trace.containing: the row whose [va, va+size) holds va; on a table build any .text address (a bare one).
    pub fn containing(&self, va: u64, b: &Build, text_vsize: u64) -> Option<Row> {
        let k = self.starts.partition_point(|&s| s <= va);
        let r = if k > 0 { Some(&self.rows[self.by_va[&self.starts[k - 1]]]) } else { None };
        if b.table.is_some() && !r.map(|r| va < r.va + r.size).unwrap_or(false)
            && self.base + 0x1000 <= va && va < self.base + text_vsize + 0x1000 {
            return Some(Row { va, size: 16, symbol: format!("{:08x}", va), flags: "address".into(), ..Default::default() });
        }
        r.filter(|r| va < r.va + r.size).cloned()
    }

    pub fn reloc_mask(&self, va: u64, n: usize) -> BTreeSet<usize> {
        let mut m = BTreeSet::new();
        if !self.relocs.is_empty() {
            for k in -3i64..n as i64 {
                if self.relocs.contains(&((va as i64 + k) as u64)) {
                    for x in k..k + 4 {
                        if x >= 0 && (x as usize) < n {
                            m.insert(x as usize);
                        }
                    }
                }
            }
            return m;
        }
        let md = Disassembler::new(false).unwrap_or_else(|e| die(&e));
        let code = self.read(va, n);
        for i in md.disasm_all(&code, 0) {
            for (at, size) in [(i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)] {
                if at != 0 && size == 4 {
                    let o = i.address as usize + at as usize;
                    if o + 4 <= code.len() {
                        let v = u32_le(&code, o) as u64;
                        if self.in_image(v) {
                            m.extend(o..o + 4);
                        }
                    }
                }
            }
        }
        m
    }

    /// image.Image.paired_mask
    pub fn paired_mask(&self, va: u64, n: usize, mine: &[u8], rmask: &BTreeSet<usize>) -> BTreeSet<usize> {
        let mut m = self.reloc_mask(va, n);
        if !self.relocs.is_empty() || rmask.is_empty() {
            return m;
        }
        let md = Disassembler::new(false).unwrap_or_else(|e| die(&e));
        let theirs = self.read(va, n);
        let sweep = |code: &[u8]| -> Vec<(usize, usize)> {
            let mut out = vec![];
            let mut pos = 0;
            while pos < code.len() {
                let end = (pos + 16).min(code.len());
                let k = md.disasm_count(&code[pos..end], pos as u64, 1).first().map(|i| i.size as usize).unwrap_or(1);
                out.push((pos, k));
                pos += k;
            }
            out
        };
        let mut shapes = HashSet::new();
        for (pos, k) in sweep(mine) {
            if (0..k).any(|j| rmask.contains(&(pos + j))) {
                shapes.insert((0..k).map(|j| if rmask.contains(&(pos + j)) { 0 } else { *mine.get(pos + j).unwrap_or(&0) })
                    .collect::<Vec<u8>>());
            }
        }
        if shapes.is_empty() {
            return m;
        }
        let img = |o: usize| o + 4 <= n && o + 4 <= theirs.len() && self.in_image(u32_le(&theirs, o) as u64);
        for (pos, k) in sweep(&theirs) {
            let mut win = BTreeSet::new();
            let mut j = 0;
            while j + 4 <= k {
                if img(pos + j) {
                    win.extend(pos + j..pos + j + 4);
                    j += 4;
                } else {
                    j += 1;
                }
            }
            if win.iter().any(|x| !m.contains(x)) {
                let shape: Vec<u8> = (0..k).map(|j| if win.contains(&(pos + j)) || m.contains(&(pos + j)) { 0 }
                                                 else { *theirs.get(pos + j).unwrap_or(&0) }).collect();
                if shapes.contains(&shape) {
                    m.extend(win);
                }
            }
        }
        if rmask.iter().any(|&x| (0..8).all(|d| rmask.contains(&(x + d)))) {
            // Python: o = (-(va + 0)) % 4
            let mut o = ((4 - (va % 4)) % 4) as usize;
            while o + 8 <= n {
                if img(o) && img(o + 4) {
                    while o + 4 <= n && img(o) {
                        m.extend(o..o + 4);
                        o += 4;
                    }
                } else {
                    o += 4;
                }
            }
        }
        m
    }
}
