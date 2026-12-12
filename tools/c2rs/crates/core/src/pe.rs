//! Minimal PE / COFF reader and loader for cl 17.00 x64 tables (`c2sched17`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub vaddr: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
}

#[derive(Clone, Debug)]
pub struct PeImage {
    pub data: Vec<u8>,
    pub image_base: u64,
    pub is_pe64: bool,
    pub entry_rva: u32,
    pub sections: Vec<Section>,
}

#[inline]
pub fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub fn i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

impl PeImage {
    pub fn load(path: &Path) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Self::parse(data)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 0x40 || &data[0..2] != b"MZ" {
            return Err("not a PE file (no MZ)".to_string());
        }
        let pe_off = u32_le(&data, 0x3c) as usize;
        if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err("invalid PE signature".to_string());
        }
        let nsec = u16_le(&data, pe_off + 6) as usize;
        let opt_sz = u16_le(&data, pe_off + 20) as usize;
        let opt_off = pe_off + 24;
        if opt_off + opt_sz > data.len() || opt_sz < 24 {
            return Err("truncated optional header".to_string());
        }
        let magic = u16_le(&data, opt_off);
        let is_pe64 = magic == 0x20b;
        let entry_rva = u32_le(&data, opt_off + 16);
        let image_base = if is_pe64 {
            u64_le(&data, opt_off + 24)
        } else {
            u32_le(&data, opt_off + 28) as u64
        };
        let sec_off = opt_off + opt_sz;
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let h = sec_off + i * 40;
            if h + 40 > data.len() {
                break;
            }
            let raw_name = &data[h..h + 8];
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            let vsize = u32_le(&data, h + 8);
            let vaddr = u32_le(&data, h + 12);
            let raw_size = u32_le(&data, h + 16);
            let raw_ptr = u32_le(&data, h + 20);
            sections.push(Section {
                name,
                vaddr,
                vsize,
                raw_ptr,
                raw_size,
            });
        }
        Ok(Self {
            data,
            image_base,
            is_pe64,
            entry_rva,
            sections,
        })
    }

    pub fn rva_to_off(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && rva < s.vaddr.saturating_add(span) {
                let delta = (rva - s.vaddr) as usize;
                let off = s.raw_ptr as usize + delta;
                if off < self.data.len() {
                    return Some(off);
                }
            }
        }
        if (rva as usize) < self.data.len() {
            Some(rva as usize)
        } else {
            None
        }
    }

    pub fn va_to_off(&self, va: u64) -> Option<usize> {
        let rva = va.checked_sub(self.image_base)?;
        if rva > u32::MAX as u64 {
            return None;
        }
        self.rva_to_off(rva as u32)
    }

    pub fn read_u32_va(&self, va: u64) -> Option<u32> {
        let off = self.va_to_off(va)?;
        if off + 4 <= self.data.len() {
            Some(u32_le(&self.data, off))
        } else {
            None
        }
    }

    pub fn read_cstr_va(&self, va: u64) -> Option<String> {
        let off = self.va_to_off(va)?;
        let tail = &self.data[off..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Some(tail[..end].iter().map(|&b| b as char).collect())
    }

    pub fn read_bytes_va(&self, va: u64, n: usize) -> Option<&[u8]> {
        let off = self.va_to_off(va)?;
        let end = (off + n).min(self.data.len());
        Some(&self.data[off..end])
    }
}

pub struct C2Tables1700 {
    pub k8: Vec<[u32; 3]>,
    pub atom: Vec<[u32; 3]>,
    pub reg_by_name: HashMap<String, i64>,
    pub reg_names: Vec<String>,
}

pub fn find_c2_1700_path(root: &Path) -> Option<PathBuf> {
    let cands = [
        root.join("work").join("vs2012").join("bin").join("c2_x64_1700.dll"),
        root.join("work")
            .join("toolchain")
            .join("c2-17.00.61030-x64")
            .join("VC")
            .join("Bin")
            .join("c2.dll"),
    ];
    cands.into_iter().find(|p| p.is_file())
}

static C2_1700_CACHE: OnceLock<Result<C2Tables1700, String>> = OnceLock::new();

pub fn c2_1700_tables() -> Result<&'static C2Tables1700, String> {
    let res = C2_1700_CACHE.get_or_init(|| {
        let root = crate::repo_root().ok_or_else(|| "c2core: cannot find repo root".to_string())?;
        let path = find_c2_1700_path(&root).ok_or_else(|| {
            "c2sched17: the 17.00 x64 c2.dll is not set up".to_string()
        })?;
        let pe = PeImage::load(&path)?;
        let mut k8 = Vec::with_capacity(0x4f5);
        let mut atom = Vec::with_capacity(0x4f5);
        for i in 0..0x4f5u64 {
            let va_k8 = 0x10012788u64 + 12 * i;
            let va_at = 0x10023ac0u64 + 12 * i;
            k8.push([
                pe.read_u32_va(va_k8).unwrap_or(0),
                pe.read_u32_va(va_k8 + 4).unwrap_or(0),
                pe.read_u32_va(va_k8 + 8).unwrap_or(0),
            ]);
            atom.push([
                pe.read_u32_va(va_at).unwrap_or(0),
                pe.read_u32_va(va_at + 4).unwrap_or(0),
                pe.read_u32_va(va_at + 8).unwrap_or(0),
            ]);
        }
        let mut reg_by_name = HashMap::new();
        let mut reg_names = vec![String::new(); 364];
        for r in 1..364usize {
            if let Some(ptr_va) = pe.read_u32_va(0x10001ff0u64 + 4 * (r as u64)) {
                if let Some(s) = pe.read_cstr_va(ptr_va as u64) {
                    reg_names[r] = s.clone();
                    reg_by_name.insert(s, r as i64);
                }
            }
        }
        Ok(C2Tables1700 {
            k8,
            atom,
            reg_by_name,
            reg_names,
        })
    });
    res.as_ref().map_err(|e| e.clone())
}

fn rel_size(typ: u16) -> u32 {
    match typ {
        0x06 | 0x07 | 0x14 | 0x0b => 4,
        0x0a => 2,
        _ => 4,
    }
}

/// Port of `tools/tsweep.py:_obj_relocs` + `tools/coff.py:parse_coff`:
/// returns the function-relative byte offsets covered by a relocation in `<asm_stem>.obj`.
pub fn coff_obj_relocs(asm_path: &Path, func_sym: &str) -> Option<HashSet<i64>> {
    let obj_path = asm_path.with_extension("obj");
    let b = std::fs::read(&obj_path).ok()?;
    if b.len() < 20 {
        return None;
    }
    let _mach = u16_le(&b, 0);
    let nsec = u16_le(&b, 2) as usize;
    let symoff = u32_le(&b, 8) as usize;
    let nsym = u32_le(&b, 12) as usize;
    let opt = u16_le(&b, 16) as usize;
    let strtab = symoff + nsym * 18;
    if strtab > b.len() {
        return None;
    }

    let read_str = |off: usize| -> String {
        if off >= b.len() {
            return String::new();
        }
        let end = b[off..].iter().position(|&c| c == 0).unwrap_or(b.len() - off);
        b[off..off + end].iter().map(|&c| c as char).collect()
    };

    let name8 = |raw: &[u8]| -> String {
        if &raw[0..4] == b"\0\0\0\0" {
            let o = strtab + u32_le(raw, 4) as usize;
            read_str(o)
        } else {
            let end = raw.iter().position(|&c| c == 0).unwrap_or(8);
            raw[..end].iter().map(|&c| c as char).collect()
        }
    };

    let mut secs: Vec<(Vec<(u32, u32, u16)>, bool)> = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let h = 20 + opt + i * 40;
        if h + 40 > b.len() {
            return None;
        }
        let relp = u32_le(&b, h + 24) as usize;
        let nrel = u16_le(&b, h + 32) as usize;
        let ch = u32_le(&b, h + 36);
        let mut rel = Vec::with_capacity(nrel);
        for k in 0..nrel {
            let ro = relp + k * 10;
            if ro + 10 <= b.len() {
                rel.push((u32_le(&b, ro), u32_le(&b, ro + 4), u16_le(&b, ro + 8)));
            }
        }
        secs.push((rel, (ch & 0x20) != 0));
    }

    let mut syms: HashMap<String, (usize, u32)> = HashMap::new();
    let mut i = 0usize;
    while i < nsym {
        let o = symoff + i * 18;
        if o + 18 > b.len() {
            break;
        }
        let val = u32_le(&b, o + 8);
        let sec = i16::from_le_bytes([b[o + 12], b[o + 13]]);
        let typ = u16_le(&b, o + 14);
        let cls = b[o + 16];
        let naux = b[o + 17] as usize;
        let nm = name8(&b[o..o + 8]);
        if sec > 0 && (cls == 2 || cls == 3) && (typ & 0x20) != 0 {
            let si = (sec - 1) as usize;
            if si < secs.len() && secs[si].1 {
                syms.entry(nm).or_insert((si, val));
            }
        }
        i += 1 + naux;
    }

    let &(si, val) = syms.get(func_sym)?;
    let mut out = HashSet::new();
    for &(o, _s, typ) in &secs[si].0 {
        let sz = rel_size(typ);
        for k in 0..sz {
            out.insert((o as i64) + (k as i64) - (val as i64));
        }
    }
    Some(out)
}

/// One COFF section (tools/coff.py parse_coff).
#[derive(Clone, Debug)]
pub struct CoffSection {
    pub name: String,
    pub data: Vec<u8>,
    /// (offset, symbol index, type)
    pub relocs: Vec<(u32, u32, u16)>,
    pub code: bool,
}

/// One function symbol: (section index 0-based, value, total size from the aux record; 0 without `sizes`).
pub type CoffSym = (usize, u32, u32);

/// tools/coff.py parse_coff(path, sizes): sections, function symbols {name: (sec, value[, size])} (first wins),
/// {symbol index: name}. Latin-1 names.
pub fn parse_coff(path: &Path, sizes: bool) -> Result<(Vec<CoffSection>, Vec<(String, CoffSym)>, HashMap<usize, String>), String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    if b.len() < 20 {
        return Err(format!("{}: not a COFF object", path.display()));
    }
    let nsec = u16_le(&b, 2) as usize;
    let symoff = u32_le(&b, 8) as usize;
    let nsym = u32_le(&b, 12) as usize;
    let opt = u16_le(&b, 16) as usize;
    let strtab = symoff + nsym * 18;
    let lat = |s: &[u8]| -> String { s.iter().map(|&c| c as char).collect() };
    let cstr = |o: usize| -> String {
        let s = &b[o.min(b.len())..];
        lat(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())])
    };
    let mut secs = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let h = 20 + opt + i * 40;
        if h + 40 > b.len() {
            return Err(format!("{}: truncated section table", path.display()));
        }
        let nm = &b[h..h + 8];
        let size = u32_le(&b, h + 16) as usize;
        let rawp = u32_le(&b, h + 20) as usize;
        let relp = u32_le(&b, h + 24) as usize;
        let nrel = u16_le(&b, h + 32) as usize;
        let ch = u32_le(&b, h + 36);
        let name = if nm[0] == b'/' {
            let e = nm.iter().position(|&c| c == 0).unwrap_or(8);
            let o: usize = lat(&nm[1..e]).trim().parse().unwrap_or(0);
            cstr(strtab + o)
        } else {
            lat(&nm[..nm.iter().position(|&c| c == 0).unwrap_or(8)])
        };
        let data = if rawp != 0 { b[rawp.min(b.len())..(rawp + size).min(b.len())].to_vec() } else { vec![] };
        let relocs = (0..nrel).filter(|k| relp + k * 10 + 10 <= b.len())
            .map(|k| (u32_le(&b, relp + k * 10), u32_le(&b, relp + k * 10 + 4), u16_le(&b, relp + k * 10 + 8))).collect();
        secs.push(CoffSection { name, data, relocs, code: ch & 0x20 != 0 });
    }
    let mut syms: Vec<(String, CoffSym)> = Vec::new();
    let mut seen = HashSet::new();
    let mut idx2name = HashMap::new();
    let mut i = 0;
    while i < nsym {
        let o = symoff + i * 18;
        if o + 18 > b.len() {
            break;
        }
        let raw = &b[o..o + 8];
        let nm = if raw[..4] == [0, 0, 0, 0] { cstr(strtab + u32_le(raw, 4) as usize) }
                 else { lat(&raw[..raw.iter().position(|&c| c == 0).unwrap_or(8)]) };
        let val = u32_le(&b, o + 8);
        let sec = i16::from_le_bytes([b[o + 12], b[o + 13]]);
        let typ = u16_le(&b, o + 14);
        let cls = b[o + 16];
        let naux = b[o + 17] as usize;
        idx2name.insert(i, nm.clone());
        if sec > 0 && (cls == 2 || cls == 3) && typ & 0x20 != 0 && secs.get(sec as usize - 1).map(|s| s.code).unwrap_or(false) {
            let sz = if sizes && naux >= 1 && o + 18 + 8 <= b.len() { u32_le(&b, o + 18 + 4) } else { 0 };
            if seen.insert(nm.clone()) {
                syms.push((nm, (sec as usize - 1, val, sz)));
            }
        }
        i += 1 + naux;
    }
    Ok((secs, syms, idx2name))
}
