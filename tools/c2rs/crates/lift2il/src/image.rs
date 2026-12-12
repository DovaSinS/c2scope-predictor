//! w8_emit.Image (tools/w8_emit.py): an x86 PE's bytes, sections, base relocations and capstone (detail on), plus
//! the import table crtfp.import_thunk reads (pefile's DIRECTORY_ENTRY_IMPORT: IAT slot VA -> imported name).

use c2core::capstone::{CsDetInsn, Disassembler};
use c2core::pe::{u16_le, u32_le};
use std::collections::HashMap;

pub const OP_REG: u32 = 1;
pub const OP_IMM: u32 = 2;
pub const OP_MEM: u32 = 3;
/// capstone x86 X86_REG_FS
pub const REG_FS: u32 = 32;
/// capstone CS_AC_WRITE
pub const AC_WRITE: u8 = 2;

/// capstone's X86OpMem.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mem {
    pub segment: u32,
    pub base: u32,
    pub index: u32,
    pub scale: i32,
    pub disp: i64,
}

/// capstone's X86Op (`o.type`, `o.reg`, `o.imm`, `o.mem`, `o.size`, `o.access`).
#[derive(Clone, Debug, PartialEq)]
pub struct Op {
    pub typ: u32,
    pub reg: u32,
    pub imm: i64,
    pub mem: Mem,
    pub size: u8,
    pub access: u8,
}

/// A capstone instruction with detail: what lift2il / il2c_lift read of CsInsn. `address` is signed so it compares
/// with immediates as Python's ints do.
#[derive(Clone, Debug)]
pub struct Ins {
    pub id: u32,
    pub address: i64,
    pub size: i64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub operands: Vec<Op>,
    /// cs_regs_access: (read, written) register ids
    pub regs_read: Vec<u16>,
    pub regs_write: Vec<u16>,
    pub disp_offset: i64,
    pub disp_size: i64,
    pub imm_offset: i64,
    pub imm_size: i64,
}

impl Ins {
    fn from_cs(d: CsDetInsn) -> Ins {
        let (r, w) = d.regs.clone().unwrap_or_default();
        Ins {
            id: d.id,
            address: d.address as i64,
            size: d.size as i64,
            operands: d.ops.iter().map(|o| Op {
                typ: o.typ,
                reg: o.reg,
                imm: o.imm,
                mem: Mem { segment: o.segment, base: o.base, index: o.index, scale: o.scale, disp: o.disp },
                size: o.size,
                access: o.access,
            }).collect(),
            bytes: d.bytes,
            mnemonic: d.mnemonic,
            op_str: d.op_str,
            regs_read: r,
            regs_write: w,
            disp_offset: d.disp_offset as i64,
            disp_size: d.disp_size as i64,
            imm_offset: d.imm_offset as i64,
            imm_size: d.imm_size as i64,
        }
    }
}

pub struct Image {
    pub path: String,
    pub base: i64,
    pub data: Vec<u8>,
    /// (VirtualAddress + base, SizeOfRawData, PointerToRawData)
    pub secs: Vec<(i64, i64, i64)>,
    /// (VirtualAddress + base, max(Misc_VirtualSize, SizeOfRawData), Characteristics)
    pub sections: Vec<(i64, i64, u32)>,
    pub relocs: Vec<i64>,
    pub md: Disassembler,
    regnames: Vec<String>,
    iat: Option<HashMap<i64, String>>,
}

fn rva_off(sections: &[(u32, u32, u32, u32)], rva: u32) -> Option<usize> {
    // pefile get_offset_from_rva: the section holding rva (VirtualAddress .. + max(vsize, raw size))
    for &(va, vs, rs, rp) in sections {
        if rva >= va && rva < va.saturating_add(vs.max(rs)) {
            return Some((rp + (rva - va)) as usize);
        }
    }
    None
}

impl Image {
    /// w8_emit.Image(path); Err: the file is not a PE (pefile's exception text is not reproduced).
    pub fn new(path: &str) -> Result<Image, String> {
        let data = std::fs::read(path).map_err(|e| format!("[Errno 2] No such file or directory: '{}' ({})", path, e))?;
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            return Err("'DOS Header magic not found.'".into());
        }
        let pe = u32_le(&data, 0x3c) as usize;
        if pe + 24 > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
            return Err("'Invalid NT Headers signature.'".into());
        }
        let nsec = u16_le(&data, pe + 6) as usize;
        let optsz = u16_le(&data, pe + 20) as usize;
        let opt = pe + 24;
        let pe64 = u16_le(&data, opt) == 0x20b;
        let base = if pe64 { c2core::pe::u64_le(&data, opt + 24) as i64 } else { u32_le(&data, opt + 28) as i64 };
        let dd = opt + if pe64 { 112 } else { 96 };
        let dir = |n: usize| -> (u32, u32) {
            let o = dd + 8 * n;
            if o + 8 <= opt + optsz && o + 8 <= data.len() { (u32_le(&data, o), u32_le(&data, o + 4)) } else { (0, 0) }
        };
        let mut raw = vec![];
        let so = opt + optsz;
        for k in 0..nsec {
            let h = so + 40 * k;
            if h + 40 > data.len() {
                break;
            }
            raw.push((u32_le(&data, h + 12), u32_le(&data, h + 8), u32_le(&data, h + 16), u32_le(&data, h + 20),
                      u32_le(&data, h + 36)));
        }
        let rs: Vec<(u32, u32, u32, u32)> = raw.iter().map(|&(va, vs, rsz, rp, _)| (va, vs, rsz, rp)).collect();
        let secs = raw.iter().map(|&(va, _, rsz, rp, _)| (va as i64 + base, rsz as i64, rp as i64)).collect();
        let sections = raw.iter().map(|&(va, vs, rsz, _, ch)| (va as i64 + base, vs.max(rsz) as i64, ch)).collect();
        let mut relocs = vec![];
        let (rrva, rsize) = dir(5);
        if rrva != 0 && rsize != 0 {
            // base_relocs: the HIGHLOW (type 3) fixups, sorted
            if let Some(o) = rva_off(&rs, rrva) {
                let end = (o + rsize as usize).min(data.len());
                let r = &data[o.min(end)..end];
                let mut k = 0usize;
                while k + 8 <= r.len() {
                    let page = u32_le(r, k) as i64;
                    let n = u32_le(r, k + 4) as usize;
                    if n < 8 || k + n > r.len() {
                        break;
                    }
                    let mut j = k + 8;
                    while j + 1 < k + n {
                        let e = u16_le(r, j);
                        if e >> 12 == 3 {
                            relocs.push(base + page + (e & 0xFFF) as i64);
                        }
                        j += 2;
                    }
                    k += n;
                }
                relocs.sort();
            }
        }
        let md = Disassembler::new(false)?;
        let regnames = (0..300u32).map(|x| md.reg_name(x)).collect();
        // the import directory, kept for import_thunk (read lazily in Python; the same table)
        let (irva, _isz) = dir(1);
        let mut img = Image { path: path.to_string(), base, data, secs, sections, relocs, md, regnames, iat: None };
        let mut iat = HashMap::new();
        if irva != 0 {
            let d = &img.data;
            let mut desc = rva_off(&rs, irva);
            while let Some(o) = desc {
                if o + 20 > d.len() {
                    break;
                }
                let (oft, name, ft) = (u32_le(d, o), u32_le(d, o + 12), u32_le(d, o + 16));
                if oft == 0 && name == 0 && ft == 0 {
                    break;
                }
                let th = if oft != 0 { oft } else { ft };
                if let Some(mut t) = rva_off(&rs, th) {
                    let mut idx = 0i64;
                    while t + 4 <= d.len() {
                        let v = u32_le(d, t);
                        if v == 0 {
                            break;
                        }
                        if v & 0x8000_0000 == 0 {
                            if let Some(no) = rva_off(&rs, v) {
                                let s = no + 2;
                                if s <= d.len() {
                                    let e = d[s..].iter().position(|&c| c == 0).map(|p| s + p).unwrap_or(d.len());
                                    let nm = String::from_utf8_lossy(&d[s..e]).into_owned();
                                    if !nm.is_empty() {
                                        iat.insert(base + ft as i64 + 4 * idx, nm);
                                    }
                                }
                            }
                        }
                        idx += 1;
                        t += 4;
                    }
                }
                desc = Some(o + 20);
            }
        }
        img.iat = Some(iat);
        Ok(img)
    }

    /// capstone's reg_name (None -> "").
    pub fn reg_name(&self, id: u32) -> &str {
        self.regnames.get(id as usize).map(|s| s.as_str()).unwrap_or("")
    }

    pub fn reloc_at(&self, va: i64) -> bool {
        self.relocs.binary_search(&va).is_ok()
    }

    /// Is va inside an executable section (a function's address, not data's)?
    pub fn is_code(&self, va: i64) -> bool {
        for &(b, sz, ch) in &self.sections {
            if b <= va && va < b + sz {
                return ch & 0x2000_0000 != 0;
            }
        }
        false
    }

    pub fn off(&self, va: i64) -> Option<usize> {
        for &(b, sz, raw) in &self.secs {
            if b <= va && va < b + sz {
                return Some((raw + va - b) as usize);
            }
        }
        None
    }

    /// The bytes data[off(va):off(va)+n] (a Python slice: clipped at the file's end).
    pub fn slice(&self, va: i64, n: usize) -> &[u8] {
        match self.off(va) {
            Some(o) => {
                let a = o.min(self.data.len());
                &self.data[a..(o + n).min(self.data.len())]
            }
            None => &[],
        }
    }

    /// Corpus images' bytes_at (raw bytes of a VA range; empty when unmapped).
    pub fn bytes_at(&self, va: i64, n: usize) -> Vec<u8> {
        self.slice(va, n).to_vec()
    }

    pub fn insns(&self, va: i64, n: usize) -> Vec<Ins> {
        if self.off(va).is_none() {
            return vec![];
        }
        self.md.disasm_detail(self.slice(va, n), va as u64, 0).into_iter().map(Ins::from_cs).collect()
    }

    /// The imported name an IAT slot holds (crtfp.import_thunk's img._iat).
    pub fn iat(&self, slot: i64) -> Option<&str> {
        self.iat.as_ref().and_then(|m| m.get(&slot)).map(|s| s.as_str())
    }
}
