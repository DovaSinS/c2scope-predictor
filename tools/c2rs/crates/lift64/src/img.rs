//! lift2il64.Image and the decoded instruction (capstone with detail, register names interned).

use c2core::capstone::{CsDetInsn, Disassembler};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

pub const OP_REG: u32 = 1;
pub const OP_IMM: u32 = 2;
pub const OP_MEM: u32 = 3;
pub const AC_READ: u8 = 1;
pub const AC_WRITE: u8 = 2;

pub type Reg = &'static str;

/// a string kept for the whole run (register names, which the lifter compares and hashes a lot)
pub fn intern(s: &str) -> Reg {
    static T: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut t = T.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap();
    if let Some(x) = t.get(s) {
        return x;
    }
    let x: &'static str = Box::leak(s.to_string().into_boxed_str());
    t.insert(x);
    x
}

pub const GPR: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15"];
pub const XMM: [&str; 16] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
    "xmm12", "xmm13", "xmm14", "xmm15"];
pub const ARGR: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
pub const ARGX: [&str; 4] = ["xmm0", "xmm1", "xmm2", "xmm3"];

/// lift2il64.canon: a sub-register's full register
pub fn canon(n: &str) -> Reg {
    let full = match n {
        "eax" | "ax" | "al" | "ah" => "rax",
        "ecx" | "cx" | "cl" | "ch" => "rcx",
        "edx" | "dx" | "dl" | "dh" => "rdx",
        "ebx" | "bx" | "bl" | "bh" => "rbx",
        "esp" | "sp" | "spl" => "rsp",
        "ebp" | "bp" | "bpl" => "rbp",
        "esi" | "si" | "sil" => "rsi",
        "edi" | "di" | "dil" => "rdi",
        _ => {
            if n.starts_with('r') && n.len() >= 3 {
                let (a, b) = n.split_at(n.len() - 1);
                if matches!(b, "d" | "w" | "b") && a[1..].parse::<u32>().map_or(false, |k| (8..16).contains(&k)) {
                    return intern(a);
                }
            }
            n
        }
    };
    intern(full)
}

pub fn is_callee_saved(r: &str) -> bool {
    matches!(r, "rbx" | "rbp" | "rdi" | "rsi" | "r12" | "r13" | "r14" | "r15")
        || XMM[6..].contains(&r)
}

pub fn is_clobber(r: &str) -> bool {
    matches!(r, "rax" | "rcx" | "rdx" | "r8" | "r9" | "r10" | "r11") || XMM[..6].contains(&r)
}

#[derive(Clone, Debug)]
pub struct Op {
    pub typ: u32,
    /// the register name of a register operand (for others: capstone's union read as a register, as Python's `.reg`)
    pub reg: Reg,
    pub imm: i64,
    pub seg: bool,
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    pub scale: i32,
    pub disp: i64,
    pub size: u8,
    pub access: u8,
}

#[derive(Clone, Debug)]
pub struct Ins {
    pub address: u64,
    pub size: u64,
    pub mnemonic: String,
    pub op_str: String,
    pub ops: Vec<Op>,
    /// cs_regs_access: registers read / written (capstone names); None when capstone refused
    pub regs: Option<(Vec<Reg>, Vec<Reg>)>,
    pub groups: Vec<u8>,
}

impl Ins {
    pub fn m(&self) -> &str {
        &self.mnemonic
    }
    pub fn op(&self, n: usize) -> &Op {
        &self.ops[n]
    }
}

fn reg_names(md: &Disassembler) -> &'static Vec<Reg> {
    static N: OnceLock<Vec<Reg>> = OnceLock::new();
    N.get_or_init(|| (0..400u32).map(|i| intern(&md.reg_name(i))).collect())
}

pub fn reg_name(md: &Disassembler, id: u32) -> Reg {
    let n = reg_names(md);
    if (id as usize) < n.len() {
        n[id as usize]
    } else {
        intern(&md.reg_name(id))
    }
}

pub fn convert(md: &Disassembler, d: CsDetInsn) -> Ins {
    let ops = d.ops.iter().map(|o| Op {
        typ: o.typ,
        reg: reg_name(md, o.reg),
        imm: o.imm,
        seg: o.segment != 0,
        base: if o.base != 0 { Some(reg_name(md, o.base)) } else { None },
        index: if o.index != 0 { Some(reg_name(md, o.index)) } else { None },
        scale: o.scale,
        disp: o.disp,
        size: o.size,
        access: o.access,
    }).collect();
    let regs = d.regs.map(|(r, w)| (r.iter().map(|&x| reg_name(md, x as u32)).collect(),
                                    w.iter().map(|&x| reg_name(md, x as u32)).collect()));
    Ins { address: d.address, size: d.size as u64, mnemonic: d.mnemonic, op_str: d.op_str, ops, regs, groups: d.groups }
}

fn le(b: &[u8], k: usize, n: usize) -> u64 {
    let mut v = 0u64;
    for j in (0..n).rev() {
        v = (v << 8) | *b.get(k + j).unwrap_or(&0) as u64;
    }
    v
}

pub struct Image {
    pub path: String,
    pub data: Vec<u8>,
    pub base: u64,
    secs: Vec<(u64, u64, u64, u64)>,
    names: Vec<String>,
    opt: usize,
    pub md: Disassembler,
    pub dir64: HashSet<u64>,
    eh: RefCell<Option<eh64::Image>>,
    pdata: RefCell<Option<HashMap<u64, (u64, u64)>>>,
}

impl Image {
    pub fn load(path: &str) -> Result<Image, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        let pe = le(&data, 0x3c, 4) as usize;
        let nsec = le(&data, pe + 6, 2) as usize;
        let osz = le(&data, pe + 20, 2) as usize;
        let opt = pe + 24;
        let base = le(&data, opt + 24, 8);
        let mut secs = vec![];
        let mut names = vec![];
        for i in 0..nsec {
            let h = opt + osz + 40 * i;
            secs.push((base + le(&data, h + 12, 4), le(&data, h + 8, 4), le(&data, h + 20, 4), le(&data, h + 16, 4)));
            let nm = &data[h..h + 8];
            names.push(String::from_utf8_lossy(&nm[..nm.iter().position(|&c| c == 0).unwrap_or(8)]).into_owned());
        }
        let md = Disassembler::new(true)?;
        let mut img = Image { path: path.to_string(), data, base, secs, names, opt, md, dir64: HashSet::new(),
                              eh: RefCell::new(None), pdata: RefCell::new(None) };
        let (rva, sz) = img.dir(5);
        if rva != 0 && sz != 0 {
            let raw = img.get_data(rva, sz as usize);
            let mut k = 0;
            while k + 8 <= raw.len() {
                let (page, blk) = (le(&raw, k, 4), le(&raw, k + 4, 4) as usize);
                if blk < 8 {
                    break;
                }
                let mut j = k + 8;
                while j < k + blk {
                    let e = le(&raw, j, 2);
                    if e >> 12 == 10 {
                        img.dir64.insert(img.base + page + (e & 0xFFF));
                    }
                    j += 2;
                }
                k += blk;
            }
        }
        Ok(img)
    }

    pub fn dir(&self, k: usize) -> (u64, u64) {
        let d = self.opt + 112 + 8 * k;
        (le(&self.data, d, 4), le(&self.data, d + 4, 4))
    }

    /// pefile get_data(rva, n) (inside a section)
    pub fn get_data(&self, rva: u64, n: usize) -> Vec<u8> {
        self.read(self.base + rva, n).to_vec()
    }

    pub fn off(&self, va: u64) -> Option<usize> {
        for &(v, vs, p, ps) in &self.secs {
            if v <= va && va < v + vs.min(ps) {
                return Some((p + va - v) as usize);
            }
        }
        None
    }

    pub fn read(&self, va: u64, n: usize) -> &[u8] {
        match self.off(va) {
            Some(o) if o <= self.data.len() => &self.data[o..(o + n).min(self.data.len())],
            _ => &[],
        }
    }

    pub fn insns(&self, va: u64, size: usize) -> Vec<Ins> {
        self.md.disasm_detail(self.read(va, size), va, 0).into_iter().map(|d| convert(&self.md, d)).collect()
    }

    /// capstone disasm of `code` at va, at most n instructions (0: all)
    pub fn disasm(&self, code: &[u8], va: u64, n: usize) -> Vec<Ins> {
        self.md.disasm_detail(code, va, n).into_iter().map(|d| convert(&self.md, d)).collect()
    }

    pub fn tls_start(&self) -> Option<u64> {
        for (k, n) in self.names.iter().enumerate() {
            if n.starts_with(".tls") {
                return Some(self.secs[k].0);
            }
        }
        None
    }

    /// .pdata rows (begin, end, unwind, chained) as VAs, a function's end past its chained parts (eh64::pdata_rows)
    pub fn pdata_rows(&self) -> Vec<(u64, u64, u64, bool)> {
        let (va, sz) = self.dir(3);
        eh64::pdata_rows(self.read(self.base + va, sz as usize), self.base, |v, n| self.read(v, n).to_vec())
    }

    /// ehinfo64.pdata: {begin VA: (end VA, unwind VA)}, a function's end past its chained parts
    pub fn pdata(&self) -> std::cell::Ref<'_, HashMap<u64, (u64, u64)>> {
        if self.pdata.borrow().is_none() {
            let got = self.pdata_rows().into_iter().map(|(b, e, u, _)| (b, (e, u))).collect();
            *self.pdata.borrow_mut() = Some(got);
        }
        std::cell::Ref::map(self.pdata.borrow(), |p| p.as_ref().unwrap())
    }

    /// the executable as eh64 reads it (ehinfo64 / frameinfo64), loaded on first use
    pub fn with_eh<T>(&self, f: impl FnOnce(&mut eh64::Image) -> T) -> Result<T, String> {
        if self.eh.borrow().is_none() {
            *self.eh.borrow_mut() = Some(eh64::Image::load(&self.path)?);
        }
        Ok(f(self.eh.borrow_mut().as_mut().unwrap()))
    }
}
