//! Dynamic Win32 loader for Python venv's `capstone.dll` (zero external Rust crate dependencies).

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct CsInsn {
    pub mnemonic: String,
    pub op_str: String,
    pub size: u16,
    pub imm_offset: u8,
    pub imm_size: u8,
    pub disp_offset: u8,
    pub disp_size: u8,
}

#[derive(Clone, Debug)]
pub struct CsFullInsn {
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub groups: Vec<u8>,
    pub imm0: Option<i64>,
    /// x86 encoding offsets (cs_x86.encoding): displacement / immediate offset and size in the instruction
    pub disp_offset: u8,
    pub disp_size: u8,
    pub imm_offset: u8,
    pub imm_size: u8,
    /// every operand: (type 1 reg / 2 imm / 3 mem, value: reg id, imm, or mem.disp)
    pub ops: Vec<(i32, i64)>,
}

/// One x86 operand as capstone's X86Op (type 1 reg / 2 imm / 3 mem; mem = segment, base, index, scale, disp)
#[derive(Clone, Debug, Default)]
pub struct CsOp {
    pub typ: u32,
    pub reg: u32,
    pub imm: i64,
    pub segment: u32,
    pub base: u32,
    pub index: u32,
    pub scale: i32,
    pub disp: i64,
    pub size: u8,
    pub access: u8,
}

/// An instruction with its full operand detail and cs_regs_access (None: capstone refused it)
#[derive(Clone, Debug)]
pub struct CsDetInsn {
    pub id: u32,
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub groups: Vec<u8>,
    pub ops: Vec<CsOp>,
    pub regs: Option<(Vec<u16>, Vec<u16>)>,
    /// x86 encoding (cs_x86.encoding): displacement / immediate offset and size (agent E: lift2il's relocations)
    pub disp_offset: u8,
    pub disp_size: u8,
    pub imm_offset: u8,
    pub imm_size: u8,
    /// cs_x86.prefix[4] (agent Q: corpus.Image.mask's `0x64 in ins.prefix`)
    pub prefix: [u8; 4],
}

pub const CS_GRP_JUMP: u8 = 1;
pub const CS_GRP_CALL: u8 = 2;
pub const CS_GRP_RET: u8 = 3;
pub const CS_GRP_INT: u8 = 4;

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::raw::{c_char, c_int, c_void};

    pub const CS_ARCH_X86: c_int = 3;
    pub const CS_MODE_32: c_int = 1 << 2; // 4
    pub const CS_MODE_64: c_int = 1 << 3; // 8
    pub const CS_OPT_DETAIL: c_int = 2;
    pub const CS_OPT_ON: usize = 3;

    #[repr(C)]
    pub struct RawCsInsn {
        pub id: u32,
        pub address: u64,
        pub size: u16,
        pub bytes: [u8; 24],
        pub mnemonic: [c_char; 32],
        pub op_str: [c_char; 160],
        pub detail: *const u8,
    }

    // Verify at compile time: sizeof(RawCsInsn) == 248 (matches capstone._cs_insn)
    const _: [(); 248] = [(); std::mem::size_of::<RawCsInsn>()];

    type CsOpenFn = unsafe extern "C" fn(c_int, c_int, *mut usize) -> c_int;
    type CsCloseFn = unsafe extern "C" fn(*mut usize) -> c_int;
    type CsOptionFn = unsafe extern "C" fn(usize, c_int, usize) -> c_int;
    type CsDisasmFn = unsafe extern "C" fn(usize, *const u8, usize, u64, usize, *mut *mut RawCsInsn) -> usize;
    type CsFreeFn = unsafe extern "C" fn(*mut RawCsInsn, usize);
    type CsRegsAccessFn = unsafe extern "C" fn(usize, *const RawCsInsn, *mut u16, *mut u8, *mut u16, *mut u8) -> c_int;
    type CsRegNameFn = unsafe extern "C" fn(usize, u32) -> *const c_char;

    extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
        fn GetProcAddress(hModule: *mut c_void, lpProcName: *const c_char) -> *mut c_void;
    }

    struct Api {
        open: CsOpenFn,
        close: CsCloseFn,
        option: CsOptionFn,
        disasm: CsDisasmFn,
        free: CsFreeFn,
        regs_access: Option<CsRegsAccessFn>,
        reg_name: Option<CsRegNameFn>,
    }

    unsafe impl Send for Api {}
    unsafe impl Sync for Api {}

    static API: OnceLock<Result<Api, String>> = OnceLock::new();

    fn find_capstone_dll() -> Option<PathBuf> {
        if let Ok(p) = std::env::var("CAPSTONE_DLL") {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        let mut roots = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            let mut p = exe.as_path();
            for _ in 0..8 {
                if let Some(parent) = p.parent() {
                    roots.push(parent.to_path_buf());
                    p = parent;
                }
            }
        }
        if let Some(repo) = crate::repo_root() {
            roots.push(repo.clone());
            if let Some(p) = repo.parent() {
                roots.push(p.to_path_buf());
            }
        }
        for r in &roots {
            for rel in [
                "capstone.dll",
                "venv/Lib/site-packages/capstone/lib/capstone.dll",
                "Lib/site-packages/capstone/lib/capstone.dll",
            ] {
                let cand = r.join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        if let Ok(py) = std::env::var("PYO3_PYTHON") {
            if let Some(venv) = Path::new(&py).parent().and_then(|p| p.parent()) {
                let cand = venv.join("Lib/site-packages/capstone/lib/capstone.dll");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }

    fn load_api() -> Result<&'static Api, String> {
        let res = API.get_or_init(|| unsafe {
            let path = find_capstone_dll()
                .ok_or_else(|| "cannot locate capstone.dll (set CAPSTONE_DLL)".to_string())?;
            let wide: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
            let h = LoadLibraryW(wide.as_ptr());
            if h.is_null() {
                return Err(format!("LoadLibraryW({}) failed", path.display()));
            }
            macro_rules! sym {
                ($name:expr, $ty:ty) => {{
                    let cname = CString::new($name).unwrap();
                    let p = GetProcAddress(h, cname.as_ptr());
                    if p.is_null() {
                        return Err(format!("missing symbol {} in capstone.dll", $name));
                    }
                    std::mem::transmute::<*mut c_void, $ty>(p)
                }};
            }
            Ok(Api {
                open: sym!("cs_open", CsOpenFn),
                close: sym!("cs_close", CsCloseFn),
                option: sym!("cs_option", CsOptionFn),
                disasm: sym!("cs_disasm", CsDisasmFn),
                free: sym!("cs_free", CsFreeFn),
                regs_access: {
                    let c = CString::new("cs_regs_access").unwrap();
                    let p = GetProcAddress(h, c.as_ptr());
                    if p.is_null() { None } else { Some(std::mem::transmute::<*mut c_void, CsRegsAccessFn>(p)) }
                },
                reg_name: {
                    let c = CString::new("cs_reg_name").unwrap();
                    let p = GetProcAddress(h, c.as_ptr());
                    if p.is_null() { None } else { Some(std::mem::transmute::<*mut c_void, CsRegNameFn>(p)) }
                },
            })
        });
        res.as_ref().map_err(|e| e.clone())
    }

    pub struct Disassembler {
        api: &'static Api,
        handle: usize,
    }

    impl Disassembler {
        pub fn new(x64: bool) -> Result<Self, String> {
            let api = load_api()?;
            let mut handle: usize = 0;
            let mode = if x64 { CS_MODE_64 } else { CS_MODE_32 };
            let rc = unsafe { (api.open)(CS_ARCH_X86, mode, &mut handle) };
            if rc != 0 {
                return Err(format!("cs_open failed: {}", rc));
            }
            let _ = unsafe { (api.option)(handle, CS_OPT_DETAIL, CS_OPT_ON) };
            Ok(Self { api, handle })
        }

        pub fn disasm_one(&self, code: &[u8], addr: u64) -> Option<CsInsn> {
            unsafe {
                let mut ptr: *mut RawCsInsn = std::ptr::null_mut();
                let count = (self.api.disasm)(self.handle, code.as_ptr(), code.len(), addr, 0, &mut ptr);
                if ptr.is_null() {
                    return None;
                }
                if count != 1 {
                    (self.api.free)(ptr, count);
                    return None;
                }
                let ins = &*ptr;
                let mn = CStr::from_ptr(ins.mnemonic.as_ptr()).to_string_lossy().into_owned();
                let ops = CStr::from_ptr(ins.op_str.as_ptr()).to_string_lossy().into_owned();
                let mut disp_offset = 0u8;
                let mut disp_size = 0u8;
                let mut imm_offset = 0u8;
                let mut imm_size = 0u8;
                if !ins.detail.is_null() {
                    // cs_detail.arch (x86) starts at byte offset 96; encoding is at CsX86 offset 456:
                    // modrm_offset(0), disp_offset(1), disp_size(2), imm_offset(3), imm_size(4)
                    let enc = ins.detail.add(96 + 456);
                    disp_offset = *enc.add(1);
                    disp_size = *enc.add(2);
                    imm_offset = *enc.add(3);
                    imm_size = *enc.add(4);
                }
                let res = CsInsn {
                    mnemonic: mn,
                    op_str: ops,
                    size: ins.size,
                    imm_offset,
                    imm_size,
                    disp_offset,
                    disp_size,
                };
                (self.api.free)(ptr, count);
                Some(res)
            }
        }

        pub fn disasm_all(&self, code: &[u8], addr: u64) -> Vec<CsFullInsn> {
            self.disasm_count(code, addr, 0)
        }

        /// capstone`s disasm(code, addr, count): at most `count` instructions (0: all)
        pub fn disasm_count(&self, code: &[u8], addr: u64, n: usize) -> Vec<CsFullInsn> {
            unsafe {
                let mut ptr: *mut RawCsInsn = std::ptr::null_mut();
                let count = (self.api.disasm)(self.handle, code.as_ptr(), code.len(), addr, n, &mut ptr);
                if ptr.is_null() {
                    return Vec::new();
                }
                let slice = std::slice::from_raw_parts(ptr, count);
                let mut out = Vec::with_capacity(count);
                for ins in slice {
                    let mn = CStr::from_ptr(ins.mnemonic.as_ptr()).to_string_lossy().into_owned();
                    let ops = CStr::from_ptr(ins.op_str.as_ptr()).to_string_lossy().into_owned();
                    let len = (ins.size as usize).min(ins.bytes.len());
                    let bytes = ins.bytes[..len].to_vec();
                    let mut groups = Vec::new();
                    let mut imm0 = None;
                    let (mut disp_offset, mut disp_size, mut imm_offset, mut imm_size) = (0u8, 0u8, 0u8, 0u8);
                    let mut opl = Vec::new();
                    if !ins.detail.is_null() {
                        let enc = ins.detail.add(96 + 456);
                        disp_offset = *enc.add(1);
                        disp_size = *enc.add(2);
                        imm_offset = *enc.add(3);
                        imm_size = *enc.add(4);
                        let n = (*ins.detail.add(96 + 64) as usize).min(8);
                        for k in 0..n {
                            let o = ins.detail.add(96 + 72 + 48 * k);
                            let t = std::ptr::read_unaligned(o as *const i32);
                            let v = match t {
                                1 => std::ptr::read_unaligned(o.add(8) as *const u32) as i64,
                                2 => std::ptr::read_unaligned(o.add(8) as *const i64),
                                3 => std::ptr::read_unaligned(o.add(24) as *const i64),
                                _ => 0,
                            };
                            opl.push((t, v));
                        }
                        // Verified against venv capstone ctypes offsets:
                        // cs_detail.groups @ 83, cs_detail.groups_count @ 91, cs_detail.arch @ 96,
                        // CsX86.op_count @ 64, CsX86.operands @ 72, X86Op(type @ 0, value.imm @ 8)
                        let gcnt = (*ins.detail.add(91) as usize).min(8);
                        for i in 0..gcnt {
                            groups.push(*ins.detail.add(83 + i));
                        }
                        let op_count = *ins.detail.add(96 + 64);
                        if op_count > 0 {
                            let op0_type = std::ptr::read_unaligned(ins.detail.add(96 + 72) as *const i32);
                            if op0_type == 2 {
                                // X86_OP_IMM == 2
                                imm0 = Some(std::ptr::read_unaligned(ins.detail.add(96 + 72 + 8) as *const i64));
                            }
                        }
                    }
                    out.push(CsFullInsn {
                        address: ins.address,
                        size: ins.size,
                        bytes,
                        mnemonic: mn,
                        op_str: ops,
                        groups,
                        imm0,
                        disp_offset,
                        disp_size,
                        imm_offset,
                        imm_size,
                        ops: opl,
                    });
                }
                (self.api.free)(ptr, count);
                out
            }
        }
    }

    impl Disassembler {
        /// cs_reg_name (capstone's register name; "" for 0 / unknown)
        pub fn reg_name(&self, id: u32) -> String {
            match self.api.reg_name {
                Some(f) => unsafe {
                    let p = f(self.handle, id);
                    if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() }
                },
                None => String::new(),
            }
        }

        /// Every instruction with its full x86 operand detail and cs_regs_access (agent D: lift2il64's reader).
        pub fn disasm_detail(&self, code: &[u8], addr: u64, n: usize) -> Vec<CsDetInsn> {
            unsafe {
                let mut ptr: *mut RawCsInsn = std::ptr::null_mut();
                let count = (self.api.disasm)(self.handle, code.as_ptr(), code.len(), addr, n, &mut ptr);
                if ptr.is_null() {
                    return Vec::new();
                }
                let slice = std::slice::from_raw_parts(ptr, count);
                let mut out = Vec::with_capacity(count);
                for ins in slice {
                    let mnemonic = CStr::from_ptr(ins.mnemonic.as_ptr()).to_string_lossy().into_owned();
                    let op_str = CStr::from_ptr(ins.op_str.as_ptr()).to_string_lossy().into_owned();
                    let len = (ins.size as usize).min(ins.bytes.len());
                    let mut d = CsDetInsn { id: ins.id, address: ins.address, size: ins.size, bytes: ins.bytes[..len].to_vec(),
                                            mnemonic, op_str, groups: vec![], ops: vec![], regs: None,
                                            disp_offset: 0, disp_size: 0, imm_offset: 0, imm_size: 0, prefix: [0; 4] };
                    if !ins.detail.is_null() {
                        let enc = ins.detail.add(96 + 456);
                        for k in 0..4 {
                            d.prefix[k] = *ins.detail.add(96 + k);
                        }
                        d.disp_offset = *enc.add(1);
                        d.disp_size = *enc.add(2);
                        d.imm_offset = *enc.add(3);
                        d.imm_size = *enc.add(4);
                        let gcnt = (*ins.detail.add(91) as usize).min(8);
                        for i in 0..gcnt {
                            d.groups.push(*ins.detail.add(83 + i));
                        }
                        let nops = (*ins.detail.add(96 + 64) as usize).min(8);
                        for k in 0..nops {
                            let o = ins.detail.add(96 + 72 + 48 * k);
                            let rd32 = |off: usize| std::ptr::read_unaligned(o.add(off) as *const u32);
                            d.ops.push(CsOp {
                                typ: rd32(0),
                                reg: rd32(8),
                                imm: std::ptr::read_unaligned(o.add(8) as *const i64),
                                segment: rd32(8),
                                base: rd32(12),
                                index: rd32(16),
                                scale: std::ptr::read_unaligned(o.add(20) as *const i32),
                                disp: std::ptr::read_unaligned(o.add(24) as *const i64),
                                size: *o.add(32),
                                access: *o.add(33),
                            });
                        }
                        if let Some(f) = self.api.regs_access {
                            let (mut r, mut w) = ([0u16; 64], [0u16; 64]);
                            let (mut nr, mut nw) = (0u8, 0u8);
                            if f(self.handle, ins as *const RawCsInsn, r.as_mut_ptr(), &mut nr, w.as_mut_ptr(), &mut nw) == 0 {
                                d.regs = Some((r[..nr as usize].to_vec(), w[..nw as usize].to_vec()));
                            }
                        }
                    }
                    out.push(d);
                }
                (self.api.free)(ptr, count);
                out
            }
        }
    }

    impl Drop for Disassembler {
        fn drop(&mut self) {
            let mut h = self.handle;
            if h != 0 {
                unsafe {
                    (self.api.close)(&mut h);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub struct Disassembler;
    impl Disassembler {
        pub fn new(_x64: bool) -> Result<Self, String> {
            Err("capstone.dll loader is Windows-only".to_string())
        }
        pub fn disasm_one(&self, _code: &[u8], _addr: u64) -> Option<CsInsn> {
            None
        }
        pub fn disasm_count(&self, _code: &[u8], _addr: u64, _n: usize) -> Vec<CsFullInsn> {
            Vec::new()
        }
        pub fn disasm_all(&self, _code: &[u8], _addr: u64) -> Vec<CsFullInsn> {
            Vec::new()
        }
        pub fn reg_name(&self, _id: u32) -> String {
            String::new()
        }
        pub fn disasm_detail(&self, _code: &[u8], _addr: u64, _n: usize) -> Vec<CsDetInsn> {
            Vec::new()
        }
    }
}

pub use win::Disassembler;
