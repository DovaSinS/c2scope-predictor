//! lift2il.Lifter (tools/lift2il.py): retail x86 machine code -> c2's IL at Lower's entry. Python attribute and
//! method names are kept; the driver (run) is in walk.rs, the __int64 / division / strlen pre-passes in pairs.rs, the
//! stack and call-convention helpers in stack.rs. A Python exception is a panic carrying py::PyErr (py::catch).

use crate::image::{Image, Ins, Op, AC_WRITE, OP_IMM, OP_MEM, OP_REG, REG_FS};
use crate::py::{intern, nn, unsup};
use indexmap::IndexMap;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

pub type Reg = &'static str;

pub const GPR: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
pub const XMM: [&str; 8] = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"];
pub const CALLEE_SAVED: [&str; 4] = ["ebx", "esi", "edi", "ebp"];
pub const X87_LOADS: [&str; 9] = ["fld", "fild", "fldz", "fld1", "fldpi", "fldl2e", "fldln2", "fldlg2", "fldl2t"];

pub fn sse_op(m: &str) -> Option<(&'static str, &'static str)> {
    Some(match m {
        "addss" => ("add", "e004"),
        "subss" => ("sub", "e004"),
        "mulss" => ("OPMUL", "e004"),
        "divss" => ("OPDIV", "e004"),
        "addsd" => ("add", "e008"),
        "subsd" => ("sub", "e008"),
        "mulsd" => ("OPMUL", "e008"),
        "divsd" => ("OPDIV", "e008"),
        _ => return None,
    })
}

pub fn sse_move(m: &str) -> Option<&'static str> {
    Some(match m {
        "movss" => "e004",
        "movsd" => "e008",
        "movaps" => "e004",
        "movapd" => "e008",
        "movups" => "e004",
        _ => return None,
    })
}

/// lift2il.full: a sub-register's 32-bit register.
pub fn full(name: &str) -> Reg {
    match name {
        "al" | "ah" | "ax" => "eax",
        "cl" | "ch" | "cx" => "ecx",
        "dl" | "dh" | "dx" => "edx",
        "bl" | "bh" | "bx" => "ebx",
        "si" => "esi",
        "di" => "edi",
        "bp" => "ebp",
        "sp" => "esp",
        _ => intern(name),
    }
}

pub fn invcc(c: &str) -> &'static str {
    match c {
        "e" => "ne",
        "ne" => "e",
        "l" => "ge",
        "ge" => "l",
        "le" => "g",
        "g" => "le",
        "b" => "ae",
        "ae" => "b",
        "be" => "a",
        "a" => "be",
        _ => crate::py::raise("KeyError", format!("'{}'", c)),
    }
}

pub fn ccof(m: &str) -> Option<&'static str> {
    Some(match m {
        "je" | "jz" => "e",
        "jne" | "jnz" => "ne",
        "jl" => "l",
        "jle" => "le",
        "jg" => "g",
        "jge" => "ge",
        "jb" => "b",
        "jbe" => "be",
        "ja" => "a",
        "jae" => "ae",
        "js" => "l",
        "jns" => "ge",
        _ => return None,
    })
}

pub fn arith(m: &str) -> Option<&'static str> {
    Some(match m {
        "add" => "add",
        "sub" => "sub",
        "and" => "and",
        "or" => "or",
        "xor" => "xor",
        "shl" | "sal" => "shl",
        "shr" => "shr",
        "sar" => "sar",
        _ => return None,
    })
}

pub fn mty(size: u8) -> &'static str {
    match size {
        1 => "2001",
        2 => "2002",
        4 => "1004",
        8 => "1008",
        _ => "1004",
    }
}

pub fn fops(m: &str) -> Option<&'static str> {
    Some(match m {
        "fadd" => "add",
        "fsub" => "sub",
        "fmul" => "OPMUL",
        "fdiv" => "OPDIV",
        "fsubr" => "subr",
        "fdivr" => "divr",
        _ => return None,
    })
}

pub fn fiops(m: &str) -> Option<&'static str> {
    Some(match m {
        "fiadd" => "fadd",
        "fisub" => "fsub",
        "fimul" => "fmul",
        "fidiv" => "fdiv",
        "fisubr" => "fsubr",
        "fidivr" => "fdivr",
        _ => return None,
    })
}

pub fn funary(m: &str) -> Option<&'static str> {
    match m {
        "fsin" => Some("sin"),
        "fcos" => Some("cos"),
        _ => None,
    }
}

/// The `test ah, MASK` after fnstsw (or "fcomi": the flags themselves).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FMask {
    Mask(i64),
    Comi,
}

/// FCC: (mask, jcc) -> the IL condition of `st0 cmp operand` ("!": the NaN-inclusive negation).
pub fn fcc(m: FMask, j: &str) -> Option<&'static str> {
    Some(match (m, j) {
        (FMask::Mask(0x41), "jne") => "!g",
        (FMask::Mask(0x41), "je") => "g",
        (FMask::Mask(0x01), "jne") => "!ge",
        (FMask::Mask(0x01), "je") => "ge",
        (FMask::Mask(0x40), "jne") => "e",
        (FMask::Mask(0x40), "je") => "ne",
        (FMask::Mask(0x05), "jnp") => "l",
        (FMask::Mask(0x05), "jp") => "!l",
        (FMask::Mask(0x44), "jp") => "ne",
        (FMask::Mask(0x44), "jnp") => "e",
        (FMask::Mask(0x41), "jp") => "!le",
        (FMask::Mask(0x41), "jnp") => "le",
        (FMask::Comi, "ja") => "g",
        (FMask::Comi, "jae") => "ge",
        (FMask::Comi, "jb") => "!ge",
        (FMask::Comi, "jbe") => "!g",
        (FMask::Comi, "jnb") => "ge",
        (FMask::Comi, "jnbe") => "g",
        (FMask::Comi, "jna") => "!g",
        (FMask::Comi, "jnae") => "!ge",
        _ => return None,
    })
}

/// The x87 float types at Lower's entry: 4004 / 4008 on 13.10, 5004 / 5008 on 14.00 and 15.00 (C2_BUILD, read once).
pub fn f48() -> (&'static str, &'static str) {
    static F: std::sync::OnceLock<(&'static str, &'static str)> = std::sync::OnceLock::new();
    *F.get_or_init(|| {
        if std::env::var("C2_BUILD").unwrap_or_default().starts_with("13") { ("4004", "4008") } else { ("5004", "5008") }
    })
}

/// A definition site: an instruction index, or ("entry", r) / ("undef", r). Ordered as lift2il.py's sort key
/// `(d[0] if int else -1, str(d))`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Def {
    /// the instruction index, -1 for entry / undef
    pub k: i64,
    /// 0 entry, 1 undef, 2 an instruction
    pub kind: u8,
    pub r: Reg,
}

impl Def {
    pub fn at(k: usize, r: Reg) -> Def {
        Def { k: k as i64, kind: 2, r }
    }
    pub fn entry(r: Reg) -> Def {
        Def { k: -1, kind: 0, r }
    }
    pub fn undef(r: Reg) -> Def {
        Def { k: -1, kind: 1, r }
    }
    /// d[0] when it is an int
    pub fn idx(&self) -> Option<usize> {
        if self.kind == 2 { Some(self.k as usize) } else { None }
    }
    pub fn is_entry(&self) -> bool {
        self.kind == 0
    }
    pub fn is_undef(&self) -> bool {
        self.kind == 1
    }
}

pub type Defs = BTreeSet<Def>;

/// One switch: `cmp r, N; ja D; [movzx r, byte [r + B];] jmp dword ptr [r*4 + T]`.
#[derive(Clone, Debug)]
pub struct Switch {
    /// the index register (None: a byte table on a base-less operand)
    pub idx: Option<Reg>,
    pub cases: Vec<(i64, i64)>,
    pub default: i64,
    pub off: i64,
    pub cmp: i64,
    pub ja: i64,
    pub movzx: Option<i64>,
    pub idxtok: Option<String>,
}

/// One EH unwind state: the state it unwinds to and its funclet (kind glob / slot / local / pdelete / delete / none).
#[derive(Clone, Debug, Default)]
pub struct EhState {
    pub to: i64,
    pub kind: &'static str,
    pub addr: Option<i64>,
    pub add: Option<i64>,
    pub dtor: Option<i64>,
    pub off: Option<i64>,
    pub off2: Option<i64>,
    pub extra: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Handler {
    /// "rethrow" or "resume"
    pub kind: &'static str,
    pub reads: Vec<i64>,
    pub to: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Catch {
    pub adj: Option<i64>,
    pub typ: Option<i64>,
    pub disp: Option<i64>,
    pub handler: Handler,
}

#[derive(Clone, Debug)]
pub struct Try {
    pub low: Option<i64>,
    pub high: Option<i64>,
    pub catch_high: Option<i64>,
    pub catches: Vec<Catch>,
}

/// The C++ EH frame (find_eh).
#[derive(Clone, Debug)]
pub struct Eh {
    pub node: i64,
    pub state: i64,
    pub states: Vec<EhState>,
    pub ins: BTreeSet<usize>,
    pub tries: Vec<Try>,
}

/// A 64-bit value (pair_value): ("imm", v), ("zx" / "sx" / "mem", k, op), ("ptemp", tok), ("call", k).
#[derive(Clone, Debug, PartialEq)]
pub enum PV {
    Imm(i64),
    Zx(usize, Op),
    Sx(usize, Op),
    Mem(usize, Op),
    Ptemp(String),
    Call(usize),
}

impl PV {
    pub fn tag(&self) -> &'static str {
        match self {
            PV::Imm(_) => "imm",
            PV::Zx(..) => "zx",
            PV::Sx(..) => "sx",
            PV::Mem(..) => "mem",
            PV::Ptemp(_) => "ptemp",
            PV::Call(_) => "call",
        }
    }
}

/// One by-value struct of the last call (take_args): (first argument index, ..) as lift2il.py's tuples.
#[derive(Clone, Debug)]
pub enum Byval {
    /// (q, base, disp, n): n bytes copied from base+disp (base None: copied in by rep movsd)
    Bv(usize, Option<String>, i64, i64),
    /// (q, None, cv, -n): a class with a copy constructor
    Bc(usize, i64, i64),
    /// (q, None, sig, "bi") / "bn"
    Bi(usize, String),
    Bn(usize, String),
}

/// One find_i64 fold.
#[derive(Clone, Debug, Default)]
pub struct Item {
    pub kind: &'static str,
    pub op: String,
    pub kl: usize,
    pub kh: usize,
    pub tok: String,
    pub vals: Vec<PV>,
    pub used: Vec<(usize, Reg)>,
    pub pieces: BTreeSet<usize>,
    pub rl: Reg,
    pub rh: Reg,
    pub at: usize,
    pub shift: bool,
    pub ka: usize,
    pub kb: usize,
    pub k: usize,
    pub k1: usize,
    pub cc: String,
    pub t: i64,
    pub ok: bool,
    pub split: Option<(bool, bool)>,
}

pub struct Lifter {
    pub img: Rc<Image>,
    pub va: i64,
    pub size: i64,
    pub partial: bool,
    pub ins: Rc<Vec<Ins>>,
    pub chkstk: Option<(usize, i64)>,
    pub indexed: IndexMap<i64, i64>,
    pub switches: IndexMap<i64, Switch>,
    pub eh: Option<Eh>,
    pub eh_ins: BTreeSet<usize>,
    pub eh_slot_vals: IndexMap<i64, Vec<String>>,
    pub consts: HashMap<String, Option<i64>>,
    pub skip: BTreeSet<usize>,
    pub tls_base: BTreeSet<usize>,
    pub esp_alias: HashMap<usize, i64>,
    pub alias_written: BTreeSet<i64>,
    pub slot_esp: HashMap<i64, i64>,
    pub inplace_alias: BTreeSet<usize>,
    pub inplace_written: IndexMap<i64, (usize, String)>,
    pub inplace_at: Option<i64>,
    pub inplace_slots: BTreeSet<i64>,
    pub frame_addr: HashMap<String, i64>,
    pub aggregates: BTreeSet<(i64, i64)>,
    pub bvctor: HashMap<i64, (i64, i64)>,
    pub load_src: HashMap<String, (String, i64)>,
    pub bv_block: HashMap<i64, i64>,
    pub bn_block: HashMap<i64, String>,
    pub byval: Vec<Byval>,
    pub resumes: BTreeSet<i64>,
    pub try_esp: Option<i64>,
    pub eh_unsupported: Option<String>,
    pub handler_spans: Vec<(i64, i64)>,
    pub mask: Option<HashSet<i64>>,
    pub max_ret_pop: i64,
    pub this_at_entry: bool,
    pub lines: Vec<String>,
    pub ntemp: i64,
    pub out_args: IndexMap<i64, (String, i64)>,
    pub out_top: Option<i64>,
    pub args_read: BTreeSet<i64>,
    pub arg_types: IndexMap<i64, String>,
    pub fpu: Vec<String>,
    pub fcmp: Option<(String, String)>,
    pub fmask: Option<FMask>,
    pub float_ret: bool,
    pub byte_rets: i64,
    pub value_rets: i64,
    pub ret_pop: i64,
    pub ret_seen: bool,
    pub value_ret: bool,
    pub od_ret: bool,
    pub i64_ret: bool,
    // ---- set by blocks() / webs()
    pub bl: Vec<Vec<usize>>,
    pub succ: IndexMap<usize, Vec<usize>>,
    pub bstart: HashMap<i64, usize>,
    pub acc: Vec<(BTreeSet<Reg>, BTreeSet<Reg>)>,
    pub reach: IndexMap<(usize, Reg), Def>,
    pub reach_defs: IndexMap<(usize, Reg), Defs>,
    pub parent: RefCell<IndexMap<Def, Def>>,
    pub names: HashMap<Def, String>,
    pub entry_webs: BTreeSet<String>,
    // ---- set by run()
    pub pro: BTreeSet<usize>,
    pub divs: HashMap<usize, (Op, i64, bool, usize, Reg)>,
    pub div_end: HashMap<usize, String>,
    pub strlens: HashMap<usize, (usize, Reg)>,
    pub pair_end: BTreeSet<usize>,
    pub pair_pieces: BTreeSet<usize>,
    pub call64: BTreeSet<usize>,
    pub at: HashMap<usize, (i64, Option<i64>)>,
    pub pairs: HashMap<usize, (String, PV, PV, PV)>,
    pub chains64: HashMap<usize, Item>,
    pub preg: IndexMap<(usize, usize), String>,
    pub st64: HashMap<usize, (PV, PV)>,
    pub ret64: HashMap<usize, String>,
    pub split64: HashMap<usize, (String, usize, Reg, usize, Reg, bool, bool)>,
    pub this_used: bool,
    pub fpu_at: HashMap<i64, Vec<String>>,
    pub fpu_pend: IndexMap<i64, Vec<(usize, Vec<String>)>>,
    pub fn_value: bool,
    pub carry: Option<(String, String, String)>,
    pub bform: HashMap<String, (&'static str, (String, String, String))>,
    pub last_comiss: Option<Rc<(String, String)>>,
    pub frame_alloc: Option<i64>,
    // ---- caches
    pub callee_pop_cache: HashMap<i64, Option<i64>>,
    pub crt: HashMap<i64, Option<(String, i64)>>,
    pub byaddr: Option<HashMap<i64, usize>>,
    pub float_fn_: Option<bool>,
    pub disp_relocs_: Option<Vec<i64>>,
    regnames: Rc<Vec<Reg>>,
}

/// capstone's register names, interned (one table per image).
fn regnames(img: &Image) -> Vec<Reg> {
    (0..300u32).map(|x| intern(img.reg_name(x))).collect()
}

impl Lifter {
    /// capstone's reg_name (None -> "").
    pub fn rn(&self, id: u32) -> Reg {
        self.regnames.get(id as usize).copied().unwrap_or("")
    }

    /// reg_name of a non-zero register id, else None (`self.md.reg_name(m.base) if m.base else None`).
    pub fn rno(&self, id: u32) -> Option<Reg> {
        if id != 0 { Some(self.rn(id)) } else { None }
    }

    /// The instructions up to int3 padding after a ret / jmp that nothing before it branches past or indexes a table
    /// beyond.
    pub fn cut_padding(ins: Vec<Ins>) -> Vec<Ins> {
        for k in 1..ins.len() {
            if ins[k].mnemonic != "int3" || !(ins[k - 1].mnemonic == "ret" || ins[k - 1].mnemonic == "jmp") {
                continue;
            }
            let cut = ins[k].address;
            let mut past = false;
            for i in &ins[..k] {
                for o in &i.operands {
                    let v = if o.typ == OP_IMM { Some(o.imm) } else if o.typ == OP_MEM { Some(o.mem.disp) } else { None };
                    if let Some(v) = v {
                        let u = v & 0xFFFFFFFF;
                        if cut <= u && u <= ins[ins.len() - 1].address {
                            past = true;
                        }
                    }
                }
            }
            if !past {
                return ins[..k].to_vec();
            }
            return ins;
        }
        ins
    }

    /// Lifter(img, va, size, mask, partial): raises (panics with) Unsupported as the Python constructor does.
    pub fn init(img: Rc<Image>, va: i64, size: i64, mask: Option<HashSet<i64>>, partial: bool) -> Lifter {
        let raw = img.insns(va, size.max(0) as usize);
        if raw.is_empty() {
            unsup("no code");
        }
        let raw = Self::cut_padding(raw);
        if raw.iter().any(|i| i.mnemonic.starts_with('j') && !i.operands.is_empty() && i.operands[0].typ == OP_IMM &&
                          (i.operands[0].imm & 0xFFFFFFFF) == va) {
            unsup("a jump to the function's own entry (tail recursion turned into a loop)");
        }
        let regnames = Rc::new(regnames(&img));
        let mut s = Lifter {
            img, va, size, partial, ins: Rc::new(raw), chkstk: None, indexed: IndexMap::new(), switches: IndexMap::new(),
            eh: None, eh_ins: BTreeSet::new(), eh_slot_vals: IndexMap::new(), consts: HashMap::new(), skip: BTreeSet::new(),
            tls_base: BTreeSet::new(), esp_alias: HashMap::new(), alias_written: BTreeSet::new(), slot_esp: HashMap::new(),
            inplace_alias: BTreeSet::new(), inplace_written: IndexMap::new(), inplace_at: None,
            inplace_slots: BTreeSet::new(), frame_addr: HashMap::new(), aggregates: BTreeSet::new(), bvctor: HashMap::new(),
            load_src: HashMap::new(), bv_block: HashMap::new(), bn_block: HashMap::new(), byval: vec![],
            resumes: BTreeSet::new(), try_esp: None, eh_unsupported: None, handler_spans: vec![], mask: None,
            max_ret_pop: 0, this_at_entry: false, lines: vec![], ntemp: 0, out_args: IndexMap::new(), out_top: None,
            args_read: BTreeSet::new(), arg_types: IndexMap::new(), fpu: vec![], fcmp: None, fmask: None,
            float_ret: false, byte_rets: 0, value_rets: 0, ret_pop: 0, ret_seen: false, value_ret: false, od_ret: false,
            i64_ret: false, bl: vec![], succ: IndexMap::new(), bstart: HashMap::new(), acc: vec![], reach: IndexMap::new(),
            reach_defs: IndexMap::new(), parent: RefCell::new(IndexMap::new()), names: HashMap::new(),
            entry_webs: BTreeSet::new(), pro: BTreeSet::new(), divs: HashMap::new(), div_end: HashMap::new(),
            strlens: HashMap::new(), pair_end: BTreeSet::new(), pair_pieces: BTreeSet::new(), call64: BTreeSet::new(),
            at: HashMap::new(), pairs: HashMap::new(), chains64: HashMap::new(), preg: IndexMap::new(),
            st64: HashMap::new(), ret64: HashMap::new(), split64: HashMap::new(), this_used: false,
            fpu_at: HashMap::new(), fpu_pend: IndexMap::new(), fn_value: false, carry: None, bform: HashMap::new(),
            last_comiss: None, frame_alloc: None, callee_pop_cache: HashMap::new(), crt: HashMap::new(), byaddr: None,
            float_fn_: None, disp_relocs_: None, regnames,
        };
        s.find_switches();
        match crate::py::catch(|| s.find_eh()) {
            Ok(()) => {}
            Err(e) => {
                if !partial || e.kind != "Unsupported" {
                    std::panic::panic_any(e);
                }
                s.eh = None;
                s.eh_ins = BTreeSet::new();
                s.eh_unsupported = Some(e.msg);
            }
        }
        if s.eh.is_some() {
            let ins = s.ins.clone();
            for (k, i) in ins.iter().enumerate() {
                if s.handler_spans.iter().any(|&(lo, hi)| lo <= i.address && i.address < hi) {
                    s.skip.insert(k);
                }
            }
            let eh = s.eh.clone().unwrap();
            for t in &eh.tries {
                for c in &t.catches {
                    if c.handler.kind == "resume" {
                        s.resumes.insert(c.handler.to.unwrap());
                    }
                }
            }
        }
        s.mask = mask;
        s.max_ret_pop = s.ins.iter().filter(|i| i.mnemonic == "ret" && !i.operands.is_empty()).map(|i| i.operands[0].imm)
            .chain([0]).max().unwrap();
        s
    }

    // ---- registers read / written (full 32-bit names)

    /// Is i's 4-byte memory displacement a relocated address?
    pub fn disp_reloc(&self, i: &Ins) -> bool {
        if i.disp_size != 4 || i.disp_offset == 0 {
            return false;
        }
        let off = i.address + i.disp_offset - self.va;
        match &self.mask {
            Some(m) => m.contains(&off),
            None => self.img.reloc_at(i.address + i.disp_offset),
        }
    }

    /// The relocated displacements of indexed / based memory operands in the function (cached).
    pub fn disp_relocs(&mut self) -> Vec<i64> {
        if self.disp_relocs_.is_none() {
            let mut s = BTreeSet::new();
            for i in self.ins.iter() {
                for o in &i.operands {
                    if o.typ == OP_MEM && (o.mem.base != 0 || o.mem.index != 0) && self.disp_reloc(i) {
                        s.insert(o.mem.disp & 0xFFFFFFFF);
                    }
                }
            }
            self.disp_relocs_ = Some(s.into_iter().collect());
        }
        self.disp_relocs_.clone().unwrap()
    }

    /// Does an adc / sbb read the flags this instruction sets (before another flag write, in its block)?
    pub fn adc_follows(&self, k: usize) -> bool {
        for j in k + 1..(k + 12).min(self.ins.len()) {
            let m = self.ins[j].mnemonic.as_str();
            if m == "adc" || m == "sbb" {
                return true;
            }
            if m.starts_with('j') || m.starts_with("call") || m.starts_with("ret") || arith(m).is_some() ||
                matches!(m, "cmp" | "test" | "inc" | "dec" | "neg" | "imul") {
                return false;
            }
        }
        false
    }

    pub fn regs(&self, i: &Ins) -> (BTreeSet<Reg>, BTreeSet<Reg>) {
        if let Some(c) = self.chkstk {
            if i.address == self.ins[c.0].address {
                return (BTreeSet::new(), BTreeSet::new());
            }
        }
        let mut rn: BTreeSet<Reg> = i.regs_read.iter().map(|&x| full(self.rn(x as u32))).collect();
        let mut wn: BTreeSet<Reg> = i.regs_write.iter().map(|&x| full(self.rn(x as u32))).collect();
        let m = i.mnemonic.as_str();
        let ops = &i.operands;
        if m == "xor" && ops.len() == 2 && ops[0].typ == OP_REG && ops[0].reg == ops[1].reg {
            rn.remove(full(self.rn(ops[0].reg)));
        }
        if m == "cdq" {
            wn.remove("eax");
        }
        if m == "test" || m == "cmp" {
            for op in ops {
                if op.typ == OP_REG {
                    rn.insert(full(self.rn(op.reg)));
                }
            }
        }
        if m == "ret" {
            rn.insert("eax");
        }
        if m == "call" || self.is_tailjmp(i) {
            if m == "call" {
                wn.extend(["eax", "ecx", "edx"]);
            }
            rn.insert("ecx");
        }
        for op in ops {
            if op.typ == OP_REG && op.access & AC_WRITE != 0 && op.size < 4 {
                rn.insert(full(self.rn(op.reg)));
            }
        }
        let keep = |r: &Reg| (GPR.contains(r) && *r != "esp") || XMM.contains(r);
        (rn.into_iter().filter(keep).collect(), wn.into_iter().filter(keep).collect())
    }

    pub fn dword(&self, va: i64) -> Option<i64> {
        let o = self.img.off(va)?;
        let d = &self.img.data;
        let mut b = [0u8; 4];
        for (n, x) in b.iter_mut().enumerate() {
            if o + n < d.len() {
                *x = d[o + n];
            }
        }
        // int.from_bytes of a short slice at the file's end: fewer bytes, still little-endian
        Some(u32::from_le_bytes(b) as i64)
    }

    /// `cmp r, N; ja D; [movzx r, byte [r + B];] jmp dword ptr [r*4 + T]`: a switch on r with N+1 cases. The tables
    /// sit after the code inside the function's bytes, so the instruction list stops at the first one.
    pub fn find_switches(&mut self) {
        let mut cut: Option<i64> = None;
        let ins = self.ins.clone();
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic != "jmp" || i.operands.is_empty() || i.operands[0].typ != OP_MEM {
                continue;
            }
            let m = &i.operands[0].mem;
            if m.base != 0 || m.index == 0 || m.scale != 4 {
                continue;
            }
            let t = m.disp & 0xFFFFFFFF;
            let mut j = k as i64 - 1;
            let mut btab: Option<i64> = None;
            let idxreg: Option<Reg>;
            if j >= 0 && ins[j as usize].mnemonic == "movzx" && ins[j as usize].operands[1].typ == OP_MEM {
                let bm = &ins[j as usize].operands[1].mem;
                btab = Some(bm.disp & 0xFFFFFFFF);
                idxreg = self.rno(bm.base);
                j -= 1;
            } else {
                idxreg = Some(self.rn(m.index));
            }
            if j >= 1 && ins[j as usize].mnemonic == "mov" && ins[j as usize].operands[0].typ == OP_REG &&
                ins[j as usize].operands[1].typ == OP_MEM && ins[(j - 1) as usize].mnemonic == "ja" {
                j -= 1;
            }
            let mut off = 0i64;
            let dj = if j >= 1 { Some(&ins[j as usize]) } else { None };
            // `A and B == C if X else False` parses as `(A and B == C) if X else False`: X reads dj.operands even
            // when dj is None (an AttributeError)
            let x = match dj {
                None => crate::py::raise("AttributeError", "'NoneType' object has no attribute 'operands'"),
                Some(d) => !d.operands.is_empty() && d.operands[0].typ == OP_REG,
            };
            let cond = if x {
                let d = dj.unwrap();
                btab.is_none() && Some(full(self.rn(d.operands[0].reg))) == idxreg.map(full)
            } else {
                false
            };
            if cond {
                let d = dj.unwrap();
                if d.mnemonic == "dec" {
                    off = 1;
                    j -= 1;
                } else if d.mnemonic == "sub" && d.operands[1].typ == OP_IMM {
                    off = d.operands[1].imm;
                    j -= 1;
                }
            }
            if j < 1 || ins[j as usize].mnemonic != "ja" {
                continue;
            }
            let ju = j as usize;
            let mut c = ju - 1;
            while c > 0 && ju - c < 4 && matches!(ins[c].mnemonic.as_str(), "mov" | "lea" | "push" | "pop" | "movzx") {
                c -= 1;
            }
            if ins[c].mnemonic != "cmp" {
                continue;
            }
            let cop = &ins[c].operands[1];
            let n: i64;
            if cop.typ == OP_IMM {
                n = cop.imm + 1 - off;
            } else if cop.typ == OP_REG && off == 0 {
                let rn = self.rn(cop.reg);
                let lo = (c as i64 - 60).max(-1);
                let mut mv: Option<usize> = None;
                let mut q = c as i64 - 1;
                while q > lo {
                    let qi = &ins[q as usize];
                    if !qi.operands.is_empty() && qi.operands[0].typ == OP_REG && self.rn(qi.operands[0].reg) == rn {
                        mv = Some(q as usize);
                        break;
                    }
                    q -= 1;
                }
                if !matches!(rn, "ebx" | "esi" | "edi" | "ebp") {
                    if let Some(mq) = mv {
                        // self.ins.index(mv): the first instruction equal to it (the same object: mq itself)
                        if (mq..c).any(|q| ins[q].mnemonic == "call") {
                            mv = None;
                        }
                    }
                }
                match mv {
                    Some(mq) if ins[mq].mnemonic == "mov" && ins[mq].operands[1].typ == OP_IMM => {
                        n = ins[mq].operands[1].imm + 1;
                    }
                    _ => continue,
                }
            } else {
                continue;
            }
            let default = ins[ju].operands[0].imm;
            let tgts: Vec<Option<i64>>;
            let lo: i64;
            if let Some(bt) = btab {
                let o = nn(self.img.off(bt));
                let d = &self.img.data;
                let e = (o as i64 + n.max(0)).min(d.len() as i64).max(o as i64) as usize;
                let bvals: Vec<i64> = d[o.min(d.len())..e.max(o.min(d.len()))].iter().map(|&b| b as i64).collect();
                tgts = bvals.iter().map(|&b| self.dword(t + 4 * b)).collect();
                lo = t.min(bt);
            } else {
                tgts = (0..n.max(0)).map(|v| self.dword(t + 4 * v)).collect();
                lo = t;
            }
            if tgts.iter().any(|t| match t {
                None => true,
                Some(t) => !(self.va <= *t && *t < self.va + self.size),
            }) {
                continue;
            }
            if n <= 0 {
                continue;
            }
            self.switches.insert(i.address, Switch {
                idx: idxreg.map(full),
                cases: tgts.iter().enumerate().map(|(n, t)| (n as i64, t.unwrap())).collect(),
                default,
                off,
                cmp: ins[c].address,
                ja: ins[ju].address,
                movzx: if btab.is_some() { Some(ins[k - 1].address) } else { None },
                idxtok: None,
            });
            if self.va <= lo && lo < self.va + self.size {
                cut = Some(match cut {
                    None => lo,
                    Some(c) => c.min(lo),
                });
            }
        }
        if let Some(c) = cut {
            self.ins = Rc::new(self.ins.iter().filter(|i| i.address < c).cloned().collect());
        }
    }

    // ---- C++ EH frames (__CxxFrameHandler3, destructor states only)
    pub fn find_eh(&mut self) {
        let ins = self.ins.clone();
        let kfs = ins.iter().take(14).position(|i| i.mnemonic == "mov" && i.op_str.contains("fs:[0]") &&
                                                  i.operands[0].typ == OP_REG);
        let Some(kfs) = kfs else { return };
        let lo = kfs.saturating_sub(3);
        let near: Vec<usize> = (lo..ins.len().min(kfs + 3)).filter(|&k| ins[k].mnemonic == "push" &&
            !ins[k].operands.is_empty() && ins[k].operands[0].typ == OP_IMM).collect();
        let km1 = near.iter().copied().find(|&k| (ins[k].operands[0].imm & 0xFFFFFFFF) == 0xFFFFFFFF);
        let mut kh = near.iter().copied().find(|&k| km1.is_some() && Some(k) == km1.map(|x| x + 1));
        if kh.is_none() && km1.is_some() && km1.unwrap() + 2 == kfs + 1 && near.contains(&(kfs + 1)) {
            kh = Some(kfs + 1);
        }
        let (Some(km1), Some(kh)) = (km1, kh) else { unsup("EH: registration shape") };
        let h = ins[kh].operands[0].imm & 0xFFFFFFFF;
        let r = ins[kfs].op_str.split(',').next().unwrap().to_string();
        let mut eh: BTreeSet<usize> = [km1, kh, kfs].into_iter().collect();
        let mx = kfs.max(kh);
        let kpush = (mx + 1..(mx + 4).min(ins.len())).find(|&k| ins[k].mnemonic == "push" && ins[k].op_str == r);
        let Some(kpush) = kpush else { unsup("EH: node push") };
        eh.insert(kpush);
        let mut esp = 0i64;
        for i in &ins[..kpush + 1] {
            esp = self.stack_effect(i, esp, None).0;
        }
        let node = esp;
        let mut kreg = None;
        for k in kpush + 1..(kpush + 16).min(ins.len()) {
            let i = &ins[k];
            if i.mnemonic == "mov" && i.op_str.starts_with("dword ptr fs:[0], ") {
                kreg = Some(k);
                break;
            }
        }
        let Some(kreg) = kreg else { unsup("EH: fs:[0] store") };
        if ins[kreg].op_str.ends_with(", esp") {
            eh.insert(kreg);
        } else if ins[kreg - 1].mnemonic == "lea" {
            eh.insert(kreg - 1);
            eh.insert(kreg);
        } else {
            unsup("EH: fs:[0] store");
        }
        for k in kpush + 1..kreg.saturating_sub(1) {
            let i = &ins[k];
            if i.mnemonic == "mov" && i.operands[1].typ == OP_MEM && i.operands[1].mem.base == 0 && k + 1 < kreg &&
                ins[k + 1].mnemonic == "xor" && (ins[k + 1].op_str.ends_with("esp") || ins[k + 1].op_str.ends_with("ebp")) {
                eh.insert(k);
                eh.insert(k + 1);
                let nx = &ins[k + 2];
                if (nx.mnemonic == "push" || nx.mnemonic == "mov") && nx.op_str.ends_with(i.op_str.split(',').next().unwrap()) {
                    eh.insert(k + 2);
                }
            }
        }
        for (k, i) in ins.iter().enumerate() {
            if k > kreg && i.mnemonic == "mov" && i.op_str.starts_with("dword ptr fs:[0], ") {
                let r2 = i.op_str.split(", ").nth(1).unwrap_or_else(|| crate::py::raise("IndexError", "list index out of range"));
                let pre = format!("{}, dword ptr [", r2);
                let lo = k.saturating_sub(12).max(0);
                let mut j = None;
                let mut q = k as i64 - 1;
                while q > lo as i64 {
                    if ins[q as usize].mnemonic == "mov" && ins[q as usize].op_str.starts_with(&pre) {
                        j = Some(q as usize);
                        break;
                    }
                    q -= 1;
                }
                let Some(j) = j else { unsup("EH: unregistration shape") };
                eh.insert(j);
                eh.insert(k);
                if k + 1 < ins.len() && ins[k + 1].mnemonic == "pop" && matches!(ins[k + 1].op_str.as_str(), "ecx" | "edx" | "eax") {
                    eh.insert(k + 1);
                }
            }
        }
        for (k, i) in ins.iter().enumerate() {
            if !eh.contains(&k) && i.operands.iter().any(|o| o.typ == OP_MEM && o.mem.segment == REG_FS &&
                                                       (o.mem.disp & 0xFFFFFFFF) != 0x2c) {
                unsup("fs: segment outside the EH frame (TLS?)");
            }
        }
        let hi = self.img.insns(h, 64);
        let j = (0..hi.len().saturating_sub(1)).find(|&q| hi[q].mnemonic == "mov" && hi[q].op_str.starts_with("eax, 0x") &&
                                                      hi[q + 1].mnemonic == "jmp");
        let Some(j) = j else { unsup("EH: handler shape") };
        let fi = hi[j].operands[1].imm & 0xFFFFFFFF;
        let (maxs, um, ntry, tm) = (self.dword(fi + 4), self.dword(fi + 8), self.dword(fi + 12), self.dword(fi + 16));
        let mut tries = vec![];
        for t in 0..nn(ntry) {
            let b = nn(tm) + 20 * t;
            let mut cats = vec![];
            for c in 0..nn(self.dword(b + 12)) {
                let e = nn(self.dword(b + 16)) + 16 * c;
                let (adj, typ, disp) = (self.dword(e), self.dword(e + 4), self.dword(e + 8));
                let handler = self.catch_body(nn(self.dword(e + 12)), node + 12);
                cats.push(Catch { adj, typ, disp, handler });
            }
            tries.push(Try { low: self.dword(b), high: self.dword(b + 4), catch_high: self.dword(b + 8), catches: cats });
        }
        if !tries.is_empty() {
            let mut found = false;
            for k in kreg + 1..(kreg + 10).min(ins.len()) {
                let i = &ins[k];
                if i.mnemonic == "mov" && i.op_str.ends_with(", esp") && i.operands[0].typ == OP_MEM {
                    eh.insert(k);
                    found = true;
                    break;
                }
            }
            if !found {
                unsup("EH: try without a saved esp");
            }
        }
        let mut states = vec![];
        for st in 0..nn(maxs) {
            let to = nn(self.dword(nn(um) + 8 * st));
            let a = self.dword(nn(um) + 8 * st + 4);
            let to = if to & 0x80000000 != 0 { to - (1i64 << 32) } else { to };
            let mut s = self.funclet(a, node + 12);
            s.to = to;
            states.push(s);
        }
        self.eh = Some(Eh { node, state: node + 8, states, ins: eh.clone(), tries });
        self.eh_ins = eh;
    }

    /// A catch handler funclet, read up to its end: `push 0; push 0; call _CxxThrowException` (`throw;`) or
    /// `mov eax, L; ret` (resume at L).
    pub fn catch_body(&mut self, a: i64, fbp: i64) -> Handler {
        let f = self.img.insns(a, 512);
        let mut reads: Vec<i64> = vec![];
        for (q, i) in f.iter().enumerate() {
            if i.mnemonic == "ret" || (i.mnemonic == "call" && q >= 2 && f[q - 1].mnemonic == "push" &&
                                       f[q - 1].op_str == f[q - 2].op_str) {
                self.handler_spans.push((a, i.address + i.size));
            }
            for o in &i.operands {
                if o.typ == OP_MEM && o.mem.base != 0 && self.rn(o.mem.base) == "ebp" && o.mem.index == 0 {
                    let off = fbp + o.mem.disp;
                    if !reads.contains(&off) {
                        reads.push(off);
                    }
                }
            }
            if i.mnemonic == "call" && q >= 2 && f[q - 1].mnemonic == "push" && f[q - 2].mnemonic == "push" &&
                f[q - 1].op_str == f[q - 2].op_str && (f[q - 1].op_str == "0" || {
                    let z = format!("{0}, {0}", f[q - 1].op_str);
                    f[q.saturating_sub(4)..q - 2].iter().any(|x| x.mnemonic == "xor" && x.op_str == z)
                }) {
                return Handler { kind: "rethrow", reads, to: None };
            }
            if i.mnemonic == "ret" {
                if q > 0 && f[q - 1].mnemonic == "mov" && f[q - 1].op_str.starts_with("eax, 0x") {
                    return Handler { kind: "resume", reads, to: Some(f[q - 1].operands[1].imm & 0xFFFFFFFF) };
                }
                break;
            }
            if i.mnemonic == "jmp" && i.operands[0].typ == OP_IMM && i.operands[0].imm < a {}
        }
        unsup("EH: catch handler end")
    }

    /// An unwind funclet's object and destructor; frame offsets are entry-relative (fbp = its ebp).
    pub fn funclet(&self, a: Option<i64>, fbp: i64) -> EhState {
        let a = a.unwrap_or(0);
        if a == 0 {
            return EhState { kind: "none", ..Default::default() };
        }
        let f = self.img.insns(a, 32);
        let fr = |op: &Op| -> Option<i64> {
            if op.typ == OP_MEM && self.rn(op.mem.base) == "ebp" && op.mem.index == 0 { Some(fbp + op.mem.disp) } else { None }
        };
        let g = |n: usize| -> &Ins { f.get(n).unwrap_or_else(|| crate::py::raise("IndexError", "list index out of range")) };
        let m0 = g(0);
        if m0.mnemonic == "mov" && m0.op_str.starts_with("ecx, 0x") && g(1).mnemonic == "jmp" {
            return EhState { kind: "glob", addr: Some(m0.operands[1].imm & 0xFFFFFFFF), add: Some(0),
                             dtor: Some(g(1).operands[0].imm), ..Default::default() };
        }
        if (m0.mnemonic == "mov" || m0.mnemonic == "lea") && m0.op_str.starts_with("ecx, ") && fr(&m0.operands[1]).is_some() {
            let (mut add, mut n) = (0, 1);
            if g(1).mnemonic == "add" && g(1).op_str.starts_with("ecx, ") {
                add = g(1).operands[1].imm;
                n = 2;
            }
            if g(n).mnemonic == "jmp" && g(n).operands[0].typ == OP_IMM {
                return EhState { kind: if m0.mnemonic == "mov" { "slot" } else { "local" }, off: fr(&m0.operands[1]),
                                 add: Some(add), dtor: Some(g(n).operands[0].imm), ..Default::default() };
            }
        }
        if m0.mnemonic == "mov" && fr(&m0.operands[1]).is_some() && f.len() > 4 && f[1].mnemonic == "push" &&
            f[2].mnemonic == "mov" && fr(&f[2].operands[1]).is_some() && f[3].mnemonic == "push" && f[4].mnemonic == "call" {
            return EhState { kind: "pdelete", off: fr(&f[2].operands[1]), off2: fr(&m0.operands[1]),
                             dtor: Some(f[4].operands[0].imm), ..Default::default() };
        }
        let mut q = 0;
        while q < f.len() && f[q].mnemonic == "push" && f[q].operands[0].typ == OP_IMM {
            q += 1;
        }
        if q > 0 && q + 2 < f.len() && f[q].mnemonic == "mov" && fr(&f[q].operands[1]).is_some() &&
            f[q + 1].mnemonic == "push" && f[q + 2].mnemonic == "call" {
            return EhState { kind: "delete", off: fr(&f[q].operands[1]), dtor: Some(f[q + 2].operands[0].imm),
                             extra: Some(q as i64), ..Default::default() };
        }
        if m0.mnemonic == "mov" && m0.op_str.starts_with("eax, ") && fr(&m0.operands[1]).is_some() &&
            g(1).mnemonic == "push" && g(1).op_str == "eax" && g(2).mnemonic == "call" {
            return EhState { kind: "delete", off: fr(&m0.operands[1]), dtor: Some(g(2).operands[0].imm), ..Default::default() };
        }
        unsup(format!("EH: funclet shape {} {}", m0.mnemonic, m0.op_str))
    }

    /// The bytes a function at va pops on return, from its first `ret` in a linear sweep (through tail jumps).
    pub fn callee_pop(&mut self, va: i64, limit: usize, depth: i64) -> Option<i64> {
        if let Some(v) = self.callee_pop_cache.get(&va) {
            return *v;
        }
        self.callee_pop_cache.insert(va, None);
        let mut pop = None;
        let ins = self.img.insns(va, limit);
        for (n, i) in ins.iter().enumerate() {
            if i.mnemonic == "ret" {
                pop = Some(if !i.operands.is_empty() { i.operands[0].imm } else { 0 });
                break;
            }
            if i.mnemonic == "int3" {
                break;
            }
            if i.mnemonic == "jmp" && !i.operands.is_empty() && i.operands[0].typ == OP_IMM && depth != 0 &&
                n + 1 < ins.len() && ins[n + 1].mnemonic == "int3" {
                pop = self.callee_pop(i.operands[0].imm & 0xFFFFFFFF, limit, depth - 1);
                break;
            }
        }
        self.callee_pop_cache.insert(va, pop);
        pop
    }

    pub fn is_tailjmp(&self, i: &Ins) -> bool {
        if i.mnemonic != "jmp" || i.operands.is_empty() {
            return false;
        }
        let o = &i.operands[0];
        if o.typ == OP_IMM {
            return !(self.va <= o.imm && o.imm < self.va + self.size);
        }
        !self.switches.contains_key(&i.address) && !(o.typ == OP_MEM && o.mem.index != 0)
    }

    /// Does the call / tail jmp at k pass `this` in ecx?
    pub fn thiscall(&self, k: usize, esp: Option<i64>, top: Option<i64>) -> bool {
        let empty = Defs::new();
        let defs = self.reach_defs.get(&(k, "ecx")).unwrap_or(&empty);
        if defs.is_empty() {
            return false;
        }
        for d in defs {
            if d.is_entry() {
                if !self.this_used || self.od_ret {
                    return false;
                }
                let op = self.ins[k].operands.first();
                if let Some(op) = op {
                    if op.typ == OP_MEM && op.mem.base == 0 && op.mem.index == 0 {
                        return false;
                    }
                }
            } else if d.is_undef() || self.ins[d.k as usize].mnemonic == "call" {
                return false;
            } else if self.ecx_is_data(d.idx(), k, esp, top) {
                return false;
            } else if self.od_ret && matches!(self.ins[d.k as usize].mnemonic.as_str(), "and" | "or" | "xor" | "sub" | "shr" | "shl" | "sar")
                && (d.k as usize) + 2 < k && self.ins[d.k as usize + 1].mnemonic.starts_with('j') {
                return false;
            }
        }
        true
    }

    /// Between ecx's def d and the call k (straight-line code), is ecx's value stored or pushed as data?
    pub fn ecx_is_data(&self, d: Option<usize>, k: usize, esp: Option<i64>, top: Option<i64>) -> bool {
        let Some(d) = d else { return false };
        if d >= k || k - d > 40 {
            return false;
        }
        let mut below: HashMap<usize, i64> = HashMap::new();
        if let (Some(_), Some(_)) = (esp, top) {
            let mut at = 0i64;
            let mut q = k - 1;
            while q > d {
                below.insert(q, at);
                let i = &self.ins[q];
                let mut ch = true;
                if i.mnemonic == "push" {
                    at += 4;
                } else if i.mnemonic == "pop" {
                    at -= 4;
                } else if (i.mnemonic == "add" || i.mnemonic == "sub") && !i.operands.is_empty() &&
                    i.operands[0].typ == OP_REG && self.rn(i.operands[0].reg) == "esp" && i.operands[1].typ == OP_IMM {
                    at += if i.mnemonic == "sub" { i.operands[1].imm } else { -i.operands[1].imm };
                } else {
                    ch = false;
                }
                if ch {
                    below.insert(q, at);
                }
                q -= 1;
            }
        }
        for q in d + 1..k {
            let i = &self.ins[q];
            let m = i.mnemonic.as_str();
            if m.starts_with('j') || m.starts_with("ret") || m.starts_with("call") {
                return false;
            }
            let ops = &i.operands;
            if m == "mov" && ops.len() == 2 && ops[1].typ == OP_REG && self.rn(ops[1].reg) == "ecx" && ops[0].typ == OP_MEM &&
                ops[0].mem.base != 0 {
                let b = self.rn(ops[0].mem.base);
                if b == "esp" {
                    if let Some(bq) = below.get(&q) {
                        if esp.unwrap() + bq + ops[0].mem.disp >= top.unwrap() {
                            continue;
                        }
                    }
                    return true;
                }
                if let Some(bd) = self.reach_defs.get(&(q, full(b))) {
                    if bd.len() == 1 {
                        if let Some(x) = bd.iter().next().unwrap().idx() {
                            if self.esp_alias.contains_key(&x) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    // ---- the CFG
    pub fn blocks(&mut self) -> Vec<Vec<usize>> {
        let ins = self.ins.clone();
        let addrs: Vec<i64> = ins.iter().map(|i| i.address).collect();
        let mut lead: BTreeSet<i64> = [addrs[0]].into_iter().collect();
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic.starts_with('j') || i.mnemonic == "ret" {
                if k + 1 < ins.len() {
                    lead.insert(addrs[k + 1]);
                }
                if let Some(op) = i.operands.first() {
                    if op.typ == OP_IMM && self.va <= op.imm && op.imm < self.va + self.size {
                        lead.insert(op.imm);
                    }
                }
            }
        }
        for sw in self.switches.values() {
            lead.extend(sw.cases.iter().map(|c| c.1));
            lead.insert(sw.default);
        }
        let aset: HashSet<i64> = addrs.iter().copied().collect();
        let starts: Vec<i64> = lead.into_iter().filter(|a| aset.contains(a)).collect();
        let idx: HashMap<i64, usize> = addrs.iter().enumerate().map(|(k, &a)| (a, k)).collect();
        let mut bl = vec![];
        for (n, s) in starts.iter().enumerate() {
            let e = if n + 1 < starts.len() { idx[&starts[n + 1]] } else { ins.len() };
            bl.push((idx[s]..e).collect::<Vec<usize>>());
        }
        let mut succ: IndexMap<usize, Vec<usize>> = IndexMap::new();
        let bstart: HashMap<i64, usize> = bl.iter().enumerate().map(|(n, b): (usize, &Vec<usize>)| (ins[b[0]].address, n)).collect();
        for (n, b) in bl.iter().enumerate() {
            let last = &ins[*b.last().unwrap()];
            let m = last.mnemonic.as_str();
            let tgt = last.operands.first().filter(|o| o.typ == OP_IMM).map(|o| o.imm);
            if m == "ret" {
                continue;
            }
            if let Some(sw) = self.switches.get(&last.address) {
                let ts: BTreeSet<i64> = sw.cases.iter().map(|c| c.1).chain([sw.default]).collect();
                for t in ts {
                    if let Some(&s) = bstart.get(&t) {
                        succ.entry(n).or_default().push(s);
                    }
                }
                continue;
            }
            if m.starts_with('j') {
                if let Some(&s) = tgt.and_then(|t| bstart.get(&t)) {
                    succ.entry(n).or_default().push(s);
                }
                if m == "jmp" {
                    continue;
                }
            }
            if n + 1 < bl.len() {
                succ.entry(n).or_default().push(n + 1);
            }
        }
        self.bl = bl.clone();
        self.succ = succ;
        self.bstart = bstart;
        bl
    }

    // ---- reaching definitions -> webs (union-find over definition sites)
    pub fn find(&self, x: Def) -> Def {
        let mut p = self.parent.borrow_mut();
        let mut x = x;
        loop {
            let px = *p.entry(x).or_insert(x);
            if px == x {
                return x;
            }
            let ppx = *p.entry(px).or_insert(px);
            p.insert(x, ppx);
            x = ppx;
        }
    }

    fn union(&self, a: Def, b: Def) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent.borrow_mut().insert(rb, ra);
        }
    }

    pub fn webs(&mut self) {
        self.parent = RefCell::new(IndexMap::new());
        let ins = self.ins.clone();
        let acc: Vec<(BTreeSet<Reg>, BTreeSet<Reg>)> = ins.iter().map(|i| self.regs(i)).collect();
        let n = self.bl.len();
        let mut gen: Vec<BTreeMap<Reg, Defs>> = vec![];
        for b in &self.bl {
            let mut g = BTreeMap::new();
            for &k in b {
                for &r in &acc[k].1 {
                    g.insert(r, [Def::at(k, r)].into_iter().collect::<Defs>());
                }
            }
            gen.push(g);
        }
        let mut inm: Vec<BTreeMap<Reg, Defs>> = vec![BTreeMap::new(); n];
        inm[0] = GPR.iter().chain(XMM.iter()).filter(|r| **r != "esp").map(|&r| (r, [Def::entry(r)].into_iter().collect()))
            .collect();
        let mut outm: Vec<Option<BTreeMap<Reg, Defs>>> = vec![None; n];
        let mut preds: HashMap<usize, Vec<usize>> = HashMap::new();
        for (a, ss) in &self.succ {
            for &s in ss {
                preds.entry(s).or_default().push(*a);
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for bn in 0..n {
                let mut inn: BTreeMap<Reg, Defs> = if bn == 0 { inm[0].clone() } else { BTreeMap::new() };
                if bn != 0 {
                    for p in preds.get(&bn).map(|v| v.as_slice()).unwrap_or(&[]) {
                        if let Some(o) = &outm[*p] {
                            for (r, ds) in o {
                                inn.entry(r).or_default().extend(ds.iter().copied());
                            }
                        }
                    }
                }
                let mut out = inn.clone();
                for (r, ds) in &gen[bn] {
                    out.insert(r, ds.clone());
                }
                if inn != inm[bn] || Some(&out) != outm[bn].as_ref() {
                    inm[bn] = inn;
                    outm[bn] = Some(out);
                    changed = true;
                }
            }
        }
        self.reach = IndexMap::new();
        self.reach_defs = IndexMap::new();
        for (bn, b) in self.bl.clone().iter().enumerate() {
            let mut cur = inm[bn].clone();
            for &k in b {
                let (rd, wr) = &acc[k];
                for &r in rd {
                    let ds: Defs = match cur.get(r) {
                        Some(x) if !x.is_empty() => x.clone(),
                        _ => [Def::undef(r)].into_iter().collect(),
                    };
                    self.reach_defs.insert((k, r), ds.clone());
                    let ds: Vec<Def> = ds.into_iter().collect();
                    self.find(ds[0]);
                    let explicit = ds.iter().all(|d| d.idx().map_or(false, |x| matches!(ins[x].mnemonic.as_str(),
                                                                                        "lea" | "xor" | "mov" | "add" | "sub")));
                    if !(r == "ecx" && ds.len() > 1 && !explicit && (ins[k].mnemonic == "call" || self.is_tailjmp(&ins[k]))) {
                        for d in &ds[1..] {
                            self.union(ds[0], *d);
                        }
                    }
                    self.reach.insert((k, r), ds[0]);
                }
                for &r in wr {
                    cur.insert(r, [Def::at(k, r)].into_iter().collect());
                    self.find(Def::at(k, r));
                }
            }
        }
        self.acc = acc;
        let mut names: HashMap<Def, String> = HashMap::new();
        self.entry_webs = BTreeSet::new();
        let keys: Vec<Def> = self.parent.borrow().keys().copied().collect();
        for key in keys {
            let root = self.find(key);
            if !names.contains_key(&root) {
                let ent: Vec<Def> = keys_of(&self.parent).into_iter().filter(|x| self.find(*x) == root && x.is_entry()).collect();
                let name;
                if !ent.is_empty() && ent[0].r == "ecx" {
                    name = "_this".to_string();
                } else if !ent.is_empty() && ent[0].r == "edx" {
                    name = "_aedx".to_string();
                } else {
                    name = format!("t{}", 1000 + names.len());
                    if ent.iter().any(|e| matches!(e.r, "eax" | "ebx" | "esi" | "edi" | "ebp")) {
                        self.entry_webs.insert(name.clone());
                    }
                }
                names.insert(root, name);
            }
        }
        self.names = names;
    }

    pub fn var_read(&self, k: usize, r: Reg) -> String {
        let d = self.reach.get(&(k, r)).copied().unwrap_or(Def::undef(r));
        let root = self.find(d);
        self.names.get(&root).cloned().unwrap_or_else(|| format!("_u_{}", r))
    }

    pub fn var_written(&self, k: usize, r: Reg) -> String {
        let root = self.find(Def::at(k, r));
        self.names.get(&root).cloned().unwrap_or_else(|| format!("_w_{}", r))
    }
}

fn keys_of(p: &RefCell<IndexMap<Def, Def>>) -> Vec<Def> {
    p.borrow().keys().copied().collect()
}
