//! tools/w8_emit.py: lift a function's retail x86 machine code to compilable (transcription-grade) C++, instruction
//! by instruction with a symbolic expression per register (route 1 of the residual pipeline). The image is
//! lift2il's port of w8_emit.Image.
//!
//!   c2scope w8_emit VA [VA..] [--out DIR] [--list FILE] [--limit N] [--residual FILE] [--max-calls N] [--min-calls N]
//!
//! restore_state walks a set of register names: CPython's order under PYTHONHASHSEED=0 (crate::pyset); Python's own
//! order is per process (hash randomization), so spill_loads' temp numbers can differ from a run with another seed.

use crate::re;
use crate::unit::int16;
use indexmap::IndexMap;
use lift2il::image::{Image, Ins, Op, OP_IMM, OP_MEM, OP_REG, REG_FS};
use lift2il::py::{int0, raise};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub fn g(va: i64) -> String {
    format!("g_{:08x}", va)
}
pub fn fun(va: i64) -> String {
    format!("FUN_{:08x}", va)
}

fn regs8(n: &str) -> Option<&'static str> {
    Some(match n {
        "al" | "ah" => "eax",
        "bl" | "bh" => "ebx",
        "cl" | "ch" => "ecx",
        "dl" | "dh" => "edx",
        _ => return None,
    })
}
fn regs16(n: &str) -> Option<&'static str> {
    Some(match n {
        "ax" => "eax",
        "bx" => "ebx",
        "cx" => "ecx",
        "dx" => "edx",
        "si" => "esi",
        "di" => "edi",
        _ => return None,
    })
}
fn ct(size: u8) -> &'static str {
    match size {
        1 => "unsigned char",
        2 => "unsigned short",
        _ => "unsigned int",
    }
}
fn cc_op(cc: &str) -> Option<&'static str> {
    Some(match cc {
        "e" => "==",
        "ne" => "!=",
        "l" | "b" => "<",
        "g" | "a" => ">",
        "le" | "be" => "<=",
        "ge" | "ae" => ">=",
        _ => return None,
    })
}
const UNSIGNED: [&str; 4] = ["b", "a", "be", "ae"];
const SSE_SET: [&str; 49] = ["movaps", "movups", "movdqa", "movdqu", "xorps", "xorpd", "andps", "andpd", "andnps",
    "andnpd", "orps", "orpd", "addss", "subss", "mulss", "divss", "addsd", "subsd", "mulsd",
    "divsd", "minss", "maxss", "minsd", "maxsd", "sqrtss", "sqrtsd", "addps", "subps", "mulps",
    "divps", "addpd", "subpd", "mulpd", "divpd", "comiss", "ucomiss", "comisd", "ucomisd",
    "movd", "movq", "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si",
    "cvtss2sd", "cvtsd2ss", "shufps"];
fn arith_op(m: &str) -> Option<&'static str> {
    Some(match m {
        "sal" | "shl" => "<<",
        "shr" | "sar" => ">>",
        "imul" => "*",
        "and" => "&",
        "or" => "|",
        "xor" => "^",
        "add" => "+",
        "sub" => "-",
        _ => return None,
    })
}
const X87_READS_ST0: [&str; 29] = ["fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr", "fstp", "fst", "fcom", "fcomp",
    "fucom", "fucomp", "fucomi", "fucomip", "fcomi", "fcomip", "fchs", "fabs", "fistp",
    "fist", "fxch", "faddp", "fmulp", "fsubp", "fsubrp", "fdivp", "fdivrp", "ftst", "fsqrt"];
const EXPR_CAP: usize = 4000;

/// The spore paths (w8_emit.IMAGE, SPORE): C2SCOPE_W8_IMAGE / C2SCOPE_W8_SPORE override them (test seam only).
pub fn image_path() -> String {
    std::env::var("C2SCOPE_W8_IMAGE").unwrap_or_else(|_| {
        c2core::repo_root().unwrap_or_default().join("work").join("SporeApp.analysis.bin").to_string_lossy().into_owned()
    })
}
pub fn spore_dir() -> String {
    std::env::var("C2SCOPE_W8_SPORE").unwrap_or_else(|_| {
        c2core::repo_root().unwrap_or_default().join("..").join("spore-decomp").to_string_lossy().into_owned()
    })
}
pub fn fingerprints() -> String {
    std::path::Path::new(&spore_dir()).join("tools").join("ci").join("fingerprints.jsonl").to_string_lossy().into_owned()
}

/// Python open(p) for reading: FileNotFoundError on a missing file.
pub fn open_lines(p: &str) -> Vec<String> {
    match crate::read_text(p) {
        Ok(t) => t.lines().map(String::from).collect(),
        Err(_) => crate::no_file(p),
    }
}

/// load_masks(): per function, the fingerprints' masked byte offsets.
pub fn load_masks() -> HashMap<i64, HashSet<i64>> {
    let mut out = HashMap::new();
    for line in open_lines(&fingerprints()) {
        let j = crate::json_loads(&line);
        let va = int16(&crate::unit::jstr(crate::unit::jget(&j, "va")));
        out.insert(va, crate::unit::unpack(crate::unit::jget(&j, "mask")));
    }
    out
}

#[derive(Clone, Debug)]
enum Kind {
    Slot(i64),
    Global(i64),
    Ptr(String, Option<String>, i32, i64),
}

type State = (IndexMap<String, String>, Vec<String>, Vec<String>);

#[derive(Default)]
pub struct ThisCallee {
    pub arities: BTreeSet<usize>,
    pub ret: bool,
    pub float: bool,
}

pub struct Fn<'a> {
    pub img: &'a Image,
    pub va: i64,
    pub size: i64,
    pub ins: Vec<Ins>,
    pub slots: BTreeMap<i64, String>,
    pub args: BTreeMap<i64, String>,
    pub slot_ty: HashMap<i64, String>,
    reg: IndexMap<String, String>,
    stack: Vec<String>,
    pub out: Vec<(i64, String)>,
    targets: HashSet<i64>,
    cmp: Option<(String, String, &'static str)>,
    cf: Option<String>,
    pub globals: BTreeSet<i64>,
    pub callees: BTreeSet<i64>,
    pub frame_ptr: bool,
    pub ret_pop: i64,
    pub skipped: IndexMap<String, i64>,
    fpu: Vec<String>,
    fpu_ty: Vec<String>,
    pub xmm: BTreeSet<String>,
    pub temps: Vec<(String, String)>,
    pub thisreg: Option<&'static str>,
    pub fastreg: Option<&'static str>,
    ptype: HashMap<i64, &'static str>,
    pub tail: bool,
    pub ret_void: bool,
    ret_entries: HashMap<i64, &'static str>,
    ret_temp: Option<String>,
    ret_tyx: Option<String>,
    ret_ty_: Option<String>,
    slot_signed: HashMap<i64, bool>,
    pub any_value_ret: bool,
    pub needs_math: bool,
    pub needs_intrin: bool,
    cur_va: i64,
    cur_size: i64,
    cur_k: Option<usize>,
    cur_ins: usize,
    cur_addr: Option<i64>,
    delta: HashMap<usize, i64>,
    mask: HashSet<i64>,
    pub calleesig: HashMap<i64, (BTreeSet<usize>, bool)>,
    pub thiscallees: BTreeMap<i64, ThisCallee>,
    pub float_callees: BTreeSet<i64>,
    epi: Option<HashSet<i64>>,
    pending: HashMap<i64, Vec<State>>,
    dropped: HashSet<i64>,
    zero_reg: Option<String>,
}

fn partition<'s>(s: &'s str, sep: &str) -> (&'s str, bool, &'s str) {
    match s.split_once(sep) {
        Some((a, b)) => (a, true, b),
        None => (s, false, ""),
    }
}

fn fsref_sub(s: &str) -> String {
    re!(r"__FS\((\d+)\)").replace_all(s, "__readfsdword($1)").into_owned()
}

impl<'a> Fn<'a> {
    pub fn new(img: &'a Image, va: i64, size: i64, mask: HashSet<i64>) -> Fn<'a> {
        Fn {
            img, va, size, ins: img.insns(va, size.max(0) as usize), slots: BTreeMap::new(), args: BTreeMap::new(),
            slot_ty: HashMap::new(), reg: IndexMap::new(), stack: vec![], out: vec![], targets: HashSet::new(), cmp: None,
            cf: None, globals: BTreeSet::new(), callees: BTreeSet::new(), frame_ptr: false, ret_pop: 0,
            skipped: IndexMap::new(), fpu: vec![], fpu_ty: vec![], xmm: BTreeSet::new(), temps: vec![], thisreg: None,
            fastreg: None, ptype: HashMap::new(), tail: false, ret_void: false, ret_entries: HashMap::new(),
            ret_temp: None, ret_tyx: None, ret_ty_: None, slot_signed: HashMap::new(), any_value_ret: false,
            needs_math: false, needs_intrin: false, cur_va: 0, cur_size: 0, cur_k: Some(0), cur_ins: 0, cur_addr: None,
            delta: HashMap::new(), mask, calleesig: HashMap::new(), thiscallees: BTreeMap::new(),
            float_callees: BTreeSet::new(), epi: None, pending: HashMap::new(), dropped: HashSet::new(), zero_reg: None,
        }
    }

    fn rn(&self, id: u32) -> String {
        self.img.reg_name(id).to_string()
    }
    fn skip(&mut self, m: &str) {
        *self.skipped.entry(m.to_string()).or_insert(0) += 1;
    }

    // ---- operands
    fn esp_disp(&self, disp: i64, k: Option<usize>) -> i64 {
        let k = if k.is_none() { self.cur_k } else { k };
        let rel = disp - k.and_then(|k| self.delta.get(&k).copied()).unwrap_or(0);
        if rel >= 4 { rel } else { rel - 4 }
    }

    fn memkind(&mut self, op: &Op) -> Kind {
        let m = &op.mem;
        let rbase = if m.base != 0 { Some(self.rn(m.base)) } else { None };
        if rbase.as_deref() == Some("esp") && m.index == 0 {
            return Kind::Slot(self.esp_disp(m.disp, None));
        }
        if rbase.as_deref() == Some("ebp") && m.index == 0 && self.frame_ptr {
            return Kind::Slot(m.disp);
        }
        if m.base == 0 && m.index == 0 {
            return Kind::Global(m.disp);
        }
        let base = match &rbase { Some(b) => self.regval(b), None => "0".to_string() };
        let index = if m.index != 0 { let n = self.rn(m.index); Some(self.regval(&n)) } else { None };
        Kind::Ptr(base, index, m.scale, m.disp)
    }

    fn disp_name(&mut self, op: &Op) -> Option<String> {
        let v = op.mem.disp & 0xFFFF_FFFF;
        if !(0x0040_1000..0x0200_0000).contains(&v) {
            return None;
        }
        let b = &self.ins[self.cur_ins].bytes;
        let d = (v as u32).to_le_bytes();
        for pos in [b.len() as i64 - 4, b.len() as i64 - 8] {
            if pos >= 0 && b.get(pos as usize..pos as usize + 4) == Some(&d[..]) && self.mask.contains(&(self.cur_va - self.va + pos)) {
                self.globals.insert(v);
                return Some(format!("((unsigned int){})", g(v)));
            }
        }
        None
    }

    fn slot(&mut self, disp: i64, ty: &str) -> String {
        let name = if disp >= 0 {
            self.args.entry(disp).or_insert_with(|| format!("a_{}", disp)).clone()
        } else {
            self.slots.entry(disp).or_insert_with(|| format!("l_{}", -disp)).clone()
        };
        let t = self.ptype.get(&disp).map(|s| s.to_string()).or_else(|| self.slot_ty.get(&disp).filter(|s| !s.is_empty()).cloned())
            .unwrap_or_else(|| ty.to_string());
        self.slot_ty.insert(disp, t);
        if self.slot_signed.get(&disp).copied().unwrap_or(false) {
            let t = self.slot_ty[&disp].clone();
            if t == "unsigned char" {
                self.slot_ty.insert(disp, "char".into());
            } else if t == "unsigned short" {
                self.slot_ty.insert(disp, "short".into());
            }
        }
        name
    }

    fn lval(&mut self, op: &Op, ty: Option<&str>) -> String {
        if op.mem.segment == REG_FS {
            self.needs_intrin = true;
            return format!("__FS({})", op.mem.disp & 0xFFFF_FFFF);
        }
        let kind = self.memkind(op);
        let ty = ty.filter(|t| !t.is_empty()).unwrap_or_else(|| ct(op.size)).to_string();
        match kind {
            Kind::Slot(d) => {
                let name = self.slot(d, &ty);
                let st = self.slot_ty.get(&d).map(|s| s.as_str());
                if (ty == "float" || ty == "double") && !matches!(st, Some("float") | Some("double")) {
                    return format!("*({}*)(&{})", ty, name);
                }
                name
            }
            Kind::Global(d) => {
                let va = d & 0xFFFF_FFFF;
                if !(0x0040_1000..0x0200_0000).contains(&va) {
                    return format!("*({}*){}", ty, va);
                }
                self.globals.insert(va);
                format!("*({}*){}", ty, g(va))
            }
            Kind::Ptr(base, index, scale, disp) => {
                let mut e = base.clone();
                if let Some(ix) = index {
                    e = if scale > 1 { format!("{} + {} * {}", base, ix, scale) } else { format!("{} + {}", base, ix) };
                }
                if disp != 0 {
                    match self.disp_name(op) {
                        Some(dn) => e = format!("{} + {}", e, dn),
                        None => e = if disp > 0 { format!("{} + {}", e, disp) } else { format!("{} - {}", e, -disp) },
                    }
                }
                format!("*({}*)({})", ty, e)
            }
        }
    }

    fn rv(&mut self, op: &Op, ty: Option<&str>) -> String {
        match op.typ {
            OP_REG => {
                let n = self.rn(op.reg);
                if let Some(b) = regs8(&n) {
                    return format!("((unsigned char)({}))", self.regval(b));
                }
                if let Some(b) = regs16(&n) {
                    return format!("((unsigned short)({}))", self.regval(b));
                }
                if n.starts_with("xmm") {
                    self.xmm.insert(n.clone());
                    return self.reg.get(&n).cloned().unwrap_or(n);
                }
                self.regval(&n)
            }
            OP_IMM => {
                let v = op.imm & 0xFFFF_FFFF;
                let off = self.cur_va - self.va + self.cur_size - 4;
                if op.size == 4 && (self.mask.contains(&off) || self.img.reloc_at(self.cur_va + self.cur_size - 4)) {
                    self.globals.insert(v);
                    return format!("((unsigned int){})", g(v));
                }
                (if v & 0x8000_0000 != 0 { v - (1i64 << 32) } else { v }).to_string()
            }
            OP_MEM => {
                let lv = self.lval(op, ty);
                let d = self.disp_of(op);
                if matches!(op.size, 4 | 2 | 1) && d.and_then(|d| self.slot_ty.get(&d)).is_some_and(|t| t == "float" || t == "double") {
                    let w = match op.size { 4 => "int", 2 => "short", _ => "char" };
                    return format!("(*(unsigned {}*)&({}))", w, lv);
                }
                lv
            }
            _ => "0".to_string(),
        }
    }

    fn setreg(&mut self, name: &str, expr: String) {
        let base = regs8(name).unwrap_or(name);
        let k = regs16(base).unwrap_or(base).to_string();
        self.reg.insert(k, expr);
    }

    fn newtemp(&mut self, ty: &str) -> String {
        let name = format!("t_{}", self.temps.len());
        self.temps.push((name.clone(), ty.to_string()));
        name
    }

    fn regval(&mut self, name: &str) -> String {
        let x = regs8(name).unwrap_or(name);
        let base = regs16(x).unwrap_or(name).to_string();
        if self.reg.get(&base).is_some_and(|e| e.len() > EXPR_CAP) {
            let t = self.newtemp("int");
            let e = self.reg[&base].clone();
            self.emit(self.cur_va, format!("{} = {};", t, e));
            self.reg.insert(base.clone(), t);
        }
        if !self.reg.contains_key(&base) {
            let v = if (base == "ecx" || base == "edx") && Some(base.as_str()) == self.thisreg {
                "((unsigned int)self)".to_string()
            } else if base == "edx" && Some(base.as_str()) == self.fastreg {
                "a_edx".to_string()
            } else {
                self.newtemp("int")
            };
            self.reg.insert(base.clone(), v);
        }
        self.reg[&base].clone()
    }

    fn emit(&mut self, addr: i64, text: String) {
        let mut text = text;
        let (lhs, eq, _) = partition(&text, " = ");
        let lhs = lhs.to_string();
        if eq && re!(r"^\(?\*\(").is_match(&lhs) {
            text = self.spill_loads(addr, text);
        }
        if eq {
            if let Some(m) = re!(r"^__FS\((\d+)\)$").captures(lhs.trim()) {
                let rhs = partition(&text, " = ").2.trim_end().trim_end_matches(';').to_string();
                text = format!("__writefsdword({}, (unsigned long)({}));", &m[1], fsref_sub(&rhs));
            }
        }
        self.out.push((addr, fsref_sub(&text)));
    }

    fn spill_loads(&mut self, addr: i64, text: String) -> String {
        let mut text = text;
        let items: Vec<(String, String)> = self.reg.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for (r, e) in items {
            if !e.contains("*(") || r == "esp" || r == "ebp" {
                continue;
            }
            let t = self.newtemp("unsigned int");
            self.out.push((addr, format!("{} = {};", t, e)));
            self.reg.insert(r, t.clone());
            let (lhs, eq, rhs) = partition(&text, " = ");
            if rhs.contains(e.as_str()) {
                text = format!("{}{}{}", lhs, if eq { " = " } else { "" }, rhs.replace(e.as_str(), &t));
            }
        }
        text
    }

    fn lab(&mut self, va: i64) -> String {
        self.targets.insert(va);
        format!("L_{:08x}", va)
    }

    // ---- driver
    pub fn run(&mut self) {
        let drop = self.prologue();
        self.entry_regs();
        self.prepass();
        self.find_ret_entries();
        self.pending = HashMap::new();
        self.dropped = drop.iter().map(|&j| self.ins[j].address).collect();
        let prog = std::env::var("W8_PROG").map(|v| !v.is_empty()).unwrap_or(false);
        for k in 0..self.ins.len() {
            if drop.contains(&k) {
                continue;
            }
            self.restore_state(k);
            self.cur_addr = Some(self.ins[k].address);
            if prog {
                let i = &self.ins[k];
                println!("k={} {:08x} {:<8} {}", k, i.address, i.mnemonic, i.op_str);
            }
            self.one(k);
        }
    }

    fn epilogue_start(&mut self) -> Option<i64> {
        if self.epi.is_none() {
            self.is_epilogue(self.va);
        }
        if !self.ins.iter().any(|i| i.mnemonic == "ret") {
            return None;
        }
        let cands: Vec<i64> = self.ins.iter().filter(|i| i.mnemonic == "mov" && i.op_str == "esp, ebp").map(|i| i.address).collect();
        cands.into_iter().find(|&a| self.is_epilogue(a))
    }

    fn find_ret_entries(&mut self) {
        let Some(epi_start) = self.epilogue_start() else { return };
        let epi = self.epi.clone().unwrap_or_default();
        for ins in &self.ins {
            if ins.mnemonic == "jmp" && !ins.operands.is_empty() && ins.operands[0].typ == OP_IMM
                && ins.operands[0].imm == epi_start && !epi.contains(&ins.address) {
                self.ret_entries.insert(ins.address, "jmp");
            }
        }
        let mut prev: Option<&Ins> = None;
        for ins in &self.ins {
            if ins.address >= epi_start {
                break;
            }
            prev = Some(ins);
        }
        if let Some(p) = prev {
            if !self.ret_entries.contains_key(&p.address) && p.mnemonic != "jmp" && p.mnemonic != "ret" && !epi.contains(&p.address) {
                self.ret_entries.insert(p.address, "fall");
            }
        }
    }

    fn entry_regs(&mut self) {
        const WRITEONLY: [&str; 18] = ["mov", "movzx", "movsx", "movsxd", "lea", "pop", "sete", "setne", "setl", "setg",
            "setle", "setge", "setb", "seta", "setbe", "setae", "movss", "movsd"];
        let writeonly = |m: &str| WRITEONLY.contains(&m) || m == "movaps";
        let (mut written, mut seen): (HashSet<String>, HashSet<String>) = (HashSet::new(), HashSet::new());
        let (mut pro_end, mut saw_frame) = (0usize, false);
        for ins in &self.ins {
            let m = ins.mnemonic.as_str();
            if m == "push" || m == "nop" {
                if m == "push" && ins.op_str == "ebp" {
                    saw_frame = true;
                }
                pro_end += 1;
            } else if (m == "mov" && ins.op_str.starts_with("ebp, esp")) || (m == "sub" && ins.op_str.starts_with("esp,")) {
                pro_end += 1;
            } else {
                break;
            }
        }
        for idx in 0..self.ins.len() {
            let ins = &self.ins[idx];
            let (ops, m) = (&ins.operands, ins.mnemonic.as_str());
            let prologue_push = saw_frame && idx < pro_end && m == "push";
            if ops.is_empty() {
                continue;
            }
            let dst_reg = if ops[0].typ == OP_REG { Some(self.rn(ops[0].reg)) } else { None };
            let dest_only = dst_reg.is_some() && writeonly(m);
            let mut reads = vec![];
            let same_xor = m == "xor" && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg;
            for (k, op) in ops.iter().enumerate() {
                if op.typ == OP_REG {
                    let n = self.rn(op.reg);
                    if k == 0 && dest_only {
                        continue;
                    }
                    if same_xor && op.reg == ops[0].reg {
                        continue;
                    }
                    if prologue_push && (n == "ecx" || n == "edx") {
                        continue;
                    }
                    reads.push(n);
                } else if op.typ == OP_MEM {
                    for r in [op.mem.base, op.mem.index] {
                        if r != 0 {
                            reads.push(self.rn(r));
                        }
                    }
                }
            }
            for n in reads {
                if (n != "ecx" && n != "edx") || written.contains(&n) || seen.contains(&n) {
                    continue;
                }
                if n == "ecx" && self.thisreg.is_none() {
                    self.thisreg = Some("ecx");
                } else if n == "edx" && self.fastreg.is_none() {
                    self.fastreg = Some("edx");
                } else {
                    continue;
                }
                seen.insert(n);
            }
            if let Some(d) = dst_reg {
                if !d.is_empty() {
                    written.insert(d);
                }
            }
        }
    }

    fn prologue(&mut self) -> HashSet<usize> {
        let mut drop = HashSet::new();
        let mut pops: HashMap<String, i64> = HashMap::new();
        for ins in &self.ins {
            if ins.mnemonic == "pop" && ["ebp", "ebx", "esi", "edi"].contains(&ins.op_str.as_str()) {
                *pops.entry(ins.op_str.clone()).or_insert(0) += 1;
            }
        }
        for k in 0..self.ins.len() {
            let (m, o) = (self.ins[k].mnemonic.as_str(), self.ins[k].op_str.as_str());
            if m == "push" && pops.get(o).copied().unwrap_or(0) > 0 {
                *pops.get_mut(o).unwrap() -= 1;
                drop.insert(k);
            } else if m == "leave" || (m == "mov" && (o == "ebp, esp" || o == "esp, ebp")) {
                drop.insert(k);
            } else if m == "pop" && ["ebp", "ebx", "esi", "edi"].contains(&o) {
                drop.insert(k);
            } else if m == "sub" && o.starts_with("esp, ") && k < 6 {
                drop.insert(k);
            } else if m == "add" && o.starts_with("esp, ") {
                drop.insert(k);
            }
            if m == "mov" && o == "ebp, esp" {
                self.frame_ptr = true;
            }
            if m == "ret" && !o.is_empty() {
                self.ret_pop = int0(o).unwrap_or_else(|| raise("ValueError", format!("invalid literal for int() with base 0: {}", crate::py_repr(o))));
            }
        }
        let (mut delta, mut cur) = (HashMap::new(), 0i64);
        for (k, ins) in self.ins.iter().enumerate() {
            delta.insert(k, cur);
            let (m, o) = (ins.mnemonic.as_str(), ins.op_str.as_str());
            if m == "push" {
                cur += 4;
            } else if m == "pop" {
                cur -= 4;
            } else if (m == "sub" || m == "add") && o.starts_with("esp, ") {
                if let Some(n) = o.split(',').nth(1).and_then(int0) {
                    cur += if m == "sub" { n } else { -n };
                }
            }
        }
        self.delta = delta;
        drop
    }

    fn disp_of(&self, op: &Op) -> Option<i64> {
        if op.typ != OP_MEM || op.mem.index != 0 {
            return None;
        }
        let b = if op.mem.base != 0 { self.rn(op.mem.base) } else { String::new() };
        if b == "ebp" {
            return Some(op.mem.disp);
        }
        if b == "esp" {
            return Some(self.esp_disp(op.mem.disp, None));
        }
        None
    }

    fn prepass(&mut self) {
        let base_slots = self.base_slots();
        for ins in &self.ins {
            if ins.mnemonic == "movsx" && ins.operands.len() == 2 && ins.operands[1].typ == OP_MEM {
                if let Some(d) = self.disp_of(&ins.operands[1]) {
                    self.slot_signed.insert(d, true);
                }
            }
        }
        let (mut fref, mut other): (IndexMap<i64, i64>, HashMap<i64, i64>) = (IndexMap::new(), HashMap::new());
        for ins in &self.ins {
            let f = ins.mnemonic == "movss" || ins.mnemonic == "movsd";
            for op in &ins.operands {
                let d = if op.typ == OP_MEM { self.disp_of(op) } else { None };
                let Some(d) = d else { continue };
                if f {
                    *fref.entry(d).or_insert(0) += 1;
                } else {
                    *other.entry(d).or_insert(0) += 1;
                }
            }
        }
        if let Some(tr) = self.thisreg {
            for ins in &self.ins {
                if ins.mnemonic == "mov" && ins.operands.len() == 2 {
                    let (d, sc) = (&ins.operands[0], &ins.operands[1]);
                    if d.typ == OP_MEM && sc.typ == OP_REG && self.rn(sc.reg) == tr {
                        if let Some(dd) = self.disp_of(d) {
                            *other.entry(dd).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        for (&d, _) in &fref {
            if other.get(&d).copied().unwrap_or(0) == 0 && !base_slots.contains(&d) {
                self.ptype.insert(d, "float");
            }
        }
    }

    fn base_slots(&self) -> HashSet<i64> {
        let mut origin: HashMap<String, Option<i64>> = HashMap::new();
        let mut out = HashSet::new();
        for ins in &self.ins {
            let (m, ops) = (ins.mnemonic.as_str(), &ins.operands);
            if ops.is_empty() {
                continue;
            }
            let d = &ops[0];
            let dn = if d.typ == OP_REG { Some(self.rn(d.reg)) } else { None };
            for op in ops {
                if op.typ != OP_MEM {
                    continue;
                }
                for r in [op.mem.base, op.mem.index] {
                    if r != 0 {
                        if let Some(Some(o)) = origin.get(&self.rn(r)) {
                            out.insert(*o);
                        }
                    }
                }
            }
            let Some(dn) = dn else { continue };
            if m == "lea" {
                let o = if ops[1].typ == OP_MEM { self.disp_of(&ops[1]) } else { None };
                origin.insert(dn, o);
            } else if ["mov", "movzx", "movsx", "movsxd"].contains(&m) && ops.len() > 1 {
                let src = &ops[1];
                let v = if src.typ == OP_MEM {
                    self.disp_of(src)
                } else if src.typ == OP_REG {
                    origin.get(&self.rn(src.reg)).copied().flatten()
                } else {
                    None
                };
                origin.insert(dn, v);
            } else if ["add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul"].contains(&m) {
            } else {
                origin.insert(dn, None);
            }
        }
        out
    }

    fn one(&mut self, k: usize) {
        let ins = self.ins[k].clone();
        let (m, ops, a) = (ins.mnemonic.as_str(), &ins.operands, ins.address);
        self.cur_va = ins.address;
        self.cur_size = ins.size;
        self.cur_k = Some(k);
        self.cur_ins = k;
        if let Some(&re_) = self.ret_entries.get(&a) {
            if !self.fpu.is_empty() && re_ == "jmp" {
                self.ret_ty_ = Some(self.fpu_ty.last().cloned().unwrap_or_else(|| "float".into()));
                let e = self.fpu.last().unwrap().clone();
                self.emit(a, format!("return {};", e));
                self.any_value_ret = true;
                if let Some(t) = self.fpu_ty.last() {
                    self.ret_tyx = Some(t.clone());
                }
                return;
            }
            if self.ret_temp.is_none() {
                let ty = self.fpu_ty.last().cloned().unwrap_or_else(|| "unsigned int".into());
                self.ret_temp = Some(self.newtemp(&ty));
                self.ret_tyx = if ty == "float" || ty == "double" { Some(ty) } else { None };
            }
            let rt = self.ret_temp.clone().unwrap();
            if !self.fpu.is_empty() {
                let e = self.fpu.last().unwrap().clone();
                self.emit(a, format!("{} = {};", rt, e));
                self.fpu.pop();
                self.fpu_ty.pop();
            } else {
                let e = self.regval("eax");
                self.emit(a, format!("{} = {};", rt, e));
            }
            self.emit(a, format!("return {};", rt));
            self.any_value_ret = true;
            if re_ == "jmp" {
                return;
            }
        }
        if ["nop", "int3", "leave", "pop", "pusha", "popa", "cdq"].contains(&m) || m.starts_with("npad") {
            if m == "cdq" {
                let e = self.regval("eax");
                self.setreg("edx", format!("((int)({}) < 0 ? -1 : 0)", e));
            }
            return;
        }
        if m == "ret" {
            self.ret_stmt();
        } else if ["mov", "movzx", "movsx", "movsxd"].contains(&m) {
            self.do_mov(&ins);
        } else if m == "movss" || m == "movsd" {
            self.do_movf(&ins);
        } else if m == "lea" {
            self.do_lea(&ins);
        } else if arith_op(m).is_some() || ["neg", "not", "inc", "dec", "rol", "ror"].contains(&m) {
            self.do_arith(&ins);
        } else if m == "cmp" || m == "test" {
            self.do_cmp(&ins);
        } else if m.starts_with('j') && m != "jmp" {
            self.do_jcc(&ins);
        } else if m == "jmp" {
            if ops[0].typ == OP_IMM && self.va <= ops[0].imm && ops[0].imm < self.va + self.size {
                let t = ops[0].imm;
                if self.is_epilogue(t) {
                    if self.reg.contains_key("eax") {
                        let e = self.ret_expr();
                        self.emit(a, format!("return {};", e.map(|s| s.to_string()).unwrap_or_else(|| "None".into())));
                    } else {
                        if self.ret_temp.is_none() {
                            self.ret_temp = Some(self.newtemp("unsigned int"));
                        }
                        let rt = self.ret_temp.clone().unwrap();
                        let e = self.regval("eax");
                        self.emit(a, format!("{} = {};", rt, e));
                        let l = self.lab(t);
                        self.emit(a, format!("goto {};", l));
                    }
                } else {
                    let l = self.lab(t);
                    self.emit(a, format!("goto {};", l));
                    self.branch_state(t);
                }
            } else {
                self.do_tail(&ins);
            }
        } else if m == "call" {
            self.do_call(&ins, Some(k));
        } else if m == "push" {
            let v = self.rv(&ops[0], None);
            self.stack.push(v);
        } else if m == "xchg" {
            self.do_xchg(&ins);
        } else if m == "sbb" || m == "adc" {
            self.do_adc_sbb(&ins, m == "adc");
        } else if m == "div" || m == "idiv" {
            self.do_div(&ins);
        } else if m.starts_with("set") && cc_op(&m[3..]).is_some() {
            let c = self.cond(&m[3..]);
            let n = self.rn(ops[0].reg);
            self.setreg(&n, format!("({})", c));
        } else if SSE_SET.contains(&m) {
            self.do_sse(&ins);
        } else if m.starts_with('f') {
            self.do_fpu(&ins);
        } else {
            self.skip(m);
            self.emit(a, format!("/* {} {} */", m, ins.op_str));
        }
    }

    // ---- instruction families
    fn do_mov(&mut self, ins: &Ins) {
        let ops = &ins.operands;
        let mut src = self.rv(&ops[1], None);
        if ops[0].typ == OP_REG {
            if ins.mnemonic == "movsx" {
                src = format!("((int)({}))", src);
            } else if ins.mnemonic == "movzx" || ins.mnemonic == "movsxd" {
                src = format!("((unsigned int)({}))", src);
            }
            let n = self.rn(ops[0].reg);
            self.setreg(&n, src);
            return;
        }
        let l = self.lval(&ops[0], None);
        self.emit(ins.address, format!("{} = {};", l, src));
    }

    fn do_movf(&mut self, ins: &Ins) {
        let ops = &ins.operands;
        let ty = if ins.mnemonic == "movss" { "float" } else { "double" };
        let (d, s) = (&ops[0], &ops[1]);
        let src = if s.typ == OP_REG && self.rn(s.reg).starts_with("xmm") {
            format!("{}.f[0]", self.xmm_name(s))
        } else if s.typ == OP_MEM {
            self.lval(s, Some(ty))
        } else {
            self.rv(s, None)
        };
        if d.typ == OP_REG && self.rn(d.reg).starts_with("xmm") {
            let x = self.xmm_name(d);
            self.emit(ins.address, format!("{}.f[0] = {};", x, src));
            return;
        }
        if d.typ == OP_REG {
            let n = self.rn(d.reg);
            self.setreg(&n, src);
            if n == "eax" {
                self.cmp = None;
                self.cf = None;
            }
            return;
        }
        let l = self.lval(d, Some(ty));
        self.emit(ins.address, format!("{} = {};", l, src));
    }

    fn do_lea(&mut self, ins: &Ins) {
        let ops = &ins.operands;
        let kind = self.memkind(&ops[1]);
        let n = self.rn(ops[0].reg);
        match kind {
            Kind::Slot(d) => {
                let s = self.slot(d, "unsigned int");
                self.setreg(&n, format!("((unsigned int)(&{}))", s));
            }
            Kind::Global(d) => {
                let va = d & 0xFFFF_FFFF;
                if (0x0040_1000..0x0200_0000).contains(&va) {
                    self.globals.insert(va);
                    self.setreg(&n, format!("((unsigned int){})", g(va)));
                } else {
                    self.setreg(&n, va.to_string());
                }
            }
            Kind::Ptr(base, index, scale, disp) => {
                let mut e = base.clone();
                if let Some(ix) = index {
                    e = if scale > 1 { format!("{} + {} * {}", base, ix, scale) } else { format!("{} + {}", base, ix) };
                }
                if disp != 0 {
                    e = if disp > 0 { format!("{} + {}", e, disp) } else { format!("{} - {}", e, -disp) };
                }
                self.setreg(&n, format!("({})", e));
            }
        }
    }

    fn do_arith(&mut self, ins: &Ins) {
        let (m, ops) = (ins.mnemonic.as_str(), &ins.operands);
        if m == "xor" && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
            let n = self.rn(ops[0].reg);
            self.setreg(&n, "0".into());
            self.cmp = Some(("0".into(), "0".into(), "e"));
            return;
        }
        if (m == "or" || m == "and") && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_IMM && ops[0].size == 4
            && (ops[1].imm & 0xFFFF_FFFF) == (if m == "or" { 0xFFFF_FFFF } else { 0 }) {
            let v = if m == "or" { "-1" } else { "0" };
            let n = self.rn(ops[0].reg);
            self.setreg(&n, v.into());
            self.cmp = Some((v.into(), "0".into(), "e"));
            return;
        }
        if ["neg", "not", "inc", "dec"].contains(&m) {
            let f = |x: &str| match m {
                "neg" => format!("-((int)({}))", x),
                "not" => format!("~({})", x),
                "inc" => format!("({}) + 1", x),
                _ => format!("({}) - 1", x),
            };
            if ops[0].typ == OP_REG {
                let cur = self.rv(&ops[0], None);
                let e = f(&cur);
                let n = self.rn(ops[0].reg);
                self.setreg(&n, e.clone());
                self.cmp = Some((e, "0".into(), if m == "dec" { "e" } else { "ne" }));
            } else {
                let d = self.lval(&ops[0], None);
                let e = f(&d);
                self.emit(ins.address, format!("{} = {};", d, e));
                self.cmp = Some((d, "0".into(), "e"));
            }
            return;
        }
        if m == "rol" || m == "ror" {
            let n = &ops[1];
            if n.typ == OP_IMM {
                let w = ops[0].size as i64 * 8;
                let k = n.imm.rem_euclid(w);
                let ut = match ops[0].size {
                    4 => "unsigned int",
                    2 => "unsigned short",
                    1 => "unsigned char",
                    s => raise("KeyError", s.to_string()),
                };
                let rot = |x: &str| if m == "rol" {
                    format!("(({})((({})({}) << {}) | (({})({}) >> {})))", ut, ut, x, k, ut, x, w - k)
                } else {
                    format!("(({})((({})({}) >> {}) | (({})({}) << {})))", ut, ut, x, k, ut, x, w - k)
                };
                if k != 0 {
                    if ops[0].typ == OP_REG {
                        let reg = self.rn(ops[0].reg);
                        let cur = self.regval(&reg);
                        let e = rot(&cur);
                        self.setreg(&reg, e);
                        let v = self.regval(&reg);
                        self.cmp = Some((v, "0".into(), "e"));
                    } else {
                        let d = self.lval(&ops[0], None);
                        let e = rot(&d);
                        self.emit(ins.address, format!("{} = {};", d, e));
                        self.cmp = Some((d, "0".into(), "e"));
                    }
                    return;
                }
            }
            self.skip("rol/ror-var");
            self.emit(ins.address, format!("/* {}: variable count not spelled */", m));
            return;
        }
        if m == "imul" {
            if ops.len() == 3 {
                let n = self.rn(ops[0].reg);
                let (x, y) = (self.rv(&ops[1], None), self.rv(&ops[2], None));
                self.setreg(&n, format!("{} * {}", x, y));
            } else if ops.len() == 2 {
                let n = self.rn(ops[0].reg);
                let (x, y) = (self.rv(&ops[0], None), self.rv(&ops[1], None));
                self.setreg(&n, format!("{} * {}", x, y));
            } else {
                let x = self.reg.get("eax").cloned().unwrap_or_else(|| "eax".into());
                let y = self.rv(&ops[0], None);
                self.setreg("eax", format!("{} * {}", x, y));
            }
            return;
        }
        let op = arith_op(m).unwrap();
        if m == "sar" || m == "shr" {
            let cast = if m == "sar" { "int" } else { "unsigned int" };
            if ops.len() == 1 {
                let x = self.regval("eax");
                let y = self.rv(&ops[0], None);
                self.setreg("eax", format!("(({})({}) >> {})", cast, x, y));
                return;
            }
            if ops[0].typ == OP_REG {
                let n = self.rn(ops[0].reg);
                let cur = self.regval(&n);
                let y = self.rv(&ops[1], None);
                self.setreg(&n, format!("(({})({}) >> {})", cast, cur, y));
                let v = self.regval(&n);
                self.cmp = Some((v, "0".into(), "e"));
            } else {
                let d = self.lval(&ops[0], None);
                let y = self.rv(&ops[1], None);
                self.emit(ins.address, format!("{} = (({})({}) >> {});", d, cast, d, y));
                self.cmp = Some((d, "0".into(), "e"));
            }
            return;
        }
        if ops.len() == 2 {
            if ops[0].typ == OP_REG {
                let n = self.rn(ops[0].reg);
                let cur = self.regval(&n);
                let rhs = self.rv(&ops[1], None);
                let e = format!("({} {} {})", cur, op, rhs);
                self.setreg(&n, e.clone());
                if m == "sub" {
                    let v = self.regval(&n);
                    self.cmp = Some((v, rhs.clone(), "e"));
                    self.cf = Some(format!("((unsigned)({}) < (unsigned)({}))", cur, rhs));
                } else if m == "add" {
                    self.cmp = Some((e.clone(), "0".into(), "e"));
                    self.cf = Some(format!("((unsigned)({}) < (unsigned)({}))", e, cur));
                } else if ["and", "or", "xor"].contains(&m) {
                    self.cmp = Some((e, "0".into(), "e"));
                    self.cf = Some("0".into());
                } else {
                    self.cmp = Some((e, "0".into(), "e"));
                }
            } else {
                let mut d = self.lval(&ops[0], None);
                let rhs = self.rv(&ops[1], None);
                let fl = self.disp_of(&ops[0]).and_then(|x| self.slot_ty.get(&x)).is_some_and(|t| t == "float" || t == "double");
                if fl && matches!(self.memkind(&ops[0]), Kind::Slot(_)) {
                    d = format!("(*(unsigned int*)&({}))", d);
                }
                self.emit(ins.address, format!("{} = ({} {} {});", d, d, op, rhs));
                if m == "sub" {
                    self.cmp = Some((d.clone(), rhs.clone(), "e"));
                    self.cf = Some(format!("((unsigned)({}) < (unsigned)({}))", d, rhs));
                } else {
                    self.cmp = Some((d, "0".into(), "e"));
                }
            }
        } else if ops.len() == 1 {
            let x = self.regval("eax");
            let y = self.rv(&ops[0], None);
            self.setreg("eax", format!("({} {} {})", x, op, y));
        }
    }

    fn do_cmp(&mut self, ins: &Ins) {
        let ops = &ins.operands;
        if ["comiss", "ucomiss", "comisd", "ucomisd"].contains(&ins.mnemonic.as_str()) {
            let a = self.rv(&ops[0], None);
            let b = if ops.len() > 1 { self.rv(&ops[1], None) } else { a.clone() };
            self.cmp = Some((a, b, "f"));
            return;
        }
        let a = self.rv(&ops[0], None);
        let b = if ops.len() > 1 { self.rv(&ops[1], None) } else { a.clone() };
        self.zero_reg = None;
        if ins.mnemonic == "test" && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg && ops[0].size == 4 {
            self.zero_reg = Some(self.rn(ops[0].reg));
        }
        if ins.mnemonic == "test" {
            self.cmp = Some((a, b, "t"));
            self.cf = Some("0".into());
        } else {
            self.cf = Some(format!("((unsigned)({}) < (unsigned)({}))", a, b));
            self.cmp = Some((a, b, "e"));
        }
    }

    fn cond(&self, cc: &str) -> String {
        if ["p", "np", "o", "no"].contains(&cc) {
            return "0".into();
        }
        let Some((lhs, rhs, kind)) = &self.cmp else { return "1".into() };
        if *kind == "f" {
            if cc == "b" || cc == "be" {
                let base = if cc == "b" { ">=" } else { ">" };
                return format!("!(({}) {} ({}))", lhs, base, rhs);
            }
            let op = match cc {
                "a" => ">",
                "ae" => ">=",
                "e" | "z" => "==",
                "ne" | "nz" => "!=",
                _ => return "0".into(),
            };
            return format!("(({}) {} ({}))", lhs, op, rhs);
        }
        if *kind == "t" {
            let e = format!("({} & {})", lhs, rhs);
            return match cc {
                "e" | "z" => format!("({}) == 0", e),
                "ne" | "nz" => format!("({}) != 0", e),
                "s" => format!("((int){}) < 0", e),
                "ns" => format!("((int){}) >= 0", e),
                _ => "0".into(),
            };
        }
        if cc == "s" || cc == "ns" {
            return format!("((int)({}) {} 0)", lhs, if cc == "s" { "<" } else { ">=" });
        }
        let op = cc_op(cc).unwrap_or("==");
        if UNSIGNED.contains(&cc) {
            return format!("((unsigned)({}) {} (unsigned)({}))", lhs, op, rhs);
        }
        format!("((int)({}) {} (int)({}))", lhs, op, rhs)
    }

    fn do_jcc(&mut self, ins: &Ins) {
        let tgt = int16(&ins.op_str);
        if !(self.va <= tgt && tgt < self.va + self.size) {
            return;
        }
        let c = self.cond(&ins.mnemonic[1..]);
        let l = self.lab(tgt);
        self.emit(ins.address, format!("if ({}) goto {};", c, l));
        self.branch_state(tgt);
        if let Some(zr) = self.zero_reg.clone() {
            if ins.mnemonic == "je" || ins.mnemonic == "jz" {
                self.pending.get_mut(&tgt).unwrap().last_mut().unwrap().0.insert(zr, "0".into());
            }
        }
    }

    fn branch_state(&mut self, tgt: i64) {
        let st = (self.reg.clone(), self.fpu.clone(), self.fpu_ty.clone());
        self.pending.entry(tgt).or_default().push(st);
    }

    fn restore_state(&mut self, k: usize) {
        let addr = self.ins[k].address;
        let Some(states) = self.pending.get(&addr).filter(|s| !s.is_empty()) else { return };
        let prev = (0..k).rev().map(|j| &self.ins[j]).find(|i| !self.dropped.contains(&i.address));
        match prev {
            Some(p) if p.mnemonic == "ret" || p.mnemonic == "jmp" => {}
            _ => return,
        }
        // set().union(*(st[0] for st in states)): CPython's order under PYTHONHASHSEED=0
        let mut u = crate::pyset::PySet::default();
        for st in states {
            u.update_dict(st.0.keys().map(|k| k.as_str()));
        }
        let keys = u.order();
        let mut regs = IndexMap::new();
        for r in keys {
            let vals: Vec<Option<&String>> = states.iter().map(|st| st.0.get(&r)).collect();
            let first = vals[0];
            if first.is_some() && vals.iter().all(|v| *v == first) {
                regs.insert(r.clone(), first.unwrap().clone());
            }
        }
        let same_fp = states.iter().all(|st| st.1 == states[0].1);
        let (fp, fpt) = if same_fp { (states[0].1.clone(), states[0].2.clone()) } else { (vec![], vec![]) };
        self.reg = regs;
        self.fpu = fp;
        self.fpu_ty = fpt;
    }

    fn do_tail(&mut self, ins: &Ins) {
        let ops = &ins.operands;
        let mut args = std::mem::take(&mut self.stack);
        let mut pre = vec![];
        if self.thisreg == Some("ecx") {
            pre.push(self.reg.get("ecx").cloned().unwrap_or_else(|| "self".into()));
        }
        if self.fastreg == Some("edx") {
            pre.push(self.reg.get("edx").cloned().unwrap_or_else(|| "a_edx".into()));
        }
        pre.append(&mut args);
        let args = pre;
        self.tail = true;
        let call = if ops[0].typ == OP_IMM {
            let tgt = ops[0].imm & 0xFFFF_FFFF;
            self.callees.insert(tgt);
            let counts = self.calleesig.get(&tgt).map(|x| x.0.clone()).unwrap_or_default();
            self.calleesig.insert(tgt, (counts, true));
            format!("{}({})", fun(tgt), args.join(", "))
        } else {
            let p = self.rv(&ops[0], None);
            format!("((int (__cdecl *)(...)){})({})", p, args.join(", "))
        };
        self.emit(ins.address, format!("return {};", call));
    }

    fn do_call(&mut self, ins: &Ins, k: Option<usize>) {
        let ops = &ins.operands;
        let args = std::mem::take(&mut self.stack);
        let mut live = match k { Some(k) => self.eax_live(k), None => false };
        let fret = self.float_ret(k);
        if fret {
            live = false;
        }
        let ty = if fret { "float" } else if live { "int" } else { "void" };
        let rhscall;
        if !ops.is_empty() && ops[0].typ == OP_IMM && ops[0].imm != self.va && self.is_thiscall(k, args.len()) {
            let target = ops[0].imm;
            let ts = self.thiscallees.entry(target).or_default();
            ts.arities.insert(args.len());
            ts.ret = ts.ret || live;
            if fret {
                ts.float = true;
            }
            rhscall = format!("((C_{:08x}*)({}))->{}({})", target, self.reg["ecx"], fun(target), args.join(", "));
        } else if !ops.is_empty() && ops[0].typ == OP_IMM {
            let target = ops[0].imm;
            self.callees.insert(target);
            let e = self.calleesig.entry(target).or_insert_with(|| (BTreeSet::new(), false));
            e.0.insert(args.len());
            e.1 = e.1 || live;
            if fret {
                self.float_callees.insert(target);
            }
            rhscall = if !args.is_empty() { format!("{}({})", fun(target), args.join(", ")) } else { format!("{}()", fun(target)) };
        } else {
            let p = self.rv(&ops[0], None);
            let ptr = format!("(({} (__cdecl *)(...)){})", ty, p);
            rhscall = format!("{}({})", ptr, args.join(", "));
        }
        for r in ["eax", "ecx", "edx"] {
            self.reg.shift_remove(r);
        }
        if fret {
            let t = self.newtemp("float");
            self.emit(ins.address, format!("{} = {};", t, rhscall));
            self.fpu.push(t);
            self.fpu_ty.push("float".into());
            return;
        }
        if live {
            let t = self.newtemp("int");
            self.emit(ins.address, format!("{} = {};", t, rhscall));
            self.reg.insert("eax".into(), t);
        } else {
            self.emit(ins.address, format!("{};", rhscall));
        }
    }

    fn float_ret(&self, k: Option<usize>) -> bool {
        let Some(k) = k else { return false };
        for ins in &self.ins[k + 1..] {
            let m = ins.mnemonic.as_str();
            if m.starts_with('f') {
                return X87_READS_ST0.contains(&m);
            }
            if m == "call" || m == "ret" || m == "jmp" || m.starts_with('j') {
                return false;
            }
        }
        false
    }

    fn is_thiscall(&self, k: Option<usize>, nargs: usize) -> bool {
        let Some(k) = k else { return false };
        if !self.reg.contains_key("ecx") {
            return false;
        }
        let nxt = self.ins.get(k + 1);
        if nargs > 0 {
            if let Some(n) = nxt {
                if (n.mnemonic == "add" && n.op_str.starts_with("esp, ")) || (n.mnemonic == "pop" && (n.op_str == "ecx" || n.op_str == "edx") && nargs == 1) {
                    return false;
                }
            }
        }
        true
    }

    fn eax_live(&self, k: usize) -> bool {
        let nxt = &self.ins[k + 1..];
        let mut j = 0;
        while j < nxt.len() && ((nxt[j].mnemonic == "pop" && (nxt[j].op_str == "ecx" || nxt[j].op_str == "edx"))
            || (nxt[j].mnemonic == "add" && nxt[j].op_str.starts_with("esp, "))) {
            j += 1;
        }
        if j < nxt.len() && nxt[j].mnemonic == "ret" && self.ins.iter().filter(|i| i.mnemonic == "ret").count() == 1
            && !self.ins.iter().any(|i| i.mnemonic.starts_with("fld") || i.mnemonic == "fild") {
            return false;
        }
        const W: [&str; 20] = ["mov", "movzx", "movsx", "lea", "pop", "xor", "add", "sub", "and", "or", "imul",
            "movss", "movsd", "shl", "shr", "sar", "neg", "not", "inc", "dec"];
        let isax = |n: &str| n == "eax" || n == "ax" || n == "al";
        for ins in nxt {
            let ops = &ins.operands;
            if !ops.is_empty() && ops[0].typ == OP_REG && W.contains(&ins.mnemonic.as_str()) && isax(self.img.reg_name(ops[0].reg)) {
                return false;
            }
            for op in ops {
                if op.typ == OP_REG && isax(self.img.reg_name(op.reg)) {
                    return true;
                }
                if op.typ == OP_MEM {
                    for r in [op.mem.base, op.mem.index] {
                        if r != 0 && isax(self.img.reg_name(r)) {
                            return true;
                        }
                    }
                }
            }
            if ins.mnemonic == "jmp" || ins.mnemonic == "call" || ins.mnemonic.starts_with('j') {
                return false;
            }
            if ins.mnemonic == "ret" {
                return true;
            }
        }
        false
    }

    // ---- SSE
    fn addr_of(&mut self, op: &Op) -> String {
        match self.memkind(op) {
            Kind::Slot(d) => format!("(&{})", self.slot(d, "unsigned int")),
            Kind::Global(d) => {
                let va = d & 0xFFFF_FFFF;
                if (0x0040_1000..0x0200_0000).contains(&va) {
                    self.globals.insert(va);
                    return format!("((unsigned int){})", g(va));
                }
                va.to_string()
            }
            Kind::Ptr(base, index, scale, disp) => {
                let mut e = base.clone();
                if let Some(ix) = index {
                    e = if scale > 1 { format!("{} + {} * {}", base, ix, scale) } else { format!("{} + {}", base, ix) };
                }
                if disp != 0 {
                    e = if disp > 0 { format!("{} + {}", e, disp) } else { format!("{} - {}", e, -disp) };
                }
                format!("({})", e)
            }
        }
    }

    fn xmm_name(&mut self, op: &Op) -> String {
        let n = self.rn(op.reg);
        self.xmm.insert(n.clone());
        n
    }

    fn xf(&mut self, op: &Op, ty: &str) -> String {
        if op.typ == OP_REG {
            return format!("{}.f[0]", self.xmm_name(op));
        }
        if op.typ == OP_MEM {
            return format!("*({}*)({})", ty, self.addr_of(op));
        }
        self.rv(op, None)
    }

    fn do_sse(&mut self, ins: &Ins) {
        let (m, ops) = (ins.mnemonic.as_str(), &ins.operands);
        let a = ins.address;
        let ty = if m.ends_with("sd") { "double" } else { "float" };
        if ["movaps", "movups", "movdqa", "movdqu"].contains(&m) {
            let (d, s) = (&ops[0], &ops[1]);
            if d.typ == OP_REG && s.typ == OP_REG {
                let (x, y) = (self.xmm_name(d), self.xmm_name(s));
                self.emit(a, format!("{} = {};", x, y));
            } else if d.typ == OP_REG {
                let (x, y) = (self.xmm_name(d), self.addr_of(s));
                self.emit(a, format!("{} = *(XmmWord*)({});", x, y));
            } else {
                let (x, y) = (self.addr_of(d), self.xmm_name(s));
                self.emit(a, format!("*(XmmWord*)({}) = {};", x, y));
            }
            return;
        }
        if ["xorps", "xorpd", "andps", "andnpd", "orps", "andpd", "orpd", "andnps"].contains(&m) {
            let (d, s) = (&ops[0], &ops[1]);
            let dn = self.xmm_name(d);
            if s.typ == OP_REG && s.reg == d.reg {
                self.emit(a, format!("{0}.f[0] = {0}.f[1] = {0}.f[2] = {0}.f[3] = 0.0f;", dn));
                return;
            }
            let op = match m { "xorps" | "xorpd" => "^", "andps" | "andpd" => "&", "andnps" => "&~", "orps" | "orpd" => "|", _ => "^" };
            // src: evaluated for its side effects (Python computes it and never uses it)
            if s.typ == OP_MEM { self.addr_of(s); } else { self.xmm_name(s); }
            for lane in 0..4 {
                let lhs = format!("{}.u[{}]", dn, lane);
                let rhs = if s.typ == OP_MEM { format!("((unsigned int*)({}))[{}]", self.addr_of(s), lane) } else { format!("{}.u[{}]", self.xmm_name(s), lane) };
                if op == "&~" {
                    self.emit(a, format!("{} = ({}) & ~({});", lhs, lhs, rhs));
                } else {
                    self.emit(a, format!("{} = {} {} {};", lhs, lhs, op, rhs));
                }
            }
            return;
        }
        if ["addss", "subss", "mulss", "divss", "addsd", "subsd", "mulsd", "divsd", "minss", "maxss", "minsd", "maxsd", "sqrtss", "sqrtsd"].contains(&m) {
            let (d, s) = (&ops[0], &ops[1]);
            let x = self.xf(d, ty);
            let y = self.xf(s, ty);
            let expr = if m.starts_with("sqrt") {
                self.needs_math = true;
                format!("(({})sqrt((double)({})))", ty, y)
            } else if m.starts_with("min") {
                format!("(({}) < ({}) ? ({}) : ({}))", x, y, x, y)
            } else if m.starts_with("max") {
                format!("(({}) > ({}) ? ({}) : ({}))", x, y, x, y)
            } else {
                let o = match &m[..3] { "add" => "+", "sub" => "-", "mul" => "*", _ => "/" };
                format!("({} {} {})", x, o, y)
            };
            self.emit(a, format!("{} = {};", x, expr));
            return;
        }
        if ["addps", "subps", "mulps", "divps", "addpd", "subpd", "mulpd", "divpd"].contains(&m) {
            let (d, s) = (&ops[0], &ops[1]);
            let dn = self.xmm_name(d);
            let o = match &m[..3] { "add" => "+", "sub" => "-", "mul" => "*", _ => "/" };
            for lane in 0..4 {
                let rhs = if s.typ == OP_MEM { format!("((float*)({}))[{}]", self.addr_of(s), lane) } else { format!("{}.f[{}]", self.xmm_name(s), lane) };
                let lhs = format!("{}.f[{}]", dn, lane);
                self.emit(a, format!("{} = ({} {} {});", lhs, lhs, o, rhs));
            }
            return;
        }
        if ["comiss", "ucomiss", "comisd", "ucomisd"].contains(&m) {
            let x = self.xf(&ops[0], ty);
            let y = self.xf(&ops[1], ty);
            self.cmp = Some((x, y, "f"));
            return;
        }
        if m == "movd" || m == "movq" {
            let (d, s) = (&ops[0], &ops[1]);
            if d.typ == OP_REG && self.rn(d.reg).starts_with("xmm") {
                let src = if s.typ == OP_MEM { self.xf(s, "float") } else { self.rv(s, None) };
                let x = self.xmm_name(d);
                self.emit(a, format!("{}.u[0] = (unsigned int)({});", x, src));
            } else {
                let n = self.rn(d.reg);
                let x = self.xmm_name(s);
                self.setreg(&n, format!("{}.u[0]", x));
            }
            return;
        }
        if m == "cvtsi2ss" || m == "cvtsi2sd" {
            let (d, s) = (&ops[0], &ops[1]);
            let x = self.xmm_name(d);
            let y = self.rv(s, None);
            self.emit(a, format!("{}.f[0] = ({})({});", x, ty, y));
            return;
        }
        if ["cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si"].contains(&m) {
            let (d, s) = (&ops[0], &ops[1]);
            let src = self.xf(s, if m.ends_with("sd2si") { "double" } else { "float" });
            let n = self.rn(d.reg);
            self.setreg(&n, format!("((int)({}))", src));
            return;
        }
        if m == "cvtss2sd" || m == "cvtsd2ss" {
            let (d, s) = (&ops[0], &ops[1]);
            let x = self.xmm_name(d);
            let y = self.xf(s, if m == "cvtss2sd" { "float" } else { "double" });
            self.emit(a, format!("{}.f[0] = ({})({});", x, if m == "cvtsd2ss" { "float" } else { "double" }, y));
            return;
        }
        if m == "shufps" {
            let (d, s, imm) = (&ops[0], &ops[1], &ops[2]);
            let (dn, sn) = (self.xmm_name(d), self.xmm_name(s));
            let k = imm.imm;
            let lanes = [(dn.clone(), k & 3), (dn.clone(), (k >> 2) & 3), (sn.clone(), (k >> 4) & 3), (sn.clone(), (k >> 6) & 3)];
            let tmp: Vec<String> = (0..4).map(|_| self.newtemp("float")).collect();
            for (t, (base, i)) in tmp.iter().zip(lanes.iter()) {
                self.emit(a, format!("{} = {}.f[{}];", t, base, i));
            }
            for (i, t) in tmp.iter().enumerate() {
                self.emit(a, format!("{}.f[{}] = {};", dn, i, t));
            }
            return;
        }
        self.skip(m);
        self.emit(a, format!("/* {} {} */", m, ins.op_str));
    }

    fn do_fpu(&mut self, ins: &Ins) {
        let (m, ops) = (ins.mnemonic.as_str(), &ins.operands);
        let a = ins.address;
        let fty = |op: &Op| if op.size == 8 { "double" } else { "float" };
        let ismem = |op: &Op| op.typ == OP_MEM;
        if m == "fld1" || m == "fldz" {
            self.fpu.push(if m == "fld1" { "1.0f" } else { "0.0f" }.into());
            self.fpu_ty.push("float".into());
            return;
        }
        if m == "fld" || m == "fild" {
            if ops.is_empty() {
                return;
            }
            if ismem(&ops[0]) {
                let ty = if m == "fild" { "double" } else { fty(&ops[0]) };
                let e = self.lval(&ops[0], Some(ty));
                self.fpu.push(if m == "fild" { format!("((double)({}))", e) } else { e });
                self.fpu_ty.push(ty.into());
            } else {
                let v = self.rv(&ops[0], None);
                self.fpu.push(v);
                self.fpu_ty.push("double".into());
            }
            return;
        }
        if ["fstp", "fst", "fistp", "fist"].contains(&m) {
            if ops.is_empty() {
                if !self.fpu.is_empty() {
                    self.fpu.pop();
                    self.fpu_ty.pop();
                }
                return;
            }
            let top = self.fpu.pop().unwrap_or_else(|| "0".into());
            let top_ty = self.fpu_ty.pop().unwrap_or_else(|| "float".into());
            if ismem(&ops[0]) {
                if m.starts_with("fist") {
                    let l = self.lval(&ops[0], Some("int"));
                    self.emit(a, format!("{} = (int)({});", l, top));
                } else {
                    let t = fty(&ops[0]);
                    let l = self.lval(&ops[0], Some(t));
                    self.emit(a, format!("{} = ({})({});", l, t, top));
                }
            } else {
                let n = self.rn(ops[0].reg);
                self.setreg(&n, top.clone());
            }
            if m == "fst" && !top.is_empty() {
                self.fpu.push(top);
                self.fpu_ty.push(top_ty);
            }
            return;
        }
        if (m == "fabs" || m == "fchs") && ops.len() == 1 && ismem(&ops[0]) {
            let ty = fty(&ops[0]);
            let d = self.lval(&ops[0], Some(ty));
            if m == "fabs" {
                self.needs_math = true;
                self.emit(a, format!("{} = ({})fabs((double)({}));", d, ty, d));
            } else {
                self.emit(a, format!("{} = ({})(-({}));", d, ty, d));
            }
            return;
        }
        if (m == "fabs" || m == "fchs") && ops.is_empty() {
            if let Some(t) = self.fpu.last_mut() {
                self.needs_math = self.needs_math || m == "fabs";
                *t = if m == "fabs" { format!("fabs((double)({}))", t) } else { format!("(-({}))", t) };
            }
            return;
        }
        if ["fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr"].contains(&m) {
            let sym = match m { "fadd" => "+", "fsub" | "fsubr" => "-", "fmul" => "*", _ => "/" };
            if ops.is_empty() {
                return;
            }
            let src = if ismem(&ops[0]) { self.lval(&ops[0], Some(fty(&ops[0]))) } else { self.rv(&ops[0], None) };
            if let Some(top) = self.fpu.last().cloned() {
                let (x, y) = if m == "fsubr" || m == "fdivr" { (src, top) } else { (top, src) };
                *self.fpu.last_mut().unwrap() = format!("(({}) {} ({}))", x, sym, y);
                if !self.fpu_ty.is_empty() && fty(&ops[0]) == "double" {
                    *self.fpu_ty.last_mut().unwrap() = "double".into();
                }
            } else {
                self.fpu.push(src);
                self.fpu_ty.push(fty(&ops[0]).into());
            }
            return;
        }
        if m == "fxch" {
            let n = self.fpu.len();
            if n >= 2 {
                self.fpu.swap(n - 1, n - 2);
                let t = self.fpu_ty.len();
                if t >= 2 {
                    self.fpu_ty.swap(t - 1, t - 2);
                }
            }
            return;
        }
        self.skip(m);
        self.emit(a, format!("/* {} {} */", m, ins.op_str));
    }

    fn do_div(&mut self, ins: &Ins) {
        let mut d = self.rv(&ins.operands[0], None);
        let mut core = d.clone();
        for _ in 0..8 {
            let c = core.trim().to_string();
            if let Some(m) = re!(r"^\(\s*(?:unsigned\s+|signed\s+)?(?:char|short|int|long|__int64)\s*\)(.*)$").captures(&c) {
                core = m[1].trim().to_string();
                continue;
            }
            if c.starts_with('(') && c.ends_with(')') && c.matches('(').count() == c.matches(')').count()
                && !re!(r"[+\-*/%&|^<>,!=]").is_match(c.get(1..c.len().saturating_sub(1).max(1)).unwrap_or("")) {
                core = c[1..c.len() - 1].trim().to_string();
                continue;
            }
            break;
        }
        if core == "0" || core == "0u" || core == "0U" {
            let t = self.newtemp("int");
            self.emit(self.cur_va, format!("{} = 0;", t));
            d = t;
        }
        let num = self.reg.get("eax").cloned().unwrap_or_else(|| "eax".into());
        if ins.mnemonic == "idiv" {
            self.setreg("eax", format!("((int){} / (int){})", num, d));
            self.setreg("edx", format!("((int){} % (int){})", num, d));
        } else {
            self.setreg("eax", format!("({} / {})", num, d));
            self.setreg("edx", format!("({} % {})", num, d));
        }
    }

    fn ret_stmt(&mut self) {
        let mut e = self.ret_expr();
        if !self.fpu.is_empty() && self.ret_temp.is_none() {
            e = None;
        }
        let ra = self.ret_addr();
        if let (Some(rt), Some(_)) = (self.ret_temp.clone(), &e) {
            self.emit(ra, format!("return {};", rt));
            self.any_value_ret = true;
            return;
        }
        if self.ret_temp.is_some() && !self.fpu.is_empty() {
            let rt = self.ret_temp.clone().unwrap();
            let t = self.ret_tyx.clone().unwrap_or_else(|| self.fpu_ty.last().cloned().unwrap_or_else(|| "float".into()));
            self.ret_ty_ = Some(t.clone());
            if self.ret_tyx.is_some() {
                self.emit(ra, format!("return {};", rt));
            } else {
                self.emit(ra, format!("return ({})({});", t, rt));
            }
            self.any_value_ret = true;
            return;
        }
        if e.is_none() && !self.fpu.is_empty() {
            self.ret_ty_ = Some(self.fpu_ty.last().cloned().unwrap_or_else(|| "float".into()));
            let v = self.fpu.last().unwrap().clone();
            self.emit(ra, format!("return {};", v));
            self.any_value_ret = true;
            return;
        }
        if e.is_none() && !self.tail {
            self.ret_void = true;
            self.emit(ra, "return;".into());
            return;
        }
        self.emit(ra, format!("return {};", e.unwrap_or_else(|| "0".into())));
        self.any_value_ret = true;
    }

    fn ret_addr(&self) -> i64 {
        self.cur_addr.unwrap_or(self.va + self.size)
    }

    fn ret_expr(&mut self) -> Option<String> {
        let mut e = self.reg.get("eax").cloned();
        if let Some(x) = &e {
            if x.starts_with("(&") {
                e = Some(format!("((unsigned int){})", x));
            }
        }
        if let Some(x) = e.clone() {
            if self.ret_type() == "bool" && x.starts_with("((unsigned char)(") && x.ends_with("))") {
                e = Some(x["((unsigned char)(".len()..x.len() - 2].to_string());
            }
        }
        e
    }

    pub fn ret_type(&mut self) -> String {
        if let Some(t) = &self.ret_ty_ {
            return t.clone();
        }
        self.ret_ty_ = Some("int".into());
        let rets: Vec<usize> = self.ins.iter().enumerate().filter(|(_, i)| i.mnemonic == "ret").map(|(i, _)| i).collect();
        if rets.len() != 1 {
            return "int".into();
        }
        let mut last_write: HashMap<String, String> = HashMap::new();
        let mut w: Option<(String, String, Option<String>)> = None;
        for ins in &self.ins[..rets[0]] {
            let (m, ops) = (&ins.mnemonic, &ins.operands);
            if ops.is_empty() || ops[0].typ != OP_REG {
                continue;
            }
            let n = self.rn(ops[0].reg);
            let src = if ops.len() > 1 && ops[1].typ == OP_REG { Some(self.rn(ops[1].reg)) } else { None };
            if ["al", "ah", "ax", "eax"].contains(&n.as_str()) {
                w = Some((n.clone(), m.clone(), src));
            }
            last_write.insert(n, m.clone());
        }
        let Some((n, m, src)) = w else { return "int".into() };
        let is_set = |x: &str| x.starts_with("set") && cc_op(&x[3..]).is_some();
        let t = if n == "al" || n == "ah" {
            let prov = src.as_ref().filter(|s| !s.is_empty()).and_then(|s| last_write.get(s));
            if m == "mov" && prov.is_some_and(|p| is_set(p)) {
                "bool"
            } else if is_set(&m) {
                "bool"
            } else {
                "unsigned char"
            }
        } else if n == "ax" {
            "unsigned short"
        } else {
            "int"
        };
        self.ret_ty_ = Some(t.into());
        t.into()
    }

    fn is_epilogue(&mut self, addr: i64) -> bool {
        if self.epi.is_none() {
            let (mut epi, mut run) = (HashSet::new(), vec![]);
            for ins in &self.ins {
                let (m, o) = (ins.mnemonic.as_str(), ins.op_str.as_str());
                if m == "ret" {
                    epi.extend(run.drain(..));
                    epi.insert(ins.address);
                } else if ["leave", "nop", "int3"].contains(&m) || (m == "mov" && (o == "esp, ebp" || o == "ebp, esp"))
                    || ((m == "add" || m == "sub") && o.starts_with("esp, ")) {
                    run.push(ins.address);
                } else {
                    run.clear();
                }
            }
            self.epi = Some(epi);
        }
        self.epi.as_ref().unwrap().contains(&addr)
    }

    fn do_xchg(&mut self, ins: &Ins) {
        let (a, b) = (&ins.operands[0], &ins.operands[1]);
        if a.typ == OP_REG && b.typ == OP_REG {
            let (na, nb) = (self.rn(a.reg), self.rn(b.reg));
            let (va_, vb_) = (self.regval(&na), self.regval(&nb));
            self.setreg(&na, vb_);
            self.setreg(&nb, va_);
            return;
        }
        if a.typ == OP_MEM || b.typ == OP_MEM {
            let (mem, reg) = if a.typ == OP_MEM { (a, b) } else { (b, a) };
            let rn = self.rn(reg.reg);
            let d = self.lval(mem, None);
            let cur = self.regval(&rn);
            let t = self.newtemp("int");
            self.emit(ins.address, format!("{} = {};", t, d));
            self.emit(ins.address, format!("{} = {};", d, cur));
            self.setreg(&rn, t);
            return;
        }
        self.skip("xchg");
    }

    fn do_adc_sbb(&mut self, ins: &Ins, plus: bool) {
        let n = self.rn(ins.operands[0].reg);
        let cur = self.regval(&n);
        let rhs = self.rv(&ins.operands[1], None);
        let cf = self.cf.clone().unwrap_or_else(|| "0".into());
        let cf = if cf.is_empty() { "0".into() } else { cf };
        let op = if plus { "+" } else { "-" };
        let e = format!("({} {} {} {} ((unsigned int)({})))", cur, op, rhs, op, cf);
        self.setreg(&n, e.clone());
        self.cf = Some(format!("((unsigned)({}) < (unsigned)({}))", cur, rhs));
        self.cmp = Some((e, "0".into(), "e"));
    }

    // ---- render
    pub fn render(&mut self) -> String {
        self.run();
        let nparams = self.args.len() + self.thisreg.is_some_and(|r| r == "ecx") as usize + self.fastreg.is_some_and(|r| r == "edx") as usize;
        if nparams > 0 {
            let pat = regex::Regex::new(&format!(r"FUN_{:08x}\((.*)\)", self.va)).unwrap();
            let mut out2 = vec![];
            for (addr, t) in std::mem::take(&mut self.out) {
                let mut t = t;
                if let Some(m) = pat.captures(&t) {
                    let g1 = m.get(1).unwrap().as_str();
                    let args: Vec<&str> = if g1.is_empty() { vec![] } else { g1.split(", ").collect() };
                    let bad_first = self.thisreg == Some("ecx") && (args.is_empty()
                        || re!(r"^[A-Za-z_]\w*$").is_match(args[0]) || args[0].starts_with("((unsigned int)"));
                    if args.len() != nparams || bad_first {
                        let ty = if re!(r"^\s*\w+ = ").is_match(&t) || t.starts_with("return") { "int" } else { "void" };
                        t = t.replacen(&format!("FUN_{:08x}(", self.va), &format!("(({} (__cdecl *)(...))FUN_{:08x})(", ty, self.va), 1);
                    }
                }
                out2.push((addr, t));
            }
            self.out = out2;
        }
        if self.ret_void && self.any_value_ret && !self.tail {
            for x in self.out.iter_mut() {
                if x.1 == "return;" {
                    x.1 = "return 0;".into();
                }
            }
        }
        let body: String = self.out.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n");
        let refs: BTreeSet<String> = re!(r"L_[0-9a-f]{8}").find_iter(&body).map(|m| m.as_str().to_string()).collect();
        let mut lines: Vec<String> = vec![];
        let mut emitted = HashSet::new();
        let mut by_addr: IndexMap<i64, Vec<String>> = IndexMap::new();
        for (addr, t) in &self.out {
            by_addr.entry(*addr).or_default().push(t.clone());
        }
        let addr_set: HashSet<i64> = self.ins.iter().map(|i| i.address).collect();
        let mut starts: Vec<i64> = addr_set.iter().copied().collect();
        starts.sort();
        let mut before: HashMap<i64, Vec<String>> = HashMap::new();
        let mut tail_labels = vec![];
        for lab in &refs {
            let a = i64::from_str_radix(&lab[2..], 16).unwrap();
            if addr_set.contains(&a) {
                continue;
            }
            let i = starts.partition_point(|&s| s <= a);
            if i < starts.len() {
                before.entry(starts[i]).or_default().push(lab.clone());
            } else {
                tail_labels.push(lab.clone());
            }
        }
        for ins in &self.ins {
            let a = ins.address;
            for lab in before.get(&a).into_iter().flatten() {
                lines.push(format!("{}:;", lab));
            }
            let l = format!("L_{:08x}", a);
            if refs.contains(&l) && !emitted.contains(&a) {
                lines.push(format!("{}:;", l));
                emitted.insert(a);
            }
            for t in by_addr.get(&a).into_iter().flatten() {
                lines.push(t.clone());
            }
        }
        for lab in tail_labels {
            lines.push(format!("{}:;", lab));
        }
        for (addr, ts) in &by_addr {
            if !addr_set.contains(addr) {
                lines.extend(ts.iter().cloned());
            }
        }
        lines.iter().map(|l| if ["L_", "}", "{", "    "].iter().any(|p| l.starts_with(p)) { l.clone() } else { format!("    {}", l) })
            .collect::<Vec<_>>().join("\n")
    }

    pub fn signature(&mut self) -> String {
        if !self.args.is_empty() {
            let base = if self.frame_ptr { 8 } else { 4 };
            let mx = *self.args.keys().max().unwrap();
            if mx < base + 4096 {
                let mut d = base;
                while d <= mx {
                    self.args.entry(d).or_insert_with(|| format!("a_{}", d));
                    d += 4;
                }
            }
        }
        let mut params: Vec<String> = self.args.iter().map(|(d, n)| format!("{} {}", self.slot_ty.get(d).cloned().unwrap_or_else(|| "int".into()), n)).collect();
        while (params.len() as i64) < self.ret_pop.div_euclid(4) {
            params.push(format!("int a_unused{}", params.len()));
        }
        let conv;
        if self.thisreg == Some("ecx") {
            conv = "__fastcall";
            let edx_slot = if self.fastreg == Some("edx") { "int a_edx" } else { "int a_edx_dummy" };
            params.splice(0..0, ["char* self".to_string(), edx_slot.to_string()]);
        } else if self.fastreg == Some("edx") {
            conv = "__fastcall";
            params.splice(0..0, ["int a_ecx".to_string(), "int a_edx".to_string()]);
        } else {
            conv = if self.ret_pop != 0 { "__stdcall" } else { "__cdecl" };
        }
        let ret = if self.ret_void && !self.any_value_ret && !self.tail { "void".to_string() } else { self.ret_type() };
        format!("extern \"C\" {} {} {}({})", ret, conv, fun(self.va), params.join(", "))
    }
}

/// callee_decl(sig): (return type, parameter list).
fn callee_decl(sig: Option<&(BTreeSet<usize>, bool)>) -> (&'static str, &'static str) {
    let uses_ret = sig.map(|s| s.1).unwrap_or(false);
    (if uses_ret { "int" } else { "void" }, "(...)")
}

/// emit_one(img, va, size) with w8_emit.MASKS's entry for va (an empty set when the map has none).
pub fn emit_one<'a>(img: &'a Image, va: i64, size: i64, mask: HashSet<i64>) -> (String, Fn<'a>) {
    let mut fn_ = Fn::new(img, va, size, mask);
    let mut body = fn_.render();
    let mut head = vec![];
    for &v in &fn_.globals {
        head.push(format!("extern \"C\" unsigned char {}[];", g(v)));
    }
    for &c in &fn_.callees {
        if c == fn_.va {
            continue;
        }
        let (mut ret, plist) = callee_decl(fn_.calleesig.get(&c));
        if fn_.float_callees.contains(&c) {
            ret = "float";
        }
        head.push(format!("extern \"C\" {} __cdecl {}{};", ret, fun(c), plist));
    }
    for (c, ts) in &fn_.thiscallees {
        let ret = if ts.float { "float" } else if ts.ret { "int" } else { "void" };
        let members: Vec<String> = ts.arities.iter().map(|&n| format!("{} {}({});", ret, fun(*c), vec!["unsigned int"; n].join(", "))).collect();
        head.push(format!("struct C_{:08x} {{ {} }};", c, members.join(" ")));
    }
    let mut locals: Vec<String> = fn_.slots.iter().map(|(d, n)| format!("    {} {};", fn_.slot_ty.get(d).cloned().unwrap_or_else(|| "unsigned int".into()), n)).collect();
    locals.extend(fn_.temps.iter().map(|(n, ty)| format!("    {} {};", ty, n)));
    locals.extend(fn_.xmm.iter().map(|x| format!("    XmmWord {};", x)));
    if !(fn_.ret_void && !fn_.any_value_ret && !fn_.tail) && !fn_.out.iter().any(|(_, t)| t.starts_with("return")) {
        body.push_str("\n    return 0;");
    }
    let mut parts: Vec<String> = vec![];
    if !fn_.xmm.is_empty() || fn_.needs_math {
        parts.push("#include <math.h>".into());
        parts.push(String::new());
    }
    if fn_.needs_intrin {
        parts.push("#include <intrin.h>".into());
        parts.push(String::new());
    }
    if !fn_.xmm.is_empty() {
        parts.push("union XmmWord { float f[4]; unsigned int u[4]; };".into());
        parts.push(String::new());
    }
    if !head.is_empty() {
        parts.push(head.join("\n"));
        parts.push(String::new());
    }
    parts.push(fn_.signature());
    parts.push("{".into());
    let nl = !locals.is_empty();
    parts.extend(locals);
    if nl {
        parts.push(String::new());
    }
    parts.push(if body.is_empty() { "    ".into() } else { body });
    parts.push("}".into());
    (parts.join("\n"), fn_)
}

fn skipped_repr(s: &IndexMap<String, i64>) -> String {
    format!("{{{}}}", s.iter().map(|(k, v)| format!("{}: {}", crate::py_repr(k), v)).collect::<Vec<_>>().join(", "))
}

fn parser() -> crate::argp::Parser {
    use crate::argp::*;
    let usage = "usage: w8_emit.py [-h] [--list LIST] [--out OUT] [--limit LIMIT]\n                  [--residual RESIDUAL] [--max-calls MAX_CALLS]\n                  [--min-calls MIN_CALLS]\n                  [vas ...]\n";
    Parser {
        prog: "w8_emit.py",
        usage: usage.into(),
        help: format!("{}
positional arguments:
  vas

options:
  -h, --help            show this help message and exit
  --list LIST
  --out OUT
  --limit LIMIT
  --residual RESIDUAL   JSON list of VAs to emit from
  --max-calls MAX_CALLS
                        keep only functions with at most N call instructions
  --min-calls MIN_CALLS
", usage),
        args: vec![pos_many("vas"), opt(&["--list"], "list"), opt(&["--out"], "out"), opt(&["--limit"], "limit").int(Some(0)),
                   opt(&["--residual"], "residual"), opt(&["--max-calls"], "max_calls").int(None), opt(&["--min-calls"], "min_calls").int(Some(0))],
    }
}

/// A JSON list of VA strings (or numbers) from a file, as json.load(open(p)).
fn json_list(p: &str) -> Vec<trace::pyjson::J> {
    let t = crate::read_text(p).unwrap_or_else(|_| crate::no_file(p));
    crate::json_loads(&t).list().clone()
}

fn main_(argv: Vec<String>) -> i32 {
    let a = parser().parse(&argv);
    let img = crate::unit::open_image(&image_path());
    let mut fps: HashMap<String, i64> = HashMap::new();
    for line in open_lines(&fingerprints()) {
        let j = crate::json_loads(&line);
        fps.insert(crate::unit::jstr(crate::unit::jget(&j, "va")), crate::unit::jget(&j, "size").as_i64().unwrap_or(0));
    }
    let mut vas: Vec<trace::pyjson::J> = a.list("vas").into_iter().map(trace::pyjson::J::Str).collect();
    if let Some(l) = a.get("list") {
        vas.extend(json_list(l));
    }
    if let Some(r) = a.get("residual") {
        vas.extend(json_list(r));
    }
    let vstr = |v: &trace::pyjson::J| crate::unit::jstr(v);
    if a.get("max_calls").is_some() {
        let mx = a.int("max_calls");
        let mn = a.int("min_calls");
        let mut kept = vec![];
        for v in &vas {
            let s = vstr(v);
            let Some(&size) = fps.get(&s) else { continue };
            let n = img.insns(int16(&s), size as usize).iter().filter(|i| i.mnemonic == "call").count() as i64;
            if mn <= n && n <= mx {
                kept.push(s);
            }
        }
        kept.sort_by(|x, y| (fps[x], x).cmp(&(fps[y], y)));
        vas = kept.into_iter().map(trace::pyjson::J::Str).collect();
    }
    let limit = a.int("limit");
    if limit != 0 {
        let n = if limit > 0 { (limit as usize).min(vas.len()) } else { vas.len().saturating_sub((-limit) as usize) };
        vas.truncate(n);
    }
    let out_arg = a.get("out").map(String::from).unwrap_or_else(|| {
        c2core::repo_root().unwrap_or_default().join("work/scratch/w8_emit").to_string_lossy().into_owned()
    });
    let mut out = out_arg.clone();
    if out.ends_with(".cpp") {
        out = std::path::Path::new(&out).parent().map(|p| p.to_string_lossy().into_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| ".".into());
    }
    let _ = std::fs::create_dir_all(&out);
    let mut tot: IndexMap<String, i64> = IndexMap::new();
    for v in &vas {
        let va = match v { trace::pyjson::J::Str(s) => int16(s), other => other.as_i64().unwrap_or(0) };
        let Some(&size) = fps.get(&format!("{:08x}", va)) else {
            println!("{:08x}: no fingerprint", va);
            continue;
        };
        let mask = MASKS.with(|m| m.borrow().as_ref().and_then(|mm| mm.get(&va).cloned()));
        let mask = match mask {
            Some(m) => m,
            None => {
                MASKS.with(|m| {
                    if m.borrow().is_none() {
                        *m.borrow_mut() = Some(load_masks());
                    }
                    m.borrow().as_ref().unwrap().get(&va).cloned().unwrap_or_default()
                })
            }
        };
        let (src, fn_) = emit_one(&img, va, size, mask);
        let dst = std::path::Path::new(&out_arg).join(format!("{:08x}.cpp", va));
        if dst.is_dir() {
            let _ = std::fs::remove_dir_all(&dst);
        }
        crate::write_text(&dst.to_string_lossy(), &format!("{}\n", src)).unwrap_or_else(|_| crate::no_file(&dst.to_string_lossy()));
        for (k, n) in &fn_.skipped {
            *tot.entry(k.clone()).or_insert(0) += n;
        }
        println!("{:08x} {:4}B  {:3} stmts {:2} slots {:2} calls {:2} globals  skip={}", va, size, fn_.out.len(), fn_.slots.len(),
                 fn_.callees.len(), fn_.globals.len(), if fn_.skipped.is_empty() { "-".to_string() } else { skipped_repr(&fn_.skipped) });
    }
    if !tot.is_empty() {
        println!("skipped constructs: {}", skipped_repr(&tot));
    }
    0
}

thread_local! {
    /// w8_emit.MASKS: None until the CLI loads the fingerprints (lbench sets it from a corpus).
    pub static MASKS: std::cell::RefCell<Option<HashMap<i64, HashSet<i64>>>> = const { std::cell::RefCell::new(None) };
}

/// `c2scope w8_emit ..` = tools/w8_emit.py; hidden `_emit IMAGE VA SIZE MASKJSON` prints emit_one's text and the
/// summary fields (the parity driver).
pub fn run(argv: Vec<String>) -> i32 {
    lift2il::lifter::f48();
    if argv.first().map(String::as_str) == Some("_emit") {
        return match lift2il::py::catch(|| {
            let img = crate::unit::open_image(&argv[1]);
            let mask = crate::unit::unpack(&crate::json_loads(&argv[4]));
            let (t, f) = emit_one(&img, int16(&argv[2]), argv[3].parse().unwrap_or(0), mask);
            format!("{}\n## {} {} {} {} {}\n", t, f.out.len(), f.slots.len(), f.callees.len(), f.globals.len(),
                    if f.skipped.is_empty() { "-".to_string() } else { skipped_repr(&f.skipped) })
        }) {
            Ok(s) => {
                print!("{}", s);
                0
            }
            Err(e) => crate::traceback(&e, "w8_emit"),
        };
    }
    match lift2il::py::catch(|| main_(argv)) {
        Ok(c) => c,
        Err(e) => crate::traceback(&e, "w8_emit"),
    }
}
