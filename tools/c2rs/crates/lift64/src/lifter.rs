//! lift2il64.Lifter: x64 machine code -> lift2il's IL dialect (one `I` line per tuple, `L` labels, `F frame N`).
//! A line-by-line port of tools/lift2il64.py (class Lifter and the module tables it reads).

use crate::img::*;
use crate::opts::Opts;
use regex::Regex;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::OnceLock;

/// A Python exception the port reproduces: kind "Unsupported" (lift2il64's), "EmitUnsupported" (il2c's), or the name of
/// another exception type (KeyError, IndexError, ...).
#[derive(Debug, Clone)]
pub struct LErr {
    pub kind: String,
    pub msg: String,
}

pub type LR<T> = Result<T, LErr>;

pub fn unsup<T>(m: impl Into<String>) -> LR<T> {
    Err(LErr { kind: "Unsupported".into(), msg: m.into() })
}

pub fn perr<T>(kind: &str, m: impl Into<String>) -> LR<T> {
    Err(LErr { kind: kind.into(), msg: m.into() })
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum K {
    Entry,
    Undef,
    I(usize),
}

pub type Def = (K, Reg);

/// str() of a def tuple, Python's sort key for them
pub fn dstr(d: &Def) -> String {
    match d.0 {
        K::Entry => format!("('entry', '{}')", d.1),
        K::Undef => format!("('undef', '{}')", d.1),
        K::I(k) => format!("({}, '{}')", k, d.1),
    }
}

fn first_def(ds: &BTreeSet<Def>) -> Def {
    *ds.iter().min_by_key(|d| dstr(d)).unwrap()
}

fn ki(d: &Def) -> Option<usize> {
    if let K::I(k) = d.0 { Some(k) } else { None }
}

pub fn rty(n: u8) -> &'static str {
    match n {
        1 => "2001",
        2 => "2002",
        4 => "2004",
        8 => "1008",
        _ => "1008",
    }
}

pub fn mty(n: u8) -> &'static str {
    match n {
        1 => "2001",
        2 => "2002",
        4 => "1004",
        8 => "1008",
        _ => "1008",
    }
}

pub fn ccof(m: &str) -> Option<&'static str> {
    Some(match m {
        "je" => "e",
        "jne" => "ne",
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

fn fcc(m: &str) -> Option<&'static str> {
    Some(match m {
        "jb" => "l",
        "jbe" => "le",
        "ja" => "g",
        "jae" => "ge",
        "je" => "e",
        "jne" => "ne",
        _ => return None,
    })
}

fn arith(m: &str) -> Option<&'static str> {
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

fn sse_ops(m: &str) -> Option<(&'static str, &'static str)> {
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

fn sse_moves(m: &str) -> Option<&'static str> {
    Some(match m {
        "movss" | "movaps" | "movups" => "e004",
        "movsd" | "movapd" => "e008",
        _ => return None,
    })
}

const SSE_CMP: [&str; 4] = ["comiss", "ucomiss", "comisd", "ucomisd"];

pub fn vt(k: char) -> &'static str {
    match k {
        'f' => "a016",
        'i' => "b016",
        _ => "c016",
    }
}

fn castn(from: char, to: char) -> &'static str {
    match (from, to) {
        ('i', 'f') => "_mm_castsi128_ps",
        ('f', 'i') => "_mm_castps_si128",
        ('f', 'd') => "_mm_castps_pd",
        ('d', 'f') => "_mm_castpd_ps",
        ('i', 'd') => "_mm_castsi128_pd",
        ('d', 'i') => "_mm_castpd_si128",
        _ => "",
    }
}

fn setzero(k: char) -> &'static str {
    match k {
        'f' => "_mm_setzero_ps",
        'i' => "_mm_setzero_si128",
        _ => "_mm_setzero_pd",
    }
}

/// PACKED: mnemonic -> (intrinsic, form, kind read, kind written)
pub fn packed(m: &str) -> Option<(String, &'static str, char, char)> {
    static T: OnceLock<HashMap<&'static str, (String, &'static str, char, char)>> = OnceLock::new();
    let t = T.get_or_init(|| {
        let mut p = HashMap::new();
        for (a, f) in [("mulps", "mul"), ("addps", "add"), ("subps", "sub"), ("divps", "div"), ("minps", "min"),
            ("maxps", "max"), ("andps", "and"), ("andnps", "andnot"), ("orps", "or"), ("xorps", "xor"),
            ("unpcklps", "unpacklo"), ("unpckhps", "unpackhi"), ("cmpeqps", "cmpeq"), ("cmpltps", "cmplt"),
            ("cmpleps", "cmple"), ("cmpneqps", "cmpneq"), ("cmpnltps", "cmpnlt"), ("cmpnleps", "cmpnle"),
            ("cmpordps", "cmpord"), ("cmpunordps", "cmpunord")] {
            p.insert(a, (format!("_mm_{}_ps", f), "bin", 'f', 'f'));
        }
        p.insert("movhlps", ("_mm_movehl_ps".to_string(), "bin", 'f', 'f'));
        p.insert("movlhps", ("_mm_movelh_ps".to_string(), "bin", 'f', 'f'));
        p.insert("shufps", ("_mm_shuffle_ps".to_string(), "bini", 'f', 'f'));
        for (a, f) in [("sqrtps", "sqrt"), ("rsqrtps", "rsqrt"), ("rcpps", "rcp")] {
            p.insert(a, (format!("_mm_{}_ps", f), "un", 'f', 'f'));
        }
        p.insert("cvtdq2ps", ("_mm_cvtepi32_ps".to_string(), "un", 'i', 'f'));
        p.insert("cvttps2dq", ("_mm_cvttps_epi32".to_string(), "un", 'f', 'i'));
        p.insert("cvtps2dq", ("_mm_cvtps_epi32".to_string(), "un", 'f', 'i'));
        for (a, f) in [("pand", "and_si128"), ("por", "or_si128"), ("pxor", "xor_si128"), ("pandn", "andnot_si128"),
            ("paddd", "add_epi32"), ("psubd", "sub_epi32"), ("paddw", "add_epi16"), ("psubw", "sub_epi16"),
            ("paddb", "add_epi8"), ("psubb", "sub_epi8"), ("paddq", "add_epi64"), ("psubq", "sub_epi64"),
            ("pcmpeqd", "cmpeq_epi32"), ("pcmpgtd", "cmpgt_epi32"), ("pcmpeqw", "cmpeq_epi16"),
            ("pcmpeqb", "cmpeq_epi8"), ("punpcklwd", "unpacklo_epi16"), ("punpckhwd", "unpackhi_epi16"),
            ("punpckldq", "unpacklo_epi32"), ("punpckhdq", "unpackhi_epi32"), ("punpcklbw", "unpacklo_epi8"),
            ("punpckhbw", "unpackhi_epi8"), ("punpcklqdq", "unpacklo_epi64"), ("punpckhqdq", "unpackhi_epi64"),
            ("packssdw", "packs_epi32"), ("packsswb", "packs_epi16"), ("packuswb", "packus_epi16"),
            ("pmullw", "mullo_epi16"), ("psadbw", "sad_epu8")] {
            p.insert(a, (format!("_mm_{}", f), "bin", 'i', 'i'));
        }
        for (a, f) in [("mulpd", "mul"), ("addpd", "add"), ("subpd", "sub"), ("divpd", "div"), ("minpd", "min"),
            ("maxpd", "max"), ("andpd", "and"), ("andnpd", "andnot"), ("orpd", "or"), ("xorpd", "xor"),
            ("unpcklpd", "unpacklo"), ("unpckhpd", "unpackhi"), ("cmpeqpd", "cmpeq"), ("cmpltpd", "cmplt"),
            ("cmplepd", "cmple"), ("cmpneqpd", "cmpneq"), ("cmpnltpd", "cmpnlt"), ("cmpnlepd", "cmpnle"),
            ("cmpordpd", "cmpord"), ("cmpunordpd", "cmpunord")] {
            p.insert(a, (format!("_mm_{}_pd", f), "bin", 'd', 'd'));
        }
        p.insert("shufpd", ("_mm_shuffle_pd".to_string(), "bini", 'd', 'd'));
        p.insert("pshufb", ("_mm_shuffle_epi8".to_string(), "bin", 'i', 'i'));
        p.insert("pshufd", ("_mm_shuffle_epi32".to_string(), "uni", 'i', 'i'));
        p.insert("pshuflw", ("_mm_shufflelo_epi16".to_string(), "uni", 'i', 'i'));
        p.insert("pshufhw", ("_mm_shufflehi_epi16".to_string(), "uni", 'i', 'i'));
        for (a, f) in [("pslld", "slli_epi32"), ("psrld", "srli_epi32"), ("psrad", "srai_epi32"), ("psllq", "slli_epi64"),
            ("psrlq", "srli_epi64"), ("psllw", "slli_epi16"), ("psrlw", "srli_epi16"), ("psraw", "srai_epi16"),
            ("pslldq", "slli_si128"), ("psrldq", "srli_si128")] {
            p.insert(a, (format!("_mm_{}", f), "shi", 'i', 'i'));
        }
        p
    });
    t.get(m).cloned()
}

fn sd_on_vec(m: &str) -> Option<&'static str> {
    Some(match m {
        "addsd" => "_mm_add_sd",
        "subsd" => "_mm_sub_sd",
        "mulsd" => "_mm_mul_sd",
        "divsd" => "_mm_div_sd",
        "minsd" => "_mm_min_sd",
        "maxsd" => "_mm_max_sd",
        _ => return None,
    })
}

fn ss_on_vec(m: &str) -> Option<&'static str> {
    Some(match m {
        "addss" => "_mm_add_ss",
        "subss" => "_mm_sub_ss",
        "mulss" => "_mm_mul_ss",
        "divss" => "_mm_div_ss",
        "minss" => "_mm_min_ss",
        "maxss" => "_mm_max_ss",
        _ => return None,
    })
}

const PD_LOGIC: [&str; 4] = ["andpd", "andnpd", "orpd", "xorpd"];
const SCALAR_DEF: [&str; 8] = ["cvtsi2ss", "addss", "subss", "mulss", "divss", "cvtsd2ss", "minss", "maxss"];
const NEUTRAL: [&str; 9] = ["andps", "andnps", "orps", "xorps", "andpd", "xorpd", "pand", "pxor", "por"];

pub fn is_ret(i: &Ins) -> bool {
    matches!(i.m(), "ret" | "repz ret" | "rep ret")
}

fn is_xmm(n: &str) -> bool {
    n.starts_with("xmm")
}

fn argr_index(r: &str) -> Option<usize> {
    ARGR.iter().position(|&x| x == r)
}

fn argx_index(r: &str) -> Option<usize> {
    ARGX.iter().position(|&x| x == r)
}

fn tyof(tok: &str) -> &str {
    tok.rsplit_once(':').map_or("", |x| x.1)
}

fn baseof(tok: &str) -> &str {
    tok.rsplit_once(':').map_or(tok, |x| x.0)
}

fn mask(bits: u32) -> i128 {
    if bits >= 127 { -1 } else { (1i128 << bits) - 1 }
}

pub struct Switch {
    pub idx: Reg,
    pub cases: Vec<(usize, u64)>,
    pub default: u64,
    pub cmp: u64,
    pub ja: u64,
    pub skip: HashSet<u64>,
    pub idxtok: Option<String>,
}

type Flags = Option<(String, String, String)>;

/// what vwrite puts into the destination (Python's emit_value closures)
enum EV {
    Intrin(String, Vec<(String, String)>),
    Assign(String),
}

pub struct Lifter<'a> {
    pub img: &'a Image,
    pub va: u64,
    pub size: u64,
    pub opts: Opts,
    pub ins: Rc<Vec<Ins>>,
    pub switches: BTreeMap<u64, Switch>,
    pub lines: Vec<String>,
    ntemp: usize,
    pub args_read: BTreeMap<usize, String>,
    pub float_ret: Option<String>,
    pub ret_ty: Option<String>,
    pub value_ret: bool,
    pub slot_tys: BTreeMap<String, BTreeSet<String>>,
    hit_set: HashSet<u64>,
    pub bl: Vec<Vec<usize>>,
    succ: BTreeMap<usize, Vec<usize>>,
    bstart: HashMap<u64, usize>,
    pub acc: Vec<(BTreeSet<Reg>, BTreeSet<Reg>)>,
    pub reach_defs: BTreeMap<(usize, Reg), BTreeSet<Def>>,
    tls_base: HashSet<usize>,
    tls_skip: HashSet<usize>,
    tls_addr: HashMap<usize, u64>,
    parent: RefCell<HashMap<Def, Def>>,
    pub names: HashMap<Def, String>,
    rv_defs: BTreeSet<Def>,
    pub ret_reg: Option<Reg>,
    pub ret_both: bool,
    pub ret_ambiguous: bool,
    pub ret_byte: bool,
    pub ret_word: bool,
    pub r11_frame: bool,
    pub eh_help: Option<i64>,
    spilled: BTreeSet<i64>,
    rsp_at: HashMap<usize, i64>,
    rbp_at: HashMap<usize, Option<i64>>,
    saves: BTreeMap<i64, Reg>,
    pub pro: HashSet<usize>,
    pub frame_region: Option<(i64, i64)>,
    reg_params: BTreeSet<usize>,
    out_slots: HashMap<usize, BTreeMap<i64, usize>>,
    arg_store: HashSet<usize>,
    pub own_arity: usize,
    call_toks: BTreeMap<usize, Option<Vec<String>>>,
    real_maybe: HashSet<(usize, Reg)>,
    pub xleft: bool,
    pub holes: bool,
    div_at: HashMap<usize, (i128, String)>,
    div_res: HashMap<usize, (Reg, usize)>,
    div_skip: HashSet<usize>,
    div_q: HashMap<usize, String>,
    vk: HashMap<Def, char>,
    vtemps: usize,
    vec_used: bool,
    vararg: HashMap<usize, usize>,
    atomic_flags: Flags,
    xadd_fused: bool,
    vec_err: bool,
}

thread_local! {
    static CALLEE_AR: RefCell<HashMap<u64, usize>> = RefCell::new(HashMap::new());
    static EH: RefCell<HashMap<u64, bool>> = RefCell::new(HashMap::new());
}

/// lift2il64.callee_arity
pub fn callee_arity(img: &Image, va: u64, depth: u32) -> usize {
    if let Some(v) = CALLEE_AR.with(|c| c.borrow().get(&va).copied()) {
        return v;
    }
    CALLEE_AR.with(|c| c.borrow_mut().insert(va, 0));
    let mut read = BTreeSet::new();
    let mut dead: HashSet<&str> = HashSet::new();
    let sub = |r: &str| -> &'static [&'static str] {
        match r {
            "rcx" => &["rcx", "ecx", "cx", "cl", "ch"],
            "rdx" => &["rdx", "edx", "dx", "dl", "dh"],
            "r8" => &["r8", "r8d", "r8w", "r8b"],
            _ => &["r9", "r9d", "r9w", "r9b"],
        }
    };
    let ins = img.disasm(img.read(va, 0x200), va, 81);
    let mut n = 0;
    for i in &ins {
        n += 1;
        if n > 80 {
            break;
        }
        if i.m() == "jmp" && i.ops.first().map_or(false, |o| o.typ == OP_IMM) && depth < 3 && n == 1 {
            let v = callee_arity(img, i.ops[0].imm as u64, depth + 1);
            CALLEE_AR.with(|c| c.borrow_mut().insert(va, v));
            return v;
        }
        let Some((rr, ww)) = &i.regs else { break };
        let mut rn: HashSet<&str> = rr.iter().copied().collect();
        let wn: HashSet<&str> = ww.iter().copied().collect();
        if i.m() == "xor" && i.ops.len() == 2 {
            let p: Vec<&str> = i.op_str.split(',').collect();
            if p.len() > 1 && p[0].trim() == p[1].trim() {
                rn.clear();
            }
        }
        for (p, r) in ARGR.iter().enumerate() {
            if dead.contains(r) {
                continue;
            }
            if sub(r).iter().any(|x| rn.contains(x)) {
                read.insert(p);
            }
            if sub(r).iter().any(|x| wn.contains(x)) {
                dead.insert(r);
            }
        }
        if matches!(i.m(), "call" | "ret" | "jmp") {
            break;
        }
    }
    let v = read.iter().max().map_or(0, |m| m + 1);
    CALLEE_AR.with(|c| c.borrow_mut().insert(va, v));
    v
}

/// lift2il64.kept_null_joins
pub fn kept_null_joins(ins: &[Ins]) -> Vec<u64> {
    let at: HashMap<u64, usize> = ins.iter().enumerate().map(|(k, i)| (i.address, k)).collect();
    let mut out = vec![];
    for k in 0..ins.len().saturating_sub(1) {
        let (a, b) = (&ins[k], &ins[k + 1]);
        if a.m() != "test" || !matches!(b.m(), "je" | "jne") {
            continue;
        }
        let r: Vec<&str> = a.op_str.split(", ").collect();
        if r.len() != 2 || r[0] != r[1] || !b.op_str.starts_with("0x") {
            continue;
        }
        let j = u64::from_str_radix(&b.op_str[2..], 16).ok().and_then(|t| at.get(&t).copied());
        if let Some(j) = j {
            if j != k && j + 1 < ins.len() && ins[j].m() == "test" && ins[j].op_str == a.op_str
                && matches!(ins[j + 1].m(), "je" | "jne") {
                out.push(b.address - ins[0].address);
            }
        }
    }
    out
}

/// lift2il64.kept_hit_tests
pub fn kept_hit_tests(ins: &[Ins]) -> Vec<u64> {
    let mut into: HashMap<u64, Vec<usize>> = HashMap::new();
    for (k, i) in ins.iter().enumerate() {
        if i.m().starts_with('j') && i.op_str.starts_with("0x") {
            if let Ok(t) = u64::from_str_radix(&i.op_str[2..], 16) {
                into.entry(t).or_default().push(k);
            }
        }
    }
    let mut out = vec![];
    for k in 1..ins.len().saturating_sub(1) {
        let (a, b, p) = (&ins[k], &ins[k + 1], &ins[k - 1]);
        if a.m() != "test" || !matches!(b.m(), "je" | "jne") {
            continue;
        }
        let r: Vec<&str> = a.op_str.split(", ").collect();
        if r.len() != 2 || r[0] != r[1] || !r[0].starts_with('r') || !matches!(p.m(), "ret" | "jmp") {
            continue;
        }
        let js = into.get(&a.address).cloned().unwrap_or_default();
        let re = Regex::new(&format!(r"\[{}(?: [+-] [^\]]*)?\]", regex::escape(r[0]))).unwrap();
        if !js.is_empty() && js.iter().all(|&j| ins[j].m() == "je" && j > 0 && ins[j - 1].m() == "cmp"
            && re.is_match(&ins[j - 1].op_str)) {
            out.push(a.address);
        }
    }
    out
}

impl<'a> Lifter<'a> {
    pub fn new(img: &'a Image, va: u64, size: u64, opts: Opts) -> LR<Lifter<'a>> {
        let ins = img.insns(va, size as usize);
        let mut lf = Lifter {
            img, va, size, opts, ins: Rc::new(ins), switches: BTreeMap::new(), lines: vec![], ntemp: 0,
            args_read: BTreeMap::new(), float_ret: None, ret_ty: None, value_ret: false, slot_tys: BTreeMap::new(),
            hit_set: HashSet::new(), bl: vec![], succ: BTreeMap::new(), bstart: HashMap::new(), acc: vec![],
            reach_defs: BTreeMap::new(), tls_base: HashSet::new(), tls_skip: HashSet::new(), tls_addr: HashMap::new(),
            parent: RefCell::new(HashMap::new()), names: HashMap::new(), rv_defs: BTreeSet::new(), ret_reg: None,
            ret_both: false, ret_ambiguous: false, ret_byte: false, ret_word: false, r11_frame: false, eh_help: None,
            spilled: BTreeSet::new(), rsp_at: HashMap::new(), rbp_at: HashMap::new(), saves: BTreeMap::new(),
            pro: HashSet::new(), frame_region: None, reg_params: BTreeSet::new(), out_slots: HashMap::new(),
            arg_store: HashSet::new(), own_arity: 0, call_toks: BTreeMap::new(), real_maybe: HashSet::new(),
            xleft: false, holes: false, div_at: HashMap::new(), div_res: HashMap::new(), div_skip: HashSet::new(),
            div_q: HashMap::new(), vk: HashMap::new(), vtemps: 0, vec_used: false, vararg: HashMap::new(),
            atomic_flags: None, xadd_fused: false, vec_err: false,
        };
        if lf.ins.is_empty() {
            return unsup("no code");
        }
        for i in lf.ins.iter().take(4) {
            if i.m() == "mov" && i.op_str == "rbp, rdx" {
                return unsup("funclet (rbp = the parent frame)");
            }
        }
        if lf.ins.len() == 2 && matches!(lf.ins[0].m(), "sub" | "add") && lf.ins[0].op_str.starts_with("rcx, ")
            && lf.is_tailjmp(&lf.ins[1]) {
            return unsup("adjustor thunk (compiler-made)");
        }
        lf.find_switches();
        if lf.opts.on("keeptest") {
            lf.hit_set = kept_hit_tests(&lf.ins).into_iter().collect();
        }
        Ok(lf)
    }

    // ---- registers read / written
    fn regs(&self, i: &Ins) -> (BTreeSet<Reg>, BTreeSet<Reg>) {
        let (r, w) = i.regs.clone().unwrap_or_default();
        let mut rn: BTreeSet<Reg> = r.iter().map(|x| canon(x)).collect();
        let mut wn: BTreeSet<Reg> = w.iter().map(|x| canon(x)).collect();
        let m = i.m();
        let o = &i.ops;
        if matches!(m, "xor" | "sub" | "xorps" | "xorpd" | "pxor") && o.len() == 2 && o[0].typ == OP_REG
            && o[1].typ == OP_REG && o[0].reg == o[1].reg {
            rn.remove(canon(o[0].reg));
        }
        if m.starts_with("cmov") && !o.is_empty() && o[0].typ == OP_REG {
            rn.insert(canon(o[0].reg));
        }
        if matches!(m, "cmp" | "test" | "bt" | "comiss" | "ucomiss" | "comisd" | "ucomisd" | "push") || m.starts_with('j') {
            wn.clear();
        }
        if matches!(m, "cmp" | "test") {
            for op in o {
                if op.typ == OP_REG {
                    rn.insert(canon(op.reg));
                }
            }
        }
        if m == "call" {
            for r in ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"].iter().chain(XMM[..6].iter()) {
                wn.insert(intern(r));
            }
        }
        for op in o {
            if op.typ == OP_REG && op.access & AC_WRITE != 0 {
                let n = op.reg;
                if (op.size < 4 && !is_xmm(n)) || (is_xmm(n) && matches!(m, "movss" | "movsd") && o[1].typ == OP_REG) {
                    rn.insert(canon(n));
                }
            }
        }
        let keep = |r: &Reg| (GPR.contains(r) && *r != "rsp") || XMM.contains(r);
        (rn.into_iter().filter(keep).collect(), wn.into_iter().filter(keep).collect())
    }

    fn maybe_reads(&self, k: usize) -> Vec<Reg> {
        let i = &self.ins[k];
        if i.m() == "call" || self.is_tailjmp(i) {
            return ARGR.iter().chain(ARGX.iter()).map(|x| intern(x)).collect();
        }
        if is_ret(i) {
            return vec![intern("rax"), intern("xmm0")];
        }
        vec![]
    }

    fn in_range(&self, a: i64) -> bool {
        self.va as i64 <= a && a < (self.va + self.size) as i64
    }

    pub fn is_tailjmp(&self, i: &Ins) -> bool {
        if i.m() != "jmp" || i.ops.is_empty() {
            return false;
        }
        if i.ops[0].typ == OP_IMM {
            return !self.in_range(i.ops[0].imm);
        }
        !self.switches.contains_key(&i.address)
    }

    // ---- switches
    fn find_switches(&mut self) {
        let mut cut: Option<u64> = None;
        let ins = self.ins.clone();
        let base = self.img.base;
        for (k, i) in ins.iter().enumerate() {
            if i.m() != "jmp" || i.ops.is_empty() || i.ops[0].typ != OP_REG || k < 3 {
                continue;
            }
            let jr = i.ops[0].reg;
            let a = &ins[k - 1];
            if a.m() != "add" || a.ops[0].typ != OP_REG || a.ops[0].reg != jr {
                continue;
            }
            let ld = &ins[k - 2];
            if ld.m() != "mov" || ld.ops[1].typ != OP_MEM || ld.ops[1].scale != 4 {
                continue;
            }
            let t = base + (ld.ops[1].disp as u64 & 0xFFFFFFFF);
            let mut j = k as i64 - 3;
            let mut btab: Option<u64> = None;
            if ins[j as usize].m() == "movzx" && ins[j as usize].ops[1].typ == OP_MEM {
                let bm = &ins[j as usize].ops[1];
                btab = Some(base + (bm.disp as u64 & 0xFFFFFFFF));
                j -= 1;
            }
            let mut skip: HashSet<u64> = [ins[k - 1].address, ins[k - 2].address].into_iter().collect();
            if btab.is_some() {
                skip.insert(ins[k - 3].address);
            }
            while j >= 0 && matches!(ins[j as usize].m(), "lea" | "movsxd" | "mov")
                && !(ins[j as usize].m() == "lea" && ins[j as usize].op_str.contains("rip")) {
                if ins[j as usize].m() == "lea" {
                    break;
                }
                j -= 1;
            }
            if j >= 0 && ins[j as usize].m() == "lea" && ins[j as usize].op_str.contains("rip") {
                skip.insert(ins[j as usize].address);
            }
            let lo_q = if k >= 10 { k - 10 } else { 0 };
            let q = (lo_q + 1..k).rev().find(|&q| ins[q].m() == "ja");
            // range(k - 1, max(0, k - 10), -1)
            let q = q.filter(|&q| q > lo_q);
            let Some(q) = q else { continue };
            if ins[q - 1].m() != "cmp" || ins[q - 1].ops[1].typ != OP_IMM {
                continue;
            }
            let n = (ins[q - 1].ops[1].imm + 1).max(0) as usize;
            let default = ins[q].ops[0].imm as u64;
            let (tgts, lo): (Vec<u64>, u64);
            let rd32 = |va: u64| -> u64 {
                let b = self.img.read(va, 4);
                let mut v = 0u64;
                for (x, c) in b.iter().enumerate() {
                    v |= (*c as u64) << (8 * x);
                }
                v
            };
            if let Some(bt) = btab {
                let bvals: Vec<u8> = self.img.read(bt, n).to_vec();
                let ntab = *bvals.iter().max().expect("max() arg is an empty sequence") as u64 + 1;
                let tgts_t: Vec<u64> = (0..ntab).map(|b| base + rd32(t + 4 * b)).collect();
                tgts = bvals.iter().map(|&b| tgts_t[b as usize]).collect();
                lo = t.min(bt);
            } else {
                tgts = (0..n as u64).map(|v| base + rd32(t + 4 * v)).collect();
                lo = t;
            }
            if tgts.iter().any(|&x| !self.in_range(x as i64)) {
                continue;
            }
            self.switches.insert(i.address, Switch {
                idx: canon(ins[q - 1].ops[0].reg),
                cases: tgts.into_iter().enumerate().collect(),
                default,
                cmp: ins[q - 1].address,
                ja: ins[q].address,
                skip,
                idxtok: None,
            });
            if self.in_range(lo as i64) {
                cut = Some(cut.map_or(lo, |c| c.min(lo)));
            }
        }
        if let Some(c) = cut {
            let v: Vec<Ins> = self.ins.iter().filter(|i| i.address < c).cloned().collect();
            self.ins = Rc::new(v);
        }
    }

    // ---- the CFG
    fn blocks(&mut self) -> LR<()> {
        let ins = self.ins.clone();
        let addrs: Vec<u64> = ins.iter().map(|i| i.address).collect();
        let aset: HashSet<u64> = addrs.iter().copied().collect();
        let mut lead: HashSet<u64> = [addrs[0]].into_iter().collect();
        for (k, i) in ins.iter().enumerate() {
            if i.m().starts_with('j') || is_ret(i) {
                if k + 1 < ins.len() {
                    lead.insert(addrs[k + 1]);
                }
                if let Some(op) = i.ops.first() {
                    if op.typ == OP_IMM && self.in_range(op.imm) {
                        if !aset.contains(&(op.imm as u64)) {
                            return unsup("branch into an instruction");
                        }
                        lead.insert(op.imm as u64);
                    }
                }
            }
        }
        for sw in self.switches.values() {
            for &(_, t) in &sw.cases {
                lead.insert(t);
            }
            lead.insert(sw.default);
        }
        let mut starts: Vec<u64> = lead.into_iter().filter(|a| aset.contains(a)).collect();
        starts.sort();
        let idx: HashMap<u64, usize> = addrs.iter().enumerate().map(|(k, &a)| (a, k)).collect();
        let mut bl = vec![];
        for (n, s) in starts.iter().enumerate() {
            let e = if n + 1 < starts.len() { idx[&starts[n + 1]] } else { ins.len() };
            bl.push((idx[s]..e).collect::<Vec<usize>>());
        }
        let mut succ: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let bstart: HashMap<u64, usize> = bl.iter().enumerate().map(|(n, b)| (ins[b[0]].address, n)).collect();
        for (n, b) in bl.iter().enumerate() {
            let last = &ins[*b.last().unwrap()];
            let m = last.m();
            let tgt = last.ops.first().filter(|o| o.typ == OP_IMM).map(|o| o.imm as u64);
            if is_ret(last) {
                continue;
            }
            if let Some(sw) = self.switches.get(&last.address) {
                let mut ts: BTreeSet<u64> = sw.cases.iter().map(|x| x.1).collect();
                ts.insert(sw.default);
                for t in ts {
                    let Some(&bs) = bstart.get(&t) else { return perr("KeyError", t.to_string()) };
                    succ.entry(n).or_default().push(bs);
                }
                continue;
            }
            if m.starts_with('j') {
                if let Some(t) = tgt {
                    if let Some(&bs) = bstart.get(&t) {
                        succ.entry(n).or_default().push(bs);
                    }
                }
                if m == "jmp" {
                    continue;
                }
            }
            if n + 1 < bl.len() {
                succ.entry(n).or_default().push(n + 1);
            }
        }
        self.bl = bl;
        self.succ = succ;
        self.bstart = bstart;
        Ok(())
    }

    // ---- reaching definitions
    fn reaching(&mut self) {
        let ins = self.ins.clone();
        self.acc = ins.iter().map(|i| self.regs(i)).collect();
        let n = self.bl.len();
        let mut gen: Vec<BTreeMap<Reg, BTreeSet<Def>>> = vec![];
        for b in &self.bl {
            let mut g = BTreeMap::new();
            for &k in b {
                for &r in &self.acc[k].1 {
                    g.insert(r, [(K::I(k), r)].into_iter().collect::<BTreeSet<Def>>());
                }
            }
            gen.push(g);
        }
        let entry: BTreeMap<Reg, BTreeSet<Def>> = GPR.iter().chain(XMM.iter()).filter(|r| **r != "rsp")
            .map(|r| (intern(r), [(K::Entry, intern(r))].into_iter().collect())).collect();
        let mut inb: Vec<BTreeMap<Reg, BTreeSet<Def>>> = vec![BTreeMap::new(); n];
        let mut outb: Vec<Option<BTreeMap<Reg, BTreeSet<Def>>>> = vec![None; n];
        let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (a, ss) in &self.succ {
            for &s in ss {
                preds.entry(s).or_default().push(*a);
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for bn in 0..n {
                let mut inn = if bn == 0 { entry.clone() } else { BTreeMap::new() };
                for p in preds.get(&bn).cloned().unwrap_or_default() {
                    if let Some(o) = &outb[p] {
                        for (r, ds) in o {
                            inn.entry(*r).or_insert_with(BTreeSet::new).extend(ds.iter().copied());
                        }
                    }
                }
                let mut out = inn.clone();
                for (r, ds) in &gen[bn] {
                    out.insert(*r, ds.clone());
                }
                if inn != inb[bn] || Some(&out) != outb[bn].as_ref() {
                    inb[bn] = inn;
                    outb[bn] = Some(out);
                    changed = true;
                }
            }
        }
        self.reach_defs.clear();
        for bn in 0..n {
            let mut cur = inb[bn].clone();
            for &k in &self.bl[bn].clone() {
                let (rd, wr) = self.acc[k].clone();
                let mut rs: BTreeSet<Reg> = rd.clone();
                rs.extend(self.maybe_reads(k));
                for r in rs {
                    let v = match cur.get(r) {
                        Some(s) if !s.is_empty() => s.clone(),
                        _ => [(K::Undef, r)].into_iter().collect(),
                    };
                    self.reach_defs.insert((k, r), v);
                }
                for r in wr {
                    cur.insert(r, [(K::I(k), r)].into_iter().collect());
                }
            }
        }
    }

    fn rd(&self, k: usize, r: Reg) -> BTreeSet<Def> {
        self.reach_defs.get(&(k, r)).cloned().unwrap_or_default()
    }

    fn explicit(&self, k: usize, r: Reg) -> bool {
        let ds = self.rd(k, r);
        !ds.is_empty() && ds.iter().all(|d| match d.0 {
            K::I(x) => self.ins[x].m() != "call" && !self.tls_skip.contains(&x),
            _ => false,
        })
    }

    fn entry_only(&self, k: usize, r: Reg) -> bool {
        let ds = self.rd(k, r);
        ds.len() == 1 && ds.contains(&(K::Entry, r))
    }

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
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent.borrow_mut().insert(rb, ra);
        }
    }

    fn webs(&mut self) {
        self.rv_defs.clear();
        let rv = self.ret_reg == Some("rax") && self.opts.on("retvar");
        let items: Vec<((usize, Reg), BTreeSet<Def>)> = self.reach_defs.iter().map(|(a, b)| (*a, b.clone())).collect();
        for ((k, r), ds) in items {
            if self.maybe_reads(k).contains(&r) && !self.acc[k].0.contains(r) && !self.real_maybe.contains(&(k, r)) {
                continue;
            }
            if rv && r == "rax" && is_ret(&self.ins[k]) {
                for d in &ds {
                    if ki(d).is_some() {
                        self.rv_defs.insert(*d);
                    }
                }
                for d in &ds {
                    self.find(*d);
                }
                continue;
            }
            if self.byte_keep(k, r) {
                for d in &ds {
                    self.find(*d);
                }
                continue;
            }
            let mut v: Vec<Def> = ds.into_iter().collect();
            v.sort_by_key(dstr);
            self.find(v[0]);
            for d in &v[1..] {
                self.union(v[0], *d);
            }
        }
        for k in 0..self.acc.len() {
            for &r in &self.acc[k].1.clone() {
                self.find((K::I(k), r));
            }
        }
        let order = |d: &Def| -> (i64, String) { (ki(d).map_or(-1, |k| k as i64), dstr(d)) };
        let keys: Vec<Def> = self.parent.borrow().keys().copied().collect();
        let mut first: HashMap<Def, Def> = HashMap::new();
        for key in &keys {
            let root = self.find(*key);
            match first.get(&root) {
                Some(f) if order(key) >= order(f) => {}
                _ => {
                    first.insert(root, *key);
                }
            }
        }
        let mut roots: Vec<Def> = first.keys().copied().collect();
        roots.sort_by_key(|r| order(&first[r]));
        let mut names: HashMap<Def, Option<String>> = roots.iter().map(|r| (*r, None)).collect();
        for key in &keys {
            let root = self.find(*key);
            if key.0 == K::Entry {
                let p = argr_index(key.1).or_else(|| argx_index(key.1));
                if let Some(p) = p {
                    names.insert(root, Some(format!("_a{}", p)));
                }
            }
        }
        let mut n = 0;
        let mut out = HashMap::new();
        for root in &roots {
            let nm = match names.get(root).cloned().flatten() {
                Some(x) => x,
                None => {
                    n += 1;
                    format!("t{}", 1000 + n)
                }
            };
            out.insert(*root, nm);
        }
        self.names = out;
    }

    fn byte_keep(&self, k: usize, r: Reg) -> bool {
        if self.opts.on("nobytesplit") || !self.ret_byte {
            return false;
        }
        let i = &self.ins[k];
        let o = &i.ops;
        if o.is_empty() || o[0].typ != OP_REG || o[0].size != 1 || canon(o[0].reg) != r || o[0].reg.ends_with('h') {
            return false;
        }
        let m = i.m();
        if !(m.starts_with("set") || m == "mov" && o[1].typ == OP_IMM
            || m == "xor" && o[1].typ == OP_REG && o[1].reg == o[0].reg) {
            return false;
        }
        let b8 = |n: &str| matches!(n, "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl")
            || (n.starts_with('r') && n.ends_with('b') && n[1..n.len() - 1].parse::<u32>().map_or(false, |x| (8..16).contains(&x)));
        let uses: Vec<usize> = self.reach_defs.iter().filter(|((_, r2), ds)| *r2 == r && ds.contains(&(K::I(k), r)))
            .map(|((k2, _), _)| *k2).collect();
        if uses.is_empty() {
            return false;
        }
        for k2 in uses {
            let j = &self.ins[k2];
            if is_ret(j) {
                if r != "rax" {
                    return false;
                }
                continue;
            }
            let rd: Vec<&Op> = j.ops.iter().filter(|x| x.typ == OP_REG && canon(x.reg) == r).collect();
            let mem = j.ops.iter().any(|x| x.typ == OP_MEM
                && (x.base.map(canon) == Some(r) || x.index.map(canon) == Some(r)));
            if mem || rd.is_empty() || rd.iter().any(|x| !b8(x.reg)) || j.m() == "call" || self.is_tailjmp(j) {
                return false;
            }
        }
        true
    }

    fn var_read(&self, k: usize, r: Reg) -> String {
        if self.opts.on("zeroconst") && self.zero_reg(k, r) {
            return "0".into();
        }
        match self.reach_defs.get(&(k, r)) {
            Some(ds) if !ds.is_empty() => {
                self.names.get(&self.find(first_def(ds))).cloned().unwrap_or_else(|| format!("_u_{}", r))
            }
            _ => format!("_u_{}", r),
        }
    }

    fn var_written(&self, k: usize, r: Reg) -> String {
        self.names.get(&self.find((K::I(k), r))).cloned().unwrap_or_else(|| format!("_w_{}", r))
    }

    // ---- the frame
    fn is_eh(&self) -> bool {
        if let Some(v) = EH.with(|e| e.borrow().get(&self.va).copied()) {
            return v;
        }
        let v = self.img.with_eh(|e| matches!(eh64::funcinfo_of(e, self.va), Ok(Some(_)))).unwrap_or(false);
        EH.with(|e| e.borrow_mut().insert(self.va, v));
        v
    }

    fn prologue(&mut self) -> LR<HashSet<usize>> {
        let ins = self.ins.clone();
        let mut out = HashSet::new();
        self.r11_frame = ins[0].m() == "mov" && ins[0].op_str == "r11, rsp";
        self.eh_help = None;
        if self.r11_frame {
            out.insert(0);
        }
        let mut saves: BTreeMap<i64, Reg> = BTreeMap::new();
        self.spilled.clear();
        let (mut rsp, mut rbp): (i64, Option<i64>) = (0, None);
        self.rsp_at.clear();
        self.rbp_at.clear();
        let mut at: HashMap<i64, (i64, Option<i64>)> = HashMap::new();
        at.insert(ins[0].address as i64, (0, None));
        let argrx: Vec<&str> = ARGR.iter().chain(ARGX.iter()).copied().collect();
        for bn in 0..self.bl.len() {
            let b = self.bl[bn].clone();
            let a0 = ins[b[0]].address as i64;
            if let Some(&(x, y)) = at.get(&a0) {
                rsp = x;
                rbp = y;
            }
            for &k in &b {
                let i = &ins[k];
                self.rsp_at.insert(k, rsp);
                self.rbp_at.insert(k, rbp);
                let (m, ops) = (i.m(), &i.ops);
                if m == "push" {
                    let r = if ops[0].typ == OP_REG { Some(canon(ops[0].reg)) } else { None };
                    if r.map_or(false, |r| is_callee_saved(r) && self.entry_only(k, r)) {
                        out.insert(k);
                    } else if r.is_none() {
                        return unsup("push of a non-register");
                    }
                    rsp -= 8;
                } else if m == "pop" {
                    let r = canon(ops[0].reg);
                    if !is_callee_saved(r) {
                        return unsup("pop of a scratch register");
                    }
                    out.insert(k);
                    rsp += 8;
                } else if matches!(m, "sub" | "add") && ops[0].typ == OP_REG && ops[0].reg == "rsp" {
                    let mut n = if ops[1].typ == OP_IMM { Some(ops[1].imm) } else { None };
                    if n.is_none() && m == "sub" && k >= 2 && i.op_str == "rsp, rax" && ins[k - 1].m() == "call"
                        && ins[k - 2].m() == "mov" && ins[k - 2].op_str.starts_with("eax, ")
                        && ins[k - 2].ops[1].typ == OP_IMM {
                        n = Some(ins[k - 2].ops[1].imm);
                        out.insert(k - 2);
                        out.insert(k - 1);
                    }
                    let Some(n) = n else { return unsup("rsp adjusted by a register (alloca)") };
                    rsp += if m == "sub" { -n } else { n };
                    out.insert(k);
                } else if m == "lea" && ops[0].typ == OP_REG && ops[0].reg == "rbp" && ops[1].base == Some("rsp")
                    && ops[1].index.is_none() {
                    rbp = Some(rsp + ops[1].disp);
                    out.insert(k);
                } else if m == "mov" && i.op_str == "rbp, rsp" {
                    rbp = Some(rsp);
                    out.insert(k);
                } else if m == "mov" && ops[0].typ == OP_MEM && ops[0].size == 8 && bn == 0 && ops[1].typ == OP_IMM
                    && ops[1].imm == -2 && self.is_eh() && self.frame_off(k, &ops[0], rsp, rbp).is_some() {
                    self.eh_help = self.frame_off(k, &ops[0], rsp, rbp);
                    out.insert(k);
                } else if matches!(m, "mov" | "movaps" | "movdqa" | "movups") && ops[0].typ == OP_MEM
                    && ops[1].typ == OP_REG {
                    let r = canon(ops[1].reg);
                    let fo = self.frame_off(k, &ops[0], rsp, rbp);
                    if fo.is_some() && is_callee_saved(r) && self.entry_only(k, r) {
                        saves.insert(fo.unwrap(), r);
                        out.insert(k);
                    } else if let Some(fo) = fo {
                        if (8..0x28).contains(&fo) && argrx.contains(&r)
                            && (fo - 8) / 8 == (argrx.iter().position(|x| *x == r).unwrap() % 4) as i64
                            && self.entry_only(k, r) {
                            out.insert(k);
                            self.spilled.insert((fo - 8) / 8);
                        }
                    }
                } else if matches!(m, "mov" | "movaps" | "movdqa" | "movups") && ops[0].typ == OP_REG
                    && ops[1].typ == OP_MEM {
                    let r = canon(ops[0].reg);
                    let fo = self.frame_off(k, &ops[1], rsp, rbp);
                    if let Some(fo) = fo {
                        if saves.get(&fo) == Some(&r) {
                            out.insert(k);
                        }
                    }
                }
                if m == "jmp" && ops[0].typ == OP_IMM && self.bstart.contains_key(&(ops[0].imm as u64)) {
                    at.entry(ops[0].imm).or_insert((rsp, rbp));
                } else if ccof(m).is_some() || m.starts_with('j') {
                    if !ops.is_empty() && ops[0].typ == OP_IMM {
                        at.entry(ops[0].imm).or_insert((rsp, rbp));
                    }
                }
                if let Some(sw) = self.switches.get(&i.address) {
                    for &(_, t) in &sw.cases {
                        at.entry(t as i64).or_insert((rsp, rbp));
                    }
                    at.entry(sw.default as i64).or_insert((rsp, rbp));
                }
            }
            let last = &ins[*b.last().unwrap()];
            if !(last.m() == "jmp" || is_ret(last)) && bn + 1 < self.bl.len() {
                at.entry(ins[self.bl[bn + 1][0]].address as i64).or_insert((rsp, rbp));
            }
        }
        self.saves = saves;
        for (k, i) in ins.iter().enumerate() {
            let ops = &i.ops;
            if matches!(i.m(), "mov" | "movss" | "movsd") && ops.len() == 2 && ops[0].typ == OP_MEM && ops[1].typ == OP_REG {
                let r = canon(ops[1].reg);
                let fo = self.frame_off(k, &ops[0], *self.rsp_at.get(&k).expect("KeyError"), *self.rbp_at.get(&k).expect("KeyError"));
                if let Some(fo) = fo {
                    if (8..0x28).contains(&fo) && argrx.contains(&r)
                        && (fo - 8) / 8 == (argrx.iter().position(|x| *x == r).unwrap() % 4) as i64 && self.entry_only(k, r) {
                        self.spilled.insert((fo - 8) / 8);
                    }
                }
            }
        }
        Ok(out)
    }

    fn frame_off(&self, k: usize, op: &Op, rsp: i64, rbp: Option<i64>) -> Option<i64> {
        if op.typ != OP_MEM || op.index.is_some() {
            return None;
        }
        match op.base {
            Some("rsp") => Some(rsp + op.disp),
            Some("rbp") if rbp.is_some() => Some(rbp.unwrap() + op.disp),
            Some("r11") if self.r11_frame && {
                let ds = self.rd(k, "r11");
                ds.len() == 1 && ds.contains(&(K::I(0), intern("r11")))
            } => Some(op.disp),
            _ => None,
        }
    }

    fn fo_at(&self, k: usize, op: &Op) -> Option<i64> {
        self.frame_off(k, op, self.rsp_at[&k], self.rbp_at[&k])
    }

    fn frame_name(&mut self, off: i64, ty: &str) -> LR<String> {
        if (8..0x28).contains(&off) && !self.spilled.contains(&((off - 8) / 8))
            && (self.opts.get_str("home") != Some("param") || !self.reg_param(((off - 8) / 8) as usize)) {
            return Ok(if (off - 8) % 8 == 0 {
                format!("_lh{}:{}", (off - 8) / 8, ty)
            } else {
                format!("_lh{}_{}:{}", (off - 8) / 8, (off - 8) % 8, ty)
            });
        }
        if off >= 8 {
            let p = if off < 0x28 { (off - 8) / 8 } else { 4 + (off - 0x28) / 8 };
            if (off - 8) % 8 != 0 {
                return unsup("unaligned argument slot");
            }
            self.args_read.entry(p as usize).or_insert_with(|| ty.to_string());
            return Ok(format!("_a{}:{}", p, ty));
        }
        if off == 0 {
            return unsup("the return address read");
        }
        if let Some(fr) = self.frame_region {
            if fr.0 <= off && off < fr.1 {
                return Ok(format!("[_frame:1008+{}]:{}", off - fr.0, ty));
            }
        }
        if matches!(ty, "a016" | "b016" | "c016") {
            let s = match ty { "a016" => "", "b016" => "i", _ => "d" };
            return Ok(format!("_l{}v{}:{}", -off, s, ty));
        }
        Ok(format!("_l{}:{}", -off, ty))
    }

    fn find_frame_region(&mut self) {
        self.frame_region = None;
        if self.opts.on("noframe") {
            return;
        }
        let ins = self.ins.clone();
        let mut leas: BTreeSet<i64> = BTreeSet::new();
        let mut acc: Vec<(i64, i64)> = vec![];
        let npush_top = self.pro.iter().filter(|k| ins[**k].m() == "push").map(|k| self.rsp_at[k]).chain([0]).min().unwrap();
        for (k, i) in ins.iter().enumerate() {
            if self.pro.contains(&k) {
                continue;
            }
            for op in &i.ops {
                if op.typ != OP_MEM {
                    continue;
                }
                let Some(fo) = self.fo_at(k, op) else { continue };
                if fo >= npush_top || self.saves.contains_key(&fo) {
                    continue;
                }
                if i.m() == "lea" {
                    leas.insert(fo);
                } else {
                    acc.push((fo, op.size as i64));
                }
            }
            for op in &i.ops {
                if op.typ == OP_MEM && op.index.is_some() && op.base.is_some()
                    && (op.base == Some("rsp") || op.base == Some("rbp") && self.rbp_at.get(&k).copied().flatten().is_some()) {
                    let fo = (if op.base == Some("rsp") { self.rsp_at[&k] } else { self.rbp_at[&k].unwrap() }) + op.disp;
                    leas.insert(fo);
                    acc.push((fo, op.size as i64));
                }
            }
        }
        if leas.is_empty() {
            return;
        }
        let lo = *leas.iter().min().unwrap();
        let mut hi = self.saves.keys().filter(|&&fo| lo < fo && fo < npush_top).copied().chain([npush_top]).min().unwrap();
        if hi <= lo && (8..0x28).contains(&lo) {
            hi = 0x28;
            for p in (lo - 8) / 8..4 {
                self.spilled.remove(&p);
            }
        }
        if self.opts.get_str("frame") != Some("wide") {
            let mut c: Vec<i64> = acc.iter().filter(|(fo, _)| *fo >= lo).map(|(fo, n)| fo + n).collect();
            c.push(lo + 8);
            if self.opts.on("framelea") {
                c.extend(leas.iter().filter(|&&fo| fo < hi).map(|fo| fo + 8));
            }
            let top = *c.iter().max().unwrap();
            hi = (lo + (top - lo + 7).div_euclid(8) * 8).min(hi);
        }
        self.frame_region = Some((lo, hi));
        self.lines.push(format!("F frame {}", hi - lo));
    }

    fn reg_param(&self, p: usize) -> bool {
        self.reg_params.contains(&p)
    }

    // ---- operands
    fn is_sse(&self, i: &Ins) -> bool {
        let m = i.m();
        sse_ops(m).is_some() || sse_moves(m).is_some() || SSE_CMP.contains(&m) || matches!(m,
            "xorps" | "xorpd" | "cvtsi2ss" | "cvtsi2sd" | "cvttss2si" | "cvttsd2si" | "cvtss2sd" | "cvtsd2ss" | "movd"
            | "movq" | "cvtps2pd" | "cvtpd2ps" | "sqrtss" | "maxss" | "minss" | "cvtdq2pd" | "sqrtsd")
    }

    fn src_ty(&self, i: &Ins) -> &'static str {
        match i.m() {
            "cvtsd2ss" | "cvtpd2ps" | "cvttsd2si" | "cvtsd2si" => "e008",
            "cvtss2sd" | "cvtps2pd" | "cvttss2si" | "cvtss2si" => "e004",
            _ => self.sse_ty(i),
        }
    }

    fn sse_ty(&self, i: &Ins) -> &'static str {
        let m = i.m();
        if m == "cvtpd2ps" {
            return "e004";
        }
        if m.ends_with("sd") || m.ends_with("pd") || matches!(m, "cvtsi2sd" | "cvtss2sd" | "movapd") { "e008" } else { "e004" }
    }

    fn gaddr(&self, i: &Ins, op: &Op) -> u64 {
        (i.address as i64 + i.size as i64 + op.disp) as u64
    }

    /// opnd(k, op): `opi` is the operand's index in instruction k (None for a made-up register operand)
    fn opnd(&mut self, k: usize, op: &Op, opi: Option<usize>, ty_hint: Option<&str>) -> LR<String> {
        let ins = self.ins.clone();
        let i = &ins[k];
        let (rsp, rbp) = (self.rsp_at[&k], self.rbp_at[&k]);
        if op.typ == OP_REG {
            let n = op.reg;
            if is_xmm(n) {
                let t = ty_hint.map(|s| s.to_string()).unwrap_or_else(|| self.sse_ty(i).to_string());
                return self.xread(k, n, &t);
            }
            let v = self.var_read(k, canon(n));
            return Ok(format!("{}:{}", v, rty(op.size)));
        }
        if op.typ == OP_IMM {
            let v = op.imm as i128;
            if op.size == 8 && self.img.dir64.contains(&(i.address + i.size - 8)) {
                return Ok(format!("?ga_{:x}@@3HA:1008", op.imm as u64));
            }
            let mut ty = rty(op.size);
            let bits = 8 * op.size as u32;
            let mut v = v & mask(bits);
            if ty == "1008" && (v >> 63) != 0 {
                v -= 1i128 << 64;
            }
            if ty == "2004" {
                ty = "1004";
                if (v >> 31) != 0 {
                    v -= 1i128 << 32;
                }
            }
            return Ok(format!("{}:{}", v, ty));
        }
        let mut ty: String = ty_hint.map(|s| s.to_string()).unwrap_or_else(|| mty(op.size).to_string());
        if self.is_sse(i) && ty_hint.is_none() && !matches!(i.m(), "cvtsi2ss" | "cvtsi2sd" | "movd" | "movq") {
            ty = if op.size == 8 { "e008".into() } else { "e004".into() };
        }
        if op.seg {
            return unsup("segment operand (TLS)");
        }
        let base = op.base;
        let idx = op.index;
        if base.is_some() && !self.tls_base.is_empty() {
            let tb = |r: Reg| -> bool {
                let ds = self.rd(k, canon(r));
                !ds.is_empty() && ds.iter().all(|d| ki(d).map_or(false, |x| self.tls_base.contains(&x)))
            };
            let b = base.unwrap();
            if idx.is_none() && tb(b) {
                let ts = self.img.tls_start().ok_or_else(|| LErr { kind: "TypeError".into(), msg: "tls".into() })?;
                return Ok(format!("?gt_{:x}@@3HA:{}", (ts as i64 + op.disp) as u64, ty));
            }
            if let Some(ix) = idx {
                if op.scale == 1 && (tb(b) || tb(ix)) {
                    let off = if tb(b) { ix } else { b };
                    let ds = self.rd(k, canon(off));
                    let all = !ds.is_empty() && ds.iter().all(|d| ki(d).map_or(false, |x| ins[x].m() == "mov" && ins[x].ops[1].typ == OP_IMM));
                    let vals: BTreeSet<i64> = ds.iter().filter_map(|d| ki(d))
                        .filter(|&x| ins[x].m() == "mov" && ins[x].ops[1].typ == OP_IMM).map(|x| ins[x].ops[1].imm).collect();
                    if vals.len() == 1 && all {
                        let ts = self.img.tls_start().ok_or_else(|| LErr { kind: "TypeError".into(), msg: "tls".into() })?;
                        return Ok(format!("?gt_{:x}@@3HA:{}", (ts as i64 + vals.iter().next().unwrap() + op.disp) as u64, ty));
                    }
                    return unsup("TLS access through a computed offset");
                }
            }
        }
        if base == Some("rip") {
            return Ok(format!("?g_{:x}@@3HA:{}", self.gaddr(i, op), ty));
        }
        let fo = self.frame_off(k, op, rsp, rbp);
        if fo == Some(0) && i.m() == "mov" && i.ops[0].typ == OP_REG && opi == Some(1) && ty == "1008" {
            let t = self.temp("1008");
            self.intrin(k, "_ReturnAddress", Some(&t), &[]);
            return Ok(t);
        }
        if let Some(fo) = fo {
            let nm = self.frame_name(fo, &ty)?;
            let key = baseof(&nm).to_string();
            self.slot_tys.entry(key.clone()).or_default().insert(ty.clone());
            if i.m() == "mov" && opi == Some(0) && !ty.starts_with('e') {
                let src = &i.ops[1];
                let z = src.typ == OP_IMM && src.imm == 0 || self.is_zero(k, src);
                self.slot_tys.get_mut(&key).unwrap().insert(if z { "z".into() } else { "nz".into() });
            }
            return Ok(nm);
        }
        if idx.is_some() && (base == Some("rsp") || base == Some("rbp") && rbp.is_some()) {
            let fr = self.frame_region;
            let fo = Some(if base == Some("rsp") { rsp } else { rbp.unwrap() } + op.disp);
            match (fr, fo) {
                (Some(fr), Some(fo)) if fr.0 <= fo && fo < fr.1 => {
                    return Ok(format!("[_frame:1008+{}:1008{}+{}]:{}", self.var_read(k, canon(idx.unwrap())),
                                      if op.scale > 1 { format!("*{}", op.scale) } else { String::new() }, fo - fr.0, ty));
                }
                _ => return unsup("indexed frame access (a local array)"),
            }
        }
        let mut terms = vec![];
        if let Some(b) = base {
            terms.push(format!("{}:1008", self.var_read(k, canon(b))));
        }
        if let Some(x) = idx {
            terms.push(format!("{}:1008{}", self.var_read(k, canon(x)),
                               if op.scale > 1 { format!("*{}", op.scale) } else { String::new() }));
        }
        if op.disp != 0 {
            terms.push(format!("{}", op.disp));
        }
        if base.is_none() && idx.is_none() {
            return Ok(format!("?g_{:x}@@3HA:{}", op.disp as u64, ty));
        }
        Ok(format!("[{}]:{}", terms.join("+"), ty))
    }

    fn dst(&mut self, k: usize, opi: usize, ty_hint: Option<&str>) -> LR<String> {
        let ins = self.ins.clone();
        let i = &ins[k];
        let op = &i.ops[opi];
        if op.typ == OP_REG {
            let n = op.reg;
            if is_xmm(n) {
                return Ok(format!("{}:{}", self.var_written(k, n), ty_hint.unwrap_or(self.sse_ty(i))));
            }
            return Ok(format!("{}:{}", self.var_written(k, canon(n)), rty(op.size)));
        }
        self.opnd(k, op, Some(opi), ty_hint)
    }

    /// opnd of instruction k's operand n
    fn on(&mut self, k: usize, n: usize, hint: Option<&str>) -> LR<String> {
        let op = self.ins[k].ops[n].clone();
        self.opnd(k, &op, Some(n), hint)
    }

    fn temp(&mut self, ty: &str) -> String {
        self.ntemp += 1;
        format!("t{}:{}", self.ntemp, ty)
    }

    fn emit(&mut self, k: usize, op: &str, dsts: &[String], srcs: &[String], notes: &str) {
        static BASES: OnceLock<Regex> = OnceLock::new();
        let re = BASES.get_or_init(|| Regex::new(r"([\w?@$]+:[0-9a-f]{4})").unwrap());
        let joined: Vec<&str> = dsts.iter().chain(srcs.iter()).filter(|t| t.starts_with('['))
            .map(|t| t.split(']').next().unwrap()).collect();
        let joined = joined.join(" ");
        let bases: Vec<&str> = re.find_iter(&joined).map(|m| m.as_str()).collect();
        let mut srcs: Vec<String> = srcs.to_vec();
        if let Some(last) = srcs.last().cloned() {
            if !last.starts_with('[') && bases.iter().any(|b| last.split(':').next() == b.split(':').next()) {
                srcs.push(last);
            }
        }
        self.lines.push(format!("I {:x} {} 0 0 | {} <- {}{}", self.ins[k].address, op, dsts.join(" "), srcs.join(" "),
                                if notes.is_empty() { String::new() } else { format!(" ; {}", notes) }));
    }

    // ---- calls
    fn call_args(&mut self, k: usize, tail: bool, decide: bool) -> LR<Vec<String>> {
        let stack = self.out_slots.get(&k).cloned().unwrap_or_default();
        let nstack = stack.keys().map(|j| j + 1).chain([0]).max().unwrap() as usize;
        let mut arity = 0usize;
        let mut kinds: Vec<Option<char>> = vec![];
        for p in 0..4 {
            let (r, x) = (intern(ARGR[p]), intern(ARGX[p]));
            if self.explicit(k, x) && self.explicit(k, r) && self.arg_only(k, r) && !self.arg_only(k, x) {
                self.xleft = true;
            }
            if self.explicit(k, x) && !(self.opts.on("xleft") && self.explicit(k, r) && self.arg_only(k, r)
                && !self.arg_only(k, x)) {
                kinds.push(Some('x'));
                arity = p + 1;
            } else if self.explicit(k, r) {
                kinds.push(Some('r'));
                arity = p + 1;
            } else if tail && (self.entry_only(k, r) || self.entry_only(k, x)) && p < self.own_arity {
                kinds.push(Some(if self.args_read.get(&p).map_or(false, |t| t.starts_with('e')) { 'x' } else { 'r' }));
                arity = p + 1;
            } else if self.entry_only(k, r) && self.args_read.get(&p).map_or(false, |t| !t.starts_with('e'))
                && self.passes_entry(k, r) {
                kinds.push(Some('r'));
                arity = p + 1;
            } else {
                kinds.push(None);
            }
        }
        if nstack == 0 && kinds[..arity].contains(&None) {
            self.holes = true;
        }
        if self.opts.on("argtrim") && nstack == 0 && kinds[..arity].contains(&None) {
            arity = kinds.iter().position(|x| x.is_none()).unwrap();
        }
        let i0 = self.ins[k].ops.first().cloned();
        let forced = match &i0 {
            Some(o) if o.typ == OP_IMM => self.opts.callsig(o.imm as u64),
            _ => None,
        };
        if let Some(f) = forced {
            let n = f.len().min(4);
            kinds = f[..n].iter().map(|c| Some(*c)).collect();
            kinds.extend(std::iter::repeat(None).take(4 - n));
            arity = if nstack > 0 { arity.max(n) } else { n };
        }
        if nstack > 0 {
            arity = 4 + nstack;
        }
        let mut toks = vec![];
        for p in 0..arity {
            if p >= 4 {
                let j = (p - 4) as i64;
                let Some(&kk) = stack.get(&j) else {
                    if tail {
                        toks.push(format!("_a{}:1008", p));
                        continue;
                    }
                    return unsup("an outgoing argument slot the code does not write");
                };
                if !decide {
                    let so = self.ins[kk].ops.clone();
                    let mut ty = mty(so[0].size).to_string();
                    if self.is_sse(&self.ins[kk].clone()) {
                        ty = if so[0].size == 8 { "e008".into() } else { "e004".into() };
                    }
                    let hint = if ty.starts_with('e') { Some(ty.as_str()) } else { None };
                    let t = self.opnd(kk, &so[1], Some(1), hint)?;
                    toks.push(t);
                    if !ty.starts_with('e') && toks.last().unwrap().ends_with(":2004") {
                        let l = toks.pop().unwrap();
                        toks.push(format!("{}:1004", &l[..l.len() - 5]));
                    }
                }
                continue;
            }
            let kd = kinds[p];
            let r = intern(if kd == Some('x') { ARGX[p] } else { ARGR[p] });
            self.real_maybe.insert((k, r));
            if decide {
                continue;
            }
            if kd == Some('x') {
                let t = self.xmm_ty_at(k, r);
                toks.push(self.xread(k, r, t)?);
            } else {
                toks.push(format!("{}:{}", self.var_read(k, r), self.width_at(k, r)));
            }
        }
        Ok(toks)
    }

    fn arg_only(&self, k: usize, r: Reg) -> bool {
        let ds = self.rd(k, r);
        for ((kk, rr), dd) in &self.reach_defs {
            if *rr != r || dd.is_disjoint(&ds) {
                continue;
            }
            let i = &self.ins[*kk];
            if i.m() == "call" || self.is_tailjmp(i) || is_ret(i) {
                continue;
            }
            if self.acc[*kk].0.contains(r) {
                return false;
            }
        }
        true
    }

    fn passes_entry(&self, k: usize, r: Reg) -> bool {
        if !self.opts.on("callee_args") {
            return false;
        }
        let i = &self.ins[k];
        if i.ops.is_empty() || i.ops[0].typ != OP_IMM {
            return false;
        }
        argr_index(r).unwrap() < callee_arity(self.img, i.ops[0].imm as u64, 0)
    }

    fn width_at(&self, k: usize, r: Reg) -> String {
        let mut ws: BTreeSet<String> = BTreeSet::new();
        for d in self.rd(k, r) {
            let Some(dk) = ki(&d) else {
                let p = argr_index(r);
                ws.insert(match p {
                    Some(p) => self.args_read.get(&p).cloned().unwrap_or_else(|| "1008".into()),
                    None => "1008".into(),
                });
                continue;
            };
            let i = &self.ins[dk];
            match i.ops.first() {
                Some(op) if op.typ == OP_REG && canon(op.reg) == r => {
                    ws.insert(if i.m().starts_with("set") && self.setcc_wide(dk) { "2004".into() } else { rty(op.size).into() });
                }
                _ => {
                    ws.insert("1008".into());
                }
            }
        }
        let one = |s: &str| ws.len() == 1 && ws.contains(s);
        if one("2004") || one("1004") {
            return "1004".into();
        }
        if one("2001") {
            return "2001".into();
        }
        if one("2002") {
            return "2002".into();
        }
        "1008".into()
    }

    fn xmm_ty_at(&self, k: usize, x: Reg) -> &'static str {
        let mut ts: BTreeSet<String> = BTreeSet::new();
        for d in self.rd(k, x) {
            let Some(dk) = ki(&d) else {
                let p = argx_index(x);
                ts.insert(match p {
                    Some(p) => self.args_read.get(&p).cloned().unwrap_or_else(|| "e004".into()),
                    None => "e004".into(),
                });
                continue;
            };
            let i = &self.ins[dk];
            match i.m() {
                "cvtss2sd" | "cvtsi2sd" => {
                    ts.insert("e008".into());
                }
                "cvtsd2ss" | "cvtsi2ss" => {
                    ts.insert("e004".into());
                }
                _ => {
                    ts.insert(self.sse_ty(i).into());
                }
            }
        }
        if ts.len() == 1 && ts.contains("e008") { "e008" } else { "e004" }
    }

    fn find_out_slots(&mut self) {
        self.out_slots.clear();
        self.arg_store.clear();
        let ins = self.ins.clone();
        let mut local: HashSet<i64> = HashSet::new();
        for (k, i) in ins.iter().enumerate() {
            if self.pro.contains(&k) {
                continue;
            }
            for (n, op) in i.ops.iter().enumerate() {
                if op.typ != OP_MEM {
                    continue;
                }
                let Some(fo) = self.fo_at(k, op) else { continue };
                if i.m() == "lea" || op.access & AC_READ != 0 || n > 0 {
                    let e = if i.m() != "lea" { (op.size as i64).max(1) } else { 1 };
                    for d in 0..e {
                        local.insert(fo + d);
                    }
                    if i.m() == "lea" {
                        for d in 0..64 {
                            local.insert(fo + d);
                        }
                    }
                }
            }
        }
        for b in self.bl.clone() {
            let mut pend: BTreeMap<i64, usize> = BTreeMap::new();
            for &k in &b {
                let i = &ins[k];
                if i.m() == "call" {
                    let mut n = 0;
                    while pend.contains_key(&n) {
                        n += 1;
                    }
                    if n > 0 {
                        let m: BTreeMap<i64, usize> = (0..n).map(|j| (j, pend[&j])).collect();
                        self.arg_store.extend(m.values().copied());
                        self.out_slots.insert(k, m);
                    }
                    pend.clear();
                    continue;
                }
                for (n, op) in i.ops.iter().enumerate() {
                    let fo = if !self.pro.contains(&k) { self.fo_at(k, op) } else { None };
                    if let Some(fo) = fo {
                        let disp = fo - self.rsp_at[&k];
                        if disp >= 0x20 && fo < 0 {
                            let j = (disp - 0x20) / 8;
                            if n == 0 && matches!(i.m(), "mov" | "movss" | "movsd") && i.ops.len() == 2
                                && (disp - 0x20) % 8 == 0 && i.ops[1].typ != OP_MEM && !local.contains(&fo) {
                                pend.insert(j, k);
                            } else if pend.contains_key(&j) {
                                pend.remove(&j);
                            }
                        }
                    }
                }
            }
        }
    }

    fn tls_index_def(&self, j: usize, ir: Reg, k: usize) -> Option<usize> {
        let r = canon(ir);
        let ds = self.rd(j, r);
        if ds.len() == 1 {
            let d = ds.iter().next().unwrap();
            if let Some(dk) = ki(d) {
                if self.ins[dk].m() == "mov" && self.ins[dk].op_str.contains("rip") {
                    return Some(dk);
                }
            }
        }
        (k.saturating_sub(6)..j).find(|&q| self.ins[q].m() == "mov" && self.ins[q].ops[0].typ == OP_REG
            && canon(self.ins[q].ops[0].reg) == r && self.ins[q].op_str.contains("rip"))
    }

    fn find_tls(&mut self) -> LR<()> {
        self.tls_base.clear();
        self.tls_skip.clear();
        self.tls_addr.clear();
        let ins = self.ins.clone();
        for (k, i) in ins.iter().enumerate() {
            if !(i.m() == "mov" && i.op_str.contains("gs:[0x58]")) {
                continue;
            }
            let b = i.ops[0].reg;
            let hi = (k + 14).min(ins.len());
            let adds: Vec<usize> = (k + 1..hi).filter(|&q| ins[q].m() == "add" && ins[q].ops[1].typ == OP_MEM
                && ins[q].ops[1].base == Some(b) && ins[q].ops[1].scale == 8).collect();
            for &q in &adds {
                let r = canon(ins[q].ops[0].reg);
                let ds = self.rd(q, r);
                let d = if ds.len() == 1 { ds.iter().next().copied() } else { None };
                let ok = d.and_then(|d| ki(&d)).filter(|&dk| ins[dk].m() == "mov" && ins[dk].ops[1].typ == OP_IMM);
                let Some(dk) = ok else { return unsup("TLS address shape") };
                let ts = self.img.tls_start().ok_or_else(|| LErr { kind: "TypeError".into(), msg: "tls".into() })?;
                self.tls_addr.insert(q, (ts as i64 + ins[dk].ops[1].imm) as u64);
                self.tls_skip.insert(dk);
            }
            let j = (k + 1..hi).find(|&q| ins[q].m() == "mov" && ins[q].ops[1].typ == OP_MEM
                && ins[q].ops[1].base == Some(b) && ins[q].ops[1].scale == 8);
            if j.is_none() && !adds.is_empty() {
                let q0 = *adds.iter().min().unwrap();
                let ir = ins[q0].ops[1].index.unwrap_or("");
                let Some(q) = self.tls_index_def(q0, ir, k) else { return unsup("TLS index load") };
                self.tls_skip.insert(q);
                self.tls_skip.insert(k);
                continue;
            }
            let Some(j) = j else { return unsup("TLS access shape") };
            let ir = ins[j].ops[1].index.unwrap_or("");
            let Some(q) = self.tls_index_def(j, ir, k) else { return unsup("TLS index load") };
            self.tls_skip.extend([q, k, j]);
            self.tls_base.insert(j);
        }
        Ok(())
    }

    fn cc_of(jm: &str, fl: &str) -> Option<&'static str> {
        match fl {
            "f" => fcc(jm),
            "bt" => match jm { "jb" => Some("ne"), "jae" => Some("e"), _ => None },
            "neg" => match jm { "jb" => Some("ne"), "jae" => Some("e"), "je" => Some("e"), "jne" => Some("ne"), _ => None },
            _ => ccof(jm),
        }
    }

    // ---- division by a constant
    fn find_divs(&mut self) -> LR<()> {
        self.div_at.clear();
        self.div_res.clear();
        self.div_skip.clear();
        let mut users: HashMap<Def, BTreeSet<(usize, Reg)>> = HashMap::new();
        for ((kk, r), ds) in &self.reach_defs {
            if self.acc[*kk].0.contains(r) {
                for d in ds {
                    users.entry(*d).or_default().insert((*kk, *r));
                }
            }
        }
        let ins = self.ins.clone();
        for (k, i) in ins.iter().enumerate() {
            if !matches!(i.m(), "imul" | "mul") || i.ops.len() != 1 {
                continue;
            }
            match self.div_one(k, i, &users) {
                Ok(()) => {}
                Err(e) if e.kind == "Unsupported" => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn div_one(&mut self, k: usize, i: &Ins, users: &HashMap<Def, BTreeSet<(usize, Reg)>>) -> LR<()> {
        let w = i.ops[0].size;
        if w != 4 && w != 8 {
            return unsup("multiply-high width");
        }
        let signed = i.m() == "imul";
        let bits = 8 * w as u32;
        let msk = mask(bits);
        let mut chain: Vec<Def> = vec![];
        let (mut kk, mut r) = (k, intern("rax"));
        let mi;
        loop {
            let ds = self.rd(kk, r);
            if ds.len() != 1 {
                return unsup("multiplier");
            }
            let dm = *ds.iter().next().unwrap();
            let Some(dk) = ki(&dm) else { return unsup("multiplier") };
            let x = &self.ins[dk];
            if !matches!(x.m(), "mov" | "movabs") || x.ops[0].typ != OP_REG {
                return unsup("multiplier");
            }
            chain.push(dm);
            if x.ops[1].typ == OP_IMM {
                mi = x.clone();
                break;
            }
            if x.ops[1].typ != OP_REG || chain.len() > 3 {
                return unsup("multiplier");
            }
            kk = dk;
            r = canon(x.ops[1].reg);
        }
        let big_m = mi.ops[1].imm as i128 & msk;
        let xop = &i.ops[0];
        let xreg = if xop.typ == OP_REG { Some(canon(xop.reg)) } else { None };
        let xdefs = xreg.map(|x| self.reach_defs.get(&(k, x)).cloned());
        if xreg == Some("rax") {
            return unsup("x in rax");
        }
        if users.get(&(K::I(k), intern("rax"))).map_or(false, |s| !s.is_empty()) {
            return unsup("low half used");
        }
        let mut mskip: HashSet<usize> = HashSet::new();
        for (n, d) in chain.iter().enumerate() {
            let want: BTreeSet<(usize, Reg)> = if n == 0 {
                [(k, intern("rax"))].into_iter().collect()
            } else {
                [(ki(&chain[n - 1]).unwrap(), d.1)].into_iter().collect()
            };
            if users.get(d).cloned().unwrap_or_default() != want {
                break;
            }
            mskip.insert(ki(d).unwrap());
        }
        let sx = |v: i128, b: u32| -> i128 {
            let v = v & mask(b);
            if b > 0 && (v >> (b - 1)) != 0 { v - (1i128 << b) } else { v }
        };
        let mut tests: Vec<i128> = vec![1, 2, 3, 7, 100, 12345, 99999, (1i128 << (bits - 2)) + 12345, msk >> 1,
                                        (1i128 << (bits - 1)) - 7];
        if signed {
            let neg: Vec<i128> = tests.iter().map(|t| -t).collect();
            tests.extend(neg);
            tests.push(-(1i128 << (bits - 1)));
        }
        let rdx = intern("rdx");
        let mul_def: Def = (K::I(k), rdx);
        let mut s_map: HashMap<Def, Option<usize>> = HashMap::new();
        s_map.insert(mul_def, None);
        let ins = self.ins.clone();

        struct Ctx<'c> {
            ins: &'c [Ins],
            rdefs: &'c BTreeMap<(usize, Reg), BTreeSet<Def>>,
            xreg: Option<Reg>,
            xdefs: Option<Option<BTreeSet<Def>>>,
            msk: i128,
            bits: u32,
            signed: bool,
            big_m: i128,
            mul_def: Def,
        }
        fn shr(a: i128, c: i64) -> i128 {
            if c >= 127 { if a < 0 { -1 } else { 0 } } else { a >> c }
        }
        fn shl(a: i128, c: i64, b: u32) -> i128 {
            if c as u64 >= b as u64 { 0 } else { (a << c) & mask(b) }
        }
        fn value(cx: &Ctx, s: &HashMap<Def, Option<usize>>, d: Def, x: i128, memo: &mut HashMap<Def, i128>) -> LR<i128> {
            if let Some(v) = memo.get(&d) {
                return Ok(*v);
            }
            let v = if d == cx.mul_def {
                let sxv = |v: i128, b: u32| -> i128 {
                    let v = v & mask(b);
                    if (v >> (b - 1)) != 0 { v - (1i128 << b) } else { v }
                };
                let prod = (if cx.signed { sxv(x, cx.bits) } else { x & cx.msk })
                    * (if cx.signed { sxv(cx.big_m, cx.bits) } else { cx.big_m });
                (prod >> cx.bits) & cx.msk
            } else {
                run1(cx, s, ki(&d).unwrap(), x, memo)?
            };
            memo.insert(d, v);
            Ok(v)
        }
        fn src_val(cx: &Ctx, s: &HashMap<Def, Option<usize>>, kk: usize, op: &Op, x: i128, memo: &mut HashMap<Def, i128>)
                   -> LR<i128> {
            if op.typ == OP_IMM {
                return Ok(op.imm as i128 & mask(64));
            }
            if op.typ != OP_REG {
                return unsup("memory in the sequence");
            }
            let r = canon(op.reg);
            let dd = cx.rdefs.get(&(kk, r)).cloned().unwrap_or_default();
            let v = if cx.xreg.is_some() && Some(Some(dd.clone())) == cx.xdefs {
                x & cx.msk
            } else if dd.len() == 1 && s.contains_key(dd.iter().next().unwrap()) {
                value(cx, s, *dd.iter().next().unwrap(), x, memo)?
            } else {
                return unsup("outside input");
            };
            Ok(v & mask(8 * op.size as u32))
        }
        fn run1(cx: &Ctx, s: &HashMap<Def, Option<usize>>, kk: usize, x: i128, memo: &mut HashMap<Def, i128>) -> LR<i128> {
            let ii = &cx.ins[kk];
            let (m, ops) = (ii.m(), &ii.ops);
            let sz = ops[0].size;
            let b = 8 * sz as u32;
            let sxv = |v: i128, b: u32| -> i128 {
                let v = v & mask(b);
                if b > 0 && (v >> (b - 1)) != 0 { v - (1i128 << b) } else { v }
            };
            let v = if m == "mov" {
                src_val(cx, s, kk, &ops[1], x, memo)?
            } else if matches!(m, "sar" | "shr" | "shl") {
                let a = src_val(cx, s, kk, &ops[0], x, memo)?;
                let c = if ops.len() > 1 { ops[1].imm } else { 1 };
                if c < 0 {
                    return perr("ValueError", "negative shift count");
                }
                if m == "sar" { shr(sxv(a, b), c) } else if m == "shr" { shr(a, c) } else { shl(a, c, b) }
            } else if matches!(m, "add" | "sub") {
                let (a, c) = (src_val(cx, s, kk, &ops[0], x, memo)?, src_val(cx, s, kk, &ops[1], x, memo)?);
                if m == "add" { a + c } else { a - c }
            } else {
                return unsup(format!("op {}", m));
            };
            Ok(v & mask(b))
        }
        let rdefs = self.reach_defs.clone();
        let cx = Ctx { ins: &ins, rdefs: &rdefs, xreg, xdefs: xdefs.clone(), msk, bits, signed, big_m, mul_def };
        let quotient = |s: &HashMap<Def, Option<usize>>, d: Def| -> LR<Option<i128>> {
            let mut fx: Vec<(i128, i128)> = vec![];
            for &x in &tests {
                match value(&cx, s, d, x, &mut HashMap::new()) {
                    Ok(v) => {
                        if let Some(e) = fx.iter_mut().find(|e| e.0 == x) { e.1 = v } else { fx.push((x, v)) }
                    }
                    Err(e) if e.kind == "Unsupported" => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
            let sz = if d == mul_def { 8 } else { ins[ki(&d).unwrap()].ops[0].size as u32 };
            let big = if !signed { *tests.last().unwrap() } else { tests[tests.len() / 2 - 1] };
            let fb = fx.iter().find(|e| e.0 == big).unwrap().1;
            let q = if signed { sx(fb, 8 * sz) } else { fb };
            if q <= 0 {
                return Ok(None);
            }
            let fdiv = |a: i128, b: i128| a.div_euclid(b);
            let cands: BTreeSet<i128> = [fdiv(big, q), fdiv(big, q) + 1, fdiv(big, q + 1) + 1, fdiv(big + q - 1, q)].into_iter().collect();
            for dv in cands {
                if dv < 2 {
                    continue;
                }
                let mut ok = true;
                for &(x, v) in &fx {
                    let xv = if signed { sx(x, bits) } else { x & msk };
                    let want = if signed && xv.abs() < (1i128 << 52) {
                        (xv as f64 / dv as f64).trunc() as i128
                    } else {
                        (xv.abs() / dv) * if xv >= 0 { 1 } else { -1 }
                    };
                    if (want & mask(8 * sz)) != v {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return Ok(Some(dv));
                }
            }
            Ok(None)
        };
        let mut res: Option<(Def, i128)> = None;
        let mut frontier: Vec<Def> = vec![mul_def];
        while !frontier.is_empty() {
            frontier.sort_by_key(|d| ki(d).unwrap());
            let d = frontier.remove(0);
            let dv = if d != mul_def { quotient(&s_map, d)? } else { None };
            if let Some(dv) = dv {
                if dv != 0 {
                    if let Some(r0) = res {
                        if r0.0 != d {
                            return unsup("two results");
                        }
                    }
                    res = Some((d, dv));
                    continue;
                }
            }
            for &(kk, _r) in users.get(&d).cloned().unwrap_or_default().iter() {
                let ii = &ins[kk];
                let wr = &self.acc[kk].1;
                if !matches!(ii.m(), "mov" | "sar" | "shr" | "shl" | "add" | "sub") || wr.len() != 1 || ii.ops[0].typ != OP_REG {
                    continue;
                }
                let nd: Def = (K::I(kk), *wr.iter().next().unwrap());
                if !s_map.contains_key(&nd) {
                    s_map.insert(nd, Some(kk));
                    frontier.push(nd);
                }
            }
        }
        let Some((rd, dv)) = res else { return unsup("no quotient") };
        let mut need: HashSet<Def> = HashSet::new();
        let mut todo = vec![rd];
        while let Some(d) = todo.pop() {
            if need.contains(&d) || d == mul_def {
                continue;
            }
            need.insert(d);
            let dk = ki(&d).unwrap();
            for r in &self.acc[dk].0 {
                for dd in self.rd(dk, r) {
                    if s_map.contains_key(&dd) {
                        todo.push(dd);
                    }
                }
            }
        }
        let s2: Vec<Def> = s_map.keys().filter(|d| need.contains(d) || **d == mul_def).copied().collect();
        for d in &s2 {
            if *d == rd {
                continue;
            }
            for &(kk, _r) in users.get(d).cloned().unwrap_or_default().iter() {
                if !s2.iter().any(|dd| *dd != mul_def && ki(dd) == Some(kk)) {
                    return unsup("intermediate used outside");
                }
            }
        }
        let ty = format!("{}{}", if signed { "1" } else { "2" }, if w == 8 { "008" } else { "004" });
        self.div_at.insert(k, (dv, ty));
        self.div_res.insert(ki(&rd).unwrap(), (rd.1, k));
        for dd in &s2 {
            if ki(dd) != ki(&rd) && *dd != mul_def {
                self.div_skip.insert(ki(dd).unwrap());
            }
        }
        self.div_skip.extend(mskip);
        Ok(())
    }

    // ---- packed SSE
    fn root_r(&self, k: usize, r: Reg) -> Option<Def> {
        match self.reach_defs.get(&(k, r)) {
            Some(ds) if !ds.is_empty() => Some(self.find(first_def(ds))),
            _ => None,
        }
    }

    fn xmm_ops(i: &Ins) -> Vec<usize> {
        i.ops.iter().enumerate().filter(|(_, o)| o.typ == OP_REG && is_xmm(o.reg)).map(|(n, _)| n).collect()
    }

    fn mark_vectors(&mut self) {
        self.vk.clear();
        self.vtemps = 0;
        let ins = self.ins.clone();
        let copy16 = |s: &Self, k: usize, i: &Ins| matches!(i.m(), "movdqa" | "movdqu" | "movaps" | "movups" | "movapd" | "movupd")
            && !s.pro.contains(&k) && i.ops.iter().any(|o| o.typ == OP_MEM && o.size == 16);
        self.vec_used = ins.iter().enumerate().any(|(k, i)| packed(i.m()).is_some() || copy16(self, k, i));
        if !self.vec_used {
            return;
        }
        let mut origin: HashSet<Def> = HashSet::new();
        let mut real_in: HashSet<Def> = HashSet::new();
        for ((k, r), ds) in &self.reach_defs {
            if is_xmm(r) && self.acc[*k].0.contains(r) && ins[*k].m() != "call" {
                for d in ds {
                    if d.0 == K::Entry || (d.0 != K::Undef && ki(d).map_or(false, |x| ins[x].m() == "call")) {
                        real_in.insert(*d);
                    }
                }
            }
        }
        for (_, ds) in &self.reach_defs {
            for d in ds {
                if is_xmm(d.1) && d.0 != K::Undef && !real_in.contains(d) {
                    continue;
                }
                if d.0 == K::Entry && ARGX.contains(&d.1) || ki(d).map_or(false, |x| ins[x].m() == "call") && d.1 == "xmm0"
                    || !matches!(d.0, K::I(_)) && !is_xmm(d.1) {
                    origin.insert(self.find(*d));
                }
            }
        }
        let mut vk = std::mem::take(&mut self.vk);
        let mark = |vk: &mut HashMap<Def, char>, root: Option<Def>, kind: char| -> bool {
            let Some(root) = root else { return false };
            if vk.contains_key(&root) || origin.contains(&root) {
                return false;
            }
            vk.insert(root, kind);
            true
        };
        let mut err = false;
        for (k, i) in ins.iter().enumerate() {
            let m = i.m();
            let Some((_f, form, kin, kout)) = packed(m) else { continue };
            if self.pro.contains(&k) {
                continue;
            }
            let o = &i.ops;
            if NEUTRAL.contains(&m) && o[1].typ == OP_MEM || m == "sqrtps" || PD_LOGIC.contains(&m)
                || matches!(m, "xorps" | "pxor") && o[1].typ == OP_REG && o[0].reg == o[1].reg {
                continue;
            }
            if m == "shufps" && o[1].typ == OP_REG && o[0].reg == o[1].reg && o[2].imm == 0 {
                let r = o[0].reg;
                let ds = self.rd(k, r);
                if !ds.is_empty() && ds.iter().all(|d| ki(d).map_or(false, |x| SCALAR_DEF.contains(&ins[x].m()) || ins[x].m() == "movss")) {
                    mark(&mut vk, Some(self.find((K::I(k), r))), 'f');
                    continue;
                }
            }
            for n in Self::xmm_ops(i) {
                let r = o[n].reg;
                if n == 0 {
                    if self.reach_defs.contains_key(&(k, r)) && matches!(form, "bin" | "bini" | "shi") {
                        mark(&mut vk, self.root_r(k, r), kin);
                    }
                    if origin.contains(&self.find((K::I(k), r))) {
                        err = true;
                    }
                    if err {
                        break;
                    }
                    mark(&mut vk, Some(self.find((K::I(k), r))), kout);
                } else {
                    mark(&mut vk, self.root_r(k, r), kin);
                }
            }
            if err {
                break;
            }
        }
        if err {
            self.vk = vk;
            self.vec_err = true;
            return;
        }
        for (k, i) in ins.iter().enumerate() {
            if copy16(self, k, i) {
                let kind = if i.m().starts_with("movdq") { 'i' } else if i.m().ends_with("pd") { 'd' } else { 'f' };
                let r = if i.ops[0].typ == OP_REG { i.ops[0].reg } else { i.ops[1].reg };
                if i.ops[0].typ == OP_REG {
                    mark(&mut vk, Some(self.find((K::I(k), r))), kind);
                } else {
                    mark(&mut vk, self.root_r(k, r), kind);
                }
            }
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (k, i) in ins.iter().enumerate() {
                let m = i.m();
                let xs = Self::xmm_ops(i);
                if self.pro.contains(&k) || xs.len() != 2 || !(matches!(m, "movaps" | "movups" | "movdqa" | "movdqu" | "movss" | "movapd" | "movupd")
                    || NEUTRAL.contains(&m)) {
                    continue;
                }
                let (rd, rs) = (i.ops[0].reg, i.ops[1].reg);
                let (a, b) = (self.find((K::I(k), rd)), self.root_r(k, rs));
                let kind = vk.get(&a).copied().or_else(|| b.and_then(|b| vk.get(&b).copied()));
                if let Some(kind) = kind {
                    let x = mark(&mut vk, Some(a), kind);
                    let y = mark(&mut vk, b, kind);
                    changed |= x | y;
                }
            }
            for (k, i) in ins.iter().enumerate() {
                let m = i.m();
                if self.pro.contains(&k) || !(ss_on_vec(m).is_some() || matches!(m, "sqrtss" | "rsqrtss" | "rcpss"))
                    || i.ops[0].typ != OP_REG {
                    continue;
                }
                let rd = i.ops[0].reg;
                let mut srcs = vec![self.root_r(k, rd)];
                if i.ops[1].typ == OP_REG {
                    srcs.push(self.root_r(k, i.ops[1].reg));
                }
                let kind = srcs.iter().flatten().find_map(|x| vk.get(x).copied());
                if kind.is_some() {
                    changed |= mark(&mut vk, Some(self.find((K::I(k), rd))), 'f');
                }
            }
            for (k, i) in ins.iter().enumerate() {
                if i.m() == "sqrtps" && i.ops[1].typ == OP_REG {
                    let a = self.find((K::I(k), i.ops[0].reg));
                    let b = self.root_r(k, i.ops[1].reg);
                    let kind = vk.get(&a).copied().or_else(|| b.and_then(|b| vk.get(&b).copied()));
                    if let Some(kind) = kind {
                        let x = mark(&mut vk, Some(a), kind);
                        let y = mark(&mut vk, b, kind);
                        changed |= x | y;
                    }
                }
            }
            for (k, i) in ins.iter().enumerate() {
                if NEUTRAL.contains(&i.m()) && i.ops.len() == 2 && i.ops[1].typ == OP_MEM && i.ops[0].typ == OP_REG {
                    let r = i.ops[0].reg;
                    let (a, b) = (self.find((K::I(k), r)), self.root_r(k, r));
                    let kind = vk.get(&a).copied().or_else(|| b.and_then(|b| vk.get(&b).copied()));
                    if let Some(kind) = kind {
                        let x = mark(&mut vk, Some(a), kind);
                        let y = mark(&mut vk, b, kind);
                        changed |= x | y;
                    }
                }
            }
        }
        self.vk = vk;
    }

    fn vtemp(&mut self, ty: &str) -> String {
        self.vtemps += 1;
        format!("t{}:{}", 5000 + self.vtemps, ty)
    }

    fn intrin(&mut self, k: usize, name: &str, dst: Option<&str>, args: &[(String, String)]) {
        let mut temps = vec![];
        let mut pc = vec![];
        for (n, (tok, cast)) in args.iter().enumerate() {
            let amp = !cast.is_empty() && !cast.starts_with('=');
            let t = self.temp(if !amp { tyof(tok) } else { "1008" });
            self.emit(k, "OPARG", &[t.clone()], &[tok.clone()], if amp { "s0=&" } else { "" });
            temps.push(t);
            if !cast.is_empty() {
                pc.push(format!("{}{}", n, cast.trim_start_matches('=')));
            }
        }
        let f = format!("?__lift_fn_{}@@YAXXZ", name);
        let mut srcs = vec![format!("{}:1008", f)];
        srcs.extend(temps);
        let d: Vec<String> = dst.map(|d| vec![d.to_string()]).unwrap_or_default();
        let note = format!("s0={}{}", f, if pc.is_empty() { String::new() } else { format!(" pc={}", pc.join(",")) });
        self.emit(k, "OPCALL", &d, &srcs, &note);
    }

    fn vkind_r(&self, k: usize, r: Reg) -> Option<char> {
        self.root_r(k, r).and_then(|x| self.vk.get(&x).copied())
    }

    fn vkind_w(&self, k: usize, r: Reg) -> Option<char> {
        self.vk.get(&self.find((K::I(k), r))).copied()
    }

    fn fake_reg(r: Reg) -> Op {
        Op { typ: OP_REG, reg: r, imm: 0, seg: false, base: None, index: None, scale: 0, disp: 0, size: 16, access: 0 }
    }

    fn vread(&mut self, k: usize, op: &Op, opi: Option<usize>, kind: char, bcast: bool) -> LR<String> {
        if op.typ == OP_MEM {
            return self.opnd(k, op, opi, Some(vt(kind)));
        }
        if op.typ == OP_IMM {
            return Ok(format!("{}:1004", op.imm));
        }
        let r = op.reg;
        let mut have = self.vkind_r(k, r);
        let mut tok;
        if have.is_none() && kind == 'd' {
            let f = format!("{}:e008", self.var_read(k, r));
            let t = self.vtemp(vt('d'));
            self.intrin(k, if bcast { "_mm_set1_pd" } else { "_mm_set_sd" }, Some(&t), &[(f, String::new())]);
            have = Some('d');
            tok = t;
        } else if have.is_none() {
            let f = format!("{}:e004", self.var_read(k, r));
            let t = self.vtemp(vt('f'));
            self.intrin(k, if bcast { "_mm_set1_ps" } else { "_mm_set_ss" }, Some(&t), &[(f, String::new())]);
            have = Some('f');
            tok = t;
        } else {
            tok = format!("{}:{}", self.var_read(k, r), vt(have.unwrap()));
        }
        let have = have.unwrap();
        if have != kind {
            let t = self.vtemp(vt(kind));
            self.intrin(k, castn(have, kind), Some(&t), &[(tok, String::new())]);
            tok = t;
        }
        Ok(tok)
    }

    fn vread_n(&mut self, k: usize, n: usize, kind: char, bcast: bool) -> LR<String> {
        let op = self.ins[k].ops[n].clone();
        self.vread(k, &op, Some(n), kind, bcast)
    }

    fn apply(&mut self, k: usize, d: &str, ev: &EV) {
        match ev {
            EV::Intrin(name, args) => self.intrin(k, name, Some(d), args),
            EV::Assign(a) => self.emit(k, "OPASSIGN", &[d.to_string()], &[a.clone()], ""),
        }
    }

    fn vwrite(&mut self, k: usize, r: Reg, kind: char, ev: EV) -> LR<()> {
        let have = self.vkind_w(k, r);
        if have.is_none() && (kind == 'f' || kind == 'd') {
            let t = self.vtemp(vt(kind));
            self.apply(k, &t, &ev);
            let ty = if kind == 'f' { "e004" } else { "e008" };
            let d = format!("{}:{}", self.var_written(k, r), ty);
            self.intrin(k, if kind == 'f' { "_mm_cvtss_f32" } else { "_mm_cvtsd_f64" }, Some(&d), &[(t, String::new())]);
            return Ok(());
        }
        let Some(have) = have else { return unsup("vector written to a scalar web") };
        let d = format!("{}:{}", self.var_written(k, r), vt(have));
        if have == kind {
            self.apply(k, &d, &ev);
            return Ok(());
        }
        let t = self.vtemp(vt(kind));
        self.apply(k, &t, &ev);
        self.intrin(k, castn(kind, have), Some(&d), &[(t, String::new())]);
        Ok(())
    }

    fn xread(&mut self, k: usize, r: Reg, ty: &str) -> LR<String> {
        let kind = if !self.vk.is_empty() { self.vkind_r(k, r) } else { None };
        let Some(_kind) = kind else { return Ok(format!("{}:{}", self.var_read(k, r), ty)) };
        if ty == "e008" {
            let v = self.vread(k, &Self::fake_reg(r), None, 'd', false)?;
            let t = self.vtemp("e008");
            self.intrin(k, "_mm_cvtsd_f64", Some(&t), &[(v, String::new())]);
            return Ok(t);
        }
        if ty != "e004" {
            return unsup(format!("{} from a vector", ty));
        }
        let v = self.vread(k, &Self::fake_reg(r), None, 'f', false)?;
        let t = self.vtemp("e004");
        self.intrin(k, "_mm_cvtss_f32", Some(&t), &[(v, String::new())]);
        Ok(t)
    }

    fn e(s: String) -> (String, String) {
        (s, String::new())
    }

    fn vec_insn(&mut self, k: usize) -> LR<bool> {
        let ins = self.ins.clone();
        let i = &ins[k];
        let (m, ops) = (i.m(), &i.ops);
        if self.vk.is_empty() {
            return Ok(false);
        }
        let xs = Self::xmm_ops(i);
        let touch = xs.iter().any(|&n| (n == 0 && self.vkind_w(k, ops[n].reg).is_some())
            || (self.reach_defs.contains_key(&(k, ops[n].reg)) && self.vkind_r(k, ops[n].reg).is_some()));
        let mut zero = matches!(m, "xorps" | "pxor") && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg;
        zero = zero || m == "xorpd" && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg;
        let e = Self::e;
        if let Some((name, form, kin, kout)) = packed(m) {
            if !((NEUTRAL.contains(&m) && ops[1].typ == OP_MEM || m == "sqrtps" || zero || PD_LOGIC.contains(&m)) && !touch) {
                let r0 = ops[0].reg;
                if matches!(m, "xorps" | "pxor" | "xorpd") && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                    self.vwrite(k, r0, kout, EV::Intrin(setzero(kout).into(), vec![]))?;
                    return Ok(true);
                }
                match form {
                    "bin" => {
                        let a = self.vread_n(k, 0, kin, false)?;
                        let b = self.vread_n(k, 1, kin, false)?;
                        self.vwrite(k, r0, kout, EV::Intrin(name, vec![e(a), e(b)]))?;
                    }
                    "bini" => {
                        let bc = m == "shufps" && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg;
                        let a = self.vread_n(k, 0, kin, bc && ops[2].imm == 0)?;
                        let b = if bc { a.clone() } else { self.vread_n(k, 1, kin, false)? };
                        if bc && ops[2].imm == 0 && self.vkind_r(k, r0).is_none() {
                            self.vwrite(k, r0, kout, EV::Assign(a))?;
                            return Ok(true);
                        }
                        self.vwrite(k, r0, kout, EV::Intrin(name, vec![e(a), e(b), e(format!("{}:1004", ops[2].imm))]))?;
                    }
                    "un" => {
                        let a = self.vread_n(k, 1, kin, false)?;
                        self.vwrite(k, r0, kout, EV::Intrin(name, vec![e(a)]))?;
                    }
                    "uni" => {
                        let a = self.vread_n(k, 1, kin, false)?;
                        self.vwrite(k, r0, kout, EV::Intrin(name, vec![e(a), e(format!("{}:1004", ops[2].imm))]))?;
                    }
                    "shi" => {
                        if ops[1].typ != OP_IMM {
                            return unsup("vector shift by a register");
                        }
                        let a = self.vread_n(k, 0, kin, false)?;
                        self.vwrite(k, r0, kout, EV::Intrin(name, vec![e(a), e(format!("{}:1004", ops[1].imm))]))?;
                    }
                    _ => {}
                }
                return Ok(true);
            }
        }
        if !touch {
            return Ok(false);
        }
        if matches!(m, "movaps" | "movups" | "movdqa" | "movdqu" | "movapd" | "movupd") {
            let kind = if m.starts_with("movdq") { 'i' } else if m.ends_with("pd") { 'd' } else { 'f' };
            let una = matches!(m, "movups" | "movdqu" | "movupd");
            let ld = |kind: char| match kind { 'f' => "e004", 'd' => "e008", _ => "b016" };
            if ops[0].typ == OP_REG && ops[1].typ == OP_REG {
                let have = self.vkind_w(k, ops[0].reg).unwrap_or(kind);
                let a = self.vread_n(k, 1, have, false)?;
                self.vwrite(k, ops[0].reg, have, EV::Assign(a))?;
            } else if ops[0].typ == OP_REG {
                let have = self.vkind_w(k, ops[0].reg).unwrap_or(kind);
                if una {
                    let mt = self.on(k, 1, Some(ld(kind)))?;
                    let f = match kind { 'f' => "_mm_loadu_ps", 'd' => "_mm_loadu_pd", _ => "_mm_loadu_si128" };
                    self.vwrite(k, ops[0].reg, kind, EV::Intrin(f.into(), vec![(mt, kind.to_string())]))?;
                } else {
                    let mt = self.on(k, 1, Some(vt(have)))?;
                    self.vwrite(k, ops[0].reg, have, EV::Assign(mt))?;
                }
            } else {
                let have = self.vkind_r(k, ops[1].reg).unwrap_or(kind);
                if una {
                    let v = self.vread_n(k, 1, kind, false)?;
                    let mt = self.on(k, 0, Some(ld(kind)))?;
                    let f = match kind { 'f' => "_mm_storeu_ps", 'd' => "_mm_storeu_pd", _ => "_mm_storeu_si128" };
                    self.intrin(k, f, None, &[(mt, kind.to_string()), e(v)]);
                } else {
                    let v = self.vread_n(k, 1, have, false)?;
                    let d = self.on(k, 0, Some(vt(have)))?;
                    self.emit(k, "OPASSIGN", &[d], &[v], "");
                }
            }
            return Ok(true);
        }
        if m == "movss" && ops[0].typ == OP_REG && ops[1].typ == OP_REG && self.vkind_w(k, ops[0].reg).is_none() {
            let d = self.dst(k, 0, Some("e004"))?;
            let s = self.xread(k, ops[1].reg, "e004")?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(true);
        }
        if m == "movss" {
            if ops[0].typ == OP_REG && ops[1].typ == OP_REG {
                let a = self.vread_n(k, 0, 'f', false)?;
                let b = self.vread_n(k, 1, 'f', false)?;
                self.vwrite(k, ops[0].reg, 'f', EV::Intrin("_mm_move_ss".into(), vec![e(a), e(b)]))?;
            } else if ops[0].typ == OP_REG {
                let mt = self.on(k, 1, Some("e004"))?;
                self.vwrite(k, ops[0].reg, 'f', EV::Intrin("_mm_load_ss".into(), vec![(mt, "f".into())]))?;
            } else {
                let v = self.vread_n(k, 1, 'f', false)?;
                let d = self.on(k, 0, Some("e004"))?;
                self.intrin(k, "_mm_store_ss", None, &[(d, "f".into()), e(v)]);
            }
            return Ok(true);
        }
        if m == "movsd" && (ops[0].typ == OP_MEM) != (ops[1].typ == OP_MEM) {
            if ops[0].typ == OP_MEM {
                let t = self.vread_n(k, 1, 'd', false)?;
                let d = self.on(k, 0, Some("e008"))?;
                self.intrin(k, "_mm_store_sd", None, &[(d, "d".into()), e(t)]);
            } else {
                let mt = self.on(k, 1, Some("e008"))?;
                self.vwrite(k, ops[0].reg, 'd', EV::Intrin("_mm_load_sd".into(), vec![(mt, "d".into())]))?;
            }
            return Ok(true);
        }
        if m == "movsd" && ops[0].typ == OP_REG && ops[1].typ == OP_REG {
            if self.vkind_w(k, ops[0].reg).is_none() {
                let d = self.dst(k, 0, Some("e008"))?;
                let s = self.xread(k, ops[1].reg, "e008")?;
                self.emit(k, "OPASSIGN", &[d], &[s], "");
                return Ok(true);
            }
            let a = self.vread_n(k, 0, 'd', false)?;
            let b = self.vread_n(k, 1, 'd', false)?;
            self.vwrite(k, ops[0].reg, 'd', EV::Intrin("_mm_move_sd".into(), vec![e(a), e(b)]))?;
            return Ok(true);
        }
        if let Some(f) = sd_on_vec(m) {
            let a = self.vread_n(k, 0, 'd', false)?;
            let b = if ops[1].typ == OP_MEM {
                let b = self.vtemp(vt('d'));
                let mt = self.on(k, 1, Some("e008"))?;
                self.intrin(k, "_mm_load_sd", Some(&b), &[(mt, "d".into())]);
                b
            } else {
                self.vread_n(k, 1, 'd', false)?
            };
            self.vwrite(k, ops[0].reg, 'd', EV::Intrin(f.into(), vec![e(a), e(b)]))?;
            return Ok(true);
        }
        if let Some(f) = ss_on_vec(m) {
            let a = self.vread_n(k, 0, 'f', false)?;
            let b = if ops[1].typ == OP_MEM {
                let b = self.vtemp(vt('f'));
                let mt = self.on(k, 1, Some("e004"))?;
                self.intrin(k, "_mm_load_ss", Some(&b), &[(mt, "f".into())]);
                b
            } else {
                self.vread_n(k, 1, 'f', false)?
            };
            self.vwrite(k, ops[0].reg, 'f', EV::Intrin(f.into(), vec![e(a), e(b)]))?;
            return Ok(true);
        }
        if matches!(m, "sqrtss" | "rsqrtss" | "rcpss") {
            let nm = format!("_mm_{}_ss", &m[..m.len() - 2]);
            if ops[1].typ == OP_REG && ops[1].reg == ops[0].reg {
                let a = self.vread_n(k, 1, 'f', false)?;
                self.vwrite(k, ops[0].reg, 'f', EV::Intrin(nm, vec![e(a)]))?;
                return Ok(true);
            }
            let b = if ops[1].typ == OP_MEM {
                let b = self.vtemp(vt('f'));
                let mt = self.on(k, 1, Some("e004"))?;
                self.intrin(k, "_mm_load_ss", Some(&b), &[(mt, "f".into())]);
                b
            } else {
                self.vread_n(k, 1, 'f', false)?
            };
            let a = self.vread_n(k, 0, 'f', false)?;
            let t = self.vtemp(vt('f'));
            self.intrin(k, &nm, Some(&t), &[e(b)]);
            self.vwrite(k, ops[0].reg, 'f', EV::Intrin("_mm_move_ss".into(), vec![e(a), e(t)]))?;
            return Ok(true);
        }
        if m == "movmskpd" || m == "movmskps" {
            let v = self.vread_n(k, 1, if m == "movmskpd" { 'd' } else { 'f' }, false)?;
            let d = format!("{}:1004", baseof(&self.dst(k, 0, None)?));
            self.intrin(k, if m == "movmskpd" { "_mm_movemask_pd" } else { "_mm_movemask_ps" }, Some(&d), &[e(v)]);
            return Ok(true);
        }
        if matches!(m, "movd" | "movq") {
            let w = if m == "movd" { 4 } else { 8 };
            if ops[0].typ == OP_REG && is_xmm(ops[0].reg) {
                let src = self.on(k, 1, None)?;
                let src = format!("{}{}", baseof(&src), if w == 4 { ":1004" } else { ":1008" });
                if ops[1].typ == OP_MEM && w == 8 {
                    let mt = self.on(k, 1, Some(vt('i')))?;
                    self.vwrite(k, ops[0].reg, 'i', EV::Intrin("_mm_loadl_epi64".into(), vec![(mt, "i".into())]))?;
                    return Ok(true);
                }
                self.vwrite(k, ops[0].reg, 'i', EV::Intrin(if w == 4 { "_mm_cvtsi32_si128" } else { "_mm_cvtsi64_si128" }.into(),
                                                           vec![e(src)]))?;
            } else {
                let v = self.vread_n(k, 1, 'i', false)?;
                if ops[0].typ == OP_MEM {
                    if w == 8 {
                        let d = self.on(k, 0, Some(vt('i')))?;
                        self.intrin(k, "_mm_storel_epi64", None, &[(d, "i".into()), e(v)]);
                        return Ok(true);
                    }
                    let t = self.vtemp("1004");
                    self.intrin(k, "_mm_cvtsi128_si32", Some(&t), &[e(v)]);
                    let d = self.on(k, 0, Some("1004"))?;
                    self.emit(k, "OPASSIGN", &[d], &[t], "");
                    return Ok(true);
                }
                let d = format!("{}{}", baseof(&self.dst(k, 0, None)?), if w == 4 { ":1004" } else { ":1008" });
                self.intrin(k, if w == 4 { "_mm_cvtsi128_si32" } else { "_mm_cvtsi128_si64" }, Some(&d), &[e(v)]);
            }
            return Ok(true);
        }
        if m == "pinsrw" {
            let a = self.vread_n(k, 0, 'i', false)?;
            let src = format!("{}:1004", baseof(&self.on(k, 1, None)?));
            self.vwrite(k, ops[0].reg, 'i', EV::Intrin("_mm_insert_epi16".into(), vec![e(a), e(src), e(format!("{}:1004", ops[2].imm))]))?;
            return Ok(true);
        }
        if m == "pextrw" {
            let v = self.vread_n(k, 1, 'i', false)?;
            let d = format!("{}:1004", baseof(&self.dst(k, 0, None)?));
            self.intrin(k, "_mm_extract_epi16", Some(&d), &[e(v), e(format!("{}:1004", ops[2].imm))]);
            return Ok(true);
        }
        if matches!(m, "comiss" | "ucomiss" | "cvtss2sd" | "cvttss2si" | "cvtss2si" | "cvtps2pd" | "cvtpd2ps" | "cvtdq2pd"
            | "cvtsd2ss" | "cvttsd2si" | "cvtsd2si") || SSE_CMP.contains(&m) {
            return Ok(false);
        }
        unsup(format!("{} on a vector", m))
    }

    // ---- the driver
    pub fn run(&mut self) -> LR<Vec<String>> {
        self.blocks()?;
        self.reaching();
        self.real_maybe.clear();
        self.find_tls()?;
        let pro = self.prologue()?;
        self.pro = pro;
        self.find_out_slots();
        self.find_frame_region();
        let ins = self.ins.clone();
        self.reg_params.clear();
        for k in 0..ins.len() {
            if self.pro.contains(&k) {
                continue;
            }
            for r in self.acc[k].0.clone() {
                if (ARGR.contains(&r) || ARGX.contains(&r)) && self.rd(k, r).contains(&(K::Entry, r)) {
                    self.reg_params.insert(argr_index(r).or_else(|| argx_index(r)).unwrap());
                }
            }
        }
        for (k, i) in ins.iter().enumerate() {
            if self.pro.contains(&k) {
                continue;
            }
            for r in self.acc[k].0.clone() {
                if (ARGR.contains(&r) || ARGX.contains(&r)) && self.rd(k, r).contains(&(K::Entry, r)) {
                    let p = argr_index(r).or_else(|| argx_index(r)).unwrap();
                    let op = i.ops.iter().find(|o| o.typ == OP_REG && canon(o.reg) == r);
                    if ARGX.contains(&r) {
                        let t = if self.is_sse(i) { self.src_ty(i) } else { "e004" };
                        self.args_read.entry(p).or_insert_with(|| t.to_string());
                    } else {
                        let sz = op.map_or(8, |o| o.size);
                        let t = if sz == 8 { "1008" } else if sz == 4 { "1004" } else { rty(sz) };
                        self.args_read.entry(p).or_insert_with(|| t.to_string());
                    }
                }
            }
            for op in &i.ops {
                if op.typ == OP_MEM {
                    if let Some(fo) = self.fo_at(k, op) {
                        if fo >= 8 && !self.pro.contains(&k) {
                            let p = if fo < 0x28 { (fo - 8) / 8 } else { 4 + (fo - 0x28) / 8 };
                            if fo >= 0x28 || self.spilled.contains(&p) || self.reg_params.contains(&(p as usize)) {
                                self.args_read.entry(p as usize).or_insert_with(|| mty(op.size).to_string());
                            }
                        }
                    }
                }
            }
        }
        self.own_arity = self.args_read.keys().max().map_or(0, |m| m + 1);
        self.call_toks.clear();
        for (k, i) in ins.iter().enumerate() {
            if i.m() == "call" || self.is_tailjmp(i) {
                self.call_toks.insert(k, None);
            }
        }
        for k in self.call_toks.keys().copied().collect::<Vec<_>>() {
            self.call_args(k, ins[k].m() == "jmp", true)?;
        }
        let rm: Vec<(usize, Reg)> = self.real_maybe.iter().copied().collect();
        for (k, r) in rm {
            if (ARGR.contains(&r) || ARGX.contains(&r)) && self.entry_only(k, r) {
                let p = argr_index(r).or_else(|| argx_index(r)).unwrap();
                let t = if ARGR.contains(&r) { "1008".to_string() } else { self.xmm_ty_at(k, r).to_string() };
                self.args_read.entry(p).or_insert(t);
                self.reg_params.insert(p);
            }
        }
        self.own_arity = self.args_read.keys().max().map_or(0, |m| m + 1);
        self.decide_ret();
        self.find_divs()?;
        self.webs();
        self.mark_vectors();
        if self.vec_err {
            return unsup("a vector written into a scalar argument's web");
        }
        for k in self.call_toks.keys().copied().collect::<Vec<_>>() {
            let t = self.call_args(k, ins[k].m() == "jmp", false)?;
            self.call_toks.insert(k, Some(t));
        }
        self.lift_body()?;
        self.rv_copies();
        static LH: OnceLock<Regex> = OnceLock::new();
        let lh = LH.get_or_init(|| Regex::new(r"\b_lh(\d+)").unwrap());
        let hs: BTreeSet<usize> = self.lines.iter().flat_map(|l| lh.captures_iter(l).map(|c| c[1].parse::<usize>().unwrap()).collect::<Vec<_>>()).collect();
        if let Some(&h0) = hs.iter().next() {
            if h0 > self.own_arity && !self.opts.on("nopad") {
                self.own_arity = h0;
            }
        }
        Ok(self.lines.clone())
    }

    fn decide_ret(&mut self) {
        let ins = self.ins.clone();
        let rets: Vec<usize> = (0..ins.len()).filter(|&k| is_ret(&ins[k])).collect();
        let tails: Vec<usize> = self.call_toks.keys().filter(|&&k| ins[k].m() == "jmp").copied().collect();
        let own = |s: &Self, k: usize, r: &str| s.rd(k, intern(r)).iter().any(|d| ki(d).map_or(false, |x| ins[x].m() != "call"));
        let any_x = rets.iter().any(|&k| own(self, k, "xmm0"));
        let any_r = rets.iter().any(|&k| own(self, k, "rax"));
        self.ret_reg = if any_x && !any_r { Some("xmm0") } else if any_r { Some("rax") } else { None };
        self.ret_both = any_x && any_r;
        let clob = rets.iter().any(|&k| self.rd(k, "rax").iter().any(|d| ki(d).map_or(false, |x| ins[x].m() == "call")))
            || !tails.is_empty();
        self.ret_ambiguous = clob || self.ret_reg.is_some();
        match self.opts.get_str("ret") {
            Some("void") => self.ret_reg = None,
            Some("rax") => self.ret_reg = Some("rax"),
            Some("xmm0") => self.ret_reg = Some("xmm0"),
            _ => {}
        }
        if let Some(rr) = self.ret_reg {
            for &k in &rets {
                self.real_maybe.insert((k, intern(rr)));
            }
        }
        self.ret_byte = self.ret_reg == Some("rax") && !self.opts.on("retwide") && self.byte_ret(&rets, 1);
        self.ret_word = self.ret_reg == Some("rax") && !self.opts.on("retwide") && !self.ret_byte
            && !self.opts.on("noretword") && self.byte_ret(&rets, 2);
    }

    fn byte_ret(&self, rets: &[usize], width: u8) -> bool {
        let mut kinds: BTreeSet<char> = BTreeSet::new();
        for &k in rets {
            for d in self.rd(k, "rax") {
                let Some(dk) = ki(&d) else { return false };
                let i = &self.ins[dk];
                let ops = &i.ops;
                if i.m() == "call" && !self.opts.on("noretzero") && (self.zero_arm(dk, k) || width == 1 && self.byte_uses(dk)) {
                    continue;
                }
                if ops.is_empty() || ops[0].typ != OP_REG || canon(ops[0].reg) != "rax" {
                    return false;
                }
                if ops[0].size == width && !(i.m().starts_with("set") && self.setcc_wide(dk)) {
                    kinds.insert('b');
                } else if i.m() == "movzx" && ops.len() == 2 && ops[1].size == width {
                    kinds.insert('z');
                } else {
                    return false;
                }
            }
        }
        kinds.contains(&'b')
    }

    fn byte_uses(&self, kc: usize) -> bool {
        let mut n = 0;
        for ((k2, r2), ds) in &self.reach_defs {
            if *r2 != "rax" || !ds.contains(&(K::I(kc), intern("rax"))) {
                continue;
            }
            let j = &self.ins[*k2];
            if is_ret(j) {
                continue;
            }
            let rd: Vec<&Op> = j.ops.iter().filter(|x| x.typ == OP_REG && canon(x.reg) == "rax").collect();
            if rd.is_empty() || rd.iter().any(|x| x.reg != "al") || j.m() == "call" || j.ops.iter().any(|x| x.typ == OP_MEM) {
                return false;
            }
            n += 1;
        }
        n > 0
    }

    fn zero_arm(&self, kc: usize, kr: usize) -> bool {
        let Some(b) = self.bl.iter().find(|b| b.contains(&kr)) else { return false };
        if b.iter().any(|&j| j < kr && self.ins[j].m() != "mov" && self.acc[j].1.contains("rax")) {
            return false;
        }
        let t = self.ins[b[0]].address as i64;
        let jes: Vec<usize> = self.ins.iter().enumerate().filter(|(_, i)| i.m() == "je" && !i.ops.is_empty()
            && i.ops[0].typ == OP_IMM && i.ops[0].imm == t).map(|(j, _)| j).collect();
        if jes.is_empty() {
            return false;
        }
        for &j in &jes {
            let tz = if j > 0 { Some(&self.ins[j - 1]) } else { None };
            let Some(tz) = tz else { return false };
            if tz.m() != "test" || !matches!(tz.op_str.as_str(), "rax, rax" | "eax, eax") {
                return false;
            }
            if !self.rd(j - 1, "rax").contains(&(K::I(kc), intern("rax"))) {
                return false;
            }
        }
        if b[0] > 0 && !(self.ins[b[0] - 1].m() == "jmp" || is_ret(&self.ins[b[0] - 1]) || jes.contains(&(b[0] - 1))) {
            return false;
        }
        true
    }

    fn rv_copies(&mut self) {
        if self.rv_defs.is_empty() {
            return;
        }
        let w = self.ret_ty.clone().unwrap_or_else(|| "1008".into());
        let mut last: HashMap<u64, usize> = HashMap::new();
        for (n, l) in self.lines.iter().enumerate() {
            if l.starts_with("I ") {
                last.insert(u64::from_str_radix(l.split_whitespace().nth(1).unwrap(), 16).unwrap(), n);
            }
        }
        let mut ins_at: Vec<(usize, String)> = vec![];
        for (k, _r) in self.rv_defs.iter().map(|d| (ki(d).unwrap(), d.1)).collect::<BTreeSet<_>>() {
            let i = &self.ins[k];
            let a = i.address;
            let Some(&n) = last.get(&a) else { continue };
            let dw = if !i.ops.is_empty() && i.ops[0].typ == OP_REG && i.m() != "call" {
                match i.ops[0].size { 1 | 2 | 4 | 8 => rty(i.ops[0].size).to_string(), _ => w.clone() }
            } else {
                w.clone()
            };
            let src = format!("{}:{}", self.var_written(k, "rax"), dw);
            ins_at.push((n, format!("I {:x} OPASSIGN 0 0 | t1999:{} <- {}", a, w, src)));
        }
        ins_at.sort();
        ins_at.reverse();
        for (n, l) in ins_at {
            self.lines.insert(n + 1, l);
        }
    }

    /// web names (t10xx) of byte (width 1) / 16-bit (width 2) webs
    pub fn byte_webs(&self, width: u8) -> Vec<String> {
        let b8 = |n: &str| -> bool {
            if width == 2 {
                matches!(n, "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp")
                    || (n.starts_with('r') && n.ends_with('w') && n[1..n.len() - 1].parse::<u32>().map_or(false, |x| (8..16).contains(&x)))
            } else {
                matches!(n, "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl")
                    || (n.starts_with('r') && n.ends_with('b') && n[1..n.len() - 1].parse::<u32>().map_or(false, |x| (8..16).contains(&x)))
            }
        };
        // byte_def: 0 False, 1 True, 2 "zero"
        let byte_def = |k: usize, r: Reg| -> u8 {
            let i = &self.ins[k];
            let o = &i.ops;
            if o.is_empty() || o[0].typ != OP_REG || canon(o[0].reg) != r {
                return 0;
            }
            if o[0].size == width {
                return (!(width == 1 && i.m().starts_with("set") && self.setcc_wide(k))) as u8;
            }
            if width == 1 && i.m() == "xor" && o.len() == 2 && o[1].typ == OP_REG && o[1].reg == o[0].reg {
                return 2;
            }
            (i.m() == "movzx" && o.len() == 2 && o[1].size == width) as u8
        };
        let mut ok: BTreeMap<String, bool> = BTreeMap::new();
        let mut real: HashSet<Option<String>> = HashSet::new();
        for key in self.names.keys() {
            let Some(k) = ki(key) else { continue };
            let root = self.find(*key);
            let Some(nm) = self.names.get(&root) else { continue };
            if !nm.starts_with("t1") {
                continue;
            }
            let bd = byte_def(k, key.1);
            let v = *ok.get(nm).unwrap_or(&true) && bd != 0;
            ok.insert(nm.clone(), v);
            if bd == 1 {
                real.insert(Some(nm.clone()));
            }
        }
        for ds in self.reach_defs.values() {
            for d in ds {
                if let Some(k) = ki(d) {
                    if byte_def(k, d.1) == 1 {
                        real.insert(self.names.get(&self.find(*d)).cloned());
                    }
                }
            }
        }
        for (nm, v) in ok.iter_mut() {
            if !real.contains(&Some(nm.clone())) {
                *v = false;
            }
        }
        for ((k, r), ds) in &self.reach_defs {
            if ds.is_empty() {
                continue;
            }
            let nms: BTreeSet<Option<String>> = ds.iter().map(|d| self.names.get(&self.find(*d)).cloned()).collect();
            for nm in nms.into_iter().flatten() {
                if !ok.get(&nm).copied().unwrap_or(false) {
                    continue;
                }
                let i = &self.ins[*k];
                let rd: Vec<&Op> = i.ops.iter().filter(|x| x.typ == OP_REG && canon(x.reg) == *r).collect();
                let mem = i.ops.iter().any(|x| x.typ == OP_MEM && (x.base.map(canon) == Some(r) || x.index.map(canon) == Some(r)));
                if mem || rd.is_empty() || rd.iter().any(|x| !b8(x.reg)) {
                    if self.acc[*k].0.contains(r) || !rd.is_empty() || mem {
                        ok.insert(nm, false);
                    }
                }
            }
        }
        ok.into_iter().filter(|x| x.1).map(|x| x.0).collect()
    }

    fn masked_byte_cmp(&self, k: usize) -> Option<(String, String)> {
        let i = &self.ins[k];
        let ops = &i.ops;
        if i.m() != "cmp" || ops.len() != 2 || ops[0].typ != OP_REG || ops[0].size != 1 || ops[1].typ != OP_IMM {
            return None;
        }
        let n = ops[0].reg;
        if n.ends_with('h') {
            return None;
        }
        let r = canon(n);
        let mut masks = vec![];
        for d in self.rd(k, r) {
            let dk = ki(&d)?;
            let j = &self.ins[dk];
            let o = &j.ops;
            if j.m() != "and" || o.len() != 2 || o[0].typ != OP_REG || o[0].size != 4 || o[1].typ != OP_IMM
                || !(0..0x100).contains(&o[1].imm) {
                return None;
            }
            masks.push(o[1].imm);
        }
        if masks.is_empty() {
            return None;
        }
        let nx = self.ins.get(k + 1);
        if (*masks.iter().max().unwrap() >= 0x80 || ops[1].imm & 0x80 != 0)
            && nx.map_or(true, |x| !matches!(x.m(), "je" | "jne" | "ja" | "jb" | "jae" | "jbe")) {
            return None;
        }
        Some((format!("{}:2004", self.var_read(k, r)), format!("{}:1004", ops[1].imm & 0xFF)))
    }

    fn setcc_wide(&self, k: usize) -> bool {
        if self.opts.on("nosetwide") {
            return false;
        }
        let o = &self.ins[k].ops;
        if o.is_empty() || o[0].typ != OP_REG || o[0].size != 1 || o[0].reg.ends_with('h') {
            return false;
        }
        let r = canon(o[0].reg);
        let ds = self.rd(k, r);
        if ds.len() != 1 {
            return false;
        }
        let Some(d) = ki(ds.iter().next().unwrap()) else { return false };
        let z = &self.ins[d];
        z.m() == "xor" && z.ops.len() == 2 && z.ops[0].typ == OP_REG && z.ops[0].size == 4 && z.ops[1].typ == OP_REG
            && z.ops[0].reg == z.ops[1].reg
    }

    fn word_pair(&mut self, k: usize, v: i64) -> LR<Option<Vec<(String, i64)>>> {
        let t = self.on(k, 0, Some("2001"))?;
        let (base, _ty) = t.rsplit_once(':').unwrap();
        let hi;
        if base.starts_with('[') && base.ends_with(']') {
            let terms: Vec<&str> = base[1..base.len() - 1].split('+').collect();
            static NUM: OnceLock<Regex> = OnceLock::new();
            let num = NUM.get_or_init(|| Regex::new(r"^-?\d+$").unwrap());
            if num.is_match(terms[terms.len() - 1]) && terms.len() > 1 {
                let mut tt: Vec<String> = terms[..terms.len() - 1].iter().map(|s| s.to_string()).collect();
                tt.push(format!("{}", terms[terms.len() - 1].parse::<i64>().unwrap() + 1));
                hi = format!("[{}]", tt.join("+"));
            } else {
                hi = format!("[{}+1]", &base[1..base.len() - 1]);
            }
        } else {
            static G: OnceLock<Regex> = OnceLock::new();
            let g = G.get_or_init(|| Regex::new(r"^\?g_([0-9a-f]+)@@3HA$").unwrap());
            let Some(c) = g.captures(base) else { return Ok(None) };
            hi = format!("?g_{:x}@@3HA", u64::from_str_radix(&c[1], 16).unwrap() + 1);
        }
        Ok(Some(vec![(t.clone(), v & 0xFF), (format!("{}:2001", hi), v >> 8)]))
    }

    fn zero_reg(&self, k: usize, r: Reg) -> bool {
        let ds = self.rd(k, r);
        if ds.len() != 1 {
            return false;
        }
        let Some(d) = ki(ds.iter().next().unwrap()) else { return false };
        let z = &self.ins[d];
        z.m() == "xor" && z.ops.len() == 2 && z.ops[0].typ == OP_REG && z.ops[1].typ == OP_REG && z.ops[0].reg == z.ops[1].reg
    }

    fn is_zero(&self, k: usize, op: &Op) -> bool {
        if op.typ != OP_REG {
            return false;
        }
        let ds = self.rd(k, canon(op.reg));
        if ds.len() != 1 {
            return false;
        }
        let Some(d) = ki(ds.iter().next().unwrap()) else { return false };
        let z = &self.ins[d];
        z.m() == "xor" && z.ops[0].typ == OP_REG && z.ops[1].typ == OP_REG && z.ops[0].reg == z.ops[1].reg
    }

    fn zeroes(&self, k: usize, r: Reg) -> bool {
        let i = &self.ins[k];
        if i.ops.is_empty() || i.ops[0].typ != OP_REG || canon(i.ops[0].reg) != r {
            return false;
        }
        if i.m() == "xor" && i.ops[1].typ == OP_REG && i.ops[1].reg == i.ops[0].reg {
            return true;
        }
        i.m() == "mov" && self.is_zero(k, &i.ops[1])
    }

    fn nullcast_at(&self, k: usize) -> Option<(Reg, Reg, i64, Vec<usize>)> {
        if self.opts.on("nonullcast") {
            return None;
        }
        let ins = &self.ins;
        let n = ins.len();
        let lea = |q: usize| -> Option<(Reg, Reg, i64)> {
            let i = &ins[q];
            if i.m() != "lea" || i.ops[1].index.is_some() || i.ops[1].base.is_none() {
                return None;
            }
            let x = canon(i.ops[1].base.unwrap());
            let r = canon(i.ops[0].reg);
            let d = i.ops[1].disp;
            if d != 0 && r != x && !matches!(x, "rsp" | "rbp" | "rip") && i.ops[0].size == 8 { Some((r, x, d)) } else { None }
        };
        let tests = |q: usize, x: Reg| -> bool {
            let i = &ins[q];
            i.m() == "test" && i.ops.iter().all(|o| o.typ == OP_REG && canon(o.reg) == x && o.size == 8)
        };
        if k + 3 < n {
            let l = lea(k);
            if k + 4 < n {
                if let Some(l) = l {
                    if tests(k + 1, l.1) && ins[k + 2].m() == "jne" && ins[k + 2].ops[0].imm == ins[k + 4].address as i64 {
                        if self.zeroes(k + 3, l.0) {
                            return Some((l.0, l.1, l.2, vec![k + 1, k + 2, k + 3]));
                        }
                    }
                }
            }
        }
        if k + 5 < n && ins[k].m() == "test" && ins[k + 1].m() == "je" {
            if let Some(l) = lea(k + 2) {
                if tests(k, l.1) && ins[k + 3].m() == "jmp" && ins[k + 1].ops[0].imm == ins[k + 4].address as i64
                    && ins[k + 3].ops[0].imm == ins[k + 5].address as i64 && self.zeroes(k + 4, l.0) {
                    return Some((l.0, l.1, l.2, vec![k + 1, k + 2, k + 3, k + 4]));
                }
            }
        }
        None
    }

    fn lift_body(&mut self) -> LR<()> {
        let ins = self.ins.clone();
        let mut flags: Flags = None;
        let mut labels: HashSet<u64> = HashSet::new();
        for (n, b) in self.bl.iter().enumerate() {
            if n > 0 && self.succ.values().any(|s| s.contains(&n)) {
                labels.insert(ins[b[0]].address);
            }
        }
        let mut sw_skip: HashSet<u64> = HashSet::new();
        for sw in self.switches.values() {
            sw_skip.extend(sw.skip.iter().copied());
            sw_skip.insert(sw.ja);
        }
        let none = None::<&str>;
        for bn in 0..self.bl.len() {
            let b = self.bl[bn].clone();
            let a0 = ins[b[0]].address;
            if labels.contains(&a0) {
                self.lines.push(format!("L {:x}", a0));
            }
            for k in b {
                let i = &ins[k];
                let (m, ops) = (i.m(), &i.ops);
                if self.pro.contains(&k) || self.arg_store.contains(&k) || self.tls_skip.contains(&k) || self.div_skip.contains(&k) {
                    continue;
                }
                if let Some((r, x, delta, skip)) = self.nullcast_at(k) {
                    let nm = format!("nullcast_{}{}", if delta < 0 { "down" } else { "up" }, delta.abs());
                    let d = format!("{}:1008", self.var_written(k, r));
                    let a = format!("{}:1008", self.var_read(k, x));
                    self.intrin(k, &nm, Some(&d), &[(a, String::new())]);
                    self.div_skip.extend(skip);
                    flags = None;
                    continue;
                }
                if let Some((dv, ty)) = self.div_at.get(&k).cloned() {
                    let x = self.on(k, 0, None)?;
                    let q = self.temp(&ty);
                    self.emit(k, "OPDIV", &[q.clone()], &[format!("{}:{}", baseof(&x), ty), format!("{}:{}", dv, ty)], "");
                    self.div_q.insert(k, q);
                    continue;
                }
                if let Some((r, mk)) = self.div_res.get(&k).cloned() {
                    let Some(q) = self.div_q.get(&mk).cloned() else { return unsup("division result before its multiply") };
                    let sz = ops[0].size;
                    let d = format!("{}:{}", self.var_written(k, r), rty(sz));
                    self.emit(k, "OPASSIGN", &[d], &[q], "");
                    flags = None;
                    continue;
                }
                if sw_skip.contains(&i.address) {
                    continue;
                }
                let swc = self.switches.iter().find(|(_, x)| x.cmp == i.address).map(|(a, x)| (*a, x.idx));
                if let Some((sa, idx)) = swc {
                    let t = format!("{}:2004", self.var_read(k, idx));
                    self.switches.get_mut(&sa).unwrap().idxtok = Some(t);
                    continue;
                }
                if let Some(sw) = self.switches.get(&i.address) {
                    let cases = sw.cases.iter().map(|(v, t)| format!("{}:L{:x}", v, t)).collect::<Vec<_>>().join(",");
                    let Some(it) = sw.idxtok.clone() else { return perr("KeyError", "'idxtok'") };
                    let note = format!("sw={} def=L{:x}", cases, sw.default);
                    self.emit(k, "OPSWITCH", &[], &[it], &note);
                    continue;
                }
                if m == "call" || self.is_tailjmp(i) {
                    self.lift_call(k)?;
                    flags = None;
                    continue;
                }
                if is_ret(i) {
                    if self.ret_reg == Some("rax") {
                        self.value_ret = true;
                        let w = if self.ret_byte { "2001".to_string() } else if self.ret_word { "2002".to_string() } else { self.width_at(k, "rax") };
                        self.ret_ty = Some(if self.ret_ty.is_none() || self.ret_ty.as_deref() == Some(&w) { w.clone() } else { "1008".into() });
                        if !self.rv_defs.is_empty() {
                            self.emit(k, "OPRET", &[], &[format!("t1999:{}", w)], "");
                        } else {
                            let s = format!("{}:{}", self.var_read(k, "rax"), w);
                            self.emit(k, "OPRET", &[], &[s], "");
                        }
                    } else if self.ret_reg == Some("xmm0") {
                        self.value_ret = true;
                        let t = self.xmm_ty_at(k, "xmm0");
                        self.float_ret = Some(t.into());
                        let s = self.xread(k, "xmm0", t)?;
                        self.emit(k, "OPRET", &[], &[s], "");
                    } else {
                        self.emit(k, "OPRET", &[], &[], "");
                    }
                    continue;
                }
                if m == "jmp" {
                    if ops[0].typ == OP_IMM {
                        self.emit(k, "OPGOTO", &[], &["s0:0".into(), "->".into()], &format!("s0=L{:x}", ops[0].imm));
                        continue;
                    }
                    return unsup("indirect jmp");
                }
                if ccof(m).is_some() || matches!(m, "jp" | "jnp") {
                    if m == "jp" && k + 1 < ins.len() && flags.as_ref().map_or(false, |f| f.2 == "f") {
                        let nx = &ins[k + 1];
                        if nx.m() == "jne" && nx.ops[0].imm == ops[0].imm || nx.m() == "je" && ops[0].imm == (nx.address + nx.size) as i64 {
                            continue;
                        }
                    }
                    if matches!(m, "jp" | "jnp") {
                        return unsup("parity branch (a float compare)");
                    }
                    let t = self.temp("9000");
                    let (a, b2, fl) = flags.clone().unwrap_or(("0:1004".into(), "0:1004".into(), "i".into()));
                    let Some(cc) = Self::cc_of(m, &fl) else {
                        return unsup(format!("{} after {}", m, match fl.as_str() { "f" => "a float compare", "bt" => "bt", x => x }));
                    };
                    self.emit(k, "OPCMP", &[t.clone()], &[a, b2], "");
                    self.emit(k, "OPBRANCH", &[], &["s0:0".into(), t, "->".into()], &format!("cc={} s0=L{:x}", cc, ops[0].imm));
                    continue;
                }
                if matches!(m, "cmp" | "test") {
                    let mut a = self.on(k, 0, none)?;
                    let mut b2 = self.on(k, 1, none)?;
                    if let Some((x, y)) = self.masked_byte_cmp(k) {
                        a = x;
                        b2 = y;
                    }
                    if m == "test" {
                        if a == b2 {
                            b2 = format!("0:{}", tyof(&a));
                            if self.opts.on("keeptest") && self.hit_set.contains(&i.address) && a.ends_with(":1008") {
                                let t = self.temp("1008");
                                self.intrin(k, "hold16p", Some(&t), &[(a.clone(), String::new())]);
                                a = t;
                            }
                        } else {
                            let t = self.temp(tyof(&a));
                            self.emit(k, "and", &[t.clone()], &[a.clone(), b2.clone()], "");
                            b2 = format!("0:{}", tyof(&a));
                            a = t;
                        }
                    }
                    flags = Some((a, b2, "i".into()));
                    continue;
                }
                if SSE_CMP.contains(&m) {
                    let a = self.on(k, 0, none)?;
                    let b = self.on(k, 1, none)?;
                    flags = Some((a, b, "f".into()));
                    continue;
                }
                if m == "mov" && ops[0].typ == OP_MEM && ops[0].size == 2 && ops[1].typ == OP_IMM && !self.opts.on("nowordpair") {
                    if let Some(pair) = self.word_pair(k, ops[1].imm & 0xFFFF)? {
                        for (d, v) in pair {
                            self.emit(k, "OPASSIGN", &[d], &[format!("{}:2001", v)], "");
                        }
                        continue;
                    }
                }
                if matches!(m, "mov" | "movzx" | "movabs") {
                    let s = self.on(k, 1, none)?;
                    let d = self.dst(k, 0, none)?;
                    self.emit(k, "OPASSIGN", &[d], &[s], "");
                    continue;
                }
                if matches!(m, "movsx" | "movsxd") {
                    let s = self.on(k, 1, none)?;
                    let sty = match ops[1].size { 1 => "1001", 2 => "1002", 4 => "1004", _ => return perr("KeyError", ops[1].size.to_string()) };
                    let d = self.dst(k, 0, none)?;
                    self.emit(k, "OPASSIGN", &[d], &[format!("{}:{}", baseof(&s), sty)], "");
                    continue;
                }
                if m == "cdqe" {
                    let d = format!("{}:1008", self.var_written(k, "rax"));
                    let s = format!("{}:1004", self.var_read(k, "rax"));
                    self.emit(k, "OPASSIGN", &[d], &[s], "");
                    continue;
                }
                if let Some(&ta) = self.tls_addr.get(&k) {
                    let d = self.dst(k, 0, none)?;
                    self.emit(k, "OPASSIGN", &[d], &[format!("?gta_{:x}@@3HA:1008", ta)], "");
                    continue;
                }
                if m == "lea" {
                    self.lea(k)?;
                    continue;
                }
                if let Some(ar) = arith(m) {
                    let d = self.dst(k, 0, none)?;
                    let dty = tyof(&d).to_string();
                    if matches!(m, "xor" | "sub") && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                        self.emit(k, "OPASSIGN", &[d.clone()], &[format!("0:{}", dty)], "");
                        flags = Some((d, format!("0:{}", dty), "i".into()));
                        continue;
                    }
                    if m == "or" && ops[0].typ == OP_REG && ops.len() > 1 && ops[1].typ == OP_IMM
                        && (ops[1].imm as i128 & mask(8 * ops[0].size as u32)) == mask(8 * ops[0].size as u32) && !self.opts.on("orm1") {
                        self.emit(k, "OPASSIGN", &[d.clone()], &[format!("-1:{}", if dty == "2004" { "1004" } else { &dty })], "");
                        flags = Some((d, format!("0:{}", dty), "i".into()));
                        continue;
                    }
                    let a = self.on(k, 0, none)?;
                    let mut b2 = if ops.len() > 1 { self.on(k, 1, none)? } else { "1:1004".to_string() };
                    if matches!(m, "shl" | "shr" | "sar") && ops.len() > 1 && ops[1].typ == OP_REG {
                        b2 = format!("{}:1004", self.var_read(k, "rcx"));
                    }
                    self.emit(k, ar, &[d.clone()], &[a.clone(), b2.clone()], "");
                    flags = Some((d.clone(), format!("0:{}", dty), "i".into()));
                    if m == "sub" {
                        flags = Some((a, b2, "i".into()));
                    }
                    continue;
                }
                if m == "imul" {
                    let d = self.dst(k, 0, none)?;
                    let srcs = if ops.len() == 3 {
                        vec![self.on(k, 1, none)?, self.on(k, 2, none)?]
                    } else if ops.len() == 2 {
                        vec![self.on(k, 0, none)?, self.on(k, 1, none)?]
                    } else {
                        self.mul1(k)?;
                        continue;
                    };
                    self.emit(k, "OPMUL", &[d], &srcs, "");
                    continue;
                }
                if matches!(m, "inc" | "dec") {
                    let d = self.dst(k, 0, none)?;
                    let a = self.on(k, 0, none)?;
                    self.emit(k, if m == "inc" { "add" } else { "sub" }, &[d.clone()], &[a, "1:1004".into()], "");
                    flags = Some((d.clone(), format!("0:{}", tyof(&d)), "i".into()));
                    continue;
                }
                if matches!(m, "neg" | "not") {
                    let d = self.dst(k, 0, none)?;
                    let a = self.on(k, 0, none)?;
                    self.emit(k, m, &[d.clone()], &[a.clone()], "");
                    flags = Some((d.clone(), format!("0:{}", tyof(&d)), "i".into()));
                    if m == "neg" {
                        flags = Some((a.clone(), format!("0:{}", tyof(&a)), "neg".into()));
                    }
                    continue;
                }
                if m == "sbb" && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                    let cc = flags.as_ref().and_then(|f| Self::cc_of("jb", &f.2));
                    let Some(cc) = cc else { return unsup("sbb without a compare") };
                    let (a, b2, _) = flags.clone().unwrap();
                    let d = self.dst(k, 0, none)?;
                    let t = self.temp("9000");
                    self.emit(k, "OPCMP", &[t.clone()], &[a, b2], "");
                    if self.opts.get_str("sbb") == Some("neg") {
                        self.emit(k, "OPSETCC", &[d.clone()], &[t], &format!("cc={}", cc));
                        self.emit(k, "neg", &[d.clone()], &[d.clone()], "");
                    } else {
                        let ty = tyof(&d).to_string();
                        let lt = if ty == "2004" { "1004".to_string() } else { ty };
                        self.emit(k, "OPCMOV", &[d.clone()], &[t, format!("-1:{}", lt), format!("0:{}", lt)], &format!("cc={}", cc));
                    }
                    flags = Some((d.clone(), format!("0:{}", tyof(&d)), "i".into()));
                    continue;
                }
                if m == "bt" && ops[0].typ == OP_REG || m == "bt" && ops[1].typ == OP_IMM {
                    let a = self.on(k, 0, none)?;
                    let ty = tyof(&a).to_string();
                    let lt = if ty == "1008" { "1008" } else { "1004" };
                    let t;
                    if ops[1].typ == OP_IMM {
                        t = self.temp(&ty);
                        let bit: i128 = if ops[1].imm >= 0 && ops[1].imm < 127 { 1i128 << ops[1].imm } else { 0 };
                        self.emit(k, "and", &[t.clone()], &[a, format!("{}:{}", bit, if ops[1].imm >= 31 { "1008" } else { lt })], "");
                    } else {
                        let b2 = format!("{}:1004", self.var_read(k, canon(ops[1].reg)));
                        let t0 = self.temp(&ty);
                        if self.opts.get_str("bt") == Some("mask") {
                            self.emit(k, "shl", &[t0.clone()], &[format!("1:{}", lt), b2], "");
                            t = self.temp(&ty);
                            self.emit(k, "and", &[t.clone()], &[a, t0], "");
                        } else {
                            self.emit(k, if ty.starts_with('2') { "shr" } else { "sar" }, &[t0.clone()], &[a, b2], "");
                            t = self.temp(&ty);
                            self.emit(k, "and", &[t.clone()], &[t0, format!("1:{}", lt)], "");
                        }
                    }
                    flags = Some((t, format!("0:{}", ty), "bt".into()));
                    continue;
                }
                if self.vec_insn(k)? {
                    continue;
                }
                if matches!(m, "movq" | "movd") && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ARGR.contains(&canon(ops[0].reg))
                    && ARGX.contains(&ops[1].reg) && argr_index(canon(ops[0].reg)) == argx_index(ops[1].reg) {
                    let g = canon(ops[0].reg);
                    let real = self.reach_defs.iter().any(|((kk, r), ds)| *r == g && ds.contains(&(K::I(k), g)) && self.acc[*kk].0.contains(r));
                    let nxt = (k + 1..ins.len()).find(|&kk| ins[kk].m() == "call");
                    if !real {
                        if let Some(nxt) = nxt {
                            if self.rd(nxt, g).contains(&(K::I(k), g)) {
                                let p = argr_index(g).unwrap();
                                let v = self.vararg.get(&nxt).copied().unwrap_or(p).min(p);
                                self.vararg.insert(nxt, v);
                                continue;
                            }
                        }
                    }
                }
                if m == "sqrtps" && ops[1].typ == OP_REG && self.opts.get_str("sqrt") == Some("f") {
                    let d = self.dst(k, 0, Some("e004"))?;
                    let a = self.on(k, 1, Some("e004"))?;
                    self.intrin(k, "sqrtf", Some(&d), &[(a, String::new())]);
                    continue;
                }
                if m == "sqrtps" && ops[1].typ == OP_REG {
                    let a = self.on(k, 1, Some("e004"))?;
                    let t1 = self.vtemp(vt('f'));
                    let t2 = self.vtemp(vt('f'));
                    self.intrin(k, "_mm_set_ss", Some(&t1), &[(a, String::new())]);
                    self.intrin(k, "_mm_sqrt_ps", Some(&t2), &[(t1, String::new())]);
                    let d = self.dst(k, 0, Some("e004"))?;
                    self.intrin(k, "_mm_cvtss_f32", Some(&d), &[(t2, String::new())]);
                    continue;
                }
                if self.is_sse(i) || NEUTRAL.contains(&m) {
                    flags = self.sse(k, flags)?;
                    continue;
                }
                let setj = if m.starts_with("set") { Some(format!("j{}", &m[3..])) } else if m.starts_with("cmov") { Some(format!("j{}", &m[4..])) } else { None };
                if let Some(jm) = setj.as_ref().filter(|j| ccof(j).is_some()) {
                    let (a, b2, fl) = flags.clone().unwrap_or(("0:1004".into(), "0:1004".into(), "i".into()));
                    let Some(cc) = Self::cc_of(jm, &fl) else {
                        return unsup(format!("{} after {}", m, match fl.as_str() { "f" => "a float compare", "bt" => "bt", x => x }));
                    };
                    let t = self.temp("9000");
                    self.emit(k, "OPCMP", &[t.clone()], &[a, b2], "");
                    if m.starts_with("set") {
                        let mut d = self.dst(k, 0, none)?;
                        if self.setcc_wide(k) {
                            d = format!("{}:2004", baseof(&d));
                        }
                        self.emit(k, "OPSETCC", &[d], &[t], &format!("cc={}", cc));
                    } else {
                        let d = self.dst(k, 0, none)?;
                        let s1 = self.on(k, 1, none)?;
                        let s0 = self.on(k, 0, none)?;
                        self.emit(k, "OPCMOV", &[d], &[t, s1, s0], &format!("cc={}", cc));
                    }
                    continue;
                }
                if m.starts_with("set") || m.starts_with("cmov") {
                    return unsup(format!("condition {}", m));
                }
                if matches!(m, "lock inc" | "lock dec" | "lock xadd" | "lock cmpxchg" | "xchg" | "lock add" | "lock or" | "lock and" | "lock xchg") {
                    self.atomic(k, m)?;
                    flags = if matches!(m, "lock cmpxchg" | "lock inc" | "lock dec") || self.xadd_fused {
                        match self.atomic_flags.clone() {
                            Some(f) => Some(f),
                            None => return perr("AttributeError", "'Lifter' object has no attribute 'atomic_flags'"),
                        }
                    } else {
                        None
                    };
                    continue;
                }
                if matches!(m, "cdq" | "cqo") {
                    continue;
                }
                if matches!(m, "idiv" | "div") {
                    let w = ops[0].size;
                    let ty = format!("{}{}", if m == "idiv" { "1" } else { "2" }, if w == 8 { "008" } else { "004" });
                    let num = format!("{}:{}", self.var_read(k, "rax"), ty);
                    let den = format!("{}:{}", baseof(&self.on(k, 0, none)?), ty);
                    let d1 = format!("{}:{}", self.var_written(k, "rax"), ty);
                    let d2 = format!("{}:{}", self.var_written(k, "rdx"), ty);
                    self.emit(k, "OPDIV", &[d1], &[num.clone(), den.clone()], "");
                    self.emit(k, "OPMOD", &[d2], &[num, den], "");
                    continue;
                }
                if m == "rdtsc" {
                    let n1 = ins.get(k + 1);
                    let n2 = ins.get(k + 2);
                    let ok = matches!((n1, n2), (Some(a), Some(b)) if a.m() == "shl" && a.op_str == "rdx, 0x20" && b.m() == "or" && b.op_str == "rax, rdx");
                    if !ok {
                        return unsup("rdtsc without its combine");
                    }
                    let d = format!("{}:2008", self.var_written(k + 2, "rax"));
                    self.intrin(k, "__rdtsc", Some(&d), &[]);
                    self.div_skip.insert(k + 1);
                    self.div_skip.insert(k + 2);
                    continue;
                }
                if matches!(m, "rol" | "ror") && ops[0].typ == OP_REG && matches!(ops[0].size, 1 | 2 | 4 | 8) {
                    let c = &m[2..3];
                    let nm = match ops[0].size { 1 => format!("_rot{}8", c), 2 => format!("_rot{}16", c), 4 => format!("_rot{}", c), _ => format!("_rot{}64", c) };
                    let ty = match ops[0].size { 1 => "2001", 2 => "2002", 4 => "2004", _ => "2008" };
                    let src = self.on(k, 0, Some(ty))?;
                    let cnt = if ops[1].typ == OP_IMM {
                        format!("{}:2001", ops[1].imm)
                    } else if ops[1].typ == OP_REG && ops[1].reg == "cl" {
                        format!("{}:2001", self.var_read(k, "rcx"))
                    } else {
                        return unsup("rotate count");
                    };
                    let d = self.dst(k, 0, Some(ty))?;
                    self.intrin(k, &nm, Some(&d), &[(src, String::new()), (cnt, String::new())]);
                    flags = None;
                    continue;
                }
                if matches!(m, "nop" | "int3" | "pause") || m.starts_with("npad") || m.starts_with("prefetch") {
                    continue;
                }
                if matches!(m, "mfence" | "lfence" | "sfence") {
                    let f = format!("?__lift_mm_{}@@YAXXZ", m);
                    self.emit(k, "OPCALL", &[], &[format!("{}:1008", f)], &format!("s0={}", f));
                    continue;
                }
                if matches!(m, "bts" | "btr" | "btc") && ops[1].typ == OP_IMM {
                    let d = self.dst(k, 0, none)?;
                    let ty = tyof(&d).to_string();
                    let bit: i128 = 1i128 << ops[1].imm.clamp(0, 126);
                    let lt = if ty != "2004" { ty.clone() } else { "1004".into() };
                    let a = self.on(k, 0, none)?;
                    if m == "btr" {
                        let mut mk = !bit & mask(8 * ops[0].size as u32);
                        if ops[0].size == 8 && (mk >> 63) != 0 {
                            mk -= 1i128 << 64;
                        }
                        if ops[0].size == 4 && (mk >> 31) != 0 {
                            mk -= 1i128 << 32;
                        }
                        self.emit(k, "and", &[d], &[a, format!("{}:{}", mk, lt)], "");
                    } else {
                        self.emit(k, if m == "bts" { "or" } else { "xor" }, &[d], &[a, format!("{}:{}", bit, lt)], "");
                    }
                    flags = None;
                    continue;
                }
                if m == "mul" && ops.len() == 1 && self.new_size(k)? {
                    flags = None;
                    continue;
                }
                if m == "mul" && ops.len() == 1 {
                    self.mul1(k)?;
                    flags = None;
                    continue;
                }
                if m == "stmxcsr" && ops[0].typ == OP_MEM {
                    let d = self.on(k, 0, Some("2004"))?;
                    self.intrin(k, "_mm_getcsr", Some(&d), &[]);
                    continue;
                }
                if m == "popcnt" {
                    let w = ops[0].size;
                    let src = self.on(k, 1, Some(if w == 8 { "2008" } else { "2004" }))?;
                    let d = self.dst(k, 0, none)?;
                    self.intrin(k, if w == 8 { "__popcnt64" } else { "__popcnt" }, Some(&d), &[(src, String::new())]);
                    flags = None;
                    continue;
                }
                if m.starts_with("rep ") && m.len() > 5 && matches!(&m[4..m.len() - 1], "stos" | "movs") && "bwdq".contains(&m[m.len() - 1..]) {
                    let ch = &m[m.len() - 1..];
                    let pty = match ch { "b" => "2001", "w" => "2002", "d" => "2004", _ => "2008" };
                    for r in ["rdi", "rcx", "rsi"] {
                        if self.def_used(k, intern(r)) {
                            return unsup(format!("{} with rdi / rcx / rsi read after", m));
                        }
                    }
                    let cnt = format!("{}:2008", self.var_read(k, "rcx"));
                    let dp = format!("{}:1008", self.var_read(k, "rdi"));
                    let pc = match ch { "b" => "=b", "w" => "=w", "d" => "=l", _ => "=q" };
                    if &m[4..m.len() - 1] == "stos" {
                        let v = format!("{}:{}", self.var_read(k, "rax"), pty);
                        self.intrin(k, &format!("__stos{}", ch), None, &[(dp, pc.into()), (v, String::new()), (cnt, String::new())]);
                    } else {
                        let s = format!("{}:1008", self.var_read(k, "rsi"));
                        self.intrin(k, &format!("__movs{}", ch), None, &[(dp, pc.into()), (s, pc.into()), (cnt, String::new())]);
                    }
                    flags = None;
                    continue;
                }
                return unsup(format!("instruction {}", m));
            }
        }
        Ok(())
    }

    fn const_of(&self, k: usize, r: Reg, depth: u32) -> Option<i64> {
        let ds = self.rd(k, r);
        let mut vals: BTreeSet<Option<i64>> = BTreeSet::new();
        for d in ds {
            let dk = ki(&d)?;
            let i = &self.ins[dk];
            let o = &i.ops;
            let bits = 8 * o.first().map_or(0, |x| x.size) as u32;
            if i.m() == "or" && o.len() == 2 && o[1].typ == OP_IMM && (o[1].imm as i128 & mask(bits)) == mask(bits) {
                vals.insert(Some(-1));
            } else if i.m() == "mov" && o.len() == 2 && o[1].typ == OP_IMM {
                let v = o[1].imm as i128 & mask(bits);
                vals.insert(Some(if bits > 0 && (v >> (bits - 1)) != 0 { v - (1i128 << bits) } else { v } as i64));
            } else if i.m() == "mov" && o.len() == 2 && o[1].typ == OP_REG && depth < 2 {
                vals.insert(self.const_of(dk, canon(o[1].reg), depth + 1));
            } else {
                return None;
            }
        }
        if vals.len() == 1 { vals.into_iter().next().unwrap() } else { None }
    }

    fn atomic(&mut self, k: usize, m: &str) -> LR<()> {
        let mut ops = self.ins[k].ops.clone();
        if ops[0].typ != OP_MEM {
            if m == "xchg" && ops[1].typ == OP_REG {
                return unsup("xchg of registers");
            }
            if m == "xchg" {
                ops.reverse();
            }
            if ops[0].typ != OP_MEM {
                return unsup("atomic on a register");
            }
        }
        let w = ops[0].size;
        let sfx = match w { 4 => "", 8 => "64", 2 => "16", 1 => "8", _ => return perr("KeyError", w.to_string()) };
        let ty = match w { 4 => "1004", 8 => "1008", 2 => "1002", _ => "1001" };
        let opi0 = self.ins[k].ops.iter().position(|o| o.typ == ops[0].typ && o.disp == ops[0].disp && o.base == ops[0].base);
        let mt = self.opnd(k, &ops[0], opi0, None)?;
        let addr = self.temp("1008");
        self.emit(k, "OPASSIGN", &[addr.clone()], &[mt], "s0=&");
        let a1 = self.temp("1008");
        self.emit(k, "OPARG", &[a1.clone()], &[addr], "");
        if matches!(m, "lock inc" | "lock dec") {
            let f = format!("?__lift_Interlocked{}{}@@YAXXZ", if m == "lock inc" { "Increment" } else { "Decrement" }, sfx);
            let res = self.temp(ty);
            self.emit(k, "OPCALL", &[res.clone()], &[format!("{}:1008", f), a1], &format!("s0={}", f));
            self.atomic_flags = Some((res, format!("0:{}", ty), "i".into()));
            return Ok(());
        }
        if matches!(m, "lock add" | "lock or" | "lock and") {
            let f = format!("?__lift_Interlocked{}{}@@YAXXZ", match m { "lock add" => "ExchangeAdd", "lock or" => "Or", _ => "And" }, sfx);
            let a2 = self.temp(ty);
            let opi1 = if opi0 == Some(0) { Some(1) } else { Some(0) };
            let s = self.opnd(k, &ops[1], opi1, None)?;
            self.emit(k, "OPARG", &[a2.clone()], &[format!("{}:{}", baseof(&s), ty)], "");
            self.emit(k, "OPCALL", &[], &[format!("{}:1008", f), a1, a2], &format!("s0={}", f));
            return Ok(());
        }
        self.xadd_fused = false;
        if m == "lock xadd" && ops[1].typ == OP_REG {
            let r = canon(ops[1].reg);
            let c = self.const_of(k, r, 0);
            let nx = self.ins.get(k + 1).cloned();
            let mut step: Option<i64> = None;
            if let Some(nx) = &nx {
                if !nx.ops.is_empty() && nx.ops[0].typ == OP_REG && canon(nx.ops[0].reg) == r && nx.ops[0].size == w {
                    if matches!(nx.m(), "dec" | "inc") && nx.ops.len() == 1 {
                        step = Some(if nx.m() == "dec" { -1 } else { 1 });
                    } else if matches!(nx.m(), "add" | "sub") && nx.ops.len() == 2 && nx.ops[1].typ == OP_IMM {
                        let v = nx.ops[1].imm;
                        step = Some(if nx.m() == "add" { v } else { v.wrapping_neg() });
                    }
                }
            }
            if matches!(c, Some(-1) | Some(1)) && step == c && !self.opts.on("noxaddfuse") {
                let c = c.unwrap();
                let f = format!("?__lift_Interlocked{}{}@@YAXXZ", if c < 0 { "Decrement" } else { "Increment" }, sfx);
                let res = format!("{}:{}", self.var_written(k + 1, r), ty);
                self.emit(k, "OPCALL", &[res.clone()], &[format!("{}:1008", f), a1], &format!("s0={}", f));
                self.div_skip.insert(k + 1);
                self.atomic_flags = Some((res, format!("0:{}", ty), "i".into()));
                self.xadd_fused = true;
                return Ok(());
            }
        }
        if matches!(m, "lock xadd" | "xchg" | "lock xchg") {
            let f = format!("?__lift_Interlocked{}{}@@YAXXZ", if m == "lock xadd" { "ExchangeAdd" } else { "Exchange" }, sfx);
            let r = canon(ops[1].reg);
            let a2 = self.temp(ty);
            let s = format!("{}:{}", self.var_read(k, r), ty);
            self.emit(k, "OPARG", &[a2.clone()], &[s], "");
            let d = format!("{}:{}", self.var_written(k, r), ty);
            self.emit(k, "OPCALL", &[d], &[format!("{}:1008", f), a1, a2], &format!("s0={}", f));
            return Ok(());
        }
        if m == "lock cmpxchg" {
            let f = format!("?__lift_InterlockedCompareExchange{}@@YAXXZ", sfx);
            let r = canon(ops[1].reg);
            let a2 = self.temp(ty);
            let a3 = self.temp(ty);
            let old = format!("{}:{}", self.var_read(k, "rax"), ty);
            let s = format!("{}:{}", self.var_read(k, r), ty);
            self.emit(k, "OPARG", &[a2.clone()], &[s], "");
            self.emit(k, "OPARG", &[a3.clone()], &[old.clone()], "");
            let new = format!("{}:{}", self.var_written(k, "rax"), ty);
            self.emit(k, "OPCALL", &[new.clone()], &[format!("{}:1008", f), a1, a2, a3], &format!("s0={}", f));
            self.atomic_flags = Some((new, old, "i".into()));
            return Ok(());
        }
        unsup(format!("atomic {}", m))
    }

    fn lift_call(&mut self, k: usize) -> LR<()> {
        let toks = self.call_toks.get(&k).cloned().flatten().unwrap_or_default();
        let i = self.ins[k].clone();
        let tgt = &i.ops[0];
        let mut targs = vec![];
        for x in &toks {
            let t = self.temp(tyof(x));
            self.emit(k, "OPARG", &[t.clone()], &[x.clone()], "");
            targs.push(t);
        }
        let (callee, mut note);
        if tgt.typ == OP_IMM {
            let f = format!("?FUN_{:x}@@YAXXZ", tgt.imm as u64);
            callee = format!("{}:1008", f);
            note = format!("s0={}", f);
            if let Some(v) = self.vararg.get(&k) {
                note += &format!(" va={}", v);
            }
        } else {
            callee = self.opnd(k, tgt, Some(0), None)?;
            note = String::new();
        }
        let mut srcs = vec![callee];
        srcs.extend(targs);
        if i.m() == "jmp" {
            if let Some(rr) = self.ret_reg {
                let ty = if rr == "rax" { self.ret_ty.clone().unwrap_or_else(|| "1008".into()) } else { self.float_ret.clone().unwrap_or_else(|| "e004".into()) };
                let r = self.temp(&ty);
                self.emit(k, "OPCALL", &[r.clone()], &srcs, &note);
                self.emit(k, "OPRET", &[], &[r], "");
                self.value_ret = true;
            } else {
                self.emit(k, "OPCALL", &[], &srcs, &note);
                self.emit(k, "OPRET", &[], &[], "");
            }
            return Ok(());
        }
        let used_r = self.result_used(k, "rax");
        let used_x = self.result_used(k, "xmm0");
        let mut d = vec![];
        if used_x.is_some() && used_r.is_none() {
            d = vec![format!("{}:{}", self.var_written(k, "xmm0"), used_x.unwrap())];
        } else if let Some(u) = used_r {
            d = vec![format!("{}:{}", self.var_written(k, "rax"), u)];
        }
        self.emit(k, "OPCALL", &d, &srcs, &note);
        Ok(())
    }

    fn result_used(&self, k: usize, r: &str) -> Option<&'static str> {
        let r = intern(r);
        let mut tys: BTreeSet<&str> = BTreeSet::new();
        for ((kk, rr), ds) in &self.reach_defs {
            if *rr != r || !ds.contains(&(K::I(k), r)) {
                continue;
            }
            if self.maybe_reads(*kk).contains(&r) && !self.acc[*kk].0.contains(r) && !self.real_maybe.contains(&(*kk, r)) {
                continue;
            }
            let i = &self.ins[*kk];
            let op = i.ops.iter().find(|o| o.typ == OP_REG && canon(o.reg) == r);
            if r == "xmm0" {
                tys.insert(if self.is_sse(i) { self.sse_ty(i) } else { "e004" });
            } else {
                tys.insert(op.map_or("1008", |o| rty(o.size)));
            }
        }
        if tys.is_empty() {
            return None;
        }
        if r == "xmm0" {
            return Some(if tys.len() == 1 && tys.contains("e008") { "e008" } else { "e004" });
        }
        if tys.iter().all(|t| *t == "2001") {
            return Some("2001");
        }
        if tys.iter().all(|t| matches!(*t, "2004" | "2001" | "2002")) {
            return Some("1004");
        }
        Some("1008")
    }

    fn lea(&mut self, k: usize) -> LR<()> {
        let i = self.ins[k].clone();
        let d = self.dst(k, 0, None)?;
        let m = &i.ops[1];
        if m.base == Some("rip") {
            self.emit(k, "OPASSIGN", &[d], &[format!("?ga_{:x}@@3HA:1008", self.gaddr(&i, m))], "");
            return Ok(());
        }
        let fo = self.fo_at(k, m);
        let fr = self.frame_region;
        if let (Some(fo), Some(fr)) = (fo, fr) {
            if fr.0 <= fo && fo < fr.1 {
                if fo == fr.0 {
                    self.emit(k, "OPASSIGN", &[d], &["_frame:1008".into()], "");
                } else {
                    self.emit(k, "add", &[d], &["_frame:1008".into(), format!("{}:1008", fo - fr.0)], "");
                }
                return Ok(());
            }
        }
        if fo == Some(0) {
            self.intrin(k, "_AddressOfReturnAddress", Some(&d), &[]);
            return Ok(());
        }
        if let Some(fo) = fo {
            let s = self.frame_name(fo, "1008")?;
            self.emit(k, "OPASSIGN", &[d], &[s], "s0=&");
            return Ok(());
        }
        let ty = tyof(&d).to_string();
        let mut terms = vec![];
        if let Some(b) = m.base {
            terms.push(format!("{}:{}", self.var_read(k, canon(b)), ty));
        }
        if let Some(x) = m.index {
            let mut iv = format!("{}:{}", self.var_read(k, canon(x)), ty);
            if m.scale > 1 {
                let t = self.temp(&ty);
                let sh = match m.scale { 2 => 1, 4 => 2, 8 => 3, s => return perr("KeyError", s.to_string()) };
                self.emit(k, "shl", &[t.clone()], &[iv, format!("{}:1004", sh)], "");
                iv = t;
            }
            terms.push(iv);
        }
        if m.disp != 0 {
            terms.push(format!("{}:{}", m.disp, if ty == "2004" { "1004" } else { &ty }));
        }
        if terms.is_empty() {
            terms = vec!["0:1004".into()];
        }
        if terms.len() == 1 {
            self.emit(k, "OPASSIGN", &[d], &terms, "");
            return Ok(());
        }
        let mut acc = terms[0].clone();
        for n in 0..terms.len() - 1 {
            let out = if n == terms.len() - 2 { d.clone() } else { self.temp(&ty) };
            self.emit(k, "add", &[out.clone()], &[acc, terms[n + 1].clone()], "");
            acc = out;
        }
        Ok(())
    }

    fn def_used(&self, k: usize, r: Reg) -> bool {
        self.reach_defs.iter().any(|((kk, rr), ds)| *rr == r && self.acc[*kk].0.contains(r) && ds.iter().any(|d| d.0 == K::I(k)))
    }

    fn new_size(&mut self, k: usize) -> LR<bool> {
        let ins = self.ins.clone();
        let op = &ins[k].ops[0];
        if op.size != 8 || op.typ != OP_REG {
            return Ok(false);
        }
        let s = self.const_of(k, "rax", 0);
        let Some(s) = s.filter(|&s| s > 1) else { return Ok(false) };
        let mut held: HashSet<Reg> = [intern("rax")].into_iter().collect();
        let mut skip: Vec<usize> = vec![];
        let mut kc = None;
        for j in k + 1..(k + 7).min(ins.len()) {
            let x = &ins[j];
            let o = &x.ops;
            let regs: HashSet<Reg> = self.acc_regs(j).into_iter().map(canon).collect();
            if x.m() == "mov" && o.len() == 2 && o[0].typ == OP_REG && o[1].typ == OP_REG && canon(o[1].reg) == "rax" && o[0].size == 8 {
                held.insert(canon(o[0].reg));
                skip.push(j);
                continue;
            }
            if x.m() == "cmovo" && held.contains(canon(o[0].reg)) && self.const_of(j, canon(o[1].reg), 0) == Some(-1) {
                kc = Some(j);
                break;
            }
            if matches!(x.m(), "mov" | "movabs") && o.len() == 2 && o[0].typ == OP_REG && o[1].typ == OP_IMM && o[1].imm == -1 {
                let r = canon(o[0].reg);
                if held.contains(r) {
                    held.remove(r);
                    if held.is_empty() {
                        return Ok(false);
                    }
                }
                if self.def_used_only(j, r) {
                    skip.push(j);
                }
                continue;
            }
            if !regs.is_disjoint(&held) || matches!(x.m(), "call" | "jmp") || x.m().starts_with('j') {
                return Ok(false);
            }
        }
        let Some(kc) = kc else { return Ok(false) };
        let d = canon(ins[kc].ops[0].reg);
        if let Some(nx) = ins.get(kc + 1) {
            if nx.m() == "add" && nx.op_str == format!("{}, 8", ins[kc].ops[0].reg) {
                return unsup("new T[n] with an array cookie");
            }
        }
        if self.def_used(k, "rdx") {
            return Ok(false);
        }
        for ((kk, rr), ds) in &self.reach_defs {
            if *rr == "rax" && self.acc[*kk].0.contains("rax") && ds.iter().any(|dd| dd.0 == K::I(k)) && !skip.contains(kk) && *kk != kc {
                return Ok(false);
            }
        }
        for &j in &skip {
            let r = canon(ins[j].ops[0].reg);
            if r != d && !self.def_used_only(j, r) {
                return Ok(false);
            }
        }
        let n = format!("{}:2008", self.var_read(k, canon(op.reg)));
        let dd = format!("{}:1008", self.var_written(kc, d));
        self.intrin(k, &format!("newsize{}", s), Some(&dd), &[(n, String::new())]);
        self.div_skip.extend(skip);
        self.div_skip.insert(kc);
        Ok(true)
    }

    fn def_used_only(&self, j: usize, r: Reg) -> bool {
        for ((kk, rr), ds) in &self.reach_defs {
            if *rr == r && self.acc[*kk].0.contains(r) && ds.iter().any(|dd| dd.0 == K::I(j)) && self.ins[*kk].m() != "cmovo" {
                return false;
            }
        }
        true
    }

    fn acc_regs(&self, j: usize) -> Vec<Reg> {
        let x = &self.ins[j];
        match &x.regs {
            Some((r, w)) => r.iter().chain(w.iter()).copied().collect(),
            None => x.ops.iter().filter(|o| o.typ == OP_REG).map(|o| o.reg).collect(),
        }
    }

    fn mul1(&mut self, k: usize) -> LR<()> {
        let i = self.ins[k].clone();
        let (m, op) = (i.m(), &i.ops[0]);
        let (w, un) = (op.size, m == "mul");
        if w == 8 {
            let ty = if un { "2008" } else { "1008" };
            let a = format!("{}:{}", self.var_read(k, "rax"), ty);
            let b = self.opnd(k, op, Some(0), Some(ty))?;
            if self.def_used(k, "rax") {
                let hi = format!("{}:{}", self.var_written(k, "rdx"), ty);
                let d = format!("{}:{}", self.var_written(k, "rax"), ty);
                self.intrin(k, if un { "_umul128" } else { "_mul128" }, Some(&d),
                            &[(a, String::new()), (b, String::new()), (hi, if un { "q" } else { "Q" }.into())]);
                return Ok(());
            }
            let d = format!("{}:{}", self.var_written(k, "rdx"), ty);
            self.intrin(k, if un { "__umulh" } else { "__mulh" }, Some(&d), &[(a, String::new()), (b, String::new())]);
            return Ok(());
        }
        if w != 4 {
            return unsup(format!("{}-byte one-operand {}", w, m));
        }
        let (t32, t64) = if un { ("2004", "2008") } else { ("1004", "1008") };
        let a = self.temp(t64);
        let b = self.temp(t64);
        let s = format!("{}:{}", self.var_read(k, "rax"), t32);
        self.emit(k, "OPASSIGN", &[a.clone()], &[s], "");
        let s2 = self.opnd(k, op, Some(0), Some(t32))?;
        self.emit(k, "OPASSIGN", &[b.clone()], &[s2], "");
        let p = self.temp(t64);
        self.emit(k, "OPMUL", &[p.clone()], &[a, b], "");
        if self.def_used(k, "rax") {
            let d = format!("{}:{}", self.var_written(k, "rax"), t32);
            self.emit(k, "OPASSIGN", &[d], &[p.clone()], "");
        }
        if self.def_used(k, "rdx") {
            let h = self.temp(t64);
            self.emit(k, if un { "shr" } else { "sar" }, &[h.clone()], &[p, "32:1004".into()], "");
            let d = format!("{}:{}", self.var_written(k, "rdx"), t32);
            self.emit(k, "OPASSIGN", &[d], &[h], "");
        }
        Ok(())
    }

    fn xconst(&self, k: usize, r: Reg) -> Option<u64> {
        let ds = self.rd(k, r);
        if ds.len() != 1 {
            return None;
        }
        let d = ki(ds.iter().next().unwrap())?;
        let z = &self.ins[d];
        if !matches!(z.m(), "movsd" | "movss" | "movaps" | "movapd" | "movdqa" | "movq") || z.ops.len() != 2
            || z.ops[1].typ != OP_MEM || z.ops[1].base != Some("rip") {
            return None;
        }
        let b = self.img.read(self.gaddr(z, &z.ops[1]), 8);
        let b = if z.m() != "movss" { b } else { &b[..b.len().min(4)] };
        Some(b.iter().enumerate().fold(0u64, |v, (x, c)| v | (*c as u64) << (8 * x)))
    }

    fn feeds_cvtdq2pd(&self, k: usize, r: Reg) -> bool {
        let uses: Vec<usize> = self.reach_defs.iter().filter(|((_, rr), ds)| *rr == r && ds.iter().any(|d| d.0 == K::I(k)))
            .map(|((kk, _), _)| *kk).collect();
        !uses.is_empty() && uses.iter().all(|&kk| self.ins[kk].m() == "cvtdq2pd" && self.ins[kk].ops[1].typ == OP_REG && self.ins[kk].ops[1].reg == r)
    }

    fn mask_idiom(&mut self, k: usize, flags: Flags) -> LR<Flags> {
        let i = self.ins[k].clone();
        let (m, ops) = (i.m(), &i.ops);
        let mem = &ops[1];
        if ops[1].typ != OP_MEM || mem.base.is_none() || mem.base != Some("rip") {
            return unsup(format!("{} with a non-constant", m));
        }
        let b = self.img.read(self.gaddr(&i, mem), 8).to_vec();
        let dbl = m.ends_with("pd");
        let lo = b[..if dbl { b.len().min(8) } else { b.len().min(4) }].iter().enumerate().fold(0u64, |v, (x, c)| v | (*c as u64) << (8 * x));
        let ty = if dbl { "e008" } else { "e004" };
        let sign: u64 = 1u64 << if dbl { 63 } else { 31 };
        let d = self.dst(k, 0, Some(ty))?;
        let a = self.on(k, 0, Some(ty))?;
        if m.starts_with("xor") && lo == sign {
            self.emit(k, "neg", &[d], &[a], "");
            return Ok(flags);
        }
        if m.starts_with("and") && lo == sign - 1 {
            self.intrin(k, if dbl { "fabs" } else { "fabsf" }, Some(&d), &[(a, String::new())]);
            return Ok(flags);
        }
        unsup(format!("{} with a constant 0x{:x}", m, lo))
    }

    fn sse(&mut self, k: usize, flags: Flags) -> LR<Flags> {
        let i = self.ins[k].clone();
        let (m, ops) = (i.m(), &i.ops);
        let none = None::<&str>;
        if let Some(mt) = sse_moves(m) {
            let ty = if matches!(m, "movss" | "movsd") { Some(mt) } else { None };
            let d = self.dst(k, 0, ty)?;
            let s = self.on(k, 1, ty)?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        if let Some((op, ty)) = sse_ops(m) {
            let d = self.dst(k, 0, Some(ty))?;
            let a = self.on(k, 0, Some(ty))?;
            let b = self.on(k, 1, Some(ty))?;
            self.emit(k, op, &[d], &[a, b], "");
            return Ok(flags);
        }
        if m == "pxor" && ops[1].typ == OP_REG && ops[1].reg == ops[0].reg {
            let d = self.dst(k, 0, Some("e008"))?;
            self.emit(k, "OPASSIGN", &[d], &["0:e008".into()], "");
            return Ok(flags);
        }
        if matches!(m, "andps" | "andpd") && ops[1].typ == OP_REG {
            let c = self.xconst(k, ops[1].reg);
            let want = (1u64 << if m == "andpd" { 63 } else { 31 }) - 1;
            if c == Some(want) {
                let ty = if m == "andpd" { "e008" } else { "e004" };
                let d = self.dst(k, 0, Some(ty))?;
                let a = self.on(k, 0, Some(ty))?;
                self.intrin(k, if ty == "e008" { "fabs" } else { "fabsf" }, Some(&d), &[(a, String::new())]);
                return Ok(flags);
            }
            return unsup(format!("sse {} with a register", m));
        }
        if m == "cvtdq2pd" {
            let d = self.dst(k, 0, Some("e008"))?;
            let s = self.on(k, 1, Some("1004"))?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        if m == "movd" && ops[0].typ == OP_REG && is_xmm(ops[0].reg) && self.feeds_cvtdq2pd(k, ops[0].reg) {
            let src = self.on(k, 1, Some("1004"))?;
            let src = format!("{}:1004", baseof(&src));
            let d = self.dst(k, 0, Some("1004"))?;
            self.emit(k, "OPASSIGN", &[d], &[src], "");
            return Ok(flags);
        }
        if m == "movd" && ops[0].typ == OP_REG && ops[1].typ == OP_MEM {
            let d = self.dst(k, 0, Some("e004"))?;
            let s = self.on(k, 1, Some("e004"))?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        if matches!(m, "xorps" | "xorpd") {
            if ops[1].typ == OP_REG && ops[1].reg == ops[0].reg {
                let d = self.dst(k, 0, none)?;
                self.emit(k, "OPASSIGN", &[d], &[format!("0:{}", self.sse_ty(&i))], "");
                return Ok(flags);
            }
            return self.mask_idiom(k, flags);
        }
        if matches!(m, "andps" | "andpd") && ops[1].typ == OP_MEM {
            return self.mask_idiom(k, flags);
        }
        if matches!(m, "cvtsi2ss" | "cvtsi2sd") {
            let ty = if m == "cvtsi2ss" { "e004" } else { "e008" };
            let s = self.on(k, 1, none)?;
            let s = format!("{}:{}", baseof(&s), if ops[1].size == 8 { "1008" } else { "1004" });
            let d = self.dst(k, 0, Some(ty))?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        if matches!(m, "cvttss2si" | "cvttsd2si") {
            let sty = if m == "cvttss2si" { "e004" } else { "e008" };
            let d = self.dst(k, 0, none)?;
            let d = format!("{}{}", baseof(&d), if ops[0].size == 8 { ":1008" } else { ":1004" });
            let s = self.on(k, 1, Some(sty))?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        if m == "sqrtsd" {
            let d = self.dst(k, 0, Some("e008"))?;
            let s = self.on(k, 1, Some("e008"))?;
            self.intrin(k, "sqrt", Some(&d), &[(s, String::new())]);
            return Ok(flags);
        }
        if matches!(m, "sqrtss" | "maxss" | "minss") {
            let a = if m == "sqrtss" { self.on(k, 1, Some("e004"))? } else { self.on(k, 0, Some("e004"))? };
            let d = self.dst(k, 0, Some("e004"))?;
            if m == "sqrtss" && self.opts.get_str("sqrt") == Some("f") {
                self.intrin(k, "sqrtf", Some(&d), &[(a, String::new())]);
                return Ok(flags);
            }
            let t1 = self.vtemp(vt('f'));
            self.intrin(k, "_mm_set_ss", Some(&t1), &[(a, String::new())]);
            let t3;
            if m == "sqrtss" {
                t3 = self.vtemp(vt('f'));
                self.intrin(k, "_mm_sqrt_ss", Some(&t3), &[(t1, String::new())]);
            } else {
                let t2 = self.vtemp(vt('f'));
                if ops[1].typ == OP_MEM {
                    let s = self.on(k, 1, Some("e004"))?;
                    self.intrin(k, "_mm_load_ss", Some(&t2), &[(s, "f".into())]);
                } else {
                    let s = self.on(k, 1, Some("e004"))?;
                    self.intrin(k, "_mm_set_ss", Some(&t2), &[(s, String::new())]);
                }
                t3 = self.vtemp(vt('f'));
                self.intrin(k, &format!("_mm_{}_ss", &m[..3]), Some(&t3), &[(t1, String::new()), (t2, String::new())]);
            }
            self.intrin(k, "_mm_cvtss_f32", Some(&d), &[(t3, String::new())]);
            return Ok(flags);
        }
        if m == "movd" && ops.iter().all(|o| o.typ == OP_REG) {
            if is_xmm(ops[0].reg) {
                let src = format!("{}:1004", baseof(&self.on(k, 1, none)?));
                let t1 = self.vtemp(vt('i'));
                let t2 = self.vtemp(vt('f'));
                self.intrin(k, "_mm_cvtsi32_si128", Some(&t1), &[(src, String::new())]);
                self.intrin(k, "_mm_castsi128_ps", Some(&t2), &[(t1, String::new())]);
                let d = self.dst(k, 0, Some("e004"))?;
                self.intrin(k, "_mm_cvtss_f32", Some(&d), &[(t2, String::new())]);
            } else {
                let f = self.on(k, 1, Some("e004"))?;
                let t1 = self.vtemp(vt('f'));
                let t2 = self.vtemp(vt('i'));
                self.intrin(k, "_mm_set_ss", Some(&t1), &[(f, String::new())]);
                self.intrin(k, "_mm_castps_si128", Some(&t2), &[(t1, String::new())]);
                let d = format!("{}:1004", baseof(&self.dst(k, 0, none)?));
                self.intrin(k, "_mm_cvtsi128_si32", Some(&d), &[(t2, String::new())]);
            }
            return Ok(flags);
        }
        if matches!(m, "cvtss2sd" | "cvtsd2ss" | "cvtps2pd" | "cvtpd2ps") {
            let (dty, sty) = if matches!(m, "cvtss2sd" | "cvtps2pd") { ("e008", "e004") } else { ("e004", "e008") };
            let d = self.dst(k, 0, Some(dty))?;
            let s = self.on(k, 1, Some(sty))?;
            self.emit(k, "OPASSIGN", &[d], &[s], "");
            return Ok(flags);
        }
        unsup(format!("sse {}", m))
    }
}
