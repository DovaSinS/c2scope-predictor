//! tools/tsweep.py's command line (the sweep: template, variants, traces, the metric, the ranking). Its scoring
//! library is c2core::tsweep / c2core::listing; this file adds out_name (also helpersweep's), the template's `{{a<|>b}}`
//! spots, the c2regs / c2scratch hook lists and c2scratch.parse / offsets for one function, and a small evaluator of
//! the Python expressions --metric / --show take (eval with no builtins but the names tsweep gives).
//!
//!   c2scope tsweep TEMPLATE.cpp --func SUBSTR [--metric EXPR] [--show EXPR].. [--jobs 8] [--max 256] [--top 10]
//!                  [--asm-vs ORIG.s [--asm-func DECORATED]] [--c2 BUILD] [-- <cl args>]

use c2core::listing::{self, Instrs};
use c2core::tsweep as ts;
use c2core::Build;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use trace::pyjson::J;

macro_rules! re {
    ($p:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($p).unwrap())
    }};
}

const HELP: &str = r##"usage: Sweep a source template's alternatives and rank the variants by a number read from a c2 trace.

usage: tsweep.py <template.cpp> --func SUBSTR [--metric EXPR] [--show EXPR]... [--jobs 8] [--max 256] [--top 10]
                 [--asm-vs ORIG.s [--asm-func DECORATED]] [-- <cl args>]

The template uses sweep.py's syntax: alternatives written `{{first<|>second<|>third}}`. Every combination is
compiled with the traced c2 (tools/c2trace.py) and scored by EXPR, a Python expression; lower is better (default
`(rdiff, bdiff)`, which needs --asm-vs; --asm-func defaults to --func; a tuple compares element by element). Use it
when the byte diff is a poor guide, i.e. when the fix is "make X outrank Y" or "get the cursor to eax at pick 7"
and every intermediate step looks like no progress in bytes. Names available in EXPR (and --show):

  prio(var)          priority of var's first pop in Color (the `regs` table)
  prio(var, k)       var's priority in Spillcosts pass k (largest piece if it was split; None if absent)
  reg(var, n=1)      register var's n-th popped piece got ('spill/defer' if none)
  pops(var)          number of popped pieces of var
  cur(n), sreg(n)    scratch pick n: the cursor before it, the register it got (the `scratch` table)
  rot(n)             1 if pick n moved the cursor
  off(n)             listing offset of pick n (None if 'gone')
  gone()             number of picks whose instruction is gone from the final code
  sat(offset)        register of the scratch pick at a listing offset (None if no scratch pick there, e.g. once
                     the value became a Color variable: use dst(offset) to score the register in the code)
  ins(offset)        our instruction at a listing offset ('mov eax, DWORD PTR [esi+672]'), dst(offset) its first
                     register (both need --asm-func)
  bdiff              the byte-faithful score against --asm-vs: whole instructions (mnemonic, registers,
                     displacements, immediates, operand order and size) left unmatched by an alignment, both sides
                     counted (a substitution 2, an insertion 1; only a displacement/immediate or a jump's target
                     wrong: 1); relocated addresses, call targets and alignment padding are masked
                     (docs/c2/tracer.md, `bdiff`)
  rdiff              bdiff up to register choice, frame-slot choice and scheduling moves: a register or local
                     slot is bound per value and only a read that disagrees with the binding counts; a moved
                     instruction 1; incoming arguments, displacements, immediates, the order of a callee-saved
                     save and base/index order still count. 0 = the original's code up to allocation and order
                     (a renaming ripple after one changed instruction no longer makes every later line count)
  regdiff            the same alignment over mnemonic + registers only (blind to displacements and immediates);
                     posdiff: the positional count over the common length
  hinge(x, t)        max(0, x - t): 0 once x <= t (e.g. hinge(prio('this',2), 79))

A variant whose metric raises (e.g. a name not found) scores as +inf and its error is shown.
Example (Fallout 3 0x008e7d40):
  tsweep.py t.cpp --func FUN_00c7e9a0@SceneOwner \
      --metric "hinge(prio('this',2), 79) + 10*(sat(0xa8)!='eax')" --show "prio('scene',2)" -- /TP /MT /GS /EHsc /Gy

positional arguments:
  template

options:
  -h, --help           show this help message and exit
  --func FUNC
  --metric METRIC
  --show SHOW
  --asm-vs ASM_VS      the original function's disassembly ('VA mnemonic
                       operands' lines)
  --asm-func ASM_FUNC  the function in our listing (for bdiff/regdiff/ins/dst;
                       default --func)
  --jobs JOBS
  --max MAX
  --top TOP
"##;

// ------------------------------------------------------------------------------------------------ out_name, template

/// tsweep.out_name: `<stem>-<hash6>` of the source's directory (+ a capitalised stem, another build, the function)
pub fn out_name(path: &str, func: Option<&str>, b: &Build) -> String {
    let p = Path::new(path);
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut key = abs.parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_default();
    if stem != stem.to_lowercase() {
        key += &format!("\0{}", stem);
    }
    if b.table.is_some() {
        key += &format!("\0{}", b.name);
    }
    if let Some(f) = func.filter(|f| !f.is_empty()) {
        key += &format!("\0f{}", f);
    }
    format!("{}-{}", stem, &il2c::w8::md5_hex(key.as_bytes())[..6])
}

/// tsweep.ALT `\{\{(.*?\}*)\}\}(?!\})` (re.S), finditer: (match start, group end, match end); the group starts at
/// start + 2. From a `{{` the group runs to the first run of two or more `}` (that run's last two close it).
fn alt_matches(t: &str) -> Vec<(usize, usize, usize)> {
    let b = t.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'{' && b[i + 1] == b'{' {
            let mut p = i + 2;
            let mut found = None;
            while p < b.len() {
                let mut r = p;
                while r < b.len() && b[r] == b'}' {
                    r += 1;
                }
                if r - p >= 2 {
                    found = Some((r - 2, r));
                    break;
                }
                p = if r > p { r } else { p + 1 };
            }
            match found {
                Some((g, e)) => {
                    out.push((i, g, e));
                    i = e;
                }
                None => break,
            }
        } else {
            i += 1;
        }
    }
    out
}

/// `(?<![|<])\|(?![|>])`: a lone `|`
fn lone_bar(g: &str) -> bool {
    let b = g.as_bytes();
    (0..b.len()).any(|k| b[k] == b'|' && (k == 0 || (b[k - 1] != b'|' && b[k - 1] != b'<'))
        && (k + 1 >= b.len() || (b[k + 1] != b'|' && b[k + 1] != b'>')))
}

/// Python's str[:n] (in characters)
pub(crate) fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// cp1252 (Python's open() on Windows): the bytes 0x80..0x9f
const CP1252: [u32; 32] = [0x20ac, 0x81, 0x201a, 0x192, 0x201e, 0x2026, 0x2020, 0x2021, 0x2c6, 0x2030, 0x160, 0x2039, 0x152,
    0x8d, 0x17d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x2dc, 0x2122, 0x161, 0x203a, 0x153,
    0x9d, 0x17e, 0x178];

pub(crate) fn cp1252_decode(b: &[u8]) -> String {
    let s: String = b.iter().map(|&c| if (0x80..0xa0).contains(&c) { char::from_u32(CP1252[c as usize - 0x80]).unwrap() } else { c as char }).collect();
    s.replace("\r\n", "\n").replace('\r', "\n")
}

pub(crate) fn cp1252_encode(s: &str) -> Vec<u8> {
    let mut out = vec![];
    for ch in s.replace('\n', "\r\n").chars() {
        let u = ch as u32;
        if let Some(k) = CP1252.iter().position(|&x| x == u && !(0x80..0xa0).contains(&x)) {
            out.push(0x80 + k as u8);
        } else if u < 0x100 {
            out.push(u as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());   // ponytail: not cp1252 (Python raises)
        }
    }
    out
}

// ------------------------------------------------------------------------------------------- the c2regs / c2scratch hooks

pub(crate) const SCRATCH14: [&str; 4] = [
    "@RegSimpleAssignBody@4=g10d123ac>0>0>4$",
    "@RegAssign@8=s1>0x1c>0x1c,g10d0f854>0>0~10cec7b8$,s2,s2!/xeax>0x1c~10cec7b8$,a1>0x1c>0x30>0x1c~10cec7b8$",
    "@CmdSetNextPos@8=eax",
    "@Encode@4=g10d123ac>0>0>4$,g10d123ac>0>8>0>0x1c%",
];

// ----------------------------------------------------------------------------------- c2scratch.parse / offsets (one run)

#[derive(Clone, Debug)]
pub(crate) struct Pick {
    pub(crate) cur: String,
    pub(crate) reg: Option<String>,
    pub(crate) instr: String,
    pub(crate) rot: bool,
    pub(crate) off: Option<i64>,
}

fn py_hex(s: &str) -> Result<i64, String> {
    trace::py_hex(s).ok_or_else(|| format!("ValueError: invalid literal for int() with base 16: {}", py_repr(s)))
}

fn idx<T: Clone>(v: &[T], k: usize) -> Result<T, String> {
    v.get(k).cloned().ok_or_else(|| "IndexError: list index out of range".to_string())
}

/// c2scratch.parse(log, funcpat) with c2scratch.HOOKS: the picks of the run with the most picks, the final IL
pub(crate) fn scratch_parse(log: &str, funcpat: &str) -> Result<(Vec<Pick>, Vec<String>), String> {
    let mut segs: Vec<Vec<Pick>> = vec![];
    let mut fin: Option<Vec<String>> = None;
    let (mut on, mut enc) = (false, false);
    let mut stack: Vec<(usize, usize)> = vec![];
    for ln in trace::driver::py_splitlines(log) {
        if let Some(t) = ln.strip_prefix("T ") {
            if enc {
                fin.get_or_insert_with(Vec::new).push(t.to_string());
            }
            continue;
        }
        if !ln.contains('|') || ln.starts_with('#') {
            continue;
        }
        let (hd, rest) = ln.split_once('|').unwrap();
        let f: Vec<&str> = hd.split_whitespace().collect();
        let ev = idx(&f, 0)?;
        let h3 = idx(&f, 3)?;
        let hk: i64 = h3.parse().map_err(|_| format!("ValueError: invalid literal for int() with base 10: {}", py_repr(h3)))?;
        let v = trace::split(rest);
        if ev == "E" && (hk == 0 || hk == 3) {
            let hit = c2core::func_match(funcpat, v.first().map(|s| s.as_str()).unwrap_or(""));
            if hk == 0 {
                on = hit;
                enc = false;
                if hit {
                    segs.push(vec![]);
                }
            } else {
                enc = hit && fin.is_none();
                if enc {
                    fin = Some(vec![]);
                }
                on = false;
            }
            continue;
        }
        if ev == "E" {
            enc = false;
        }
        if !on {
            continue;
        }
        let si = segs.len() - 1;
        if ev == "E" && hk == 1 {
            let v0 = idx(&v, 0)?;
            if v0 != "?" {
                py_hex(&v0)?;
            }
            let cur = idx(&v, 1)?.trim_matches('"').to_string();
            let instr = idx(&v, 2)?;
            segs[si].push(Pick { cur, reg: None, instr, rot: false, off: None });
            stack.push((si, segs[si].len() - 1));
        } else if ev == "E" && hk == 2 {
            if let Some(&(s, k)) = stack.last() {
                segs[s][k].rot = true;
            }
        } else if ev == "X" && hk == 1 {
            if let Some((s, k)) = stack.pop() {
                segs[s][k].reg = Some(v.first().map(|x| x.trim_matches('"').to_string()).unwrap_or_else(|| "?".into()));
            }
        }
    }
    let mut best: Option<Vec<Pick>> = None;
    for s in segs {
        if best.as_ref().map(|b| s.len() > b.len()).unwrap_or(true) {
            best = Some(s);
        }
    }
    Ok((best.unwrap_or_default(), fin.unwrap_or_default()))
}

/// c2scratch.offsets: {IL id: listing offset} from the encoded lengths
fn offsets(fin: &[String]) -> Result<HashMap<String, i64>, String> {
    let (mut off, mut pos) = (0i64, HashMap::new());
    for l in fin {
        if l.starts_with("I ") {
            let f: Vec<&str> = l.split_whitespace().collect();
            pos.insert(idx(&f, 1)?.to_string(), off);
            let n = idx(&f, 4)?;
            off += n.trim().parse::<i64>().map_err(|_| format!("ValueError: invalid literal for int() with base 10: {}", py_repr(n)))?;
        }
    }
    Ok(pos)
}

// ------------------------------------------------------------------------------------------------------- values

#[derive(Clone, Debug)]
enum V {
    None,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Tuple(Vec<V>),
    List(Vec<V>),
    Fn(&'static str),
}

/// Python repr(str)
pub(crate) fn py_repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut o = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => o += "\\\\",
            '\n' => o += "\\n",
            '\r' => o += "\\r",
            '\t' => o += "\\t",
            c if c == q => {
                o.push('\\');
                o.push(c)
            }
            c if (c as u32) < 0x20 || (0x7f..0xa1).contains(&(c as u32)) || c as u32 == 0xad => o += &format!("\\x{:02x}", c as u32),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

impl V {
    fn tname(&self) -> &'static str {
        match self {
            V::None => "NoneType",
            V::Bool(_) => "bool",
            V::Int(_) => "int",
            V::Float(_) => "float",
            V::Str(_) => "str",
            V::Tuple(_) => "tuple",
            V::List(_) => "list",
            V::Fn(n) if BUILTINS.contains(n) => "builtin_function_or_method",
            V::Fn(n) if *n == "hinge" || *n == "live" => "function",
            V::Fn(_) => "method",
        }
    }

    fn repr(&self) -> String {
        match self {
            V::Str(s) => py_repr(s),
            _ => self.str(),
        }
    }

    fn str(&self) -> String {
        match self {
            V::None => "None".into(),
            V::Bool(b) => if *b { "True" } else { "False" }.into(),
            V::Int(i) => i.to_string(),
            V::Float(f) => trace::c2il::py_float_repr(*f),
            V::Str(s) => s.clone(),
            V::Tuple(t) if t.len() == 1 => format!("({},)", t[0].repr()),
            V::Tuple(t) => format!("({})", t.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", ")),
            V::List(t) => format!("[{}]", t.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", ")),
            V::Fn(n) => format!("<function {}>", n),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            V::None => false,
            V::Bool(b) => *b,
            V::Int(i) => *i != 0,
            V::Float(f) => *f != 0.0,
            V::Str(s) => !s.is_empty(),
            V::Tuple(t) | V::List(t) => !t.is_empty(),
            V::Fn(_) => true,
        }
    }

    fn int(&self) -> Option<i128> {
        match self {
            V::Bool(b) => Some(*b as i128),
            V::Int(i) => Some(*i),
            _ => None,
        }
    }

    fn num(&self) -> Option<f64> {
        match self {
            V::Float(f) => Some(*f),
            _ => self.int().map(|i| i as f64),
        }
    }

    fn items(&self) -> Result<Vec<V>, String> {
        match self {
            V::Tuple(t) | V::List(t) => Ok(t.clone()),
            V::Str(s) => Ok(s.chars().map(|c| V::Str(c.to_string())).collect()),
            _ => Err(format!("TypeError: '{}' object is not iterable", self.tname())),
        }
    }
}

fn jv(j: &J) -> V {
    match j {
        J::Null => V::None,
        J::Bool(b) => V::Bool(*b),
        J::Int(i) => V::Int(*i as i128),
        J::Float(f) => V::Float(*f),
        J::Str(s) => V::Str(s.clone()),
        J::List(l) => V::List(l.iter().map(jv).collect()),
        J::Obj(_) => V::Str(j.py_str()),
    }
}

const BUILTINS: [&str; 4] = ["max", "min", "abs", "sum"];

fn eq(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::None, V::None) => true,
        (V::Str(x), V::Str(y)) => x == y,
        (V::Tuple(x), V::Tuple(y)) | (V::List(x), V::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| eq(p, q)),
        (V::Fn(x), V::Fn(y)) => x == y,
        _ => match (a.int(), b.int()) {
            (Some(x), Some(y)) => x == y,
            _ => match (a.num(), b.num()) {
                (Some(x), Some(y)) => x == y,
                _ => false,
            },
        },
    }
}

/// a < b etc. (op: "<", "<=", ">", ">=")
fn order(a: &V, op: &str, b: &V) -> Result<bool, String> {
    let ord = |o: std::cmp::Ordering| match op {
        "<" => o.is_lt(),
        "<=" => o.is_le(),
        ">" => o.is_gt(),
        _ => o.is_ge(),
    };
    match (a, b) {
        (V::Str(x), V::Str(y)) => Ok(ord(x.cmp(y))),
        (V::Tuple(x), V::Tuple(y)) | (V::List(x), V::List(y)) => {
            for (p, q) in x.iter().zip(y) {
                if !eq(p, q) {
                    return order(p, op, q);
                }
            }
            Ok(ord(x.len().cmp(&y.len())))
        }
        _ => match (a.int(), b.int()) {
            (Some(x), Some(y)) => Ok(ord(x.cmp(&y))),
            _ => match (a.num(), b.num()) {
                (Some(x), Some(y)) => Ok(match op {
                    "<" => x < y,
                    "<=" => x <= y,
                    ">" => x > y,
                    _ => x >= y,
                }),
                _ => Err(format!("TypeError: '{}' not supported between instances of '{}' and '{}'", op, a.tname(), b.tname())),
            },
        },
    }
}

fn floordiv(a: i128, b: i128) -> i128 {
    let q = a / b;
    if (a % b != 0) && ((a < 0) != (b < 0)) { q - 1 } else { q }
}

fn binop(op: &str, a: &V, b: &V) -> Result<V, String> {
    let unsup = || format!("TypeError: unsupported operand type(s) for {}: '{}' and '{}'", op, a.tname(), b.tname());
    let ov = |r: Option<i128>| r.map(V::Int).ok_or_else(|| "OverflowError: int too large".to_string());
    let (ai, bi, af, bf) = (a.int(), b.int(), a.num(), b.num());
    let isf = matches!(a, V::Float(_)) || matches!(b, V::Float(_));
    match op {
        "+" => match (a, b) {
            (V::Str(x), V::Str(y)) => Ok(V::Str(format!("{}{}", x, y))),
            (V::Tuple(x), V::Tuple(y)) => Ok(V::Tuple([x.clone(), y.clone()].concat())),
            (V::List(x), V::List(y)) => Ok(V::List([x.clone(), y.clone()].concat())),
            (V::Str(_), _) | (V::Tuple(_), _) | (V::List(_), _) => {
                Err(format!("TypeError: can only concatenate {} (not \"{}\") to {}", a.tname(), b.tname(), a.tname()))
            }
            _ => match (ai, bi) {
                (Some(x), Some(y)) => ov(x.checked_add(y)),
                _ => match (af, bf) {
                    (Some(x), Some(y)) => Ok(V::Float(x + y)),
                    _ => Err(unsup()),
                },
            },
        },
        "-" => match (ai, bi) {
            (Some(x), Some(y)) => ov(x.checked_sub(y)),
            _ => match (af, bf) {
                (Some(x), Some(y)) => Ok(V::Float(x - y)),
                _ => Err(unsup()),
            },
        },
        "*" => {
            let rep = |s: &V, n: i128| -> V {
                let n = n.max(0) as usize;
                match s {
                    V::Str(x) => V::Str(x.repeat(n)),
                    V::Tuple(x) => V::Tuple((0..n).flat_map(|_| x.clone()).collect()),
                    V::List(x) => V::List((0..n).flat_map(|_| x.clone()).collect()),
                    _ => unreachable!(),
                }
            };
            let seq = |v: &V| matches!(v, V::Str(_) | V::Tuple(_) | V::List(_));
            if seq(a) || seq(b) {
                let (s, n) = if seq(a) { (a, b) } else { (b, a) };
                return match n {
                    V::Bool(_) | V::Int(_) => Ok(rep(s, n.int().unwrap())),
                    _ if seq(n) || matches!(n, V::None | V::Fn(_)) || !seq(a) && matches!(n, V::Float(_)) && false => Err(unsup()),
                    _ => Err(format!("TypeError: can't multiply sequence by non-int of type '{}'", n.tname())),
                };
            }
            match (ai, bi) {
                (Some(x), Some(y)) => ov(x.checked_mul(y)),
                _ => match (af, bf) {
                    (Some(x), Some(y)) => Ok(V::Float(x * y)),
                    _ => Err(unsup()),
                },
            }
        }
        "/" => match (af, bf) {
            (Some(x), Some(y)) => {
                if y == 0.0 {
                    Err(if isf { "ZeroDivisionError: float division by zero" } else { "ZeroDivisionError: division by zero" }.into())
                } else {
                    Ok(V::Float(x / y))
                }
            }
            _ => Err(unsup()),
        },
        "//" | "%" => match (ai, bi) {
            (Some(x), Some(y)) => {
                if y == 0 {
                    Err(if op == "//" { "ZeroDivisionError: integer division or modulo by zero" } else { "ZeroDivisionError: integer modulo by zero" }.into())
                } else if op == "//" {
                    Ok(V::Int(floordiv(x, y)))
                } else {
                    Ok(V::Int(x - y * floordiv(x, y)))
                }
            }
            _ => match (af, bf) {
                (Some(x), Some(y)) if !matches!(a, V::Str(_)) => {
                    if y == 0.0 {
                        Err(if op == "//" { "ZeroDivisionError: float floor division by zero" } else { "ZeroDivisionError: float modulo" }.into())
                    } else {
                        let m = x % y;
                        let m = if m != 0.0 && ((m < 0.0) != (y < 0.0)) { m + y } else { m };
                        Ok(V::Float(if op == "//" { ((x - m) / y).round() } else { m }))
                    }
                }
                _ => Err(unsup()),
            },
        },
        "**" => match (ai, bi) {
            (Some(x), Some(y)) if y >= 0 => ov(u32::try_from(y).ok().and_then(|e| x.checked_pow(e))),
            (Some(0), Some(_)) => Err("ZeroDivisionError: 0.0 cannot be raised to a negative power".into()),
            _ => match (af, bf) {
                (Some(x), Some(y)) => {
                    if x == 0.0 && y < 0.0 {
                        Err("ZeroDivisionError: 0.0 cannot be raised to a negative power".into())
                    } else {
                        Ok(V::Float(x.powf(y)))
                    }
                }
                _ => Err(format!("TypeError: unsupported operand type(s) for ** or pow(): '{}' and '{}'", a.tname(), b.tname())),
            },
        },
        "&" | "|" | "^" | "<<" | ">>" => match (ai, bi) {
            (Some(x), Some(y)) => {
                let r = match op {
                    "&" => x & y,
                    "|" => x | y,
                    "^" => x ^ y,
                    "<<" if y < 0 => return Err("ValueError: negative shift count".into()),
                    "<<" => return ov(if y < 127 { x.checked_mul(1i128 << y) } else { None }),
                    _ if y < 0 => return Err("ValueError: negative shift count".into()),
                    _ => x >> y.min(127),
                };
                if matches!((a, b), (V::Bool(_), V::Bool(_))) && op != "<<" && op != ">>" {
                    Ok(V::Bool(r != 0))
                } else {
                    Ok(V::Int(r))
                }
            }
            _ => Err(unsup()),
        },
        _ => Err(unsup()),
    }
}

// --------------------------------------------------------------------------------------------- the expression parser

#[derive(Clone, Debug)]
enum Tok {
    Num(V),
    Str(String),
    Name(String),
    Op(&'static str),
}

#[derive(Debug)]
enum E {
    Lit(V),
    Name(String),
    Tuple(Vec<E>),
    List(Vec<E>),
    Un(&'static str, Box<E>),
    Bin(&'static str, Box<E>, Box<E>),
    Cmp(Box<E>, Vec<(&'static str, E)>),
    And(Box<E>, Box<E>),
    Or(Box<E>, Box<E>),
    Not(Box<E>),
    If(Box<E>, Box<E>, Box<E>),
    Call(Box<E>, Vec<E>, Vec<(String, E)>),
    Index(Box<E>, Box<E>),
    Slice(Box<E>, Option<Box<E>>, Option<Box<E>>),
    Attr(Box<E>, String),
}

const OPS: [&str; 33] = ["**", "//", "<<", ">>", "<=", ">=", "==", "!=", "->", "(", ")", "[", "]", "{", "}", ",", ":", ".",
    "+", "-", "*", "/", "%", "<", ">", "&", "|", "^", "~", "=", "@", ";", "!"];
const SYNTAX: &str = "SyntaxError: invalid syntax (<string>, line 1)";

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let c: Vec<char> = s.chars().collect();
    let mut out = vec![];
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\x0c' {
            i += 1;
        } else if ch.is_ascii_digit() || (ch == '.' && i + 1 < c.len() && c[i + 1].is_ascii_digit()) {
            let st = i;
            if ch == '0' && i + 1 < c.len() && "xXoObB".contains(c[i + 1]) {
                let base = match c[i + 1].to_ascii_lowercase() { 'x' => 16, 'o' => 8, _ => 2 };
                i += 2;
                while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') {
                    i += 1;
                }
                let t: String = c[st + 2..i].iter().filter(|&&x| x != '_').collect();
                out.push(Tok::Num(V::Int(i128::from_str_radix(&t, base).map_err(|_| SYNTAX.to_string())?)));
                continue;
            }
            while i < c.len() && (c[i].is_ascii_digit() || c[i] == '_') {
                i += 1;
            }
            let mut fl = false;
            if i < c.len() && c[i] == '.' {
                fl = true;
                i += 1;
                while i < c.len() && (c[i].is_ascii_digit() || c[i] == '_') {
                    i += 1;
                }
            }
            if i < c.len() && (c[i] == 'e' || c[i] == 'E') {
                let k = i + 1 + (i + 1 < c.len() && (c[i + 1] == '+' || c[i + 1] == '-')) as usize;
                if k < c.len() && c[k].is_ascii_digit() {
                    fl = true;
                    i = k;
                    while i < c.len() && c[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            if i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                return Err(SYNTAX.into());
            }
            let t: String = c[st..i].iter().filter(|&&x| x != '_').collect();
            out.push(Tok::Num(if fl {
                V::Float(t.parse().map_err(|_| SYNTAX.to_string())?)
            } else {
                if t.len() > 1 && t.starts_with('0') && t.chars().any(|x| x != '0') {
                    return Err(SYNTAX.into());
                }
                V::Int(t.parse().map_err(|_| SYNTAX.to_string())?)
            }));
        } else if ch == '\'' || ch == '"' || ((ch == 'r' || ch == 'R') && i + 1 < c.len() && (c[i + 1] == '\'' || c[i + 1] == '"')) {
            let raw = ch == 'r' || ch == 'R';
            if raw {
                i += 1;
            }
            let q = c[i];
            i += 1;
            let mut t = String::new();
            loop {
                if i >= c.len() || c[i] == '\n' {
                    return Err(SYNTAX.into());
                }
                if c[i] == q {
                    i += 1;
                    break;
                }
                if c[i] == '\\' && i + 1 < c.len() {
                    if raw {
                        t.push('\\');
                        t.push(c[i + 1]);
                        i += 2;
                        continue;
                    }
                    let e = c[i + 1];
                    i += 2;
                    match e {
                        'n' => t.push('\n'),
                        't' => t.push('\t'),
                        'r' => t.push('\r'),
                        '0' => t.push('\0'),
                        '\\' | '\'' | '"' => t.push(e),
                        'x' if i + 2 <= c.len() => {
                            let h: String = c[i..i + 2].iter().collect();
                            t.push(char::from_u32(u32::from_str_radix(&h, 16).map_err(|_| SYNTAX.to_string())?).unwrap());
                            i += 2;
                        }
                        _ => {
                            t.push('\\');
                            t.push(e)
                        }
                    }
                    continue;
                }
                t.push(c[i]);
                i += 1;
            }
            out.push(Tok::Str(t));
        } else if ch.is_alphabetic() || ch == '_' {
            let st = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Name(c[st..i].iter().collect()));
        } else {
            let rest: String = c[i..(i + 2).min(c.len())].iter().collect();
            match OPS.iter().find(|o| rest.starts_with(**o)) {
                Some(o) => {
                    out.push(Tok::Op(o));
                    i += o.len();
                }
                None => return Err(SYNTAX.into()),
            }
        }
    }
    Ok(out)
}

struct P {
    t: Vec<Tok>,
    k: usize,
}

const KW: [&str; 14] = ["if", "else", "and", "or", "not", "in", "is", "lambda", "for", "None", "True", "False", "yield", "await"];

impl P {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.k)
    }
    fn op(&self, o: &str) -> bool {
        matches!(self.peek(), Some(Tok::Op(x)) if *x == o)
    }
    fn kw(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Name(x)) if x == w)
    }
    fn eat(&mut self, o: &str) -> Result<(), String> {
        if self.op(o) {
            self.k += 1;
            Ok(())
        } else {
            Err(SYNTAX.into())
        }
    }
    /// testlist: `a, b` is a tuple
    fn testlist(&mut self, close: &str) -> Result<E, String> {
        let first = self.test()?;
        if !self.op(",") {
            return Ok(first);
        }
        let mut v = vec![first];
        while self.op(",") {
            self.k += 1;
            if self.peek().is_none() || self.op(close) {
                break;
            }
            v.push(self.test()?);
        }
        Ok(E::Tuple(v))
    }
    fn test(&mut self) -> Result<E, String> {
        if self.kw("lambda") {
            return Err(SYNTAX.into());   // ponytail: no lambda / comprehensions in a metric
        }
        let a = self.or_test()?;
        if self.kw("if") {
            self.k += 1;
            let c = self.or_test()?;
            if !self.kw("else") {
                return Err("SyntaxError: expected 'else' after 'if' expression (<string>, line 1)".into());
            }
            self.k += 1;
            let b = self.test()?;
            return Ok(E::If(Box::new(c), Box::new(a), Box::new(b)));
        }
        Ok(a)
    }
    fn or_test(&mut self) -> Result<E, String> {
        let mut a = self.and_test()?;
        while self.kw("or") {
            self.k += 1;
            a = E::Or(Box::new(a), Box::new(self.and_test()?));
        }
        Ok(a)
    }
    fn and_test(&mut self) -> Result<E, String> {
        let mut a = self.not_test()?;
        while self.kw("and") {
            self.k += 1;
            a = E::And(Box::new(a), Box::new(self.not_test()?));
        }
        Ok(a)
    }
    fn not_test(&mut self) -> Result<E, String> {
        if self.kw("not") {
            self.k += 1;
            return Ok(E::Not(Box::new(self.not_test()?)));
        }
        self.comparison()
    }
    fn comparison(&mut self) -> Result<E, String> {
        let a = self.bin(0)?;
        let mut rest = vec![];
        loop {
            let op: &'static str = match self.peek() {
                Some(Tok::Op(o)) if ["<", ">", "==", ">=", "<=", "!="].contains(o) => o,
                Some(Tok::Name(n)) if n == "in" => "in",
                Some(Tok::Name(n)) if n == "is" => {
                    if matches!(self.t.get(self.k + 1), Some(Tok::Name(m)) if m == "not") {
                        self.k += 1;
                        "is not"
                    } else {
                        "is"
                    }
                }
                Some(Tok::Name(n)) if n == "not" && matches!(self.t.get(self.k + 1), Some(Tok::Name(m)) if m == "in") => {
                    self.k += 1;
                    "not in"
                }
                _ => break,
            };
            self.k += 1;
            rest.push((op, self.bin(0)?));
        }
        Ok(if rest.is_empty() { a } else { E::Cmp(Box::new(a), rest) })
    }
    /// | ^ & << >> + - * / // % @, by level
    fn bin(&mut self, lv: usize) -> Result<E, String> {
        const LV: [&[&str]; 6] = [&["|"], &["^"], &["&"], &["<<", ">>"], &["+", "-"], &["*", "/", "//", "%", "@"]];
        if lv == LV.len() {
            return self.factor();
        }
        let mut a = self.bin(lv + 1)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Op(o)) if LV[lv].contains(o) => *o,
                _ => break,
            };
            self.k += 1;
            a = E::Bin(op, Box::new(a), Box::new(self.bin(lv + 1)?));
        }
        Ok(a)
    }
    fn factor(&mut self) -> Result<E, String> {
        for o in ["-", "+", "~"] {
            if self.op(o) {
                self.k += 1;
                let x = self.factor()?;
                return Ok(E::Un(if o == "-" { "-" } else if o == "+" { "+" } else { "~" }, Box::new(x)));
            }
        }
        let a = self.primary()?;
        if self.op("**") {
            self.k += 1;
            return Ok(E::Bin("**", Box::new(a), Box::new(self.factor()?)));
        }
        Ok(a)
    }
    fn primary(&mut self) -> Result<E, String> {
        let mut a = self.atom()?;
        loop {
            if self.op("(") {
                self.k += 1;
                let (mut args, mut kw) = (vec![], vec![]);
                while !self.op(")") {
                    if let (Some(Tok::Name(n)), Some(Tok::Op("="))) = (self.peek().cloned(), self.t.get(self.k + 1)) {
                        self.k += 2;
                        kw.push((n, self.test()?));
                    } else {
                        if !kw.is_empty() {
                            return Err("SyntaxError: positional argument follows keyword argument (<string>, line 1)".into());
                        }
                        args.push(self.test()?);
                    }
                    if !self.op(",") {
                        break;
                    }
                    self.k += 1;
                }
                self.eat(")")?;
                a = E::Call(Box::new(a), args, kw);
            } else if self.op("[") {
                self.k += 1;
                let lo = if self.op(":") { None } else { Some(Box::new(self.test()?)) };
                if self.op(":") {
                    self.k += 1;
                    let hi = if self.op("]") { None } else { Some(Box::new(self.test()?)) };
                    self.eat("]")?;
                    a = E::Slice(Box::new(a), lo, hi);
                } else {
                    self.eat("]")?;
                    a = E::Index(Box::new(a), lo.ok_or_else(|| SYNTAX.to_string())?);
                }
            } else if self.op(".") {
                self.k += 1;
                match self.peek().cloned() {
                    Some(Tok::Name(n)) => {
                        self.k += 1;
                        a = E::Attr(Box::new(a), n);
                    }
                    _ => return Err(SYNTAX.into()),
                }
            } else {
                return Ok(a);
            }
        }
    }
    fn atom(&mut self) -> Result<E, String> {
        let t = self.peek().cloned().ok_or_else(|| SYNTAX.to_string())?;
        self.k += 1;
        match t {
            Tok::Num(v) => Ok(E::Lit(v)),
            Tok::Str(mut s) => {
                while let Some(Tok::Str(x)) = self.peek().cloned() {
                    s += &x;
                    self.k += 1;
                }
                Ok(E::Lit(V::Str(s)))
            }
            Tok::Name(n) => match n.as_str() {
                "None" => Ok(E::Lit(V::None)),
                "True" => Ok(E::Lit(V::Bool(true))),
                "False" => Ok(E::Lit(V::Bool(false))),
                _ if KW.contains(&n.as_str()) => Err(SYNTAX.into()),
                _ => Ok(E::Name(n)),
            },
            Tok::Op("(") => {
                if self.op(")") {
                    self.k += 1;
                    return Ok(E::Tuple(vec![]));
                }
                let e = self.testlist(")")?;
                self.eat(")")?;
                Ok(e)
            }
            Tok::Op("[") => {
                let mut v = vec![];
                while !self.op("]") {
                    v.push(self.test()?);
                    if !self.op(",") {
                        break;
                    }
                    self.k += 1;
                }
                self.eat("]")?;
                Ok(E::List(v))
            }
            _ => Err(SYNTAX.into()),
        }
    }
}

fn parse_expr(s: &str) -> Result<E, String> {
    let mut p = P { t: lex(s)?, k: 0 };
    let e = p.testlist("")?;
    if p.k != p.t.len() {
        return Err(SYNTAX.into());
    }
    Ok(e)
}

// ---------------------------------------------------------------------------------------------- one variant's traces

struct Ncol {
    live: Vec<J>,
    names: Vec<(&'static str, V)>,
}

#[derive(Default)]
struct Cx {
    regs: Option<trace::regs::Func>,
    picks: Option<Vec<Pick>>,
    lst: Option<BTreeMap<i64, String>>,
    ns: Vec<(&'static str, V)>,
    ncol: Option<Ncol>,
    x64: bool,
}

/// An error of a listing reader as the Python raises it
pub(crate) fn lerr(e: String, path: &Path) -> String {
    if !path.exists() {
        return format!("FileNotFoundError: [Errno 2] No such file or directory: {}", py_repr(&path.to_string_lossy()));
    }
    if e.ends_with("PROC not in the listing") {
        return format!("KeyError: {}", py_repr(&e));
    }
    if e == "missing ENDP" {
        return "ValueError: substring not found".into();
    }
    e
}

fn cl_errors(t: &str, n: usize) -> String {
    ts::cl_errors(t, n)
}

/// A failed trace: Err(Ok(SystemExit message)); an exception: Err(Err("Type: message"))
pub(crate) type Res<T> = Result<T, Result<String, String>>;

fn ex<T>(r: Result<T, String>) -> Res<T> {
    r.map_err(Err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn trace_one(c: &trace::driver::Ctx, src: &str, hooks: &[String], cl: &[String], keep: &Path, func: Option<&str>) -> Res<trace::driver::TraceOut> {
    let k = keep.to_string_lossy().to_string();
    if !c.x64() {     // the Python x86 path reads the traced and the original c2.dll first (the Rust driver: "not installed")
        for p in [c.tbin.join("c2.dll"), c.orig_c2.clone()] {
            if Path::new(src).is_file() && !p.is_file() {
                return Err(Err(format!("FileNotFoundError: [Errno 2] No such file or directory: {}", py_repr(&p.to_string_lossy()))));
            }
        }
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| trace::driver::run_trace(c, src, hooks, cl, None, Some(&k), false, true, func, None))) {
        Ok(t) => Ok(t),
        Err(p) => match p.downcast::<c2core::Died>() {
            Ok(d) => Err(Ok(d.0)),
            Err(p) => std::panic::resume_unwind(p),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ctx(c: &trace::driver::Ctx, src: &str, func: &str, cl: &[String], need_regs: bool, need_scratch: bool, orig: Option<&Instrs>,
            asm_func: &str, work: &Path, need_ncol: bool, b: &Build, x64: bool) -> Res<Cx> {
    let mut cx = Cx { x64, ..Default::default() };
    let stem = Path::new(src).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if need_regs {
        let t = trace_one(c, src, &trace::regs::hooks(b), cl, &work.join("r"), None)?;
        let fns = trace::regs::parse(&t.text, func, &trace::regs::Layout::of(b, false));
        match fns.into_iter().next() {
            Some(f) => cx.regs = Some(f),
            None => return Err(Err(format!("RuntimeError: function not register-allocated (compile error?): {}", cl_errors(&t.out, 300)))),
        }
    }
    if need_scratch || orig.is_some() {
        let hooks = c2core::c2build::hook_list(b, "scratch", &SCRATCH14);
        let t = trace_one(c, src, &hooks, cl, &work.join("s"), None)?;
        let (mut picks, fin) = ex(scratch_parse(&t.text, func))?;
        let pos = ex(offsets(&fin))?;
        for p in picks.iter_mut() {
            p.off = pos.get(&p.instr).copied();
        }
        cx.picks = Some(picks);
        let asm = work.join("s").join(format!("{}.asm", stem));
        if let Some(o) = orig {
            let ours = ex(listing::listing_instrs(&asm, asm_func, x64).map_err(|e| lerr(e, &asm)))?;
            cx.ns.push(("regdiff", V::Int(ts::regdiff(&ours, &o.raw, x64) as i128)));
            cx.ns.push(("bdiff", V::Int(ts::bdiff(&ours, o, x64) as i128)));
            cx.ns.push(("rdiff", V::Int(ts::rdiff(&ours, o, x64) as i128)));
            cx.ns.push(("posdiff", V::Int(ts::posdiff(&ours, o, x64) as i128)));
        }
        cx.lst = Some(if asm_func.is_empty() { BTreeMap::new() } else { ex(ts::listing_offsets(&asm, asm_func).map_err(|e| lerr(e, &asm)))? });
    }
    if need_ncol {
        let hk = ncolsim::c2ncol::tsweep_hooks(b).map_err(|(exit, m)| if exit { Ok(m) } else { Err(m) })?;
        let t = trace_one(c, src, &hk, cl, &work.join("n"), Some(func))?;
        let (cands, state) = ncolsim::c2ncol::parse_one(&t.text).map_err(|(exit, m)| if exit { Ok(m) } else { Err(m) })?;
        if cands.is_empty() || !state.truthy() {
            let o: Vec<char> = t.out.chars().collect();
            return Err(Err(format!("RuntimeError: no NColor events (compile error?): {}", o[o.len().saturating_sub(300)..].iter().collect::<String>())));
        }
        let asm = work.join("n").join(format!("{}.asm", stem));
        let raw = ex(std::fs::read(&asm).map_err(|_| lerr(String::new(), &asm)))?;
        let txt = cp1252_decode(&raw);
        let fname = if asm_func.is_empty() { func } else { asm_func };
        let (pi, pj) = ex(listing::listing_proc(&txt, fname).map_err(|e| lerr(e, &asm)))?;
        let proc_txt = &txt[pi..pj];
        cx.ncol = Some(ex(ncol_names(&cands, &state, proc_txt))?);
    }
    Ok(cx)
}

fn key(j: &J, k: &str) -> Result<J, String> {
    j.get(k).cloned().ok_or_else(|| format!("KeyError: {}", py_repr(k)))
}

fn ji(j: &J) -> Result<i64, String> {
    match j {
        J::Int(i) => Ok(*i),
        J::Bool(b) => Ok(*b as i64),
        _ => Err(format!("TypeError: '<=' not supported between instances of 'int' and '{}'", jv(j).tname())),
    }
}

/// state["live"][b] if 0 <= b < len else 999
fn live_at(live: &[J], b: i64) -> V {
    if b >= 0 && (b as usize) < live.len() { jv(&live[b as usize]) } else { V::Int(999) }
}

fn ncol_names(cands: &[J], state: &J, proc_txt: &str) -> Result<Ncol, String> {
    let live = key(state, "live")?.list().clone();
    let blk_fn = |t: &J| -> Result<Option<J>, String> {
        let blk = key(state, "blk")?;
        let t = ji(t)?;
        let l = blk.list();
        Ok(if t >= 0 && (t as usize) < l.len() { Some(l[t as usize].clone()) } else { None })
    };
    let named = |n: &str| -> Result<Vec<&J>, String> {
        let mut v = vec![];
        for c in cands {
            if key(c, "name")?.as_str() == Some(n) {
                v.push(c);
            }
        }
        Ok(v)
    };
    let (hb, qb) = (named("hitBody$1")?, named("queryBody$1")?);
    let reg0 = |c: &J| -> Result<String, String> {
        let r = key(c, "regions")?;
        Ok(if r.truthy() { key(&r.list()[0], "reg")?.as_str().unwrap_or("").to_string() } else { "-".into() })
    };
    let (mut filt, mut unfilt): (Vec<(i64, String, String, J, J)>, Vec<(i64, String, String, J, J)>) = (vec![], vec![]);
    for h in hb {
        let Some(b0) = blk_fn(&key(h, "first")?)? else { continue };
        let mut qs = vec![];
        for q in &qb {
            if blk_fn(&key(q, "first")?)?.as_ref() == Some(&b0) {
                qs.push(*q);
            }
        }
        if qs.len() != 1 {
            continue;
        }
        let q = qs[0];
        let (hr, qr) = (reg0(h)?, reg0(q)?);
        let item = (ji(&b0)?, hr.clone(), qr.clone(), key(h, "prio")?, key(q, "prio")?);
        if hr == "rcx" || qr == "rcx" {
            unfilt.push(item);
        } else {
            filt.push(item);
        }
    }
    filt.sort_by_key(|x| x.0);
    unfilt.sort_by_key(|x| x.0);
    let grp_ac = unfilt.len() == 24 && [0, 1, 2, 12, 13, 14].iter().all(|&i| unfilt[i].2 == "rcx")
        && [7, 11, 19, 23].iter().all(|&i| unfilt[i].1 == "rcx");
    let dyn_live4 = V::Tuple(vec![
        if filt.is_empty() { V::Int(999) } else { live_at(&live, filt[0].0) },
        if filt.is_empty() { V::Int(999) } else { live_at(&live, filt[0].0 + 3) },
        if unfilt.is_empty() { V::Int(999) } else { live_at(&live, unfilt[0].0) },
        if unfilt.len() > 3 { live_at(&live, unfilt[3].0) } else { V::Int(999) },
    ]);
    let mut cs = 0;
    for c in cands {
        if !key(c, "regions")?.truthy() && ji(&key(c, "last")?)? - ji(&key(c, "first")?)? > 4000 {
            cs += 1;
        }
    }
    let n = |r: &regex::Regex| V::Int(r.find_iter(proc_txt).count() as i128);
    let names = vec![
        ("maxlive", jv(&key(state, "maxlive")?)),
        ("const_spills", V::Int(cs)),
        ("sub_cl", n(re!(r"(?i)\bsub\s+cl,\s*dl\b"))),
        ("sub_cnt", n(re!(r"(?i)\bsub\s+(?:cl|ecx),"))),
        ("add_cnt", n(re!(r"(?i)\badd\s+e\w+,\s*r8d\b"))),
        ("mov32_cnt", n(re!(r"(?i)\bmov\s+(?:e\w+|r\d+d|cl),\s*(?:32\b|020H\b|0x20\b)"))),
        ("filt_hb", V::Int(filt.iter().filter(|x| x.1 == "rdx").count() as i128)),
        ("unfilt_hb", V::Int(unfilt.iter().filter(|x| x.1 == "rcx").count() as i128)),
        ("grp_ac_ok", V::Int(grp_ac as i128)),
        ("live4", V::Tuple(vec![live_at(&live, 12), live_at(&live, 15), live_at(&live, 19), live_at(&live, 70)])),
        ("dyn_live4", dyn_live4),
    ];
    Ok(Ncol { live, names })
}

// ------------------------------------------------------------------------------------------------------ evaluation

const METHODS: [&str; 11] = ["prio", "reg", "pops", "cur", "sreg", "rot", "off", "gone", "sat", "ins", "dst"];

impl Cx {
    fn lookup(&self, n: &str) -> Result<V, String> {
        if let Some(m) = METHODS.iter().chain(BUILTINS.iter()).chain(["hinge"].iter()).find(|m| **m == n) {
            return Ok(V::Fn(m));
        }
        if n == "inf" {
            return Ok(V::Float(f64::INFINITY));
        }
        if let Some((_, v)) = self.ns.iter().find(|(k, _)| *k == n) {
            return Ok(v.clone());
        }
        if let Some(nc) = &self.ncol {
            if n == "live" {
                return Ok(V::Fn("live"));
            }
            if let Some((_, v)) = nc.names.iter().find(|(k, _)| *k == n) {
                return Ok(v.clone());
            }
        }
        Err(format!("NameError: name '{}' is not defined", n))
    }

    fn eval(&self, e: &E) -> Result<V, String> {
        Ok(match e {
            E::Lit(v) => v.clone(),
            E::Name(n) => self.lookup(n)?,
            E::Tuple(v) => V::Tuple(v.iter().map(|x| self.eval(x)).collect::<Result<_, _>>()?),
            E::List(v) => V::List(v.iter().map(|x| self.eval(x)).collect::<Result<_, _>>()?),
            E::Un(op, x) => {
                let v = self.eval(x)?;
                match (*op, &v) {
                    ("-", V::Float(f)) => V::Float(-f),
                    ("+", V::Float(f)) => V::Float(*f),
                    ("-", _) if v.int().is_some() => V::Int(-v.int().unwrap()),
                    ("+", _) if v.int().is_some() => V::Int(v.int().unwrap()),
                    ("~", _) if v.int().is_some() => V::Int(!v.int().unwrap()),
                    _ => return Err(format!("TypeError: bad operand type for unary {}: '{}'", op, v.tname())),
                }
            }
            E::Bin(op, a, b) => binop(op, &self.eval(a)?, &self.eval(b)?)?,
            E::Not(x) => V::Bool(!self.eval(x)?.truthy()),
            E::And(a, b) => {
                let x = self.eval(a)?;
                if !x.truthy() { x } else { self.eval(b)? }
            }
            E::Or(a, b) => {
                let x = self.eval(a)?;
                if x.truthy() { x } else { self.eval(b)? }
            }
            E::If(c, a, b) => {
                if self.eval(c)?.truthy() { self.eval(a)? } else { self.eval(b)? }
            }
            E::Cmp(a, rest) => {
                let mut l = self.eval(a)?;
                for (op, r) in rest {
                    let rv = self.eval(r)?;
                    let ok = match *op {
                        "==" => eq(&l, &rv),
                        "!=" => !eq(&l, &rv),
                        "in" | "not in" => {
                            let hit = match &rv {
                                V::Str(s) => match &l {
                                    V::Str(x) => s.contains(x.as_str()),
                                    _ => return Err(format!("TypeError: 'in <string>' requires string as left operand, not {}", l.tname())),
                                },
                                V::Tuple(t) | V::List(t) => t.iter().any(|x| eq(x, &l)),
                                _ => return Err(format!("TypeError: argument of type '{}' is not iterable", rv.tname())),
                            };
                            hit == (*op == "in")
                        }
                        "is" | "is not" => {
                            let same = match (&l, &rv) {
                                (V::None, V::None) => true,
                                (V::Bool(x), V::Bool(y)) => x == y,
                                (V::Int(x), V::Int(y)) => x == y && (-5..=256).contains(x),
                                (V::Fn(x), V::Fn(y)) => x == y,
                                _ => false,
                            };
                            same == (*op == "is")
                        }
                        o => order(&l, o, &rv)?,
                    };
                    if !ok {
                        return Ok(V::Bool(false));
                    }
                    l = rv;
                }
                V::Bool(true)
            }
            E::Attr(a, n) => {
                let v = self.eval(a)?;
                return Err(format!("AttributeError: '{}' object has no attribute '{}'", v.tname(), n));
            }
            E::Index(a, i) => {
                let (v, i) = (self.eval(a)?, self.eval(i)?);
                let (items, what) = match &v {
                    V::Tuple(t) => (t.clone(), "tuple"),
                    V::List(t) => (t.clone(), "list"),
                    V::Str(_) => (v.items()?, "string"),
                    _ => return Err(format!("TypeError: '{}' object is not subscriptable", v.tname())),
                };
                let Some(k) = i.int() else {
                    return Err(format!("TypeError: {} indices must be integers or slices, not {}", if what == "string" { "string" } else { what }, i.tname()));
                };
                let n = items.len() as i128;
                let k = if k < 0 { k + n } else { k };
                if k < 0 || k >= n {
                    return Err(format!("IndexError: {} index out of range", what));
                }
                items[k as usize].clone()
            }
            E::Slice(a, lo, hi) => {
                let v = self.eval(a)?;
                let items = match &v {
                    V::Tuple(_) | V::List(_) | V::Str(_) => v.items()?,
                    _ => return Err(format!("TypeError: '{}' object is not subscriptable", v.tname())),
                };
                let n = items.len() as i128;
                let bound = |x: &Option<Box<E>>, d: i128| -> Result<i128, String> {
                    match x {
                        None => Ok(d),
                        Some(e) => {
                            let w = self.eval(e)?;
                            if matches!(w, V::None) {
                                return Ok(d);
                            }
                            let k = w.int().ok_or_else(|| "TypeError: slice indices must be integers or None or have an __index__ method".to_string())?;
                            Ok(if k < 0 { (k + n).max(0) } else { k.min(n) })
                        }
                    }
                };
                let (l, h) = (bound(lo, 0)?, bound(hi, n)?);
                let part: Vec<V> = if l < h { items[l as usize..h as usize].to_vec() } else { vec![] };
                match v {
                    V::Tuple(_) => V::Tuple(part),
                    V::List(_) => V::List(part),
                    _ => V::Str(part.iter().map(|x| x.str()).collect()),
                }
            }
            E::Call(f, args, kw) => {
                let fv = self.eval(f)?;
                let a: Vec<V> = args.iter().map(|x| self.eval(x)).collect::<Result<_, _>>()?;
                let k: Vec<(String, V)> = kw.iter().map(|(n, x)| Ok((n.clone(), self.eval(x)?))).collect::<Result<_, String>>()?;
                match fv {
                    V::Fn(n) => self.call(n, a, k)?,
                    _ => return Err(format!("TypeError: '{}' object is not callable", fv.tname())),
                }
            }
        })
    }

    /// Bind arguments as Python does for `qual(params)` (method: `self` counts in the messages)
    fn bind(qual: &str, method: bool, params: &[(&str, Option<V>)], a: Vec<V>, kw: Vec<(String, V)>) -> Result<Vec<V>, String> {
        let s = method as usize;
        let nreq = params.iter().filter(|p| p.1.is_none()).count();
        if a.len() > params.len() {
            let (lo, hi) = (nreq + s, params.len() + s);
            let takes = if lo == hi { format!("{} positional argument{}", hi, if hi == 1 { "" } else { "s" }) } else { format!("from {} to {} positional arguments", lo, hi) };
            return Err(format!("TypeError: {}() takes {} but {} {} given", qual, takes, a.len() + s, if a.len() + s == 1 { "was" } else { "were" }));
        }
        let mut out: Vec<Option<V>> = a.into_iter().map(Some).collect();
        out.resize(params.len(), None);
        for (n, v) in kw {
            match params.iter().position(|p| p.0 == n) {
                None => return Err(format!("TypeError: {}() got an unexpected keyword argument '{}'", qual, n)),
                Some(i) if out[i].is_some() => return Err(format!("TypeError: {}() got multiple values for argument '{}'", qual, n)),
                Some(i) => out[i] = Some(v),
            }
        }
        let miss: Vec<String> = params.iter().zip(&out).filter(|(p, o)| o.is_none() && p.1.is_none()).map(|(p, _)| format!("'{}'", p.0)).collect();
        if !miss.is_empty() {
            let list = match miss.len() {
                1 => miss[0].clone(),
                2 => format!("{} and {}", miss[0], miss[1]),
                _ => format!("{}, and {}", miss[..miss.len() - 1].join(", "), miss[miss.len() - 1]),
            };
            return Err(format!("TypeError: {}() missing {} required positional argument{}: {}", qual, miss.len(), if miss.len() == 1 { "" } else { "s" }, list));
        }
        Ok(out.into_iter().zip(params).map(|(o, p)| o.unwrap_or_else(|| p.1.clone().unwrap())).collect())
    }

    fn rows(&self, var: &V) -> Result<Vec<&J>, String> {
        let V::Str(s) = var else { return Err(format!("AttributeError: '{}' object has no attribute 'startswith'", var.tname())) };
        let f = self.regs.as_ref().ok_or_else(|| "TypeError: 'NoneType' object is not subscriptable".to_string())?;
        let nm = s.strip_prefix('_').unwrap_or(s);
        Ok(f.rows().iter().filter(|r| r.get("name").and_then(|x| x.as_str()) == Some(nm)).collect())
    }

    fn pick(&self, n: &V) -> Result<&Pick, String> {
        let p = self.picks.as_ref().ok_or_else(|| "TypeError: 'NoneType' object is not subscriptable".to_string())?;
        let n = match n {
            V::Float(_) => return Err("TypeError: list indices must be integers or slices, not float".into()),
            _ => n.int().ok_or_else(|| format!("TypeError: unsupported operand type(s) for -: '{}' and 'int'", n.tname()))?,
        };
        let k = n - 1;
        let k = if k < 0 { k + p.len() as i128 } else { k };
        if k < 0 || k >= p.len() as i128 {
            return Err("IndexError: list index out of range".into());
        }
        Ok(&p[k as usize])
    }

    fn lst_get(&self, o: &V) -> Result<Option<&String>, String> {
        let l = self.lst.as_ref().ok_or_else(|| "AttributeError: 'Ctx' object has no attribute 'lst'".to_string())?;
        Ok(match o {
            V::List(_) => return Err("TypeError: unhashable type: 'list'".into()),
            V::Float(f) if f.fract() == 0.0 && f.is_finite() => l.get(&(*f as i64)),
            _ => o.int().and_then(|i| l.get(&(i as i64))),
        })
    }

    fn call(&self, n: &'static str, a: Vec<V>, kw: Vec<(String, V)>) -> Result<V, String> {
        let m = |params: &[(&str, Option<V>)], a: Vec<V>, kw: Vec<(String, V)>| Self::bind(&format!("Ctx.{}", n), true, params, a, kw);
        match n {
            "prio" => {
                let v = m(&[("var", None), ("k", Some(V::None))], a, kw)?;
                if matches!(v[1], V::None) {
                    let rows = self.rows(&v[0])?;
                    if rows.is_empty() {
                        return Err(format!("KeyError: {}", py_repr(&format!("no globreg {}", v[0].repr()))));
                    }
                    return Ok(jv(&key(rows[0], "prio")?));
                }
                let V::Str(s) = &v[0] else {
                    let k = v[1].int().ok_or_else(|| format!("TypeError: '{}' object cannot be interpreted as an integer", v[1].tname()))?;
                    if k >= 1 {
                        return Err(format!("AttributeError: '{}' object has no attribute 'startswith'", v[0].tname()));
                    }
                    return Ok(V::None);
                };
                let f = self.regs.as_ref().ok_or_else(|| "AttributeError: 'NoneType' object has no attribute 'get'".to_string())?;
                let k = v[1].int().ok_or_else(|| format!("TypeError: '{}' object cannot be interpreted as an integer", v[1].tname()))?;
                let nm = s.strip_prefix('_').unwrap_or(s);
                let mut kk = k;
                while kk > 0 {
                    let vals = f.pass_totals(kk as i64, nm);
                    if let Some(x) = vals.iter().max() {
                        return Ok(V::Int(*x as i128));
                    }
                    kk -= 1;
                }
                Ok(V::None)
            }
            "reg" => {
                let v = m(&[("var", None), ("n", Some(V::Int(1)))], a, kw)?;
                let rows = self.rows(&v[0])?;
                let nn = v[1].int().ok_or_else(|| format!("TypeError: '>=' not supported between instances of 'int' and '{}'", v[1].tname()))?;
                if rows.len() as i128 >= nn {
                    let k = nn - 1;
                    let k = if k < 0 { k + rows.len() as i128 } else { k };
                    if k < 0 {
                        return Err("IndexError: list index out of range".into());
                    }
                    return Ok(jv(&key(rows[k as usize], "out")?));
                }
                Ok(V::None)
            }
            "pops" => {
                let v = m(&[("var", None)], a, kw)?;
                Ok(V::Int(self.rows(&v[0])?.len() as i128))
            }
            "cur" | "sreg" | "rot" | "off" => {
                let v = m(&[("n", None)], a, kw)?;
                let p = self.pick(&v[0])?;
                Ok(match n {
                    "cur" => V::Str(p.cur.clone()),
                    "sreg" => p.reg.clone().map(V::Str).unwrap_or(V::None),
                    "rot" => V::Int(p.rot as i128),
                    _ => p.off.map(|o| V::Int(o as i128)).unwrap_or(V::None),
                })
            }
            "gone" => {
                m(&[], a, kw)?;
                let p = self.picks.as_ref().ok_or_else(|| "TypeError: 'NoneType' object is not iterable".to_string())?;
                Ok(V::Int(p.iter().filter(|x| x.off.is_none()).count() as i128))
            }
            "ins" => {
                let v = m(&[("o", None)], a, kw)?;
                Ok(self.lst_get(&v[0])?.map(|s| V::Str(s.clone())).unwrap_or(V::None))
            }
            "dst" => {
                let v = m(&[("o", None)], a, kw)?;
                let t = self.lst_get(&v[0])?;
                Ok(match t {
                    Some(t) if !t.is_empty() && t.contains(' ') => {
                        let rest = t.trim_start().split_once(char::is_whitespace).map(|x| x.1.trim_start()).unwrap_or("").to_lowercase();
                        listing::reg_regex(self.x64).captures(&rest).map(|c| V::Str(c[1].to_string())).unwrap_or(V::None)
                    }
                    _ => V::None,
                })
            }
            "sat" => {
                let v = m(&[("o", None)], a, kw)?;
                let p = self.picks.as_ref().ok_or_else(|| "TypeError: 'NoneType' object is not iterable".to_string())?;
                for x in p {
                    let off = x.off.map(|o| V::Int(o as i128)).unwrap_or(V::None);
                    if eq(&off, &v[0]) {
                        return Ok(x.reg.clone().map(V::Str).unwrap_or(V::None));
                    }
                }
                Ok(V::None)
            }
            "hinge" => {
                let v = Self::bind("<lambda>", false, &[("x", None), ("t", None)], a, kw)?;
                self.call("max", vec![V::Int(0), binop("-", &v[0], &v[1])?], vec![])
            }
            "live" => {
                let v = Self::bind("<lambda>", false, &[("b", None)], a, kw)?;
                let live = &self.ncol.as_ref().unwrap().live;
                if order(&V::Int(0), "<=", &v[0])? && order(&v[0], "<", &V::Int(live.len() as i128))? {
                    let k = v[0].int().ok_or_else(|| "TypeError: list indices must be integers or slices, not float".to_string())?;
                    Ok(jv(&live[k as usize]))
                } else {
                    Ok(V::Int(999))
                }
            }
            "max" | "min" => {
                if let Some((k, _)) = kw.first() {
                    if k != "key" && k != "default" {
                        return Err(format!("TypeError: '{}' is an invalid keyword argument for {}()", k, n));
                    }
                    return Err("TypeError: keyword arguments to max()/min() are not ported".into());   // ponytail
                }
                let items = match a.len() {
                    0 => return Err(format!("TypeError: {} expected at least 1 argument, got 0", n)),
                    1 => a[0].items()?,
                    _ => a,
                };
                let mut it = items.into_iter();
                let mut best = it.next().ok_or_else(|| format!("ValueError: {}() iterable argument is empty", n))?;
                for x in it {
                    if order(&x, if n == "max" { ">" } else { "<" }, &best)? {
                        best = x;
                    }
                }
                Ok(best)
            }
            "abs" => {
                if !kw.is_empty() {
                    return Err("TypeError: abs() takes no keyword arguments".into());
                }
                if a.len() != 1 {
                    return Err(format!("TypeError: abs() takes exactly one argument ({} given)", a.len()));
                }
                match &a[0] {
                    V::Float(f) => Ok(V::Float(f.abs())),
                    x if x.int().is_some() => Ok(V::Int(x.int().unwrap().abs())),
                    x => Err(format!("TypeError: bad operand type for abs(): '{}'", x.tname())),
                }
            }
            "sum" => {
                let mut start = V::Int(0);
                for (k, v) in kw {
                    if k == "start" {
                        start = v;
                    } else {
                        return Err(format!("TypeError: sum() got an unexpected keyword argument '{}'", k));
                    }
                }
                if a.is_empty() {
                    return Err("TypeError: sum() takes at least 1 positional argument (0 given)".into());
                }
                if a.len() > 2 {
                    return Err(format!("TypeError: sum() takes at most 2 arguments ({} given)", a.len()));
                }
                if a.len() == 2 {
                    start = a[1].clone();
                }
                if matches!(start, V::Str(_)) {
                    return Err("TypeError: sum() can't sum strings [use ''.join(seq) instead]".into());
                }
                let mut acc = start;
                for x in a[0].items()? {
                    acc = binop("+", &acc, &x)?;
                }
                Ok(acc)
            }
            _ => unreachable!(),
        }
    }
}

// --------------------------------------------------------------------------------------------------------- main

fn traceback(msg: &str) -> i32 {
    eprintln!("Traceback (most recent call last):\n{}", msg);
    1
}

fn needs(exprs: &[String], r: &regex::Regex) -> bool {
    exprs.iter().any(|e| r.is_match(e))
}

pub fn run(mut argv: Vec<String>) -> i32 {
    use il2c::argp::{opt, pos, Parser};
    c2core::take_c2(&mut argv);
    let b = Build::select(None);
    let _ = c2core::c2build::hooks(&b, "regs", true);      // c2regs' and c2scratch's import-time notes
    let _ = c2core::c2build::hooks(&b, "scratch", true);
    let x64 = b.get("arch").and_then(|v| v.as_str()) == Some("x64");
    *trace::driver::ARGV_FUNC.lock().unwrap() = trace::driver::argv_func(&argv);
    let (argv, cl) = match argv.iter().position(|a| a == "--") {
        Some(k) => (argv[..k].to_vec(), argv[k + 1..].to_vec()),
        None => (argv, vec![]),
    };
    let usage = HELP[..HELP.find("\n\npositional arguments").unwrap_or(HELP.len())].to_string() + "\n";
    let ap = Parser {
        prog: "tsweep.py",
        usage,
        help: HELP.to_string(),
        args: vec![
            pos("template"),
            opt(&["--func"], "func").req(),
            opt(&["--metric"], "metric").dflt("(rdiff, bdiff)"),
            opt(&["--show"], "show").append(),
            opt(&["--asm-vs"], "asm_vs"),
            opt(&["--asm-func"], "asm_func"),
            opt(&["--jobs"], "jobs").int(Some(8)),
            opt(&["--max"], "max").int(Some(256)),
            opt(&["--top"], "top").int(Some(10)),
        ],
    };
    let a = ap.parse(&argv);
    let func = a.get("func").unwrap_or("").to_string();
    let asm_func = a.get("asm_func").filter(|s| !s.is_empty()).unwrap_or(&func).to_string();
    let shows: Vec<String> = a.get("show").map(|s| s.split('\0').map(String::from).collect()).unwrap_or_default();
    let mut exprs = vec![a.get("metric").unwrap_or("").to_string()];
    exprs.extend(shows.iter().cloned());
    let need_ncol = x64 && needs(&exprs, re!(r"\b(live|maxlive|const_spills|sub_cl|sub_cnt|add_cnt|mov32_cnt|unfilt_hb|filt_hb|grp_ac_ok|live4|dyn_live4)\b"));
    let need_regs = !need_ncol && needs(&exprs, re!(r"\b(prio|reg|pops)\("));
    let need_scratch = needs(&exprs, re!(r"\b(cur|sreg|rot|off|gone|sat|ins|dst)\("));
    let asm_vs = a.get("asm_vs").map(String::from);
    if re!(r"\b(bdiff|rdiff|regdiff|posdiff)\b").is_match(&exprs.join(" ")) && asm_vs.is_none() {
        eprintln!("bdiff/rdiff/regdiff need --asm-vs (the original's disassembly); give --metric for a trace-only score");
        return 1;
    }
    let orig = match &asm_vs {
        None => None,
        Some(p) => match listing::orig_instrs(Path::new(p), x64) {
            Ok(o) => {
                if let Some(k) = listing::listing_overrun(&o.raw) {
                    let nx = &o.raw[k + 1].0;
                    eprintln!("warning: {} runs past the function's end: a ret at instruction {} is followed by {} ({} of {} instructions \
                               are another function or padding; bdiff and alignment score against them). Regenerate the listing for this \
                               function's size.", p, k, if nx != "push" { nx.as_str() } else { "a new prologue" }, o.raw.len() - k - 1, o.raw.len());
                }
                Some(o)
            }
            Err(e) => return traceback(&lerr(e, Path::new(p))),
        },
    };
    let tpath = a.get("template").unwrap_or("").to_string();
    let text = match std::fs::read(&tpath) {
        Ok(b) => cp1252_decode(&b),
        Err(e) => {
            let kind = if e.kind() == std::io::ErrorKind::NotFound { "FileNotFoundError: [Errno 2] No such file or directory" } else { "PermissionError: [Errno 13] Permission denied" };
            return traceback(&format!("{}: {}", kind, py_repr(&tpath)));
        }
    };
    let ms = alt_matches(&text);
    let grp = |m: &(usize, usize, usize)| &text[m.0 + 2..m.1];
    if ms.iter().any(|m| grp(m).contains("{{") && grp(m).contains("<|>")) {
        eprintln!("nested {{{{..}}}} alternatives are not supported: flatten the grid (every variant would fail to compile)");
        return 1;
    }
    let spots: Vec<Vec<String>> = ms.iter().filter(|m| grp(m).contains("<|>")).map(|m| grp(m).split("<|>").map(String::from).collect()).collect();
    for m in &ms {
        let g = grp(m);
        if !g.contains("<|>") && lone_bar(g) && !g.contains('{') {
            eprintln!("warning: line {}: {{{{{}}}}} has a `|` but no `<|>`: alternatives are separated by `<|>`; it stays code",
                      text[..m.0].matches('\n').count() + 1, head(g, 60));
        }
    }
    let total: u128 = spots.iter().map(|s| s.len() as u128).product();
    let amax = a.int("max");
    if total as i128 > amax as i128 {
        eprintln!("{} combinations (> --max {}): split the grid", total, amax);
        return 1;
    }
    let mut combos: Vec<Vec<usize>> = vec![vec![]];
    for s in &spots {
        combos = combos.into_iter().flat_map(|c| (0..s.len()).map(move |k| [c.clone(), vec![k]].concat())).collect();
    }
    let mut out = c2core::c2build::root().join("work").join("tsweep").join(out_name(&tpath, None, &b)).to_string_lossy().to_string();
    if b.table.is_some() {
        out += &format!("@{}", b.name);
    }
    let _ = std::fs::remove_dir_all(&out);
    if let Err(e) = std::fs::create_dir_all(&out) {
        return traceback(&format!("OSError: {}", e));
    }
    let hdr_dir = std::path::absolute(&tpath).ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_string())).unwrap_or_default();
    let mut jobs: Vec<(String, Vec<usize>, PathBuf)> = vec![];
    for (k, combo) in combos.iter().enumerate() {
        let mut body = String::new();
        let (mut last, mut it) = (0, combo.iter());
        for m in &ms {
            body += &text[last..m.0];
            let g = grp(m);
            if g.contains("<|>") {
                body += g.split("<|>").nth(*it.next().unwrap()).unwrap();
            } else {
                body += &text[m.0..m.2];
            }
            last = m.2;
        }
        body += &text[last..];
        let body = re!(r#"#include "([^"]+)""#).replace_all(&body, |c: &regex::Captures| {
            let p = format!("{}\\{}", hdr_dir, &c[1]);
            if Path::new(&p).exists() { format!("#include \"{}\"", p) } else { c[0].to_string() }
        }).to_string();
        let d = Path::new(&out).join(format!("v{:03}", k));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join(format!("v{:03}.cpp", k));
        if let Err(e) = std::fs::write(&p, cp1252_encode(&body)) {
            return traceback(&format!("OSError: {}", e));
        }
        jobs.push((p.to_string_lossy().to_string(), combo.clone(), d));
    }
    let tr: Vec<&str> = [("ncol", need_ncol), ("regs", need_regs), ("scratch", need_scratch || orig.is_some())].iter()
        .filter(|x| x.1).map(|x| x.0).collect();
    let njobs = a.int("jobs");
    println!("{} spots, {} combinations, {} jobs (traces: {})", spots.len(), combos.len(), njobs, tr.join("+"));
    use std::io::Write;
    let _ = std::io::stdout().flush();
    if njobs <= 0 {
        return traceback("ValueError: max_workers must be greater than 0");
    }
    let parsed: Vec<Result<E, String>> = exprs.iter().map(|e| parse_expr(e)).collect();
    let c = trace::driver::Ctx::new();
    let run_one = |job: &(String, Vec<usize>, PathBuf)| -> (Option<Vec<V>>, Option<String>) {
        c2core::die_raises(true);
        let r = make_ctx(&c, &job.0, &func, &cl, need_regs, need_scratch, orig.as_ref(), &asm_func, &job.2, need_ncol, &b, x64);
        c2core::die_raises(false);
        match r {
            Ok(cx) => {
                let mut vals = vec![];
                for p in &parsed {
                    match p.as_ref().map_err(|e| e.clone()).and_then(|e| cx.eval(e)) {
                        Ok(v) => vals.push(v),
                        Err(e) => return (None, Some(e)),
                    }
                }
                (Some(vals), None)
            }
            Err(Ok(m)) => (None, Some(format!("trace failed: {}", cl_errors(&m, 200)))),
            Err(Err(e)) => (None, Some(e)),
        }
    };
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if !i.payload().is::<c2core::Died>() {
            prev(i)
        }
    }));
    let t0 = std::time::Instant::now();
    let mut res: Vec<(usize, Option<Vec<V>>, Option<String>)> = vec![];
    let mut best: Option<(V, String)> = None;
    let base_of = |p: &str| Path::new(p).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let mut crash: Option<String> = None;
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..(njobs as usize).min(jobs.len().max(1)) {
            let tx = tx.clone();
            let (next, jobs, run_one) = (&next, &jobs, &run_one);
            s.spawn(move || loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if k >= jobs.len() {
                    break;
                }
                let r = run_one(&jobs[k]);
                if tx.send((k, r)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        let mut got: HashMap<usize, (Option<Vec<V>>, Option<String>)> = HashMap::new();
        let mut n = 0;
        for (k, r) in rx {
            got.insert(k, r);
            while let Some(r) = got.remove(&n) {
                n += 1;
                if crash.is_some() {
                    continue;
                }
                let v = r.0.as_ref().map(|x| x[0].clone());
                let name = base_of(&jobs[n - 1].0);
                if let Some(v) = v.as_ref().filter(|v| !matches!(v, V::None)) {
                    let better = match &best {
                        None => Ok(true),
                        Some(b) => order(v, "<", &b.0),
                    };
                    match better {
                        Ok(true) => best = Some((v.clone(), name.clone())),
                        Ok(false) => {}
                        Err(e) => {
                            crash = Some(e);
                            continue;
                        }
                    }
                }
                let shown = match &v {
                    Some(v) if !matches!(v, V::None) => v.str(),
                    _ => head(r.1.as_deref().filter(|s| !s.is_empty()).unwrap_or("?"), 60),
                };
                eprintln!("  [{}/{} {:4.0}s] {}: {}   best {}", n, jobs.len(), t0.elapsed().as_secs_f64(), name, shown,
                          best.as_ref().map(|b| format!("{} ({})", b.0.str(), b.1)).unwrap_or_else(|| "-".into()));
                res.push((n - 1, r.0, r.1));
            }
        }
    });
    if let Some(e) = crash {
        return traceback(&e);
    }
    let mut ok: Vec<(V, usize, Vec<V>)> = vec![];
    let mut bad: Vec<(usize, Option<String>)> = vec![];
    for (k, v, err) in res {
        match v {
            Some(v) if !matches!(v[0], V::None) => ok.push((v[0].clone(), k, v)),
            _ => bad.push((k, err)),
        }
    }
    // sorted(key=t[0]): a stable merge sort on `<`
    let mut err = None;
    let mut idx: Vec<usize> = (0..ok.len()).collect();
    idx.sort_by(|&x, &y| {
        if err.is_some() {
            return std::cmp::Ordering::Equal;
        }
        match order(&ok[y].0, "<", &ok[x].0) {
            Ok(true) => std::cmp::Ordering::Greater,
            Ok(false) => match order(&ok[x].0, "<", &ok[y].0) {
                Ok(true) => std::cmp::Ordering::Less,
                Ok(false) => std::cmp::Ordering::Equal,
                Err(e) => {
                    err = Some(e);
                    std::cmp::Ordering::Equal
                }
            },
            Err(e) => {
                err = Some(e);
                std::cmp::Ordering::Equal
            }
        }
    });
    if let Some(e) = err {
        return traceback(&e);
    }
    let ok: Vec<&(V, usize, Vec<V>)> = idx.iter().map(|&i| &ok[i]).collect();
    println!("metric{}", shows.iter().map(|s| format!("  | {}", s)).collect::<String>());
    let top = a.int("top");
    let n = ok.len() as i64;
    let end = if top < 0 { (n + top).max(0) } else { top.min(n) } as usize;
    for (m, k, vals) in &ok[..end] {
        let ms = m.str();
        let pad = if ms.chars().count() < 8 { " ".repeat(8 - ms.chars().count()) } else { String::new() };
        println!("{}{}{}  {}  {}", pad, ms, vals[1..].iter().map(|x| format!("  | {}", x.str())).collect::<String>(), base_of(&jobs[*k].0),
                 jobs[*k].1.iter().enumerate().map(|(i, &c)| format!("{}:{}", i, head(&py_strip(&spots[i][c]).replace('\n', " "), 40)))
                     .collect::<Vec<_>>().join(" | "));
    }
    if let Some((k, e)) = bad.first() {
        println!("{} variants unscored, e.g. {}: {}", bad.len(), base_of(&jobs[*k].0), e.as_deref().unwrap_or("None"));
    }
    if let Some((m, k, _)) = ok.first() {
        let zero = match m {
            V::Tuple(t) => !t.iter().any(|x| x.truthy()),
            _ => eq(m, &V::Int(0)),
        };
        if zero {
            println!("METRIC 0: {}", jobs[*k].0);
        }
    }
    0
}

/// Python str.strip()
pub(crate) fn py_strip(s: &str) -> String {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt() {
        let t = "a {{x<|>y}} b {{p}}} c {{q}";
        let m = alt_matches(t);
        assert_eq!(m.iter().map(|m| &t[m.0 + 2..m.1]).collect::<Vec<_>>(), vec!["x<|>y", "p}"]);
        assert!(lone_bar("a|b") && !lone_bar("a<|>b") && !lone_bar("a||b"));
    }

    #[test]
    fn expr() {
        let cx = Cx::default();
        let ev = |s: &str| parse_expr(s).and_then(|e| cx.eval(&e)).unwrap_or_else(|e| V::Str(e)).str();
        assert_eq!(ev("hinge(5, 3) + 10*(1 != 2)"), "12");
        assert_eq!(ev("(1, 'a')"), "(1, 'a')");
        assert_eq!(ev("-7 // 2, -7 % 2, 7 / 2, 2 ** -1"), "(-4, 1, 3.5, 0.5)");
        assert_eq!(ev("max(1, 2.5), min((3, 1)), abs(-2), sum((1, 2), 3)"), "(2.5, 1, 2, 6)");
        assert_eq!(ev("1 < 2 < 3 and 'x' or 0"), "x");
        assert_eq!(ev("nope"), "NameError: name 'nope' is not defined");
        assert_eq!(ev("None < 1"), "TypeError: '<' not supported between instances of 'NoneType' and 'int'");
        assert_eq!(ev("1 +"), SYNTAX);
        assert_eq!(ev("inf"), "inf");
    }
}
