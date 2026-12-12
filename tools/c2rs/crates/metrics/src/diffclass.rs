//! tools/diffclass.py: why two compiles of one function differ, read from the two x86 (32-bit) instruction streams
//! (match / regalloc / frame / schedule / copies / structure / lost). `classify` is the library entry;
//! `c2scope diffclass --batch FILE.jsonl` classifies one {"theirs": HEX, "mine": HEX, "va": N, "mask": [..]} per
//! line and prints `[cls, detail]` as JSON per line (the parity test's driver; Python has no command line).
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const OP_REG: i32 = 1;
pub const OP_IMM: i32 = 2;
pub const OP_MEM: i32 = 3;
const REG_EBP: u32 = 20;
const REG_ESP: u32 = 30;

#[derive(Clone, Debug, Default)]
pub struct Op { pub ty: i32, pub size: u8, pub reg: u32, pub imm: i64, pub base: u32, pub index: u32, pub scale: i32, pub disp: i64 }

#[derive(Clone, Debug)]
pub struct Ins { pub address: u64, pub bytes: Vec<u8>, pub mnemonic: String, pub ops: Vec<Op> }

/// capstone x86-32 with operand details: core's capstone loader (Disassembler::disasm_detail).
pub fn dis(code: &[u8], va: u64) -> Vec<Ins> {
    thread_local! {
        static CS: c2core::capstone::Disassembler = c2core::capstone::Disassembler::new(false).unwrap_or_else(|e| c2core::die(&e));
    }
    CS.with(|d| d.disasm_detail(code, va, 0).into_iter().map(|i| Ins {
        address: i.address, bytes: i.bytes, mnemonic: i.mnemonic,
        ops: i.ops.iter().map(|o| Op { ty: o.typ as i32, size: o.size, reg: o.reg, imm: o.imm, base: o.base, index: o.index,
                                       scale: o.scale, disp: o.disp }).collect(),
    }).collect())
}


pub fn canon(ins: &Ins) -> String {
    let mut out = vec![ins.mnemonic.clone()];
    for op in &ins.ops {
        match op.ty {
            OP_REG => out.push("r".into()),
            OP_IMM => out.push(format!("i{}", op.size)),
            OP_MEM => out.push(format!("m{}", op.size)),
            _ => {}
        }
    }
    out.join(" ")
}

/// What differs between two instructions with the same canonical form: a set of reg / stack / imm / other.
pub fn pair_kinds(a: &Ins, b: &Ins, va_a: u64, mask_a: &HashSet<i64>) -> BTreeSet<&'static str> {
    let mut k = BTreeSet::new();
    if a.bytes == b.bytes {
        return k;
    }
    let off = a.address as i64 - va_a as i64;
    if (0..a.bytes.len()).filter(|&i| i < b.bytes.len() && a.bytes[i] != b.bytes[i]).all(|i| mask_a.contains(&(off + i as i64))) {
        return k;                                       // only masked (address) bytes differ
    }
    let stack = |r: u32| r == REG_ESP || r == REG_EBP;
    for (oa, ob) in a.ops.iter().zip(&b.ops) {
        match oa.ty {
            OP_REG => if oa.reg != ob.reg { k.insert("reg"); },
            OP_IMM => if oa.imm != ob.imm {
                let esp = matches!(a.mnemonic.as_str(), "sub" | "add") && a.ops[0].ty == OP_REG && a.ops[0].reg == REG_ESP;
                k.insert(if esp { "stack" } else { "imm" });
            },
            OP_MEM => {
                if (oa.base, oa.index) != (ob.base, ob.index) || oa.scale != ob.scale {
                    k.insert("reg");
                }
                if oa.disp != ob.disp {
                    k.insert(if stack(oa.base) || stack(ob.base) { "stack" } else { "imm" });
                }
            }
            _ => {}
        }
    }
    if k.is_empty() {
        k.insert("other");
    }
    k
}

const COPY_OPS: [&str; 13] = ["mov", "push", "pop", "lea", "xchg", "movzx", "movsx", "movss", "movsd", "movaps", "fld", "fstp", "fxch"];

/// classify's detail: the kinds Counter, or the multiset difference.
#[derive(Debug, PartialEq)]
pub enum Detail { None, Kinds(BTreeMap<&'static str, usize>), Diff { missing: usize, extra: usize, ops: Vec<String> } }

/// diffclass.classify(theirs, mine, va, mask) -> (cls, detail)
pub fn classify(theirs: &[u8], mine: &[u8], va: u64, mask: &HashSet<i64>) -> (&'static str, Detail) {
    let n = theirs.len().min(mine.len());
    if theirs.len() == mine.len() && (0..n).all(|i| mask.contains(&(i as i64)) || theirs[i] == mine[i]) {
        return ("match", Detail::None);
    }
    if mine.len() * 2 < theirs.len() {
        return ("lost", Detail::None);
    }
    let (a, b) = (dis(theirs, va), dis(mine, va));
    let ca: Vec<String> = a.iter().map(canon).collect();
    let cb: Vec<String> = b.iter().map(canon).collect();
    if ca == cb {
        let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
        for (x, y) in a.iter().zip(&b) {
            for k in pair_kinds(x, y, va, mask) {
                *kinds.entry(k).or_insert(0) += 1;
            }
        }
        let g = |k: &str| kinds.get(k).copied().unwrap_or(0);
        let cls = if g("imm") > 0 || g("other") > 0 {
            if kinds.keys().all(|k| matches!(*k, "other" | "reg" | "stack")) && g("other") > 0 {
                if g("stack") > 0 { "frame" } else if g("reg") > 0 { "regalloc" } else { "structure" }
            } else {
                "structure"
            }
        } else if g("stack") > 0 {
            "frame"
        } else if g("reg") > 0 {
            "regalloc"
        } else {
            "match"
        };
        return (cls, Detail::Kinds(kinds));
    }
    let (mut sa, mut sb) = (ca.clone(), cb.clone());
    sa.sort();
    sb.sort();
    if sa == sb {
        return ("schedule", Detail::None);
    }
    let count = |v: &[String]| { let mut m: HashMap<String, i64> = HashMap::new(); for x in v { *m.entry(x.clone()).or_insert(0) += 1; } m };
    let (da, db) = (count(&ca), count(&cb));
    let less = |p: &HashMap<String, i64>, q: &HashMap<String, i64>| -> Vec<(String, i64)> {
        p.iter().filter_map(|(k, &v)| { let d = v - q.get(k).copied().unwrap_or(0); (d > 0).then(|| (k.clone(), d)) }).collect()
    };
    let (missing, extra) = (less(&da, &db), less(&db, &da));
    let ops: BTreeSet<String> = missing.iter().chain(&extra).map(|(k, _)| k.split(' ').next().unwrap_or("").to_string()).collect();
    let detail = Detail::Diff { missing: missing.iter().map(|x| x.1 as usize).sum(), extra: extra.iter().map(|x| x.1 as usize).sum(),
                                ops: ops.iter().take(8).cloned().collect() };
    if ops.iter().all(|o| COPY_OPS.contains(&o.as_str())) {
        return ("copies", detail);
    }
    ("structure", detail)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0)).collect()
}

/// `c2scope diffclass --batch FILE.jsonl`
pub fn run(args: Vec<String>) -> i32 {
    let Some(path) = args.iter().position(|a| a == "--batch").and_then(|i| args.get(i + 1)) else {
        eprintln!("usage: c2scope diffclass --batch FILE.jsonl   (one {{\"theirs\": HEX, \"mine\": HEX, \"va\": N, \"mask\": [..]}} per line)");
        return 2;
    };
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap_or_else(|e| c2core::die(&format!("{}: {}", path, e)));
        let mask: HashSet<i64> = v["mask"].as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default();
        let (cls, d) = classify(&hex(v["theirs"].as_str().unwrap_or("")), &hex(v["mine"].as_str().unwrap_or("")),
                                v["va"].as_u64().unwrap_or(0), &mask);
        let dj = match d {
            Detail::None => serde_json::json!({}),
            Detail::Kinds(k) => serde_json::json!(k),
            Detail::Diff { missing, extra, ops } => serde_json::json!({"missing": missing, "extra": extra, "ops": ops}),
        };
        println!("{}", serde_json::json!([cls, dj]));
    }
    0
}
